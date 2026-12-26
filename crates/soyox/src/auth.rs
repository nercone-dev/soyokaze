//! HTTP Basic authentication (RFC 7617) against a password file.
//!
//! Passwords are stored as PBKDF2-HMAC-SHA256 (RFC 8018 §5.2) with a random
//! salt, through BoringSSL, which soyox already links: a real password
//! hashing function without a new dependency. A plain salted SHA-256 would
//! fall to a GPU in hours; bcrypt and argon2 would each need a crate of
//! their own. See `.docs/soyox.md`.
//!
//! A hash is deliberately slow, so checking one on every request would let
//! anyone spend soyox's CPU by sending wrong passwords. Checks run on the
//! blocking pool, at most a few at once, and a password that checked out is
//! remembered for a while under a keyed digest (so the cache holds neither
//! the password nor anything that could be checked against a guess without
//! the process's own random key).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use boring::hash::MessageDigest;
use soyokaze::codecs::base64::Base64;
use soyokaze::helpers::sha256::SHA256;
use soyokaze::{Headers, Response};

use crate::config::AuthSection;

/// A stored password: PBKDF2-HMAC-SHA256 with its parameters.
///
/// Written `pbkdf2-sha256$ITERATIONS$SALT$HASH`, salt and hash in base64.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordHash {
    /// PBKDF2's iteration count.
    pub iterations: u32,
    /// The salt.
    pub salt: Vec<u8>,
    /// The derived key.
    pub hash: Vec<u8>,
}

impl std::fmt::Debug for PasswordHash {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("PasswordHash").field("iterations", &self.iterations).finish_non_exhaustive()
    }
}

impl PasswordHash {
    /// The scheme's name in the stored form.
    pub const SCHEME: &'static str = "pbkdf2-sha256";
    /// The iteration count new hashes are made with: OWASP's current
    /// recommendation for PBKDF2-HMAC-SHA256.
    pub const ITERATIONS: u32 = 600_000;
    /// The fewest iterations a stored hash may have.
    pub const MIN_ITERATIONS: u32 = 10_000;
    /// The most iterations a stored hash may have, so that one line of a
    /// password file cannot make every check take minutes.
    pub const MAX_ITERATIONS: u32 = 10_000_000;
    /// Salt length, in octets.
    pub const SALT_LENGTH: usize = 16;
    /// Derived key length, in octets.
    pub const HASH_LENGTH: usize = 32;

    /// Reads the stored form.
    ///
    /// # Errors
    ///
    /// Returns a message for another scheme, a malformed field, or an
    /// iteration count outside the bounds.
    pub fn parse(stored: &str) -> Result<Self, String> {
        let mut fields = stored.split('$');
        if fields.next() != Some(Self::SCHEME) {
            return Err(format!("not a {} hash (make one with `soyox --hash-password`)", Self::SCHEME));
        }
        let (Some(iterations), Some(salt), Some(hash), None) = (fields.next(), fields.next(), fields.next(), fields.next()) else {
            return Err("expected pbkdf2-sha256$ITERATIONS$SALT$HASH".into());
        };
        let iterations: u32 = iterations.parse().map_err(|_| "the iteration count is not a number".to_owned())?;
        if !(Self::MIN_ITERATIONS..=Self::MAX_ITERATIONS).contains(&iterations) {
            return Err(format!("the iteration count must be from {} to {}", Self::MIN_ITERATIONS, Self::MAX_ITERATIONS));
        }
        let salt = Base64::decode(salt).map_err(|_| "the salt is not base64".to_owned())?;
        let hash = Base64::decode(hash).map_err(|_| "the hash is not base64".to_owned())?;
        if salt.len() < 8 || hash.len() != Self::HASH_LENGTH {
            return Err("the salt or the hash has the wrong length".into());
        }
        Ok(Self { iterations, salt, hash })
    }

    /// A new hash of `password` with a random salt.
    ///
    /// # Errors
    ///
    /// Returns a message when no randomness or PBKDF2 is available.
    pub fn generate(password: &str, iterations: u32) -> Result<Self, String> {
        let mut salt = vec![0; Self::SALT_LENGTH];
        boring::rand::rand_bytes(&mut salt).map_err(|error| error.to_string())?;
        let hash = Self::derive(password.as_bytes(), &salt, iterations)?;
        Ok(Self { iterations, salt, hash })
    }

    /// PBKDF2-HMAC-SHA256 of `password`.
    ///
    /// # Errors
    ///
    /// Returns BoringSSL's message on failure.
    pub fn derive(password: &[u8], salt: &[u8], iterations: u32) -> Result<Vec<u8>, String> {
        let mut key = vec![0; Self::HASH_LENGTH];
        boring::pkcs5::pbkdf2_hmac(password, salt, iterations as usize, MessageDigest::sha256(), &mut key).map_err(|error| error.to_string())?;
        Ok(key)
    }

    /// Whether `password` is the one hashed, compared in constant time.
    pub fn verify(&self, password: &[u8]) -> bool {
        Self::derive(password, &self.salt, self.iterations).is_ok_and(|derived| boring::memcmp::eq(&derived, &self.hash))
    }

    /// The stored form.
    pub fn encode(&self) -> String {
        format!("{}${}${}${}", Self::SCHEME, self.iterations, Base64::encode(&self.salt), Base64::encode(&self.hash))
    }
}

/// Username and password lines, `name:hash`, as `soyox --hash-password`
/// writes them; `#` starts a comment line.
#[derive(Debug, Clone, Default)]
pub struct PasswordFile {
    /// The users and their hashes.
    pub users: HashMap<String, PasswordHash>,
}

impl PasswordFile {
    /// Reads a password file's text.
    ///
    /// # Errors
    ///
    /// Returns a message naming the line that is wrong.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut users = HashMap::new();
        for (number, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (name, stored) = line.split_once(':').ok_or_else(|| format!("line {}: expected name:hash", number + 1))?;
            if name.is_empty() {
                return Err(format!("line {}: the name is empty", number + 1));
            }
            let hash = PasswordHash::parse(stored).map_err(|error| format!("line {}: {error}", number + 1))?;
            if users.insert(name.to_owned(), hash).is_some() {
                return Err(format!("line {}: {name:?} is listed twice", number + 1));
            }
        }
        Ok(Self { users })
    }
}

/// Basic authentication for a route.
#[derive(Debug)]
pub struct BasicAuth {
    /// The realm in the challenge.
    pub realm: String,
    users: HashMap<String, PasswordHash>,
    /// Checked against for an unknown user, so that an unknown name takes
    /// as long to refuse as a wrong password.
    decoy: PasswordHash,
    /// The process's key for the cache of passwords that checked out.
    key: [u8; 32],
    verified: Mutex<HashMap<[u8; 32], Instant>>,
    checks: Arc<tokio::sync::Semaphore>,
}

impl BasicAuth {
    /// How long a password that checked out is remembered.
    pub const REMEMBER: Duration = Duration::from_secs(300);
    /// The most passwords remembered at once.
    pub const MAX_REMEMBERED: usize = 1024;
    /// The most hashes computed at once; others wait.
    pub const MAX_CHECKS: usize = 4;
    /// The longest a check waits for its turn.
    pub const MAX_WAIT: Duration = Duration::from_secs(5);
    /// The longest `Authorization` value read.
    pub const MAX_CREDENTIALS: usize = 4096;

    /// The authentication a section configures, reading its password file.
    ///
    /// # Errors
    ///
    /// Returns a message when the file cannot be read or parsed, or the
    /// realm cannot be quoted.
    pub fn from_section(section: &AuthSection) -> Result<Self, String> {
        let text = std::fs::read_to_string(&section.users).map_err(|error| format!("users {:?}: {error}", section.users))?;
        let file = PasswordFile::parse(&text).map_err(|error| format!("users {:?}: {error}", section.users))?;
        if section.realm.chars().any(|character| character.is_control() || character == '"' || character == '\\') {
            return Err("realm may not hold quotes, backslashes or control characters".into());
        }
        Self::new(section.realm.clone(), file.users)
    }

    /// Authentication for `users` in `realm`.
    ///
    /// # Errors
    ///
    /// Returns a message when no randomness is available.
    pub fn new(realm: String, users: HashMap<String, PasswordHash>) -> Result<Self, String> {
        let iterations = users.values().map(|hash| hash.iterations).max().unwrap_or(PasswordHash::ITERATIONS);
        let decoy = PasswordHash::generate("decoy", iterations)?;
        let mut key = [0; 32];
        boring::rand::rand_bytes(&mut key).map_err(|error| error.to_string())?;
        Ok(Self { realm, users, decoy, key, verified: Mutex::new(HashMap::new()), checks: Arc::new(tokio::sync::Semaphore::new(Self::MAX_CHECKS)) })
    }

    /// The user and password of a `Basic` `Authorization` field, if there is
    /// exactly one such field and it is well-formed (RFC 7617 §2).
    pub fn credentials(headers: &Headers) -> Option<(String, String)> {
        let mut values = headers.get_all("authorization");
        let (Some(value), None) = (values.next(), values.next()) else {
            return None;
        };
        if value.len() > Self::MAX_CREDENTIALS {
            return None;
        }
        let (scheme, token) = value.trim().split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("basic") {
            return None;
        }
        let decoded = String::from_utf8(Base64::decode(token.trim()).ok()?).ok()?;
        let (user, password) = decoded.split_once(':')?;
        Some((user.to_owned(), password.to_owned()))
    }

    /// Whether the password behind `digest` checked out not long ago.
    fn remembers(&self, digest: &[u8; 32]) -> bool {
        self.verified.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(digest).is_some_and(|until| *until > Instant::now())
    }

    /// Whether `headers` carry the credentials of a listed user.
    pub async fn check(self: &Arc<Self>, headers: &Headers) -> bool {
        let Some((user, password)) = Self::credentials(headers) else {
            return false;
        };

        let mut digest = SHA256::new();
        digest.update(&self.key);
        digest.update(user.as_bytes());
        digest.update(&[0]);
        digest.update(password.as_bytes());
        let remembered = digest.finish();

        if self.remembers(&remembered) {
            return true;
        }

        // Waiting for a turn is bounded, so a flood of wrong passwords
        // costs a request its answer (a 401), not an unbounded queue.
        let Ok(Ok(permit)) = tokio::time::timeout(Self::MAX_WAIT, self.checks.clone().acquire_owned()).await else {
            return false;
        };
        // The same password may have checked out while this one waited: a
        // page's requests come together, and hashing it for each would hold
        // the last of them past `MAX_WAIT`.
        if self.remembers(&remembered) {
            return true;
        }
        let auth = Arc::clone(self);
        let verified = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            match auth.users.get(&user) {
                Some(hash) => hash.verify(password.as_bytes()),
                None => {
                    let _ = auth.decoy.verify(password.as_bytes());
                    false
                }
            }
        })
        .await
        .unwrap_or(false);

        if verified {
            let now = Instant::now();
            let mut cache = self.verified.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if cache.len() >= Self::MAX_REMEMBERED {
                cache.retain(|_, until| *until > now);
                if cache.len() >= Self::MAX_REMEMBERED {
                    cache.clear();
                }
            }
            cache.insert(remembered, now + Self::REMEMBER);
        }
        verified
    }

    /// The `401` asking for credentials (RFC 7617 §2, RFC 9110 §11.6.1).
    pub fn challenge(&self) -> Response {
        Response::new(401).with_header("www-authenticate", format!("Basic realm=\"{}\", charset=\"UTF-8\"", self.realm))
    }
}
