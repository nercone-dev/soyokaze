//! HTTP authentication, the client's side: reading challenges and answering
//! them with the Basic (RFC 7617) and Digest (RFC 7616) schemes.
//!
//! [`Challenge::parse_all`] reads a `WWW-Authenticate` or
//! `Proxy-Authenticate` value (RFC 9110 §11.6.1, §11.7.1) into its challenges,
//! and [`Challenge::preferred`] picks the strongest one this module can
//! answer. A Basic challenge is answered by [`Credentials::basic`]; a Digest
//! one is read by [`Digest::from_challenge`] and answered by
//! [`Digest::authorization`]. Each answer is the whole value of an
//! `Authorization` or `Proxy-Authorization` field.
//!
//! Digest is answered with `qop=auth` only (`auth-int` would need the whole
//! request body hashed before it is sent), or with no `qop` at all when the
//! server offers none, as RFC 2069 servers do. MD5, MD5-sess, SHA-256 and
//! SHA-256-sess are supported; SHA-512-256 is not.
//!
//! Which challenge to answer, and whether to send Basic credentials over a
//! connection that is not encrypted, is the caller's decision.

use std::fmt;

use crate::codecs::base64::Base64;
use crate::codecs::percent::Percent;
use crate::errors::Error;
use crate::helpers::md5::MD5;
use crate::helpers::random::Random;
use crate::helpers::sha256::SHA256;

/// One challenge of a `WWW-Authenticate` or `Proxy-Authenticate` field
/// (RFC 9110 §11.3): a scheme with either a `token68` or a list of
/// parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    /// The authentication scheme, lowercased (schemes are case-insensitive,
    /// RFC 9110 §11.1).
    pub scheme: String,
    /// The `token68` the challenge carries instead of parameters, if any.
    pub token68: Option<String>,
    /// The parameters in the order they came, each name lowercased (names
    /// are case-insensitive, RFC 9110 §11.2) and each value with its quotes
    /// and quoted-pairs removed.
    pub params: Vec<(String, String)>,
}

impl Challenge {
    /// The most challenges [`Challenge::parse_all`] reads from one field
    /// value; the rest are ignored.
    ///
    /// A server offers one challenge per scheme it supports, and few support
    /// more than three; sixteen leaves room for every variant of Digest.
    pub const MAX_CHALLENGES: usize = 16;

    /// The most parameters one challenge may carry; a challenge with more is
    /// skipped as malformed.
    ///
    /// A Digest challenge, the largest of the registered schemes, defines
    /// nine (RFC 7616 §3.3).
    pub const MAX_PARAMS: usize = 32;

    /// Reads every challenge in a `WWW-Authenticate` or `Proxy-Authenticate`
    /// field value (RFC 9110 §11.6.1, §11.7.1).
    ///
    /// The value is a comma-separated list of challenges, each
    /// `auth-scheme [ 1*SP ( token68 / #auth-param ) ]`, where
    /// `auth-param = token BWS "=" BWS ( token / quoted-string )`. Empty list
    /// elements are skipped (RFC 9110 §5.6.1). A challenge that is
    /// malformed — a parameter without a value, an unterminated
    /// quoted-string, a name given twice (RFC 9110 §11.2), more than
    /// [`Challenge::MAX_PARAMS`] parameters — is left out and reading goes on
    /// at the next comma, so one bad challenge does not hide the others. At
    /// most [`Challenge::MAX_CHALLENGES`] are returned.
    ///
    /// Several field lines are read by calling this on each, or on their
    /// values joined with commas (RFC 9110 §5.3).
    pub fn parse_all(value: &str) -> Vec<Challenge> {
        let text = value.as_bytes();
        let mut challenges = Vec::new();
        // The challenge being read, and whether it turned out malformed.
        let mut current: Option<(Challenge, bool)> = None;
        let mut index = 0;

        while index < text.len() && challenges.len() < Self::MAX_CHALLENGES {
            let rest = &text[index..];

            if matches!(rest[0], b',' | b' ' | b'\t') {
                index += 1;
                continue;
            }

            match Self::auth_param(rest) {
                Some(Ok((name, value, length))) => {
                    index += length;

                    if let Some((challenge, broken)) = current.as_mut() {
                        if challenge.token68.is_some() || challenge.params.len() >= Self::MAX_PARAMS || challenge.param(&name).is_some() {
                            *broken = true;
                        } else {
                            challenge.params.push((name, value));
                        }
                    }
                }
                // Left where it is, so the check below marks the challenge
                // broken and skips to the next comma.
                Some(Err(_)) => {}
                None => {
                    Self::close(&mut challenges, current.take());

                    let (challenge, length) = Self::start(rest);
                    index += length;
                    current = challenge;
                }
            }

            // An element ends at a comma or at the end of the value.
            index += Self::whitespace_length(&text[index..]);
            if index < text.len() && text[index] != b',' {
                if let Some((_, broken)) = current.as_mut() {
                    *broken = true;
                }
                index += text[index..].iter().position(|&octet| octet == b',').unwrap_or(text.len() - index);
            }
        }

        Self::close(&mut challenges, current);
        challenges
    }

    /// Reads the start of a challenge — its scheme and, after one or more
    /// spaces, its `token68` or first parameter — from the front of `text`.
    ///
    /// Returns the challenge with whether it is already known to be
    /// malformed, or `None` when `text` does not begin with a scheme, and in
    /// either case how many octets were read.
    pub fn start(text: &[u8]) -> (Option<(Challenge, bool)>, usize) {
        let scheme = Self::token_length(text);
        if scheme == 0 {
            return (None, 0);
        }

        let mut challenge = Challenge { scheme: Self::ascii_lowercase(&text[..scheme]), token68: None, params: Vec::new() };
        let spaces = Self::whitespace_length(&text[scheme..]);
        let index = scheme + spaces;
        let rest = &text[index..];

        if spaces == 0 || rest.is_empty() || rest[0] == b',' {
            return (Some((challenge, false)), scheme);
        }

        // `token68` is tried first: `abc==` would otherwise read as a
        // parameter `abc` with no value.
        let token68 = Self::token68_length(rest);
        let after = token68 + Self::whitespace_length(&rest[token68..]);
        if token68 > 0 && rest.get(after).is_none_or(|&octet| octet == b',') {
            challenge.token68 = Some(Self::ascii(&rest[..token68]));
            return (Some((challenge, false)), index + token68);
        }

        match Self::auth_param(rest) {
            Some(Ok((name, value, length))) => {
                challenge.params.push((name, value));
                (Some((challenge, false)), index + length)
            }
            _ => (Some((challenge, true)), index),
        }
    }

    /// Adds a finished challenge to `challenges` unless it is malformed or
    /// the list is full.
    pub fn close(challenges: &mut Vec<Challenge>, current: Option<(Challenge, bool)>) {
        if let Some((challenge, false)) = current
            && challenges.len() < Self::MAX_CHALLENGES
        {
            challenges.push(challenge);
        }
    }

    /// Reads an `auth-param` (RFC 9110 §11.2) from the front of `text`.
    ///
    /// Returns `None` when `text` does not begin with `token BWS "="`, and so
    /// is no parameter at all; otherwise the lowercased name, the value
    /// unquoted, and how many octets were read.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the name and `=` are there but no
    /// token or whole quoted-string follows.
    pub fn auth_param(text: &[u8]) -> Option<Result<(String, String, usize), Error>> {
        let name = Self::token_length(text);
        if name == 0 {
            return None;
        }

        let mut index = name + Self::whitespace_length(&text[name..]);
        if text.get(index) != Some(&b'=') {
            return None;
        }
        index += 1;
        index += Self::whitespace_length(&text[index..]);

        let rest = &text[index..];
        let value = if rest.first() == Some(&b'"') {
            Self::unquote(rest)
        } else {
            let length = Self::token_length(rest);
            (length > 0).then(|| (Self::ascii(&rest[..length]), length))
        };

        Some(match value {
            Some((value, length)) => Ok((Self::ascii_lowercase(&text[..name]), value, index + length)),
            None => Err(Error::Protocol("an authentication parameter has no value".into())),
        })
    }

    /// The value of the parameter `name`, compared case-insensitively.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params.iter().find(|(held, _)| held.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
    }

    /// The challenge among `challenges` this module answers most strongly:
    /// a Digest challenge with SHA-256 or SHA-256-sess, then one with MD5 or
    /// MD5-sess, then Basic. Among equals the first is taken, since a server
    /// lists the ones it prefers first (RFC 7616 §3.7).
    ///
    /// Digest challenges [`Digest::from_challenge`] refuses, and schemes
    /// other than Basic and Digest, are passed over. Returns `None` when
    /// nothing is left.
    pub fn preferred(challenges: &[Challenge]) -> Option<&Challenge> {
        let mut best: Option<(u8, &Challenge)> = None;

        for challenge in challenges {
            let rank = match challenge.scheme.as_str() {
                "digest" => match Digest::from_challenge(challenge) {
                    Ok(digest) => digest.algorithm.strength(),
                    Err(_) => continue,
                },
                "basic" => 1,
                _ => continue,
            };

            if best.is_none_or(|(held, _)| rank > held) {
                best = Some((rank, challenge));
            }
        }

        best.map(|(_, challenge)| challenge)
    }

    /// Whether an octet is a `tchar`, one of the octets a token is made of
    /// (RFC 9110 §5.6.2).
    pub fn is_tchar(octet: u8) -> bool {
        octet.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&octet)
    }

    /// Whether a string is a non-empty token (RFC 9110 §5.6.2).
    pub fn is_token(text: &str) -> bool {
        !text.is_empty() && text.bytes().all(Self::is_tchar)
    }

    /// Whether an octet may stand inside a quoted-string, as `qdtext` or
    /// after a backslash: a tab, a space, a visible character or `obs-text`
    /// (RFC 9110 §5.6.4). Every control character but the tab is excluded.
    pub fn is_quotable(octet: u8) -> bool {
        octet == b'\t' || (0x20..0x7f).contains(&octet) || octet >= 0x80
    }

    /// How many octets of a token `text` begins with.
    pub fn token_length(text: &[u8]) -> usize {
        text.iter().position(|&octet| !Self::is_tchar(octet)).unwrap_or(text.len())
    }

    /// How many octets of spaces and tabs (`OWS`/`BWS`, RFC 9110 §5.6.3)
    /// `text` begins with.
    pub fn whitespace_length(text: &[u8]) -> usize {
        text.iter().position(|&octet| !matches!(octet, b' ' | b'\t')).unwrap_or(text.len())
    }

    /// How many octets of a `token68` (RFC 9110 §11.2) `text` begins with,
    /// zero when it begins with none.
    pub fn token68_length(text: &[u8]) -> usize {
        let body = text.iter().position(|&octet| !(octet.is_ascii_alphanumeric() || b"-._~+/".contains(&octet))).unwrap_or(text.len());
        if body == 0 {
            return 0;
        }

        body + text[body..].iter().position(|&octet| octet != b'=').unwrap_or(text.len() - body)
    }

    /// Reads a quoted-string (RFC 9110 §5.6.4) from the front of `text`,
    /// removing the quotes and the backslash of each quoted-pair.
    ///
    /// Returns the value and how many octets were read, both quotes
    /// included, or `None` when `text` does not begin with a whole
    /// quoted-string, holds a control character other than a tab, or is not
    /// UTF-8 inside the quotes.
    pub fn unquote(text: &[u8]) -> Option<(String, usize)> {
        if text.first() != Some(&b'"') {
            return None;
        }

        let mut value = Vec::new();
        let mut index = 1;

        loop {
            match *text.get(index)? {
                b'"' => return String::from_utf8(value).ok().map(|value| (value, index + 1)),
                b'\\' => {
                    let escaped = *text.get(index + 1)?;
                    if !Self::is_quotable(escaped) {
                        return None;
                    }
                    value.push(escaped);
                    index += 2;
                }
                octet if Self::is_quotable(octet) => {
                    value.push(octet);
                    index += 1;
                }
                _ => return None,
            }
        }
    }

    /// Writes `value` as a quoted-string (RFC 9110 §5.6.4), escaping each
    /// `"` and `\` with a backslash.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when `value` holds a control character
    /// other than a tab, which no quoted-string can carry.
    pub fn quote(value: &str) -> Result<String, Error> {
        if !value.bytes().all(Self::is_quotable) {
            return Err(Error::Invalid("a control character cannot be put in a quoted-string".into()));
        }

        let mut quoted = String::with_capacity(value.len() + 2);
        quoted.push('"');
        for character in value.chars() {
            if matches!(character, '"' | '\\') {
                quoted.push('\\');
            }
            quoted.push(character);
        }
        quoted.push('"');
        Ok(quoted)
    }

    /// ASCII octets as a string.
    ///
    /// Meant for octets already checked to be ASCII, as tokens are; anything
    /// else is taken octet by octet as Latin-1 rather than panicking.
    pub fn ascii(octets: &[u8]) -> String {
        octets.iter().map(|&octet| char::from(octet)).collect()
    }

    /// [`Challenge::ascii`], lowercased.
    pub fn ascii_lowercase(octets: &[u8]) -> String {
        octets.iter().map(|&octet| char::from(octet.to_ascii_lowercase())).collect()
    }
}

/// A user name and password, to answer a challenge with.
///
/// `Debug` shows the user name only, so the password does not end up in a
/// log.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    /// The user name (the `user-id` of RFC 7617 §2).
    pub username: String,
    /// The password.
    pub password: String,
}

impl Credentials {
    /// Credentials of `username` and `password`.
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self { username: username.into(), password: password.into() }
    }

    /// The whole `Authorization` value for the Basic scheme (RFC 7617 §2):
    /// `Basic ` and the Base64 of the user name, a colon and the password.
    ///
    /// Both are sent as their UTF-8 octets, which is what RFC 7617 §2.1 has
    /// a server ask for with `charset="UTF-8"`, and what a server that asks
    /// for nothing almost always expects.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when the user name holds a colon, which
    /// would make the colon read as the end of it, or when either holds a
    /// control character (RFC 7617 §2: "CTL" of RFC 5234).
    pub fn basic(&self) -> Result<String, Error> {
        if self.username.contains(':') {
            return Err(Error::Invalid("a Basic user name cannot contain a colon".into()));
        }
        if self.username.bytes().chain(self.password.bytes()).any(|octet| octet < 0x20 || octet == 0x7f) {
            return Err(Error::Invalid("a Basic user name and password cannot contain control characters".into()));
        }

        let mut pass = Vec::with_capacity(self.username.len() + 1 + self.password.len());
        pass.extend_from_slice(self.username.as_bytes());
        pass.push(b':');
        pass.extend_from_slice(self.password.as_bytes());
        Ok(format!("Basic {}", Base64::encode(&pass)))
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials").field("username", &self.username).field("password", &"<hidden>").finish()
    }
}

/// The hash algorithms a Digest challenge can name (RFC 7616 §3.3,
/// §6.1) that this module supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestAlgorithm {
    /// `MD5`, the default when a challenge names none. MD5 is not collision
    /// resistant; it is here because many servers offer nothing else.
    MD5,
    /// `MD5-sess`: MD5 with a session key mixed into A1 (RFC 7616 §3.4.2).
    MD5Sess,
    /// `SHA-256`.
    SHA256,
    /// `SHA-256-sess`.
    SHA256Sess,
}

impl DigestAlgorithm {
    /// The algorithm an `algorithm` parameter names, compared
    /// case-insensitively.
    ///
    /// Returns `None` for any other name: `SHA-512-256` and `SHA-512-256-sess`
    /// (RFC 7616 §6.1), which this module does not implement, and names no
    /// registry holds. A challenge without the parameter means
    /// [`DigestAlgorithm::MD5`] (RFC 7616 §3.3); that default is the caller's
    /// to apply, as [`Digest::from_challenge`] does.
    pub fn parse(name: &str) -> Option<Self> {
        [Self::MD5, Self::MD5Sess, Self::SHA256, Self::SHA256Sess].into_iter().find(|algorithm| algorithm.name().eq_ignore_ascii_case(name))
    }

    /// The name the algorithm is written as (RFC 7616 §6.1).
    pub fn name(self) -> &'static str {
        match self {
            Self::MD5 => "MD5",
            Self::MD5Sess => "MD5-sess",
            Self::SHA256 => "SHA-256",
            Self::SHA256Sess => "SHA-256-sess",
        }
    }

    /// Whether this is a session variant, whose A1 mixes in the nonce and
    /// cnonce (RFC 7616 §3.4.2).
    pub fn is_session(self) -> bool {
        matches!(self, Self::MD5Sess | Self::SHA256Sess)
    }

    /// How strong the underlying hash is, higher being stronger; what
    /// [`Challenge::preferred`] ranks Digest challenges by.
    pub fn strength(self) -> u8 {
        match self {
            Self::MD5 | Self::MD5Sess => 2,
            Self::SHA256 | Self::SHA256Sess => 3,
        }
    }

    /// `H(data)` of RFC 7616 §3.3 in lowercase hex, where `data` is `parts`
    /// joined by colons — the form every hashed string of §3.4 takes.
    pub fn digest(self, parts: &[&[u8]]) -> String {
        match self {
            Self::MD5 | Self::MD5Sess => {
                let mut hash = MD5::new();
                Self::feed(parts, |octets| hash.update(octets));
                Digest::hex(&hash.finish())
            }
            Self::SHA256 | Self::SHA256Sess => {
                let mut hash = SHA256::new();
                Self::feed(parts, |octets| hash.update(octets));
                Digest::hex(&hash.finish())
            }
        }
    }

    /// Hands `parts` to `update` with a colon between each two.
    pub fn feed(parts: &[&[u8]], mut update: impl FnMut(&[u8])) {
        for (index, part) in parts.iter().enumerate() {
            if index > 0 {
                update(b":");
            }
            update(part);
        }
    }
}

/// A Digest challenge (RFC 7616 §3.3), read and checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Digest {
    /// The protection space the credentials are for.
    pub realm: String,
    /// The server's nonce.
    pub nonce: String,
    /// The value the server wants back unchanged, if it sent one.
    pub opaque: Option<String>,
    /// The hash algorithm.
    pub algorithm: DigestAlgorithm,
    /// The `qop` values the server offered, lowercased; empty when it
    /// offered none (RFC 2069), in which case the answer carries no `qop`,
    /// `nc` or `cnonce`. When not empty it holds `auth`.
    pub qop: Vec<String>,
    /// Whether the server asks for the user name to be hashed (RFC 7616
    /// §3.4.4).
    pub userhash: bool,
    /// Whether the server says the previous nonce was stale, so the same
    /// credentials can be retried with this one without asking the user
    /// again (RFC 7616 §3.3).
    pub stale: bool,
    /// The `charset` the server named, if any. The only value RFC 7616 §3.3
    /// allows is `UTF-8`, which is what this module always hashes with.
    pub charset: Option<String>,
}

impl Digest {
    /// How many random octets [`Digest::cnonce`] draws.
    pub const CNONCE_SIZE: usize = 16;

    /// Reads a Digest challenge.
    ///
    /// A challenge without `algorithm` is MD5 (RFC 7616 §3.3). `qop`,
    /// `userhash` and `stale` are read case-insensitively; values of `qop`
    /// this module does not know are ignored (RFC 7616 §3.3: "Unrecognized
    /// options MUST be ignored").
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when the challenge is not for the Digest
    /// scheme, and [`Error::Protocol`] when it carries a `token68`, lacks
    /// `realm` or `nonce`, names an algorithm [`DigestAlgorithm::parse`] does
    /// not know, offers `qop` without `auth` (only `auth-int`), or names a
    /// `-sess` algorithm without offering `qop`, which leaves no cnonce for
    /// the session key.
    pub fn from_challenge(challenge: &Challenge) -> Result<Digest, Error> {
        if challenge.scheme != "digest" {
            return Err(Error::Invalid(format!("a {} challenge is not a Digest one", challenge.scheme)));
        }
        if challenge.token68.is_some() {
            return Err(Error::Protocol("a Digest challenge carries a token68".into()));
        }

        let required = |name: &str| challenge.param(name).map(str::to_string).ok_or_else(|| Error::Protocol(format!("a Digest challenge has no {name}")));
        let realm = required("realm")?;
        let nonce = required("nonce")?;

        let algorithm = match challenge.param("algorithm") {
            None => DigestAlgorithm::MD5,
            Some(name) => DigestAlgorithm::parse(name).ok_or_else(|| Error::Protocol(format!("unsupported Digest algorithm {name}")))?,
        };

        let qop: Vec<String> = match challenge.param("qop") {
            None => Vec::new(),
            Some(list) => {
                let offered: Vec<String> =
                    list.split(',').map(|value| value.trim_matches([' ', '\t']).to_ascii_lowercase()).filter(|value| !value.is_empty()).collect();
                if !offered.iter().any(|value| value == "auth") {
                    return Err(Error::Protocol("a Digest challenge offers no qop this client implements (only auth is)".into()));
                }
                offered
            }
        };

        if qop.is_empty() && algorithm.is_session() {
            return Err(Error::Protocol(format!("a Digest challenge names {} without qop", algorithm.name())));
        }

        let flag = |name: &str| challenge.param(name).is_some_and(|value| value.eq_ignore_ascii_case("true"));

        Ok(Digest {
            realm,
            nonce,
            opaque: challenge.param("opaque").map(str::to_string),
            algorithm,
            qop,
            userhash: flag("userhash"),
            stale: flag("stale"),
            charset: challenge.param("charset").map(str::to_string),
        })
    }

    /// The whole `Authorization` value answering this challenge for a
    /// request of `method` to `uri` (RFC 7616 §3.4).
    ///
    /// `uri` is the request target as sent (RFC 7616 §3.4). `nc` is how
    /// many requests, this one included, have been sent with this nonce,
    /// starting at 1; `cnonce` is the client nonce, from
    /// [`Digest::cnonce`]. Both are used only when the server offered `qop`.
    ///
    /// The response is `KD(H(A1), nonce ":" nc ":" cnonce ":" "auth" ":"
    /// H(A2))` (§3.4.1), or `KD(H(A1), nonce ":" H(A2))` without `qop`
    /// (RFC 2069), with A1 per §3.4.2 and `A2 = method ":" uri` (§3.4.3).
    /// When the server asked for `userhash`, the user name is sent as
    /// `H(username ":" realm)` with `userhash=true` (§3.4.4). A user name
    /// that is not ASCII, and not hashed, is sent as `username*` in the
    /// encoding of RFC 8187 (§3.4). `username`, `realm`, `uri`, `nonce`,
    /// `cnonce`, `response` and `opaque` are quoted; `algorithm`, `qop` and
    /// `nc` are not (§3.4). Every hash is written in lowercase hex and `nc`
    /// as eight lowercase hex digits.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when `method` is not a token, `uri`, the
    /// realm, the nonce or the opaque value holds a control character, the
    /// user name does and is not hashed, `nc` is zero or `cnonce` is empty
    /// or not visible ASCII while `qop` is in use, or this value was built
    /// by hand with a `qop` list lacking `auth` or a `-sess` algorithm
    /// without `qop`.
    pub fn authorization(&self, credentials: &Credentials, method: &str, uri: &str, nc: u32, cnonce: &str) -> Result<String, Error> {
        if !Challenge::is_token(method) {
            return Err(Error::Invalid("the method is not a token".into()));
        }

        let qop = !self.qop.is_empty();
        if qop {
            if !self.qop.iter().any(|value| value == "auth") {
                return Err(Error::Invalid("the qop list does not offer auth".into()));
            }
            if nc == 0 {
                return Err(Error::Invalid("the nonce count starts at 1".into()));
            }
            if cnonce.is_empty() || !cnonce.bytes().all(|octet| octet.is_ascii_graphic()) {
                return Err(Error::Invalid("a cnonce is a non-empty string of visible ASCII".into()));
            }
        } else if self.algorithm.is_session() {
            return Err(Error::Invalid(format!("{} needs qop", self.algorithm.name())));
        }

        let algorithm = self.algorithm;
        let user = credentials.username.as_bytes();
        let realm = self.realm.as_bytes();
        let nonce = self.nonce.as_bytes();
        let count = format!("{nc:08x}");

        let mut secret = algorithm.digest(&[user, realm, credentials.password.as_bytes()]);
        if algorithm.is_session() {
            secret = algorithm.digest(&[secret.as_bytes(), nonce, cnonce.as_bytes()]);
        }
        let request = algorithm.digest(&[method.as_bytes(), uri.as_bytes()]);
        let response = if qop {
            algorithm.digest(&[secret.as_bytes(), nonce, count.as_bytes(), cnonce.as_bytes(), b"auth", request.as_bytes()])
        } else {
            algorithm.digest(&[secret.as_bytes(), nonce, request.as_bytes()])
        };

        let username = if self.userhash {
            format!("username=\"{}\"", algorithm.digest(&[user, realm]))
        } else if credentials.username.is_ascii() {
            format!("username={}", Challenge::quote(&credentials.username)?)
        } else if credentials.username.bytes().all(Challenge::is_quotable) {
            format!("username*=UTF-8''{}", Percent::encode(user, Self::is_attr_char))
        } else {
            return Err(Error::Invalid("a control character cannot be sent in a Digest user name".into()));
        };

        let mut value = format!(
            "Digest {username}, realm={}, uri={}, algorithm={}, nonce={}",
            Challenge::quote(&self.realm)?,
            Challenge::quote(uri)?,
            algorithm.name(),
            Challenge::quote(&self.nonce)?
        );
        if qop {
            value.push_str(&format!(", nc={count}, cnonce={}, qop=auth", Challenge::quote(cnonce)?));
        }
        value.push_str(&format!(", response=\"{response}\""));
        if let Some(opaque) = &self.opaque {
            value.push_str(&format!(", opaque={}", Challenge::quote(opaque)?));
        }
        if self.userhash {
            value.push_str(", userhash=true");
        }

        Ok(value)
    }

    /// A fresh client nonce: [`Digest::CNONCE_SIZE`] random octets in
    /// lowercase hex (RFC 7616 §3.4: an opaque, ASCII-only string).
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when no source of randomness can be reached
    /// ([`Random::fill`]).
    pub fn cnonce() -> Result<String, Error> {
        let mut octets = [0u8; Self::CNONCE_SIZE];
        Random::fill(&mut octets)?;
        Ok(Self::hex(&octets))
    }

    /// Octets in lowercase hex, two digits each, as RFC 7616 §3.4 writes
    /// every hash.
    pub fn hex(octets: &[u8]) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut text = String::with_capacity(octets.len() * 2);
        for &octet in octets {
            text.push(char::from(DIGITS[usize::from(octet >> 4)]));
            text.push(char::from(DIGITS[usize::from(octet & 0x0f)]));
        }
        text
    }

    /// Whether an octet is an `attr-char` (RFC 8187 §3.2.1), left as it is
    /// in an extended parameter value such as `username*`.
    pub fn is_attr_char(octet: u8) -> bool {
        octet.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&octet)
    }
}
