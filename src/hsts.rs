//! HTTP Strict Transport Security.
//!
//! [`HSTSPolicy`] is the `Strict-Transport-Security` field itself: a server
//! builds one to send, a client parses one it received. [`HSTSStore`] is the
//! client-side memory of which hosts have asked to be reached over TLS only,
//! which a [`Client`] consults before it dials.
//!
//! [`Client`]: crate::api::client::Client

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::altsvc::AltSvc;
use crate::helpers::sync::Lock;
use crate::helpers::text::Text;
use crate::types::Limits;

/// One `Strict-Transport-Security` policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HSTSPolicy {
    /// How many seconds the policy holds for. Zero withdraws it.
    pub max_age: i64,
    /// Whether the policy covers subdomains as well as the host itself.
    pub include_subdomains: bool,
    /// Whether the host asks to be added to browser preload lists.
    pub preload: bool,
}

impl HSTSPolicy {
    /// The longest lifetime, in seconds, a stored policy is given: 2^31,
    /// the ceiling RFC 9111 §1.2.2 gives delta-seconds. A larger `max-age` is
    /// clamped to it rather than refused.
    pub const MAX_AGE: i64 = 1 << 31;

    /// Appends as much of `part` to `out` as fits, advancing `written`.
    ///
    /// Truncates rather than growing or failing, which is what lets
    /// [`HSTSPolicy::value`] build its field value on the stack.
    pub fn append(out: &mut [u8], written: &mut usize, part: &[u8]) {
        let end = (*written + part.len()).min(out.len());
        out[*written..end].copy_from_slice(&part[..end - *written]);
        *written = end;
    }

    /// A policy lasting `max_age` seconds, covering this host alone.
    pub fn new(max_age: i64) -> Self {
        Self { max_age, include_subdomains: false, preload: false }
    }

    /// The field value as a `String`.
    pub fn build(&self) -> String {
        self.value().into_string()
    }

    /// The field value.
    ///
    /// A negative `max_age` is written as zero. The value is formatted on the
    /// stack, since a server writes one on every secure response; the returned
    /// [`Text`] stays inline while it fits [`INLINE`] and allocates only past
    /// that.
    ///
    /// [`INLINE`]: crate::helpers::text::INLINE
    pub fn value(&self) -> Text {
        let mut out = [0u8; 64];
        let mut written = 0;

        Self::append(&mut out, &mut written, b"max-age=");

        let mut digits = [0u8; 20];
        let mut index = digits.len();
        let mut age = self.max_age.max(0) as u64;

        loop {
            index -= 1;
            digits[index] = b'0' + (age % 10) as u8;
            age /= 10;

            if age == 0 {
                break;
            }
        }

        Self::append(&mut out, &mut written, &digits[index..]);

        if self.include_subdomains {
            Self::append(&mut out, &mut written, b"; includeSubDomains");
        }

        if self.preload {
            Self::append(&mut out, &mut written, b"; preload");
        }

        Text::from_utf8_lossy(&out[..written])
    }

    /// Reads a `Strict-Transport-Security` field value.
    ///
    /// Directive names are matched case-insensitively, and unrecognised ones
    /// are ignored. Returns `None` when the value is not the grammar of RFC
    /// 6797 §6.1, when any directive repeats, recognised or not, when
    /// `max-age` is missing or is not a run of digits, or when
    /// `includeSubDomains` has a value — a field that cannot be trusted must
    /// not be acted on at all.
    pub fn parse(value: &str) -> Option<Self> {
        let mut policy = Self { max_age: -1, include_subdomains: false, preload: false };
        let mut seen: HashSet<String> = HashSet::new();
        let (bytes, mut at) = (value.as_bytes(), 0);
        let skip = |at: &mut usize| *at += bytes[*at..].iter().take_while(|byte| matches!(byte, b' ' | b'\t')).count();

        loop {
            skip(&mut at);

            if let Some(name) = AltSvc::token(bytes, &mut at) {
                // RFC 6797 §6.1: every directive appears at most once, and its
                // value is `token / quoted-string`; a field that is otherwise
                // is invalid as a whole.
                let name = name.to_ascii_lowercase();
                skip(&mut at);

                let mut given = None;
                if bytes.get(at) == Some(&b'=') {
                    at += 1;
                    skip(&mut at);
                    given = Some(match bytes.get(at) {
                        Some(b'"') => AltSvc::quoted_string(bytes, &mut at)?,
                        _ => AltSvc::token(bytes, &mut at)?.to_owned(),
                    });
                    skip(&mut at);
                }

                match (name.as_str(), given) {
                    ("max-age", Some(digits)) if !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()) => {
                        policy.max_age = digits.parse().unwrap_or(i64::MAX);
                    }
                    ("max-age", _) => return None,
                    ("includesubdomains", None) => policy.include_subdomains = true,
                    ("includesubdomains", Some(_)) => return None,
                    ("preload", None) => policy.preload = true,
                    _ => {}
                }

                if !seen.insert(name) {
                    return None;
                }
            }

            match bytes.get(at) {
                Some(b';') => at += 1,
                Some(_) => return None,
                None => break,
            }
        }

        (policy.max_age >= 0).then_some(policy)
    }
}

/// The ceilings an [`HSTSStore`] keeps itself under.
///
/// The store's own, for the same reason [`CookieLimits`] is the jar's.
///
/// [`CookieLimits`]: crate::cookies::CookieLimits
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HSTSLimits {
    /// The number of hosts one store may remember.
    pub max_hsts_entries: u32,
}

impl Default for HSTSLimits {
    fn default() -> Self {
        Self { max_hsts_entries: 4096 }
    }
}

impl From<Limits> for HSTSLimits {
    fn from(limits: Limits) -> Self {
        Self { max_hsts_entries: limits.max_hsts_entries }
    }
}

/// A client-side record of which hosts insist on TLS.
///
/// The store is shared and internally locked, so a [`Client`] can consult the
/// same store from every request. It holds at most
/// [`HSTSLimits::max_hsts_entries`] hosts, evicting whichever expires soonest
/// to make room.
///
/// [`Client`]: crate::api::client::Client
pub struct HSTSStore {
    /// Host to expiry and whether the policy covers subdomains.
    pub entries: Mutex<HashMap<String, (Instant, bool)>>,
    /// The ceilings the store keeps itself under.
    pub limits: HSTSLimits,
}

impl HSTSStore {
    /// An empty store with the default [`HSTSLimits`].
    pub fn new() -> Self {
        Self { entries: Mutex::new(HashMap::new()), limits: HSTSLimits::default() }
    }

    /// The same store, bounded by `limits`.
    pub fn with_limits(mut self, limits: impl Into<HSTSLimits>) -> Self {
        self.limits = limits.into();
        self
    }

    /// The form of a host name the store keys on.
    ///
    /// Strips surrounding brackets and any trailing root dot, and lowercases
    /// the rest. Returns `None` for an empty name and for an IP address, since
    /// HSTS applies to host names only.
    pub fn normalize(host: &str) -> Option<String> {
        let host = host.trim().trim_matches(['[', ']']).trim_end_matches('.');

        if host.is_empty() || host.parse::<IpAddr>().is_ok() {
            return None;
        }

        Some(host.to_ascii_lowercase())
    }

    /// Takes in the `Strict-Transport-Security` field a response carried.
    ///
    /// Ignored outright unless the response arrived over a secure transport,
    /// since otherwise the field could have been injected. A `max-age` of zero
    /// or less withdraws the host instead of storing it. A field that does not
    /// parse, and a host that is an IP address, are ignored.
    pub fn learn(&self, host: &str, header: &str, secure: bool, now: Instant) {
        if !secure {
            return;
        }

        let Some(name) = Self::normalize(host) else {
            return;
        };

        let Some(policy) = HSTSPolicy::parse(header) else {
            return;
        };

        let mut entries = Lock::on(&self.entries);

        if policy.max_age <= 0 {
            entries.remove(&name);
            return;
        }

        // A max-age too large to add to the clock must still be honoured, not
        // dropped: failing open here would leave the host unprotected.
        let age = Duration::from_secs(policy.max_age.min(HSTSPolicy::MAX_AGE) as u64);
        let expiry = Self::deadline(now, age);

        if !entries.contains_key(&name) && entries.len() >= self.limits.max_hsts_entries as usize {
            entries.retain(|_, (expiry, _)| *expiry > now);

            if entries.len() >= self.limits.max_hsts_entries as usize {
                if self.limits.max_hsts_entries == 0 {
                    return;
                }
                Self::evict(&mut entries);
            }
        }

        entries.insert(name, (expiry, policy.include_subdomains));
    }

    /// `now` plus `age`, or the latest instant short of it the clock can
    /// hold when the sum would overflow it.
    ///
    /// An `age` too long for the clock is shortened by halves until it fits,
    /// so the result is never earlier than half the longest one possible.
    pub fn deadline(now: Instant, age: Duration) -> Instant {
        let mut age = age;

        loop {
            if let Some(deadline) = now.checked_add(age) {
                return deadline;
            }
            age /= 2;
        }
    }

    /// The group a host is counted in for eviction: its last two labels.
    ///
    /// An approximation of the registrable domain that needs no public suffix
    /// list. It only decides who is evicted first, so grouping `co.uk` sites
    /// together costs those sites among themselves and no one else.
    pub fn group(host: &str) -> &str {
        match host.rmatch_indices('.').nth(1) {
            Some((index, _)) => &host[index + 1..],
            None => host,
        }
    }

    /// Makes room for one more entry.
    ///
    /// Evicts the soonest-expiring entry of whichever group holds the most
    /// entries. Evicting the globally soonest-expiring entry instead would
    /// let one party holding a wildcard certificate push out every other
    /// host's policy by registering thousands of its own subdomains with long
    /// lifetimes, and leave those hosts open to SSL stripping; this way it
    /// can only ever crowd out itself.
    pub fn evict(entries: &mut HashMap<String, (Instant, bool)>) {
        let mut sizes: HashMap<&str, usize> = HashMap::new();
        for host in entries.keys() {
            *sizes.entry(Self::group(host)).or_insert(0) += 1;
        }

        let Some(largest) = sizes.into_iter().max_by_key(|(_, size)| *size).map(|(group, _)| group.to_owned()) else {
            return;
        };

        let victim = entries.iter().filter(|(host, _)| Self::group(host) == largest).min_by_key(|(_, (expiry, _))| *expiry).map(|(host, _)| host.clone());

        if let Some(victim) = victim {
            entries.remove(&victim);
        }
    }

    /// Whether `host` must be reached over TLS.
    ///
    /// True when the host itself is stored, or when a parent domain is stored
    /// with `includeSubDomains`. Expired entries are dropped as they are found.
    ///
    /// The store is keyed by host name, so this walks `host` and its parent
    /// domains and looks each one up, rather than reading through what the
    /// store holds. The work is the host's label count, not the store's size;
    /// [`HSTSStore::prune`] is what sweeps the entries this never looks at.
    pub fn is_known_host(&self, host: &str, now: Instant) -> bool {
        let Some(name) = Self::normalize(host) else {
            return false;
        };

        let mut entries = Lock::on(&self.entries);
        let mut candidate = name.as_str();

        loop {
            if let Some((expiry, include_subdomains)) = entries.get(candidate).copied() {
                if expiry <= now {
                    entries.remove(candidate);
                } else if candidate == name || include_subdomains {
                    return true;
                }
            }

            match candidate.split_once('.') {
                Some((_, parent)) => candidate = parent,
                None => return false,
            }
        }
    }

    /// Drops every entry that has expired by `now`.
    pub fn prune(&self, now: Instant) {
        Lock::on(&self.entries).retain(|_, (expiry, _)| *expiry > now);
    }
}

impl Default for HSTSStore {
    fn default() -> Self {
        Self::new()
    }
}
