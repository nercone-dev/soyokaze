//! HTTP Alternative Services (RFC 7838).
//!
//! [`AltSvc`] is the `Alt-Svc` field a server sends to say the same origin can
//! also be reached at another protocol, host or port; [`AltService`] is one
//! alternative it names. [`AltSvcCache`] is a client's bounded memory of those
//! alternatives, per origin, which it consults before it dials.
//!
//! Choosing between the origin and an alternative, racing them and falling
//! back are the caller's decisions; this module only reads the field and
//! remembers what it said. The caller must only learn from a field that
//! arrived over a connection it trusts for the origin (RFC 7838 §9.2), and
//! should join several `Alt-Svc` field lines with `", "` before parsing, as
//! RFC 9110 §5.3 allows for a list-based field.

use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::errors::Error;
use crate::helpers::sync::Lock;

/// One alternative service, as one `alt-value` of an `Alt-Svc` field names it
/// (RFC 7838 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AltService {
    /// The ALPN protocol id (`h2`, `h3`, ...), percent-decoded as RFC 7838
    /// §3 says the field carries it.
    pub protocol: String,
    /// The host to connect to, lowercased and without the brackets an IPv6
    /// literal wears in the field; `None` when the field left the host empty,
    /// which means the origin's own host (RFC 7838 §3).
    pub host: Option<String>,
    /// The port to connect to.
    pub port: u16,
    /// How many seconds the alternative stays fresh after it was received,
    /// from `ma` (RFC 7838 §3.1); 86400 when `ma` is absent.
    pub max_age: u64,
    /// Whether `persist=1` was given: the alternative survives a change of
    /// network configuration (RFC 7838 §3.1).
    pub persist: bool,
}

impl AltService {
    /// The freshness, in seconds, an alternative without `ma` gets: 24 hours
    /// (RFC 7838 §3.1).
    pub const MAX_AGE: u64 = 86400;

    /// Reads one `alt-value` (RFC 7838 §3), which must make up all of
    /// `member`, with no surrounding whitespace.
    ///
    /// Returns `None` when `member` is not an `alt-value` at all, or names an
    /// alternative a client could not use: a protocol id with a bad `%XX`
    /// triplet or that decodes to something other than UTF-8, an authority
    /// that is not `[ uri-host ] ":" port`, a port of zero, or an `ma` that is
    /// not a number. Unknown parameters are ignored (RFC 7838 §3), a
    /// `persist` other than `1` is ignored (§3.1), and when a parameter is
    /// given twice the last one counts.
    pub fn parse(member: &str) -> Option<Self> {
        let bytes = member.as_bytes();
        let mut at = 0;

        let protocol = Self::decode_protocol(AltSvc::token(bytes, &mut at)?)?;
        AltSvc::expect(bytes, &mut at, b'=')?;
        let (host, port) = Self::authority(&AltSvc::quoted_string(bytes, &mut at)?)?;

        let mut service = Self { protocol, host, port, max_age: Self::MAX_AGE, persist: false };

        loop {
            AltSvc::skip_ows(bytes, &mut at);
            if at == bytes.len() {
                return Some(service);
            }

            AltSvc::expect(bytes, &mut at, b';')?;
            AltSvc::skip_ows(bytes, &mut at);
            let name = AltSvc::token(bytes, &mut at)?;
            AltSvc::expect(bytes, &mut at, b'=')?;
            let value = match bytes.get(at) {
                Some(b'"') => AltSvc::quoted_string(bytes, &mut at)?,
                _ => AltSvc::token(bytes, &mut at)?.to_owned(),
            };

            // RFC 9110 §5.6.6: parameter names are case-insensitive.
            if name.eq_ignore_ascii_case("ma") {
                service.max_age = Self::delta_seconds(&value)?;
            } else if name.eq_ignore_ascii_case("persist") {
                service.persist = value == "1";
            }
        }
    }

    /// Percent-decodes a `protocol-id` (RFC 7838 §3).
    ///
    /// Returns `None` when a `%` is not followed by two hexadecimal digits, or
    /// when the decoded octets are not UTF-8: either way the protocol id is
    /// not one a client could match against its own ALPN ids.
    pub fn decode_protocol(token: &str) -> Option<String> {
        let bytes = token.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut at = 0;

        while at < bytes.len() {
            if bytes[at] == b'%' {
                let high = char::from(*bytes.get(at + 1)?).to_digit(16)?;
                let low = char::from(*bytes.get(at + 2)?).to_digit(16)?;
                out.push((high << 4 | low) as u8);
                at += 3;
            } else {
                out.push(bytes[at]);
                at += 1;
            }
        }

        String::from_utf8(out).ok()
    }

    /// Reads an `alt-authority` once unquoted: `[ uri-host ] ":" port`
    /// (RFC 7838 §3).
    ///
    /// Returns the host (`None` when empty, lowercased, an IPv6 literal
    /// without its brackets) and the port, or `None` when the text is not an
    /// authority. A port of zero is refused, since nothing can be dialled on
    /// it. A registered name is held to letters, digits, `-`, `.`, `_` and
    /// `~`; the rest of RFC 3986's `reg-name` (sub-delims, `%` triplets) names
    /// no host DNS can resolve, so refusing it costs nothing.
    pub fn authority(text: &str) -> Option<(Option<String>, u16)> {
        let (host, port) = text.rsplit_once(':')?;

        if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let port = port.parse::<u16>().ok().filter(|port| *port != 0)?;

        if host.is_empty() {
            return Some((None, port));
        }

        let host = match host.strip_prefix('[') {
            Some(rest) => {
                let literal = rest.strip_suffix(']')?;
                literal.parse::<Ipv6Addr>().ok()?;
                literal
            }
            None if host.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')) => host,
            None => return None,
        };

        Some((Some(host.to_ascii_lowercase()), port))
    }

    /// Reads `delta-seconds` (RFC 9111 §1.2.2): one or more digits.
    ///
    /// A number too large for a `u64` is read as `u64::MAX`, since it can
    /// only mean "a very long time"; [`AltSvcCache`] shortens it further.
    /// Returns `None` for anything that is not digits.
    pub fn delta_seconds(text: &str) -> Option<u64> {
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }

        Some(text.parse().unwrap_or(u64::MAX))
    }

    /// Whether `other` is the same alternative: the same protocol, host and
    /// port, whatever its freshness and `persist`.
    pub fn same(&self, other: &Self) -> bool {
        self.protocol == other.protocol && self.host == other.host && self.port == other.port
    }

    /// The `Alt-Used` value (RFC 7838 §5) naming this alternative, for a
    /// request made over it to an origin whose host is `origin_host`.
    ///
    /// `uri-host ":" port`: the alternative's host, or `origin_host` when the
    /// alternative left it empty (§3), bracketed when it is an IPv6 literal,
    /// and always the port, since an alternative is told apart from the
    /// origin by its port as often as by its host.
    pub fn alt_used(&self, origin_host: &str) -> String {
        let host = self.host.as_deref().unwrap_or(origin_host);
        match host.contains(':') {
            true => format!("[{host}]:{}", self.port),
            false => format!("{host}:{}", self.port),
        }
    }
}

/// An `Alt-Svc` field value (RFC 7838 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AltSvc {
    /// `clear`: every alternative of the origin is withdrawn.
    Clear,
    /// The alternatives the field names, in the order it names them, which is
    /// the server's order of preference (RFC 7838 §3). Never empty.
    Services(Vec<AltService>),
}

impl AltSvc {
    /// The most alternatives read from one field.
    ///
    /// RFC 7838 sets no limit. Servers send a handful (one per protocol
    /// version, at most a few hosts), so 16 leaves room while keeping what a
    /// peer can make a client hold per response small. Alternatives past it
    /// are not read; the ones before it are the server's preferred ones.
    pub const MAX_ALTERNATIVES: usize = 16;

    /// Reads an `Alt-Svc` field value (RFC 7838 §3).
    ///
    /// `clear` is matched case-sensitively, as §3 requires. Empty list
    /// elements are skipped (RFC 9110 §5.6.1). A member that is not a usable
    /// alternative (see [`AltService::parse`]) is skipped and the rest are
    /// still read, so one alternative this client cannot understand does not
    /// cost it the others; at most [`AltSvc::MAX_ALTERNATIVES`] are kept.
    ///
    /// # Errors
    ///
    /// [`Error::Protocol`] when `clear` appears alongside other members (§3
    /// makes `clear` the whole field), and when no member is a usable
    /// alternative. A caller ignores such a field rather than letting it
    /// replace what it knew.
    ///
    /// # Examples
    ///
    /// ```
    /// use soyokaze::altsvc::AltSvc;
    ///
    /// let AltSvc::Services(services) = AltSvc::parse("h2=\":8000\"; ma=60").unwrap() else {
    ///     panic!("not clear");
    /// };
    /// assert_eq!((services[0].host.as_deref(), services[0].port, services[0].max_age), (None, 8000, 60));
    /// ```
    pub fn parse(value: &str) -> Result<Self, Error> {
        let mut services = Vec::new();
        let mut clear = false;
        let mut others = false;

        for member in Self::members(value) {
            if member.is_empty() {
                continue;
            }

            if member == "clear" {
                clear = true;
                continue;
            }

            others = true;
            if services.len() < Self::MAX_ALTERNATIVES
                && let Some(service) = AltService::parse(member)
            {
                services.push(service);
            }
        }

        match (clear, others) {
            (true, true) => Err(Error::Protocol("Alt-Svc combines \"clear\" with alternatives".into())),
            (true, false) => Ok(Self::Clear),
            _ if services.is_empty() => Err(Error::Protocol("Alt-Svc names no usable alternative".into())),
            _ => Ok(Self::Services(services)),
        }
    }

    /// The members of a comma-separated list, with surrounding whitespace
    /// trimmed (RFC 9110 §5.6.1).
    ///
    /// A comma inside a quoted string does not split, and a backslash there
    /// escapes the next octet. An unterminated quoted string runs to the end
    /// of `value`. Empty members are yielded as empty strings.
    pub fn members(value: &str) -> impl Iterator<Item = &str> {
        let bytes = value.as_bytes();
        let mut start = 0;
        let mut done = false;

        std::iter::from_fn(move || {
            if done {
                return None;
            }

            let mut at = start;
            let mut quoted = false;

            while at < bytes.len() {
                match bytes[at] {
                    b'\\' if quoted => at += 1,
                    b'"' => quoted = !quoted,
                    b',' if !quoted => break,
                    _ => {}
                }
                at += 1;
            }

            // A trailing backslash can step past the end.
            let end = at.min(bytes.len());
            let member = value[start..end].trim_matches([' ', '\t']);
            done = end == bytes.len();
            start = end + 1;
            Some(member)
        })
    }

    /// Whether `byte` is a `tchar` (RFC 9110 §5.6.2).
    pub fn is_tchar(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
    }

    /// Reads a `token` (RFC 9110 §5.6.2) at `at`, advancing past it.
    ///
    /// Returns `None`, leaving `at` alone, when no `tchar` is there.
    pub fn token<'a>(bytes: &'a [u8], at: &mut usize) -> Option<&'a str> {
        let start = *at;
        let length = bytes.get(start..)?.iter().take_while(|byte| Self::is_tchar(**byte)).count();

        if length == 0 {
            return None;
        }

        *at = start + length;
        // Every tchar is ASCII, so the run is UTF-8.
        std::str::from_utf8(&bytes[start..*at]).ok()
    }

    /// The field as it stands `age` seconds after it was generated: each
    /// alternative has that much less freshness left, down to none
    /// (RFC 7838 §3.1).
    pub fn aged(self, age: u64) -> Self {
        match self {
            Self::Clear => Self::Clear,
            Self::Services(mut services) => {
                for service in &mut services {
                    service.max_age = service.max_age.saturating_sub(age);
                }
                Self::Services(services)
            }
        }
    }

    /// Reads a `quoted-string` (RFC 9110 §5.6.4) at `at`, advancing past it,
    /// and returns its content with each `quoted-pair` unescaped.
    ///
    /// Returns `None` when no quoted string starts at `at`, when it is not
    /// closed, when it holds a control octet other than a tab, or when its
    /// content is not UTF-8.
    pub fn quoted_string(bytes: &[u8], at: &mut usize) -> Option<String> {
        let mut index = *at;
        if bytes.get(index) != Some(&b'"') {
            return None;
        }
        index += 1;

        let mut out = Vec::new();

        loop {
            let byte = *bytes.get(index)?;
            index += 1;

            match byte {
                b'"' => break,
                b'\\' => {
                    let escaped = *bytes.get(index)?;
                    if Self::is_control(escaped) {
                        return None;
                    }
                    out.push(escaped);
                    index += 1;
                }
                byte if Self::is_control(byte) => return None,
                byte => out.push(byte),
            }
        }

        let text = String::from_utf8(out).ok()?;
        *at = index;
        Some(text)
    }

    /// Whether `byte` is a control octet `qdtext` and `quoted-pair` forbid:
    /// below 0x20 except a tab, and DEL (RFC 9110 §5.6.4).
    pub fn is_control(byte: u8) -> bool {
        (byte < 0x20 && byte != b'\t') || byte == 0x7f
    }

    /// Advances `at` past optional whitespace, `OWS` (RFC 9110 §5.6.3).
    pub fn skip_ows(bytes: &[u8], at: &mut usize) {
        while matches!(bytes.get(*at), Some(b' ' | b'\t')) {
            *at += 1;
        }
    }

    /// Advances `at` past `byte`, or returns `None` when `byte` is not there.
    pub fn expect(bytes: &[u8], at: &mut usize, byte: u8) -> Option<()> {
        if bytes.get(*at) != Some(&byte) {
            return None;
        }
        *at += 1;
        Some(())
    }
}

/// The ceilings an [`AltSvcCache`] keeps itself under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AltSvcLimits {
    /// The number of origins one cache may remember alternatives for.
    pub max_origins: usize,
    /// The number of alternatives kept for one origin; the server's most
    /// preferred ones are kept.
    pub max_per_origin: usize,
}

impl AltSvcLimits {
    /// The default for [`AltSvcLimits::max_origins`]: 256.
    ///
    /// A client talks to a few dozen origins that offer alternatives; 256
    /// covers that with room while keeping the cache to a few tens of
    /// kilobytes. Losing an entry costs only one connection made to the
    /// origin itself.
    pub const MAX_ORIGINS: usize = 256;

    /// The default for [`AltSvcLimits::max_per_origin`]: 8.
    ///
    /// Servers advertise one alternative per protocol version and seldom more
    /// than a couple of hosts; a client tries the first that works, so more
    /// than 8 would never be reached.
    pub const MAX_PER_ORIGIN: usize = 8;
}

impl Default for AltSvcLimits {
    fn default() -> Self {
        Self { max_origins: Self::MAX_ORIGINS, max_per_origin: Self::MAX_PER_ORIGIN }
    }
}

/// A client-side record of the alternative services each origin offers.
///
/// The cache is shared and internally locked, so every request of a client
/// can consult the same one. Origins are keyed by the string the caller
/// passes, which should be the origin's serialization with the port always
/// given (`https://example.com:443`, as [`URL::origin`] writes it). It holds
/// at most [`AltSvcLimits::max_origins`] origins, evicting whichever expires
/// soonest to make room.
///
/// [`URL::origin`]: crate::types::URL::origin
pub struct AltSvcCache {
    /// Origin to its alternatives, in the server's order, with when each
    /// expires.
    pub entries: Mutex<HashMap<String, Vec<(AltService, Instant)>>>,
    /// The ceilings the cache keeps itself under.
    pub limits: AltSvcLimits,
}

impl AltSvcCache {
    /// The longest an alternative is kept, in seconds: 365 days.
    ///
    /// A larger `ma` is shortened to it. RFC 7838 sets no ceiling, but an
    /// alternative stale for a year is more likely gone than not, and the
    /// ceiling keeps `now + ma` within what [`Instant`] can hold.
    pub const MAX_AGE: u64 = 365 * 24 * 60 * 60;

    /// An empty cache with the default [`AltSvcLimits`].
    pub fn new() -> Self {
        Self { entries: Mutex::new(HashMap::new()), limits: AltSvcLimits::default() }
    }

    /// The same cache, bounded by `limits`.
    pub fn with_limits(mut self, limits: AltSvcLimits) -> Self {
        self.limits = limits;
        self
    }

    /// When an alternative received at `now` with `max_age` seconds of
    /// freshness expires.
    ///
    /// `max_age` is shortened to [`AltSvcCache::MAX_AGE`]. Returns `None` when
    /// even that does not fit the clock, in which case the alternative is not
    /// stored: a client that forgets an alternative only dials the origin
    /// itself.
    pub fn deadline(now: Instant, max_age: u64) -> Option<Instant> {
        now.checked_add(Duration::from_secs(max_age.min(Self::MAX_AGE)))
    }

    /// Takes in the `Alt-Svc` field a response from `origin` carried, read at
    /// `now`.
    ///
    /// The field replaces every alternative held for the origin (RFC 7838
    /// §3); [`AltSvc::Clear`] removes them all. Alternatives with an `ma` of
    /// zero are already stale and are not stored, and only the first
    /// [`AltSvcLimits::max_per_origin`] are kept. When the cache is full, the
    /// expired origins are dropped and then, if still full, the origin whose
    /// last alternative expires soonest.
    pub fn learn(&self, origin: &str, field: &AltSvc, now: Instant) {
        let fresh: Vec<(AltService, Instant)> = match field {
            AltSvc::Clear => Vec::new(),
            AltSvc::Services(services) => services
                .iter()
                .filter(|service| service.max_age > 0)
                .filter_map(|service| Some((service.clone(), Self::deadline(now, service.max_age)?)))
                .take(self.limits.max_per_origin)
                .collect(),
        };

        let mut entries = Lock::on(&self.entries);

        if fresh.is_empty() {
            entries.remove(origin);
            return;
        }

        if !entries.contains_key(origin) && entries.len() >= self.limits.max_origins {
            entries.retain(|_, services| services.iter().any(|(_, expiry)| *expiry > now));

            if entries.len() >= self.limits.max_origins {
                if self.limits.max_origins == 0 {
                    return;
                }
                Self::evict(&mut entries);
            }
        }

        entries.insert(origin.to_owned(), fresh);
    }

    /// Makes room for one more origin by removing the one whose last
    /// alternative expires soonest.
    pub fn evict(entries: &mut HashMap<String, Vec<(AltService, Instant)>>) {
        let victim = entries.iter().min_by_key(|(_, services)| services.iter().map(|(_, expiry)| *expiry).max()).map(|(origin, _)| origin.clone());

        if let Some(victim) = victim {
            entries.remove(&victim);
        }
    }

    /// The alternative to try for `origin` with the ALPN protocol id
    /// `protocol`, as of `now`.
    ///
    /// The first fresh one in the order the server listed them, which is its
    /// order of preference (RFC 7838 §3), or `None`. The protocol id is
    /// compared exactly, as ALPN compares it. Expired alternatives of the
    /// origin are dropped as they are found.
    pub fn lookup(&self, origin: &str, protocol: &str, now: Instant) -> Option<AltService> {
        let mut entries = Lock::on(&self.entries);
        let services = entries.get_mut(origin)?;

        services.retain(|(_, expiry)| *expiry > now);
        let found = services.iter().find(|(service, _)| service.protocol == protocol).map(|(service, _)| service.clone());

        if services.is_empty() {
            entries.remove(origin);
        }

        found
    }

    /// Removes one alternative of `origin`, matched by protocol, host and
    /// port ([`AltService::same`]): what a client does with an alternative
    /// that failed it (RFC 7838 §2.4).
    pub fn forget(&self, origin: &str, service: &AltService) {
        self.forget_where(origin, |held| held.same(service));
    }

    /// Removes the alternatives of `origin` that `matches` picks.
    pub fn forget_where(&self, origin: &str, matches: impl Fn(&AltService) -> bool) {
        let mut entries = Lock::on(&self.entries);

        if let Some(services) = entries.get_mut(origin) {
            services.retain(|(held, _)| !matches(held));

            if services.is_empty() {
                entries.remove(origin);
            }
        }
    }

    /// Removes every alternative not marked `persist=1`: what a client does
    /// when its network configuration changes (RFC 7838 §3.1).
    pub fn network_changed(&self) {
        let mut entries = Lock::on(&self.entries);

        entries.retain(|_, services| {
            services.retain(|(service, _)| service.persist);
            !services.is_empty()
        });
    }

    /// Drops every alternative that has expired by `now`, and every origin
    /// left with none.
    pub fn prune(&self, now: Instant) {
        Lock::on(&self.entries).retain(|_, services| {
            services.retain(|(_, expiry)| *expiry > now);
            !services.is_empty()
        });
    }

    /// Removes everything.
    pub fn clear(&self) {
        Lock::on(&self.entries).clear();
    }

    /// The number of origins with alternatives held, expired ones included
    /// until [`AltSvcCache::prune`] or a lookup drops them.
    pub fn len(&self) -> usize {
        Lock::on(&self.entries).len()
    }

    /// Whether no origin has alternatives held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for AltSvcCache {
    fn default() -> Self {
        Self::new()
    }
}
