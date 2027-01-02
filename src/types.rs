//! The types every HTTP version shares.
//!
//! A [`Message`] is a request or a response, whichever version framed it, and
//! carries its [`Headers`] and [`Body`] alongside the connection and transport
//! facts a handler may want to see. What one connection may spend on the
//! peer's behalf is bounded by [`Limits`].

use std::fmt;
use std::str::FromStr;

use bytes::Bytes;

use crate::body::Gathered;
use crate::codecs::compression::{Compression, EncoderSettings};
use crate::codecs::fields::HeaderField;
use crate::errors::Error;
use crate::helpers::octets::Octets;
use crate::helpers::scan::Scan;
use crate::helpers::text::Text;
use crate::tls::Security;
use crate::versions::common::Authority;

/// The transport family a version runs over, and a port carries.
///
/// Which HTTP versions a port can negotiate is exactly the question of
/// whether the two agree here: [`Port::carries`] asks it, and nothing keys on
/// a particular version number, so a future version is routed by what it runs
/// over rather than by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    /// An ordered byte stream: TCP, or a Unix domain socket.
    Stream,
    /// QUIC, over UDP.
    QUIC,
}

/// Somewhere a server listens or a client dials.
///
/// The variant picks the transport, which in turn bounds the HTTP versions
/// that can be negotiated: a port carries exactly the versions whose
/// [`Version::transport`] matches its own, which [`Port::carries`] answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Port {
    /// A Unix domain socket at the given filesystem path.
    UDS(String),
    /// A TCP port.
    TCP(u16),
    /// A UDP port carrying QUIC.
    QUIC(u16),
}

impl Port {
    /// The transport family this port carries.
    pub fn transport(&self) -> TransportKind {
        match self {
            Self::UDS(_) | Self::TCP(_) => TransportKind::Stream,
            Self::QUIC(_) => TransportKind::QUIC,
        }
    }

    /// Whether this port can carry `version`, by transport family.
    pub fn carries(&self, version: Version) -> bool {
        self.transport() == version.transport()
    }

    /// The versions this port offers, from those it was configured with.
    ///
    /// A port offers what it [`Port::carries`], in the order given. A QUIC
    /// port keeps only the most preferred of them: QUIC settles its ALPN when
    /// the endpoint is stood up, before any connection arrives, so such a port
    /// has to offer the one version it will actually run rather than offer
    /// several and then turn away whichever a peer picks. A stream transport
    /// negotiates per connection, so it offers them all.
    pub fn offers(&self, versions: &[Version]) -> Vec<Version> {
        let mut offered: Vec<Version> = versions.iter().copied().filter(|version| self.carries(*version)).collect();

        if self.transport() == TransportKind::QUIC {
            offered.truncate(1);
        }

        offered
    }
}

/// An absolute URL, split into the parts a request needs.
///
/// `target` is the request target — the path, query and fragment as one string
/// — and is never empty; [`URL::parse`] substitutes `/` when the URL carries
/// no path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct URL {
    /// The scheme, lowercased (`http`, `https`, `ws`, `wss`, ...).
    pub scheme: String,
    /// The host, without the brackets an IPv6 literal wears in a URL.
    pub host: String,
    /// The port, defaulted from the scheme when the URL omits one.
    pub port: u16,
    /// The request target, beginning with `/`.
    pub target: String,
}

impl URL {
    /// The port a scheme implies: 443 for `https` and `wss`, 80 otherwise.
    pub fn default_port(scheme: &str) -> u16 {
        match scheme {
            "https" | "wss" => 443,
            _ => 80,
        }
    }

    /// Whether a string may be sent as a request target.
    ///
    /// Non-empty, and carrying neither whitespace nor a control octet: an
    /// HTTP/1.x start line delimits the target with spaces and ends with CRLF,
    /// so either would let one request read as two. HTTP/2 and HTTP/3 carry
    /// the same string as `:path` and hold it to the same rule, since a
    /// message framed there may be forwarded over HTTP/1.1 later.
    ///
    /// This is the decoded-text counterpart of [`Octets::is_target_bytes`],
    /// which the HTTP/1 parser applies to the octets of a start line before
    /// they are known to be UTF-8.
    ///
    /// [`Octets::is_target_bytes`]: crate::versions::h1::Octets::is_target_bytes
    pub fn is_target(target: &str) -> bool {
        !target.is_empty() && Scan::all_visible(target.as_bytes())
    }

    /// Whether a string may be sent as an authority.
    ///
    /// The host and, where there is one, the port — what a `Host` field and an
    /// `:authority` pseudo-header carry. Unlike [`URL::is_host`] this admits
    /// the `:` a port hangs off and the brackets an IPv6 literal wears, since
    /// the authority is written with them.
    ///
    /// This is the same definition a received authority is held to,
    /// [`Authority::split`]: RFC 3986 §3.2's `host [ ":" port ]` with no
    /// userinfo. One definition for both directions means this crate never
    /// sends an authority it would refuse to receive.
    ///
    /// [`Authority::split`]: crate::versions::common::Authority::split
    pub fn is_authority(authority: &str) -> bool {
        Authority::split(authority).is_some()
    }

    /// Whether a string may be sent as the host of an authority.
    ///
    /// Non-empty, and carrying nothing that would let the authority break out
    /// of the `Host` field or the `:authority` pseudo-header it is written
    /// into: no whitespace, no control octet, and none of the delimiters an
    /// authority is parsed with. A colon is among them: the port hangs off one,
    /// and the only host that carries one of its own is an IPv6 literal, which
    /// wears brackets and is unwrapped before this is asked.
    ///
    /// The host is a non-empty RFC 3986 §3.2.2 `reg-name`, read by
    /// [`Authority::is_reg_name`]: unreserved, sub-delims and percent-encoded
    /// octets, where a `%` has to be followed by two hexadecimal digits. A
    /// host outside ASCII has to arrive already in its IDNA (`xn--`) form;
    /// passing raw UTF-8 to a resolver would reach whatever that resolver
    /// makes of it.
    ///
    /// [`Authority::is_reg_name`]: crate::versions::common::Authority::is_reg_name
    pub fn is_host(host: &str) -> bool {
        Authority::is_reg_name(host)
    }

    /// The schemes [`URL::parse`] accepts: the ones this crate can dial.
    ///
    /// Anything else is refused rather than read as plaintext HTTP, so a typo
    /// such as `htps://` fails instead of quietly dropping TLS.
    pub const SCHEMES: [&'static str; 4] = ["http", "https", "ws", "wss"];

    /// Whether a string may be the userinfo of an authority, per RFC 3986
    /// §3.2.1: unreserved, percent-encoded, sub-delims and `:`.
    pub fn is_userinfo(userinfo: &str) -> bool {
        let bytes = userinfo.as_bytes();
        let mut index = 0;

        while index < bytes.len() {
            let byte = bytes[index];
            if byte == b'%' {
                if !(bytes.get(index + 1).is_some_and(u8::is_ascii_hexdigit) && bytes.get(index + 2).is_some_and(u8::is_ascii_hexdigit)) {
                    return false;
                }
                index += 3;
                continue;
            }
            if !(byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:".contains(&byte)) {
                return false;
            }
            index += 1;
        }

        true
    }

    /// Whether a host reads as a number to a WHATWG URL parser without being
    /// a dotted-quad IPv4 address in canonical form.
    ///
    /// `2130706433`, `0x7f.1` and `0177.0.0.1` all reach 127.0.0.1 through a
    /// resolver, while a check that compares host strings sees something else.
    /// WHATWG treats a host whose last label is numeric as an IPv4 address;
    /// this refuses every such host except the canonical form, so the string
    /// a caller sees is the address that gets dialled.
    pub fn is_ambiguous_number(host: &str) -> bool {
        // One trailing root dot is part of a fully qualified name, and
        // `1.2.3.4.` is the address 1.2.3.4 to a WHATWG parser.
        let host = host.strip_suffix('.').unwrap_or(host);
        let last = host.rsplit('.').next().unwrap_or("");
        let hex = last.len() > 2 && last.as_bytes()[..2].eq_ignore_ascii_case(b"0x");
        let numeric = (!last.is_empty() && last.bytes().all(|byte| byte.is_ascii_digit()))
            || (hex && last[2..].bytes().all(|byte| byte.is_ascii_hexdigit()))
            || last.eq_ignore_ascii_case("0x");

        numeric && host.parse::<std::net::Ipv4Addr>().is_err()
    }

    /// Reads a port: digits only, from 1 to 65535. Empty means the default.
    pub fn parse_port(digits: &str) -> Result<Option<u16>, Error> {
        if digits.is_empty() {
            return Ok(None);
        }

        if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::Invalid(format!("port {digits:?} is not a number")));
        }

        match digits.parse::<u16>() {
            Ok(port) if port != 0 => Ok(Some(port)),
            _ => Err(Error::Invalid(format!("port {digits:?} is out of range"))),
        }
    }

    /// The path a request target names, without its query or fragment.
    ///
    /// For an origin-form target (`/a/b?c`) this is `/a/b`; for an absolute
    /// URL it is the path after the authority, or `/` when there is none
    /// (RFC 9110 §4.2.3); a `*` target answers `*`; and an authority-form
    /// target (a `CONNECT`) has no path and answers the empty string. Nothing
    /// is percent-decoded, since `%2F` and `/` mean different things in a
    /// path.
    pub fn target_path(target: &str) -> &str {
        let target = target.split_once('#').map_or(target, |(before, _)| before);
        let target = target.split_once('?').map_or(target, |(before, _)| before);

        if target.starts_with('/') || target == "*" {
            return target;
        }

        match target.split_once("://") {
            Some((_, rest)) => rest.find('/').map_or("/", |start| &rest[start..]),
            None => "",
        }
    }

    /// The query a request target carries, without its `?` or any fragment,
    /// if there is one.
    pub fn target_query(target: &str) -> Option<&str> {
        let target = target.split_once('#').map_or(target, |(before, _)| before);
        target.split_once('?').map(|(_, query)| query)
    }

    /// The name and value pairs in a request target's query, decoded, in
    /// order: [`URL::target_query`] read as
    /// `application/x-www-form-urlencoded` (see [`Form::parse`]). Empty when
    /// there is no query. A name may appear more than once.
    ///
    /// [`Form::parse`]: crate::codecs::percent::Form::parse
    pub fn target_params(target: &str) -> Vec<(String, String)> {
        Self::target_query(target).map(crate::codecs::percent::Form::parse).unwrap_or_default()
    }

    /// Whether the scheme asks for TLS.
    pub fn is_secure(&self) -> bool {
        matches!(self.scheme.as_str(), "https" | "wss")
    }

    /// The authority as it belongs in a `Host` field or an `:authority` pseudo-header.
    ///
    /// An IPv6 host is bracketed, and the port is omitted when it is the one
    /// the scheme implies.
    pub fn authority(&self) -> String {
        Self::authority_of(&self.scheme, &self.host, self.port)
    }

    /// [`URL::authority`] for parts that are not held in a [`URL`].
    ///
    /// A caller that dialled a host and a port directly, rather than parsing a
    /// URL, still owes its requests the same authority.
    pub fn authority_of(scheme: &str, host: &str, port: u16) -> String {
        let bracketed = host.contains(':');
        let default = port == Self::default_port(scheme);

        match (bracketed, default) {
            (true, true) => format!("[{host}]"),
            (true, false) => format!("[{host}]:{port}"),
            (false, true) => host.to_owned(),
            (false, false) => format!("{host}:{port}"),
        }
    }

    /// Splits an absolute URL into its parts.
    ///
    /// Userinfo is discarded, an IPv6 literal is unwrapped from its brackets,
    /// the host is lowercased, a missing port is filled in from the scheme,
    /// and the fragment is dropped: RFC 9110 §4.2.5 keeps it out of the
    /// request target, so it never travels to the server.
    ///
    /// The parser is deliberately narrower than a WHATWG one, and refuses the
    /// inputs on which parsers are known to disagree about the host, rather
    /// than pick one reading: a backslash, whitespace or a control octet
    /// anywhere, userinfo that RFC 3986 does not allow, a bracketed host that
    /// is not an IPv6 address, and a numeric host that is not a canonical
    /// IPv4 address (see [`URL::is_ambiguous_number`]). Without this, a
    /// URL checked against an allowlist by one parser could dial a different
    /// host through this one.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when the URL carries no scheme or one not
    /// in [`URL::SCHEMES`], when the authority is malformed in any of the ways
    /// above, when the port is not 1 to 65535, when the URL carries no host
    /// or one [`URL::is_host`] refuses, or when the request target is one
    /// [`URL::is_target`] refuses — which is what stops a URL carrying a CRLF
    /// from writing a second request line.
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.bytes().any(|byte| byte <= 0x20 || byte == 0x7f || byte == b'\\') {
            return Err(Error::Invalid(format!("url {text:?} carries whitespace, a control octet or a backslash")));
        }

        let (scheme, rest) = text.split_once("://").ok_or_else(|| Error::Invalid(format!("url {text:?} has no scheme")))?;
        let scheme = scheme.to_ascii_lowercase();

        if !Self::SCHEMES.contains(&scheme.as_str()) {
            return Err(Error::Invalid(format!("scheme {scheme:?} is not supported")));
        }

        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);

        let tail = tail.split_once('#').map_or(tail, |(before, _)| before);
        let target = match tail.as_bytes().first() {
            None => "/".to_owned(),
            Some(b'/') => tail.to_owned(),
            Some(_) => format!("/{tail}"),
        };

        if !Self::is_target(&target) {
            return Err(Error::Invalid(format!("request target {target:?} is malformed")));
        }

        let authority = match authority.rsplit_once('@') {
            Some((userinfo, host)) if Self::is_userinfo(userinfo) => host,
            Some(_) => return Err(Error::Invalid("url userinfo is malformed".into())),
            None => authority,
        };

        let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
            let (host, after) = rest.split_once(']').ok_or_else(|| Error::Invalid("IPv6 authority is missing its closing bracket".into()))?;

            let port = match after.strip_prefix(':') {
                Some(digits) => Self::parse_port(digits)?,
                None if after.is_empty() => None,
                None => return Err(Error::Invalid("IPv6 authority has trailing characters".into())),
            };

            if host.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(Error::Invalid(format!("IPv6 authority {host:?} is malformed")));
            }

            (host.to_ascii_lowercase(), port)
        } else if let Some((host, digits)) = authority.rsplit_once(':') {
            (host.to_ascii_lowercase(), Self::parse_port(digits)?)
        } else {
            (authority.to_ascii_lowercase(), None)
        };

        if host.is_empty() {
            return Err(Error::Invalid(format!("url {text:?} has no host")));
        }

        // A bracketed literal has already been checked as one; anything else
        // reaching here with a colon was never an authority this could read.
        if !authority.starts_with('[') && (!Self::is_host(&host) || Self::is_ambiguous_number(&host)) {
            return Err(Error::Invalid(format!("host {host:?} is malformed")));
        }

        let port = port.unwrap_or(Self::default_port(&scheme));
        Ok(Self { scheme, host, port, target })
    }

    /// The origin this URL belongs to (RFC 6454 §4): scheme, host and port,
    /// written as `scheme://authority` with the port always given.
    ///
    /// Two URLs share an origin exactly when this is equal for both, which
    /// is what a connection may be reused across and what credentials may be
    /// sent on to.
    pub fn origin(&self) -> String {
        match self.host.contains(':') {
            true => format!("{}://[{}]:{}", self.scheme, self.host, self.port),
            false => format!("{}://{}:{}", self.scheme, self.host, self.port),
        }
    }

    /// The scheme of the HTTP exchange this URL is reached with: `http` for
    /// `ws` and `https` for `wss`, whose opening handshake is an HTTP request
    /// (RFC 6455 §3, §4.1), and the scheme itself otherwise.
    pub fn http_scheme(&self) -> &str {
        match self.scheme.as_str() {
            "ws" => "http",
            "wss" => "https",
            scheme => scheme,
        }
    }

    /// [`URL::origin`] with [`URL::http_scheme`] in place of the scheme:
    /// the origin of the HTTP exchange this URL is reached with, so
    /// `wss://example.com/chat` and `https://example.com/` share one.
    ///
    /// What per-origin client state — credentials, Unix sockets — is keyed
    /// by, so that it reaches a WebSocket handshake as it does any other
    /// request to the origin.
    pub fn http_origin(&self) -> String {
        match self.host.contains(':') {
            true => format!("{}://[{}]:{}", self.http_scheme(), self.host, self.port),
            false => format!("{}://{}:{}", self.http_scheme(), self.host, self.port),
        }
    }

    /// Resolves a URI reference against this URL, as RFC 3986 §5.2 does —
    /// what a `Location` field is read with (RFC 9110 §10.2.2).
    ///
    /// An absolute reference (`https://other.example/a`) stands on its own,
    /// one beginning `//` takes this URL's scheme, one beginning `/` this
    /// URL's authority, and any other is merged with this URL's path. Dot
    /// segments are removed (§5.2.4) and the fragment is dropped, as
    /// [`URL::parse`] drops it.
    ///
    /// # Errors
    ///
    /// As [`URL::parse`], for the reference and for what it resolves to: a
    /// reference with a scheme this crate cannot dial, whitespace or a control
    /// octet, or a malformed authority is refused rather than guessed at.
    pub fn resolve(&self, reference: &str) -> Result<Self, Error> {
        if reference.bytes().any(|byte| byte <= 0x20 || byte == 0x7f || byte == b'\\') {
            return Err(Error::Invalid(format!("reference {reference:?} carries whitespace, a control octet or a backslash")));
        }

        let reference = reference.split_once('#').map_or(reference, |(before, _)| before);

        // RFC 3986 §3.1: a scheme is a letter followed by letters, digits,
        // `+`, `-` and `.`, up to the first colon — which must come before
        // any `/`, `?` or `#` for the colon to end a scheme at all.
        let scheme = reference.find(':').filter(|at| {
            let name = &reference[..*at];
            name.bytes().next().is_some_and(|first| first.is_ascii_alphabetic())
                && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte))
        });

        let mut resolved = match (scheme, reference.strip_prefix("//")) {
            (Some(_), _) => Self::parse(reference)?,
            (None, Some(_)) => Self::parse(&format!("{}:{reference}", self.scheme))?,
            (None, None) => {
                let (base_path, base_query) = self.target.split_once('?').map_or((self.target.as_str(), None), |(path, query)| (path, Some(query)));
                let (path, query) = reference.split_once('?').map_or((reference, None), |(path, query)| (path, Some(query)));

                let (path, query) = match path {
                    "" => (base_path.to_owned(), query.or(base_query)),
                    absolute if absolute.starts_with('/') => (absolute.to_owned(), query),
                    relative => {
                        let directory = base_path.rfind('/').map_or("/", |at| &base_path[..=at]);
                        (format!("{directory}{relative}"), query)
                    }
                };

                let target = match query {
                    Some(query) => format!("{path}?{query}"),
                    None => path,
                };

                if !Self::is_target(&target) {
                    return Err(Error::Invalid(format!("request target {target:?} is malformed")));
                }

                Self { target, ..self.clone() }
            }
        };

        let (path, query) = resolved.target.split_once('?').map_or((resolved.target.as_str(), None), |(path, query)| (path, Some(query)));
        let path = Self::remove_dot_segments(path);
        resolved.target = match query {
            Some(query) => format!("{path}?{query}"),
            None => path,
        };

        Ok(resolved)
    }

    /// RFC 3986 §5.2.4: removes the `.` and `..` segments from a path that
    /// begins with `/`, so `/a/b/../c/./d` becomes `/a/c/d`. A `..` never
    /// climbs above the root.
    pub fn remove_dot_segments(path: &str) -> String {
        let mut output: Vec<&str> = Vec::new();
        let segments: Vec<&str> = path.split('/').skip(1).collect();

        for (index, segment) in segments.iter().enumerate() {
            let last = index + 1 == segments.len();

            match *segment {
                "." | ".." => {
                    if *segment == ".." {
                        output.pop();
                    }
                    // A dot segment that ends the path leaves the directory
                    // it names, so the path still ends with a `/`.
                    if last {
                        output.push("");
                    }
                }
                segment => output.push(segment),
            }
        }

        let mut resolved = String::with_capacity(path.len());
        for segment in &output {
            resolved.push('/');
            resolved.push_str(segment);
        }

        if resolved.is_empty() {
            resolved.push('/');
        }

        resolved
    }
}

/// An HTTP version.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// HTTP/1.0.
    V1_0,
    /// HTTP/1.1.
    V1_1,
    /// HTTP/2.
    V2_0,
    /// HTTP/3.
    V3_0,
}

impl Version {
    /// The ALPN protocol identifier that selects this version.
    pub fn alpn(&self) -> &'static str {
        match self {
            Self::V1_0 => "http/1.0",
            Self::V1_1 => "http/1.1",
            Self::V2_0 => "h2",
            Self::V3_0 => "h3",
        }
    }

    /// The version an ALPN protocol identifier selects, if it names one.
    pub fn from_alpn(alpn: &[u8]) -> Option<Self> {
        match alpn {
            b"http/1.0" => Some(Self::V1_0),
            b"http/1.1" => Some(Self::V1_1),
            b"h2" => Some(Self::V2_0),
            b"h3" => Some(Self::V3_0),
            _ => None,
        }
    }

    /// The major version number, which is what most version tests care about.
    pub fn major(&self) -> u8 {
        match self {
            Self::V1_0 | Self::V1_1 => 1,
            Self::V2_0 => 2,
            Self::V3_0 => 3,
        }
    }

    /// The transport family this version runs over.
    pub fn transport(&self) -> TransportKind {
        match self {
            Self::V1_0 | Self::V1_1 | Self::V2_0 => TransportKind::Stream,
            Self::V3_0 => TransportKind::QUIC,
        }
    }

    /// The version as it is written in an HTTP/1.x start line.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::V1_0 => "HTTP/1.0",
            Self::V1_1 => "HTTP/1.1",
            Self::V2_0 => "HTTP/2",
            Self::V3_0 => "HTTP/3",
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Version {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "HTTP/1.0" => Ok(Self::V1_0),
            "HTTP/1.1" => Ok(Self::V1_1),
            "HTTP/2" => Ok(Self::V2_0),
            "HTTP/3" => Ok(Self::V3_0),
            _ => Err(()),
        }
    }
}

/// ALPN: what versions are offered, and what the handshake settled on.
///
/// The mapping between a [`Version`] and its protocol identifier lives on
/// [`Version::alpn`] and [`Version::from_alpn`]; what is here is the list
/// handling around it — offering several, and reading back the choice.
pub struct ALPN;

impl ALPN {
    /// The ALPN protocol identifiers for a list of versions, one per entry.
    pub fn list(versions: &[Version]) -> Vec<Vec<u8>> {
        versions.iter().map(|version| version.alpn().as_bytes().to_vec()).collect()
    }

    /// [`ALPN::list`] in wire form: each length-prefixed, run together.
    pub fn wire(versions: &[Version]) -> Vec<u8> {
        let mut out = Vec::new();

        for version in versions {
            let protocol = version.alpn().as_bytes();
            out.push(protocol.len() as u8);
            out.extend_from_slice(protocol);
        }

        out
    }

    /// Picks a protocol from what a client offered.
    ///
    /// The server's preference wins: `offered` is walked in order and the first
    /// entry the client also lists is chosen. `None` when nothing overlaps,
    /// which must fail the handshake rather than fall back to something
    /// unnegotiated.
    pub fn select<'a>(offered: &[Vec<u8>], client: &'a [u8]) -> Option<&'a [u8]> {
        for wanted in offered {
            let mut index = 0;

            while index < client.len() {
                let length = client[index] as usize;
                let end = index + 1 + length;

                let Some(protocol) = client.get(index + 1..end) else {
                    break;
                };

                if protocol == wanted.as_slice() {
                    return Some(protocol);
                }

                index = end;
            }
        }

        None
    }

    /// The version a completed handshake settled on.
    ///
    /// A peer that selected nothing falls back to HTTP/1.x, which predates
    /// ALPN, and only when that was on offer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Version`] when the peer selected nothing and no HTTP/1.x
    /// was offered, or selected something outside `versions`.
    pub fn negotiated(alpn: Option<&[u8]>, versions: &[Version]) -> Result<Version, Error> {
        let Some(alpn) = alpn else {
            return versions.iter().copied().find(|version| version.major() == 1).ok_or_else(|| Error::Version("the peer selected no protocol".into()));
        };

        Version::from_alpn(alpn)
            .filter(|version| versions.contains(version))
            .ok_or_else(|| Error::Version(format!("the peer selected {:?}", String::from_utf8_lossy(alpn))))
    }
}

/// A request method.
///
/// RFC 9110 §9.1: a method is a case-sensitive token, and the set of them is
/// open (§16.1). The nine methods RFC 9110 and RFC 5789 define are variants
/// of their own, cheap to compare and match; any other token is
/// [`Method::Other`], held inline as an [`ExtensionMethod`] so that a method
/// stays [`Copy`] and costs no allocation.
///
/// ```
/// use soyokaze::Method;
///
/// assert_eq!("GET".parse::<Method>(), Ok(Method::GET));
///
/// let propfind: Method = "PROPFIND".parse().unwrap();
/// assert_eq!(propfind.as_str(), "PROPFIND");
/// assert!(!propfind.is_safe() && !propfind.is_idempotent());
///
/// // Methods are case-sensitive: `get` is a method of its own, not `GET`.
/// assert_ne!("get".parse::<Method>(), Ok(Method::GET));
/// assert!("GET /".parse::<Method>().is_err());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    /// `GET`.
    GET,
    /// `HEAD`.
    HEAD,
    /// `POST`.
    POST,
    /// `PUT`.
    PUT,
    /// `DELETE`.
    DELETE,
    /// `CONNECT`, which tunnels rather than carrying a message.
    CONNECT,
    /// `OPTIONS`.
    OPTIONS,
    /// `TRACE`.
    TRACE,
    /// `PATCH`.
    PATCH,
    /// Any other method: `PROPFIND`, `QUERY`, or a token of the
    /// application's own. Never one of the nine above, so that a method has
    /// exactly one form and equality is by name.
    Other(ExtensionMethod),
}

impl Method {
    /// The method name as it appears on the wire.
    pub fn as_str(&self) -> &str {
        match self {
            Self::GET => "GET",
            Self::HEAD => "HEAD",
            Self::POST => "POST",
            Self::PUT => "PUT",
            Self::DELETE => "DELETE",
            Self::CONNECT => "CONNECT",
            Self::OPTIONS => "OPTIONS",
            Self::TRACE => "TRACE",
            Self::PATCH => "PATCH",
            Self::Other(method) => method.as_str(),
        }
    }

    /// The method a name spells out, exactly as written (RFC 9110 §9.1: no
    /// case folding).
    ///
    /// One of the nine names gives its own variant, any other token
    /// [`Method::Other`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when `name` is not a token (RFC 9110
    /// §5.6.2), and [`Error::Limit`] when it is one longer than
    /// [`ExtensionMethod::CAPACITY`] octets.
    pub fn from_bytes(name: &[u8]) -> Result<Self, Error> {
        match Self::standard(name) {
            Some(method) => Ok(method),
            None => ExtensionMethod::from_bytes(name).map(Self::Other),
        }
    }

    /// The one of the nine variants other than [`Method::Other`] that `name`
    /// spells exactly, or `None`.
    pub fn standard(name: &[u8]) -> Option<Self> {
        Some(match name {
            b"GET" => Self::GET,
            b"HEAD" => Self::HEAD,
            b"POST" => Self::POST,
            b"PUT" => Self::PUT,
            b"DELETE" => Self::DELETE,
            b"CONNECT" => Self::CONNECT,
            b"OPTIONS" => Self::OPTIONS,
            b"TRACE" => Self::TRACE,
            b"PATCH" => Self::PATCH,
            _ => return None,
        })
    }

    /// Whether the method is read-only, so that issuing it changes nothing.
    ///
    /// RFC 9110 §9.2.1: `GET`, `HEAD`, `OPTIONS` and `TRACE`. An
    /// [`Method::Other`] is not: this end does not know what it does, so it
    /// must not assume it is harmless.
    pub fn is_safe(&self) -> bool {
        matches!(self, Self::GET | Self::HEAD | Self::OPTIONS | Self::TRACE)
    }

    /// Whether repeating the method has the same effect as issuing it once.
    ///
    /// Every safe method is idempotent, as are `PUT` and `DELETE` (RFC 9110
    /// §9.2.2). An [`Method::Other`] is not, whatever its own specification
    /// says, so a client never repeats it on its own (§9.2.2: a client
    /// SHOULD NOT retry a non-idempotent request automatically unless it
    /// knows the request is in fact idempotent).
    pub fn is_idempotent(&self) -> bool {
        self.is_safe() || matches!(self, Self::PUT | Self::DELETE)
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Method {
    type Err = ();

    /// As [`Method::from_bytes`], with no reason given for a refusal.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::from_bytes(text.as_bytes()).map_err(|_| ())
    }
}

/// A method other than the nine [`Method`] has variants for, as
/// [`Method::Other`] holds it: a token (RFC 9110 §5.6.2) of at most
/// [`ExtensionMethod::CAPACITY`] octets, kept inline.
///
/// Inline so that [`Method`] stays [`Copy`] and a request with an extension
/// method costs no allocation; bounded so that the inline storage is small.
/// See `.docs/architecture.md` for why the bound is 32.
///
/// ```
/// use soyokaze::ExtensionMethod;
///
/// let method = ExtensionMethod::new("PROPFIND").unwrap();
/// assert_eq!(method.as_str(), "PROPFIND");
///
/// assert!(ExtensionMethod::new("GET").is_err(), "GET is Method::GET");
/// assert!(ExtensionMethod::new("NOT A TOKEN").is_err());
/// assert!(ExtensionMethod::new(&"A".repeat(33)).is_err());
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExtensionMethod {
    length: u8,
    // Octets past `length` are always zero, so the derived equality and hash
    // are those of the name.
    octets: [u8; ExtensionMethod::CAPACITY],
}

impl ExtensionMethod {
    /// The longest method name held, in octets.
    ///
    /// The longest method in the IANA HTTP Method Registry,
    /// `UPDATEREDIRECTREF`, is 17 octets; 32 leaves room for private and
    /// future ones while keeping a [`Method`] at 34 octets. RFC 9112 §3 has
    /// a server answer a method longer than any it implements with 501,
    /// which is what a longer one gets.
    pub const CAPACITY: usize = 32;

    /// An extension method named `name`, exactly as written.
    ///
    /// # Errors
    ///
    /// As [`ExtensionMethod::from_bytes`].
    pub fn new(name: &str) -> Result<Self, Error> {
        Self::from_bytes(name.as_bytes())
    }

    /// [`ExtensionMethod::new`] over raw octets.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when `name` is not a token or is one of
    /// the nine names [`Method`] has variants for (which have one form
    /// only: [`Method::from_bytes`] gives them), and [`Error::Limit`] when it
    /// is longer than [`ExtensionMethod::CAPACITY`].
    pub fn from_bytes(name: &[u8]) -> Result<Self, Error> {
        if !crate::versions::h1::Octets::is_token_bytes(name) {
            return Err(Error::Invalid(format!("method {:?} is not a token", String::from_utf8_lossy(name))));
        }

        if name.len() > Self::CAPACITY {
            return Err(Error::Limit(format!("method of {} octets is longer than the {} held", name.len(), Self::CAPACITY)));
        }

        if Method::standard(name).is_some() {
            return Err(Error::Invalid(format!("method {:?} has a variant of its own", String::from_utf8_lossy(name))));
        }

        let mut octets = [0; Self::CAPACITY];
        octets[..name.len()].copy_from_slice(name);

        // The length was checked against CAPACITY, which fits in a u8.
        Ok(Self { length: name.len() as u8, octets })
    }

    /// The method name as it appears on the wire.
    pub fn as_str(&self) -> &str {
        // Only tokens are stored, and every token octet is ASCII.
        std::str::from_utf8(&self.octets[..usize::from(self.length)]).unwrap_or_default()
    }
}

impl fmt::Debug for ExtensionMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for ExtensionMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What one end of a connection is doing on it.
///
/// The role decides which side sends requests, which stream identifiers may be
/// opened, and whether the crate fills in server-side fields such as `Date`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Originates requests on its own behalf.
    UserAgent,
    /// Answers requests for the resources it holds.
    Origin,
    /// Forwards requests, acting as a client towards the next hop.
    Proxy,
    /// Answers requests on behalf of something behind it.
    Gateway,
    /// Relays octets without interpreting the messages inside them.
    Tunnel,
}

impl Role {
    /// Whether this role sends requests and reads responses.
    pub fn is_client(&self) -> bool {
        matches!(self, Self::UserAgent | Self::Proxy)
    }

    /// Whether this role reads requests and sends responses.
    pub fn is_server(&self) -> bool {
        matches!(self, Self::Origin | Self::Gateway)
    }
}

/// How field names are cased when they are written out.
///
/// HTTP/1.x field names are case-insensitive but conventionally written in
/// title case; HTTP/2 and HTTP/3 require lowercase. Names are always stored
/// lowercase and re-cased on the way out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderCase {
    /// `Content-Length`: each dash-separated word capitalised.
    Title,
    /// `content-length`: entirely lowercase.
    Lower,
}

impl HeaderCase {
    /// Appends `name` to `out` in this casing.
    pub fn write(&self, name: &str, out: &mut bytes::BytesMut) {
        let start = out.len();
        out.extend_from_slice(name.as_bytes());
        self.apply_in_place(&mut out[start..]);
    }

    /// Re-cases a field name already written into `written`.
    pub fn apply_in_place(&self, written: &mut [u8]) {
        written.make_ascii_lowercase();

        if matches!(self, Self::Title) {
            if let Some(first) = written.first_mut() {
                *first = first.to_ascii_uppercase();
            }

            let mut at = 0;
            while let Some(offset) = Scan::find(&written[at..], b'-') {
                at += offset + 1;

                match written.get_mut(at) {
                    Some(octet) => *octet = octet.to_ascii_uppercase(),
                    None => break,
                }
            }
        }
    }

    /// Returns `name` in this casing.
    pub fn apply(&self, name: &str) -> String {
        let mut out = bytes::BytesMut::with_capacity(name.len());
        self.write(name, &mut out);
        String::from_utf8(Vec::from(out)).unwrap_or_default()
    }

    /// The casing a version expects: title case for HTTP/1.x, lowercase above.
    pub fn from_version(version: Version) -> Self {
        match version {
            Version::V1_0 | Version::V1_1 => Self::Title,
            Version::V2_0 => Self::Lower,
            Version::V3_0 => Self::Lower,
        }
    }
}

/// The payload of a message.
///
/// [`Body::Data`] and [`Body::Text`] are held in memory and their length is
/// known without doing any work. [`Body::File`] names a path and
/// [`Body::Stream`] a source of octets; both are read only while the body is
/// being sent, a piece at a time, so neither is ever held whole in memory.
///
/// A body is not `Clone`: a [`Body::Stream`] can be read only once.
#[derive(Debug, PartialEq, Eq)]
pub enum Body {
    /// Octets held in memory.
    Data(Bytes),
    /// A UTF-8 string held in memory.
    Text(String),
    /// A filesystem path, read a piece at a time when the body is sent.
    File(String),
    /// Octets produced as the body is sent; see [`BodyStream`].
    Stream(BodyStream),
}

impl Body {
    /// A copy of the body, when it can be sent again.
    ///
    /// `None` for a [`Body::Stream`], which can be read only once. A
    /// [`Body::File`] is copied as its path, so the copy sends the file as it
    /// is when that copy is sent.
    pub fn try_clone(&self) -> Option<Self> {
        match self {
            Self::Data(data) => Some(Self::Data(data.clone())),
            Self::Text(text) => Some(Self::Text(text.clone())),
            Self::File(path) => Some(Self::File(path.clone())),
            Self::Stream(_) => None,
        }
    }

    /// The length in octets, when it is known without reading anything.
    ///
    /// `None` for a [`Body::File`], whose length is found only when it is
    /// opened, and for a [`Body::Stream`] that was given none.
    pub fn len(&self) -> Option<usize> {
        match self {
            Self::Data(data) => Some(data.len()),
            Self::Text(text) => Some(text.len()),
            Self::File(_) => None,
            Self::Stream(stream) => stream.length().and_then(|length| usize::try_from(length).ok()),
        }
    }

    /// Whether the body is known to be empty.
    ///
    /// A [`Body::File`] is never reported empty, because its length is unknown
    /// until it is opened, and neither is a [`Body::Stream`] of unknown length.
    pub fn is_empty(&self) -> bool {
        self.len() == Some(0)
    }

    /// Whether the body is read while it is sent rather than held in memory.
    pub fn is_streamed(&self) -> bool {
        matches!(self, Self::File(_) | Self::Stream(_))
    }

    /// The body as octets, reading the file if there is one.
    ///
    /// The filesystem read is boxed, so that a caller awaiting this does not
    /// carry its state machine on the far commoner path where the body is
    /// already in memory.
    ///
    /// # Errors
    ///
    /// Returns the I/O error from reading a [`Body::File`]. A [`Body::Stream`]
    /// can be read only by consuming it, so it is an error here; use
    /// [`Body::into_bytes`].
    pub async fn bytes(&self) -> Result<Bytes, std::io::Error> {
        match self {
            Self::Data(data) => Ok(data.clone()),
            Self::Text(text) => Ok(Bytes::copy_from_slice(text.as_bytes())),
            Self::File(path) => Ok(Bytes::from(Box::pin(tokio::fs::read(path)).await?)),
            Self::Stream(_) => Err(std::io::Error::other("a streamed body can only be read by consuming it")),
        }
    }

    /// Consumes the body and returns its octets, reading the file or the
    /// stream if there is one.
    ///
    /// This holds the whole body in memory, which is exactly what a file or a
    /// stream otherwise avoids; it is for a caller that needs the octets
    /// together. The read is boxed, for the reason [`Body::bytes`] gives.
    ///
    /// # Errors
    ///
    /// Returns the I/O error from reading a [`Body::File`] or a
    /// [`Body::Stream`].
    pub async fn into_bytes(self) -> Result<Bytes, std::io::Error> {
        match self.into_inline() {
            Ok(data) => Ok(data),
            Err(Self::File(path)) => Ok(Bytes::from(Box::pin(tokio::fs::read(path)).await?)),
            Err(Self::Stream(stream)) => Box::pin(stream.collect()).await,
            Err(_) => unreachable!("into_inline hands back only a file or a stream"),
        }
    }

    /// Consumes the body and returns its octets without reading anything.
    ///
    /// # Errors
    ///
    /// Hands the body back unchanged when it is a [`Body::File`] or a
    /// [`Body::Stream`], so the caller can decide how to read it.
    // The body handed back is the one given, moved rather than copied;
    // boxing it to shrink the error would allocate on every call.
    #[allow(clippy::result_large_err)]
    pub fn into_inline(self) -> Result<Bytes, Self> {
        match self {
            Self::Data(data) => Ok(data),
            Self::Text(text) => Ok(Bytes::from(text.into_bytes())),
            body => Err(body),
        }
    }

    /// The octets already in memory, or `None` for a body that is read as it
    /// is sent.
    pub fn inline(&self) -> Option<Bytes> {
        match self {
            Self::Data(data) => Some(data.clone()),
            Self::Text(text) => Some(Bytes::copy_from_slice(text.as_bytes())),
            Self::File(_) | Self::Stream(_) => None,
        }
    }

    /// Turns a body that is read as it is sent into a [`BodyStream`], opening
    /// the file if there is one, and leaves any other body as it is.
    ///
    /// This is what every connection does before it sends: a file becomes a
    /// stream whose length is the file's, so it can be framed with
    /// `Content-Length` and read a piece at a time.
    ///
    /// # Errors
    ///
    /// As [`BodyStream::file`].
    pub async fn open(self) -> Result<Self, std::io::Error> {
        match self {
            Self::File(path) => Ok(Self::Stream(Box::pin(BodyStream::file(&path)).await?)),
            body => Ok(body),
        }
    }
}

/// A body read a piece at a time while it is sent.
///
/// The octets come either from anything that implements
/// [`tokio::io::AsyncRead`] ([`BodyStream::new`]) — a file, a pipe, a socket
/// — or from a channel the program writes into as it produces them
/// ([`BodyStream::channel`]), which is what a response produced over time,
/// such as Server-Sent Events, needs. Nothing here ever holds more than one
/// piece.
///
/// A stream may say how long it is. One that does is framed with
/// `Content-Length` and must deliver exactly that many octets: one that ends
/// early fails the send, and anything past the length is never read. One that
/// does not is framed as chunked over HTTP/1.1, and closed by the end of the
/// stream over HTTP/2 and HTTP/3.
///
/// A stream can be read only once, so it compares equal only to itself.
pub struct BodyStream {
    /// Behind a mutex only so the stream is `Sync` like the rest of a
    /// [`Message`]; it is only ever reached through `&mut self` or by value,
    /// which takes no lock.
    source: std::sync::Mutex<Source>,
    length: Option<u64>,
    coding: Option<Compression>,
    /// How [`BodyStream::coding`] is encoded.
    encoder: EncoderSettings,
    steady: bool,
    /// Where the octets read are counted, when someone asked; see
    /// [`BodyStream::tally`].
    tally: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    /// What a read of a [`Source::Incoming`] into memory had taken when it
    /// was cut off; it comes before anything still to be read.
    gathered: Gathered,
}

/// An abort must wake a parked reader independently of queue capacity
/// and of any other producers still holding a handle.
#[derive(Debug, Default)]
struct ChannelAbort {
    reason: std::sync::OnceLock<String>,
    waiting: std::sync::Mutex<Option<std::task::Waker>>,
}

/// Where a [`BodyStream`]'s octets come from.
enum Source {
    Reader(std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send>>),
    /// The pieces, the reason the producer gave if it aborted, what the
    /// producer may still send, and the trailer section it set.
    Channel(
        tokio::sync::mpsc::Receiver<Bytes>,
        std::sync::Arc<ChannelAbort>,
        std::sync::Arc<std::sync::Mutex<SendBudget>>,
        std::sync::Arc<std::sync::OnceLock<Headers>>,
    ),
    /// A body arriving from a peer.
    Incoming(crate::body::IncomingBody),
    /// One of the above, being read into memory: the reader doing it, with
    /// what it has read so far, so that a read cut off part-way can be
    /// carried on.
    Reading(Box<BodyReader>),
    /// A stream that failed while it was read into memory, and why. What it
    /// had delivered is gone, so every later read has to fail too.
    Failed(String),
}

impl Source {
    /// Tells the producer of a channel how many octets it may send in all;
    /// any other source is bounded where it is read.
    fn hold_to(&mut self, length: u64) {
        match self {
            Self::Channel(_, _, budget, _) => crate::helpers::sync::Lock::on(budget).limit = Some(length),
            Self::Reading(reader) => reader.hold_to(length),
            _ => {}
        }
    }
}

impl BodyStream {
    /// A stream reading `reader` to its end, which is `length` octets long if
    /// that is known.
    pub fn new(reader: impl tokio::io::AsyncRead + Send + 'static, length: Option<u64>) -> Self {
        Self {
            source: std::sync::Mutex::new(Source::Reader(Box::pin(reader))),
            length,
            coding: None,
            encoder: EncoderSettings::default(),
            steady: false,
            tally: None,
            gathered: Gathered::Empty,
        }
    }

    /// A stream fed through a channel, and the [`BodySender`] that feeds it.
    ///
    /// `capacity` is the number of pieces the channel holds before
    /// [`BodySender::send`] waits for the connection to take one, which is
    /// what keeps a fast producer from running ahead of a slow peer. A stream
    /// with a length — `length`, or one set later by
    /// [`BodyStream::with_length`] or [`BodyReader::hold_to`] — ends as soon
    /// as that many octets have been read, whether or not a sender is still
    /// alive, and [`BodySender::send`] refuses octets past it. One without
    /// ends when every sender has been dropped.
    ///
    /// `capacity` is held between one and [`tokio::sync::Semaphore::MAX_PERMITS`],
    /// the most a channel can hold.
    pub fn channel(capacity: usize, length: Option<u64>) -> (BodySender, Self) {
        let (sender, receiver) = tokio::sync::mpsc::channel(capacity.clamp(1, tokio::sync::Semaphore::MAX_PERMITS));
        let aborted = std::sync::Arc::new(ChannelAbort::default());
        let budget = std::sync::Arc::new(std::sync::Mutex::new(SendBudget::new(length)));
        let trailers = std::sync::Arc::new(std::sync::OnceLock::new());
        let source = Source::Channel(receiver, std::sync::Arc::clone(&aborted), std::sync::Arc::clone(&budget), std::sync::Arc::clone(&trailers));
        let stream = Self {
            source: std::sync::Mutex::new(source),
            length,
            coding: None,
            encoder: EncoderSettings::default(),
            steady: false,
            tally: None,
            gathered: Gathered::Empty,
        };
        (BodySender { sender, aborted: std::sync::Arc::downgrade(&aborted), budget, trailers }, stream)
    }

    /// A stream over a body arriving from a peer, as long as the peer
    /// declared it to be if it did.
    ///
    /// What a connection hands over as the body of a message it received
    /// while the body is still arriving.
    pub fn incoming(body: crate::body::IncomingBody) -> Self {
        let length = body.length();
        Self {
            source: std::sync::Mutex::new(Source::Incoming(body)),
            length,
            coding: None,
            encoder: EncoderSettings::default(),
            steady: false,
            tally: None,
            gathered: Gathered::Empty,
        }
    }

    /// Holds a body arriving from a peer to a deadline; see
    /// [`IncomingBody::deadline`]. Any other source is left alone.
    ///
    /// [`IncomingBody::deadline`]: crate::body::IncomingBody::deadline
    pub fn deadline(&mut self, at: Option<std::time::Instant>) {
        let source = self.source.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Source::Incoming(body) = source {
            body.deadline(at);
        }
    }

    /// Keeps `keep_alive` alive for as long as a body arriving from a peer is
    /// being read; see [`IncomingBody::keep`](crate::body::IncomingBody::keep).
    /// A stream that reads from anywhere else is left as it is.
    pub fn keep(&mut self, keep_alive: crate::body::KeepAlive) {
        let source = self.source.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Source::Incoming(body) = source {
            body.keep(keep_alive);
        }
    }

    /// Decodes a body arriving from a peer from `coding` as it is read; see
    /// [`IncomingBody::decode`](crate::body::IncomingBody::decode). Says
    /// whether it will: a stream that reads from anywhere else is left as it
    /// is.
    ///
    /// # Errors
    ///
    /// As [`IncomingBody::decode`](crate::body::IncomingBody::decode).
    pub fn decode(&mut self, coding: Compression, max: u64, piece: usize) -> Result<bool, Error> {
        let source = self.source.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Source::Incoming(body) = source else {
            return Ok(false);
        };

        if !self.gathered.is_empty() {
            return Err(Error::Protocol("part of the coded body has been read already".into()));
        }

        body.decode(coding, max, piece)?;
        self.length = None;
        Ok(true)
    }

    /// A counter of the octets read from this stream, coded as they are
    /// sent, made the first time this is asked for and shared by every later
    /// call. A stream nobody asked counts nothing.
    pub fn tally(&mut self) -> std::sync::Arc<std::sync::atomic::AtomicU64> {
        self.tally.get_or_insert_with(Default::default).clone()
    }

    /// What the reader of the body arriving from a peer has done with it,
    /// when that is where this stream reads from; see
    /// [`BodyProgress`](crate::body::BodyProgress).
    pub fn progress(&mut self) -> Option<crate::body::BodyProgress> {
        match self.source.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner) {
            Source::Incoming(body) => Some(body.progress()),
            _ => None,
        }
    }

    /// The body arriving from a peer, when that is where this stream reads
    /// from: what reads it piece by piece and then finds its trailer section.
    ///
    /// A body that a cancelled read into memory has already taken octets of
    /// is handed back as well, since they are not in the [`IncomingBody`].
    ///
    /// [`IncomingBody`]: crate::body::IncomingBody
    // As `Body::into_inline`: the stream handed back is the one given.
    #[allow(clippy::result_large_err)]
    pub fn into_incoming(self) -> Result<crate::body::IncomingBody, Self> {
        let source = self.source.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner);
        match source {
            Source::Incoming(body) if self.gathered.is_empty() => Ok(body),
            source => Err(Self { source: std::sync::Mutex::new(source), ..self }),
        }
    }

    /// A stream over the regular file at `path`, as long as the file is when
    /// it is opened.
    ///
    /// # Errors
    ///
    /// Returns the I/O error from opening the file, and
    /// [`std::io::ErrorKind::InvalidInput`] when `path` is not a regular file:
    /// a directory has no content to send, and a device or a pipe has no
    /// length to frame it with.
    pub async fn file(path: &str) -> Result<Self, std::io::Error> {
        Self::file_range(path, 0, None).await
    }

    /// A stream over part of the regular file at `path`: `length` octets from
    /// `start`, or everything from `start` to the end when `length` is `None`.
    ///
    /// # Errors
    ///
    /// As [`BodyStream::file`], and [`std::io::ErrorKind::InvalidInput`] when
    /// the range reaches past the end of the file.
    pub async fn file_range(path: &str, start: u64, length: Option<u64>) -> Result<Self, std::io::Error> {
        let (file, metadata) = Self::open_measured(path).await?;
        let length = length.unwrap_or(metadata.len().saturating_sub(start));

        Self::range_of(file, &metadata, start, length).await
    }

    /// Opens the regular file at `path` for reading, refusing anything else
    /// without waiting on it.
    ///
    /// A plain open of a FIFO waits until something opens its other end,
    /// and one of a device may wait on the device; either would hold a
    /// thread of the blocking pool for as long. The file is opened with
    /// `O_NONBLOCK`, so that open returns at once whatever the path names,
    /// and `O_NOCTTY`, so that a terminal never becomes the process's
    /// controlling one; its type is then checked on the open descriptor,
    /// and a regular file is put back into blocking mode before it is
    /// returned. Links are followed, as a plain open follows them.
    ///
    /// # Errors
    ///
    /// Returns the I/O error from opening or inspecting the file, and
    /// [`std::io::ErrorKind::InvalidInput`] when `path` is not a regular file.
    pub async fn open_file(path: &str) -> Result<tokio::fs::File, std::io::Error> {
        Self::open_measured(path).await.map(|(file, _)| file)
    }

    /// [`BodyStream::open_file`], with what was read of the open file to
    /// check it, for a caller that needs its length or times as well: each
    /// further look costs a trip to the blocking pool.
    ///
    /// # Errors
    ///
    /// As [`BodyStream::open_file`].
    pub async fn open_measured(path: &str) -> Result<(tokio::fs::File, std::fs::Metadata), std::io::Error> {
        use std::os::fd::AsRawFd;

        let file = tokio::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY).open(path).await?;

        let metadata = file.metadata().await?;
        if !metadata.is_file() {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file"));
        }

        // O_NONBLOCK has no effect on a regular file on Linux or macOS, but
        // POSIX leaves it unspecified there, so it is cleared rather than
        // carried into every read.
        let descriptor = file.as_raw_fd();
        // SAFETY: `descriptor` belongs to `file`, which stays open across
        // both calls; F_GETFL and F_SETFL touch no memory of ours.
        let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFL) };
        // SAFETY: as above.
        if flags < 0 || unsafe { libc::fcntl(descriptor, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
            return Err(std::io::Error::last_os_error());
        }

        Ok((file, metadata))
    }

    /// A stream over `length` octets from `start` of a file already open.
    ///
    /// For a caller that inspected the file before deciding what to send of
    /// it — its length, its modification time — so that what it sends is the
    /// same file it inspected, not whatever the path names by then.
    ///
    /// # Errors
    ///
    /// Returns the I/O error from inspecting or seeking the file, and
    /// [`std::io::ErrorKind::InvalidInput`] when it is not a regular file or
    /// the range reaches past its end.
    pub async fn open_range(file: tokio::fs::File, start: u64, length: u64) -> Result<Self, std::io::Error> {
        let metadata = file.metadata().await?;
        Self::range_of(file, &metadata, start, length).await
    }

    /// [`BodyStream::open_range`], judged by `metadata` already read from
    /// `file` rather than read again.
    ///
    /// # Errors
    ///
    /// As [`BodyStream::open_range`], less inspecting the file.
    pub async fn range_of(file: tokio::fs::File, metadata: &std::fs::Metadata, start: u64, length: u64) -> Result<Self, std::io::Error> {
        use tokio::io::{AsyncReadExt, AsyncSeekExt};

        let mut file = file;

        if !metadata.is_file() {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file"));
        }

        if start.checked_add(length).is_none_or(|end| end > metadata.len()) {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "the range is past the end of the file"));
        }

        if start > 0 {
            file.seek(std::io::SeekFrom::Start(start)).await?;
        }

        Ok(Self::new(file.take(length), Some(length)).steady())
    }

    /// Marks the source as one that never pauses — a file, say — so that it
    /// is never taken for a producer with nothing ready.
    ///
    /// A connection flushes whatever it holds whenever the source is not
    /// ready, so that a body produced over time reaches the peer as it is
    /// produced. A file is not ready on every read either — the read happens
    /// on another thread — but that is latency, not a pause, and flushing on
    /// it would cost a write per piece. A steady source is simply waited on.
    pub fn steady(mut self) -> Self {
        self.steady = true;
        self
    }

    /// The length in octets of what will be sent, when it is known.
    ///
    /// `None` for a stream given no length, and for one being coded, whose
    /// coded length is not known until it has been read.
    pub fn length(&self) -> Option<u64> {
        self.length.filter(|_| self.coding.is_none())
    }

    /// Sets the length the stream must deliver, when it was given none.
    ///
    /// Used where the message declares a `Content-Length` of its own, so the
    /// stream is held to it. A stream that already has a length keeps it, and
    /// one being coded is left alone, since the declared length would
    /// describe the coded octets rather than the ones read.
    pub fn with_length(mut self, length: u64) -> Self {
        if self.coding.is_none() && self.length.is_none() {
            self.length = Some(length);
            self.source.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner).hold_to(length);
        }
        self
    }

    /// The content coding the octets are coded in as they are read, if any.
    pub fn coding(&self) -> Option<Compression> {
        self.coding
    }

    /// Codes the octets in `coding` as they are read.
    ///
    /// What [`Message::compress`] does to a streamed body; the field section
    /// saying so is the message's business. [`Compression::Auto`] names no
    /// coding and leaves the stream uncoded.
    pub fn set_coding(&mut self, coding: Option<Compression>) {
        self.coding = coding.filter(|coding| *coding != Compression::Auto);
    }

    /// How the octets are encoded when [`BodyStream::coding`] names a
    /// coding; [`EncoderSettings::default`] until set.
    pub fn encoder(&self) -> EncoderSettings {
        self.encoder
    }

    /// Sets how the octets are encoded.
    pub fn set_encoder(&mut self, encoder: EncoderSettings) {
        self.encoder = encoder;
    }

    /// Reads the stream into memory, up to `max` octets, leaving what has
    /// been read in the stream until all of it has: a call that is cancelled
    /// is carried on by the next one.
    ///
    /// Returns the octets and the trailer section, if one came. After an
    /// error every later read of the stream fails too.
    async fn read_in(&mut self, max: u64) -> Result<(Bytes, Option<Headers>), Error> {
        let read = self.gather(max).await;

        if let Err(error) = &read {
            self.fail(error);
        }

        read
    }

    /// Notes that the stream failed with `error`, letting go of its source
    /// and of what it had delivered, so that every later read fails.
    fn fail(&mut self, error: &Error) {
        if !matches!(self.source.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner), Source::Failed(_)) {
            *self = Self { source: std::sync::Mutex::new(Source::Failed(error.to_string())), ..Self::new(tokio::io::empty(), None) };
        }
    }

    /// [`BodyStream::read_in`], before a failure is noted.
    async fn gather(&mut self, max: u64) -> Result<(Bytes, Option<Headers>), Error> {
        if let Source::Incoming(body) = self.source.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner)
            && self.coding.is_none()
        {
            let trailers = body.gather(&mut self.gathered, max).await?;
            return Ok((std::mem::take(&mut self.gathered).finish(), trailers));
        }

        if !matches!(self.source.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner), Source::Reading(_)) {
            let stream = std::mem::replace(self, Self::new(tokio::io::empty(), None));
            let (length, coding, encoder, tally) = (stream.length, stream.coding, stream.encoder, stream.tally.clone());
            let reader = Box::new(BodyReader::new(stream, BodyReader::CHUNK_SIZE)?);
            *self =
                Self { source: std::sync::Mutex::new(Source::Reading(reader)), length, coding, encoder, steady: false, tally, gathered: Gathered::default() };
        }

        let Source::Reading(reader) = self.source.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner) else {
            return Err(Error::Closed);
        };
        reader.chunk_size = BodyReader::CHUNK_SIZE;
        let data = reader.gather(max).await?;
        Ok((data, reader.trailers()))
    }

    /// Reads the whole stream into memory, coded if it is to be.
    ///
    /// # Errors
    ///
    /// As [`BodyReader::next`].
    pub async fn collect(self) -> Result<Bytes, std::io::Error> {
        BodyReader::new(self, BodyReader::CHUNK_SIZE).map_err(std::io::Error::other)?.collect().await
    }
}

impl fmt::Debug for BodyStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BodyStream").field("length", &self.length).finish_non_exhaustive()
    }
}

impl PartialEq for BodyStream {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for BodyStream {}

/// The sending half of [`BodyStream::channel`].
///
/// Cloning it gives another handle on the same stream; the stream ends once
/// every handle has been dropped.
#[derive(Debug, Clone)]
pub struct BodySender {
    sender: tokio::sync::mpsc::Sender<Bytes>,
    aborted: std::sync::Weak<ChannelAbort>,
    budget: std::sync::Arc<std::sync::Mutex<SendBudget>>,
    trailers: std::sync::Arc<std::sync::OnceLock<Headers>>,
}

impl BodySender {
    /// Sends one piece of the body, waiting while the channel is full.
    /// Cancelling this wait leaves the full remaining length available.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] for a piece that would take the body past
    /// the length it was given, which is not sent — so the body that goes
    /// out is never cut to fit without the producer knowing — and
    /// [`Error::Closed`] once the stream has been dropped — the peer went
    /// away or the send failed — so a producer knows to stop.
    pub async fn send(&self, data: impl Into<Bytes>) -> Result<(), Error> {
        let data = data.into();
        let length = data.len() as u64;
        let permit = match self.sender.try_reserve() {
            Ok(permit) => permit,
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return Err(Error::Closed),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                // Fail an overrun even on a full channel. Check a copy here
                // so cancelling the wait never spends the producer's budget.
                let mut available = *crate::helpers::sync::Lock::on(&self.budget);
                available.spend(length)?;
                self.sender.reserve().await.map_err(|_| Error::Closed)?
            }
        };
        // Another producer may have spent the remaining length meanwhile.
        crate::helpers::sync::Lock::on(&self.budget).spend(length)?;
        permit.send(data);
        Ok(())
    }

    /// [`BodySender::send`], blocking the thread instead of awaiting.
    ///
    /// For a producer on a thread of its own; called on an asynchronous
    /// runtime's thread it panics, as [`tokio::sync::mpsc::Sender::blocking_send`] does.
    ///
    /// # Errors
    ///
    /// As [`BodySender::send`].
    pub fn blocking_send(&self, data: impl Into<Bytes>) -> Result<(), Error> {
        let data = data.into();
        crate::helpers::sync::Lock::on(&self.budget).spend(data.len() as u64)?;
        self.sender.blocking_send(data).map_err(|_| Error::Closed)
    }

    /// Fails the stream, so that the body is cut off rather than ended.
    ///
    /// The peer then sees an incomplete message — a reset stream, or a
    /// connection closed partway through a chunked body — instead of one that
    /// looks complete but is not. Dropping every sender without calling this
    /// ends the body normally.
    ///
    /// This never waits, whatever thread it is called on: the reason is set
    /// beside the channel rather than queued in it, so a full channel cannot
    /// hold it back, and the reader fails at its next read, before any piece
    /// still queued. A reader already waiting for a piece is woken even
    /// when another producer still holds a handle.
    pub fn abort(self, reason: impl Into<String>) {
        let Some(aborted) = self.aborted.upgrade() else { return };
        if aborted.reason.set(reason.into()).is_ok() {
            let waiting = crate::helpers::sync::Lock::on(&aborted.waiting).take();
            if let Some(waker) = waiting {
                waker.wake();
            }
        }
    }

    /// Sets the trailer section the body ends with (RFC 9110 §6.5): the
    /// connection sending the body sends it after the last piece, as the
    /// trailer section of HTTP/1.1's chunked coding (RFC 9112 §7.1.2) or
    /// as a trailing HEADERS frame over HTTP/2 (RFC 9113 §8.1) and HTTP/3
    /// (RFC 9114 §4.1). It follows any [`Message::trailers`] the message
    /// itself carries.
    ///
    /// It is read when the body ends, so it must be set before then: before
    /// every handle is dropped, for a stream without a length; and before
    /// the last piece is sent, for one with a length, which ends as soon as
    /// that many octets have been read. An HTTP/1.1 body framed with
    /// `Content-Length`, and any body sent to or as HTTP/1.0, has no place
    /// for a trailer section, and it is not sent.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a section carrying a field
    /// [`Fields::check_trailer`] refuses — a framing, routing or
    /// authentication field, say, which RFC 9110 §6.5.1 forbids in a
    /// trailer — and when a section was set already, by this handle or
    /// another on the same stream; and [`Error::Closed`] once the stream has
    /// been dropped.
    ///
    /// [`Fields::check_trailer`]: crate::versions::common::Fields::check_trailer
    pub fn set_trailers(&self, trailers: Headers) -> Result<(), Error> {
        if self.sender.is_closed() {
            return Err(Error::Closed);
        }

        crate::versions::common::Fields::check_trailers(&trailers).map_err(|error| Error::Invalid(error.to_string()))?;
        self.trailers.set(trailers).map_err(|_| Error::Invalid("the body's trailer section was set already".into()))
    }

    /// Whether the stream is gone, so that nothing sent would be read.
    pub fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }
}

/// How many octets the producer of a [`BodyStream::channel`] has sent, and
/// how many it may send in all.
///
/// [`BodySender::send`] spends from it before a piece is queued, so a piece
/// that would run past the length is refused to the producer rather than cut
/// off at the other end. A length set only after pieces were queued can
/// find more already sent than it allows, which [`SendBudget::overspent`]
/// tells the reader.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SendBudget {
    /// The octets sent so far.
    pub sent: u64,
    /// The octets that may be sent in all, when the body has a length.
    pub limit: Option<u64>,
}

impl SendBudget {
    /// A budget of `limit` octets, or of any number for `None`.
    pub fn new(limit: Option<u64>) -> Self {
        Self { sent: 0, limit }
    }

    /// Counts `octets` more as sent.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`], counting nothing, when they would take what
    /// was sent past the limit.
    pub fn spend(&mut self, octets: u64) -> Result<(), Error> {
        let sent = self.sent.saturating_add(octets);
        if let Some(limit) = self.limit
            && sent > limit
        {
            return Err(Error::Limit(format!("{octets} more octets would take the body past its length of {limit}")));
        }

        self.sent = sent;
        Ok(())
    }

    /// Whether more was sent than the limit allows.
    pub fn overspent(&self) -> bool {
        self.limit.is_some_and(|limit| self.sent > limit)
    }
}

/// One step of reading a [`BodyReader`].
#[derive(Debug, PartialEq, Eq)]
pub enum Piece {
    /// Octets to send.
    Data(Bytes),
    /// The source has nothing ready yet; asked only when not waiting.
    Pending,
    /// The body is complete.
    End,
}

/// Reads a [`BodyStream`] a piece at a time, coding it on the way when asked.
///
/// This is what a connection sends from. It enforces the stream's length,
/// codes the octets in a content coding where one was settled, and tells the
/// caller when the source has paused, which is the moment to flush whatever
/// the connection has buffered — without that, a body produced over time
/// would sit in a buffer until the next piece arrived.
pub struct BodyReader {
    source: Source,
    remaining: Option<u64>,
    encoder: Option<crate::codecs::compression::Encoder>,
    /// Whether the encoder holds input it has not yet flushed out.
    unflushed: bool,
    steady: bool,
    chunk_size: usize,
    buffer: bytes::BytesMut,
    ended: bool,
    tally: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    /// Whether [`BodyReader::trailers`] has handed the section over.
    trailed: bool,
    /// What has been read, and coded, but not handed over: what
    /// [`BodyReader::gather`] collects, which outlives a cancelled call.
    gathered: Gathered,
}

impl BodyReader {
    /// The piece size used where no [`Limits`] are at hand.
    pub const CHUNK_SIZE: usize = 64 * 1024;

    /// A reader over `stream`, in pieces of up to `chunk_size` octets, coded
    /// in [`BodyStream::coding`] if the stream has one. Reader buffers have
    /// the same 64 MiB ceiling as transport reads.
    ///
    /// # Errors
    ///
    /// As [`Encoder::with_settings`](crate::codecs::compression::Encoder::with_settings).
    pub fn new(stream: BodyStream, chunk_size: usize) -> Result<Self, Error> {
        let chunk_size = chunk_size.clamp(1, crate::versions::common::Buffer::MAXIMUM_CHUNK_SIZE);
        let mut reader = match stream.source.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner) {
            // A read into memory that was cut off: what it took comes first.
            Source::Reading(reader) => Self { chunk_size, tally: stream.tally, ..*reader },
            source => Self {
                source,
                remaining: stream.length.map(|length| length.saturating_sub(stream.gathered.len() as u64)),
                encoder: None,
                unflushed: false,
                steady: stream.steady,
                chunk_size,
                buffer: bytes::BytesMut::new(),
                ended: false,
                tally: stream.tally,
                trailed: false,
                gathered: stream.gathered,
            },
        };

        if reader.encoder.is_none()
            && let Some(coding) = stream.coding
        {
            let mut encoder = crate::codecs::compression::Encoder::with_settings(coding, &stream.encoder)?;
            if !reader.gathered.is_empty() {
                let mut out = Vec::new();
                encoder.write(&std::mem::take(&mut reader.gathered).finish(), &mut out)?;
                reader.gathered.push(Bytes::from(out));
                reader.unflushed = true;
            }
            reader.encoder = Some(encoder);
        }

        Ok(reader)
    }

    /// The trailer section the body ended with, once [`BodyReader::next`]
    /// has given [`Piece::End`]: for a body arriving from a peer, the one
    /// the peer ended it with; for a [`BodyStream::channel`], the one set
    /// with [`BodySender::set_trailers`]. `None` before the end, for a source
    /// that has none, and after the first call, which takes it.
    ///
    /// What lets a body be passed on with its trailer section while it is
    /// still arriving: a proxy that sends a body arriving from a peer as the
    /// body of a message of its own sends that peer's trailers after it.
    pub fn trailers(&mut self) -> Option<Headers> {
        if !self.ended || self.trailed {
            return None;
        }

        self.trailed = true;
        match &self.source {
            Source::Incoming(body) => body.trailers(),
            Source::Channel(_, _, _, trailers) => trailers.get().cloned(),
            // Never a Reading here: BodyReader::new unwraps one.
            Source::Reader(_) | Source::Reading(_) | Source::Failed(_) => None,
        }
        .filter(|trailers| !trailers.is_empty())
    }

    /// The trailer section to end the body with once it has been read to
    /// its end: `held`, the message's own [`Message::trailers`], followed by
    /// the source's own ([`BodyReader::trailers`]). `None` when both are
    /// absent or empty.
    pub fn end_trailers(&mut self, held: Option<Headers>) -> Option<Headers> {
        let held = held.filter(|held| !held.is_empty());
        match (held, self.trailers()) {
            (Some(mut held), Some(trailers)) => {
                for field in trailers.fields() {
                    held.append(field.name.clone(), field.value.clone());
                }
                Some(held)
            }
            (held, trailers) => held.or(trailers),
        }
    }

    /// Whether the octets are being coded on the way.
    pub fn coded(&self) -> bool {
        self.encoder.is_some()
    }

    /// The octets still to come, when that is known.
    ///
    /// `None` for a stream that was given no length, and for one being coded,
    /// whose coded length is not known until it has all been read.
    pub fn length(&self) -> Option<u64> {
        self.remaining.filter(|_| self.encoder.is_none()).map(|remaining| remaining + self.gathered.len() as u64)
    }

    /// Holds a stream that was given no length to `length` octets.
    ///
    /// Held to exactly that many: the body ends once they have been read,
    /// and [`BodyReader::next`] fails on a source that ends short of it or
    /// delivers more; see [`BodyReader::next`].
    ///
    /// A stream being coded is left alone, since `length` would describe the
    /// coded octets rather than the ones read; so is one that has a length,
    /// which is checked against `length` by whoever declared it.
    pub fn hold_to(&mut self, length: u64) {
        if self.remaining.is_none() && self.encoder.is_none() {
            self.remaining = Some(length.saturating_sub(self.gathered.len() as u64));
            self.source.hold_to(length);
        }
    }

    /// Reads everything that is left, as [`BodyReader::collect`] does, but
    /// holds no more than `max` octets.
    ///
    /// For a body that has to be measured before it can be sent and whose
    /// source may be unbounded: without a ceiling, one endless stream would
    /// take all the memory there is.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] once more than `max` octets have been read,
    /// and [`Error::IO`] as [`BodyReader::next`].
    pub async fn collect_within(self, max: u64) -> Result<Bytes, Error> {
        let mut reader = self;
        reader.gather(max).await
    }

    /// Reads everything that is left, coded as it would have been sent.
    ///
    /// # Errors
    ///
    /// As [`BodyReader::next`].
    pub async fn collect(mut self) -> Result<Bytes, std::io::Error> {
        self.gather(u64::MAX).await.map_err(|error| match error {
            Error::IO(error) => error,
            error => std::io::Error::other(error),
        })
    }

    /// Collects what is left in [`BodyReader::gathered`], where a call that
    /// is cancelled leaves it for the next one, and takes it out at the end.
    async fn gather(&mut self, max: u64) -> Result<Bytes, Error> {
        // A cancelled call may have been allowed more than this one is.
        if self.gathered.len() as u64 > max {
            return Err(Error::Limit(format!("a body to be measured runs past {max} octets")));
        }

        loop {
            // For an uncoded reader one byte beyond the budget suffices
            // to distinguish EOF at the limit from an overrun.
            let left = max.saturating_sub(self.gathered.len() as u64);
            if self.encoder.is_none() && left < self.chunk_size as u64 {
                self.chunk_size = left as usize + 1;
            }
            match self.advance(true, false).await? {
                Piece::Data(data) => {
                    if data.len() as u64 > left {
                        return Err(Error::Limit(format!("a body to be measured runs past {max} octets")));
                    }
                    self.gathered.push(data);
                }
                Piece::Pending => {}
                Piece::End => return Ok(std::mem::take(&mut self.gathered).finish()),
            }
        }
    }

    /// Reads the next piece.
    ///
    /// With `wait` false, a source that has nothing ready gives
    /// [`Piece::Pending`] instead of being waited on — after any coded octets
    /// the encoder was holding have been flushed out as a piece of their own.
    /// With `wait` true it is waited on, once those octets have been handed
    /// over: what the source produced before it paused must not sit in the
    /// encoder until it produces more. A [`BodyStream::steady`] source is
    /// waited on at once.
    ///
    /// # Errors
    ///
    /// Returns the source's own error, [`std::io::ErrorKind::UnexpectedEof`]
    /// when a stream with a length ends short of it, and
    /// [`std::io::ErrorKind::InvalidData`] when a stream delivers more than
    /// its length, or when coding fails.
    ///
    /// A stream with a length ends as soon as that many octets have been
    /// read, without waiting on the source, except a body arriving from a
    /// peer, which ends with the peer's own end of it. Octets past it fail the read when
    /// they arrive in the same piece; and, at the end, when a reader already
    /// has more ready, or a channel was sent more before its length was set.
    /// A channel's [`BodySender`] is refused anything past the length, and
    /// a body arriving from a peer is bounded by the peer's own framing.
    pub async fn next(&mut self, wait: bool) -> Result<Piece, std::io::Error> {
        if !self.gathered.is_empty() {
            return Ok(Piece::Data(std::mem::take(&mut self.gathered).finish()));
        }

        self.advance(wait, true).await
    }

    /// [`BodyReader::next`], past what has been gathered. With `flush` false
    /// the encoder is left to hold what it holds until the end, since
    /// flushing it costs some compression and nobody is waiting for it.
    async fn advance(&mut self, wait: bool, flush: bool) -> Result<Piece, std::io::Error> {
        let piece = self.produce(wait, flush).await?;
        if let (Some(tally), Piece::Data(data)) = (&self.tally, &piece) {
            tally.fetch_add(data.len() as u64, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(piece)
    }

    /// [`BodyReader::advance`], before the piece is counted.
    async fn produce(&mut self, wait: bool, flush: bool) -> Result<Piece, std::io::Error> {
        loop {
            if self.ended {
                return Ok(Piece::End);
            }

            let owed = flush && self.unflushed && self.encoder.is_some();
            let read = match self.steady || (wait && !owed) {
                true => Some(self.read().await),
                false => {
                    std::future::poll_fn(|context| match self.poll_read(context) {
                        std::task::Poll::Ready(read) => std::task::Poll::Ready(Some(read)),
                        std::task::Poll::Pending => std::task::Poll::Ready(None),
                    })
                    .await
                }
            };

            let Some(read) = read else {
                if owed && let Some(encoder) = &mut self.encoder {
                    self.unflushed = false;
                    let mut out = Vec::new();
                    encoder.flush(&mut out).map_err(Self::invalid)?;
                    if !out.is_empty() {
                        return Ok(Piece::Data(Bytes::from(out)));
                    }
                }
                if wait {
                    continue;
                }
                return Ok(Piece::Pending);
            };

            match read? {
                Some(data) => {
                    let Some(encoder) = &mut self.encoder else {
                        return Ok(Piece::Data(data));
                    };

                    let mut out = Vec::new();
                    encoder.write(&data, &mut out).map_err(Self::invalid)?;
                    self.unflushed = true;
                    if !out.is_empty() {
                        return Ok(Piece::Data(Bytes::from(out)));
                    }
                }
                None => {
                    self.ended = true;
                    if let Some(encoder) = self.encoder.take() {
                        let mut out = Vec::new();
                        encoder.finish(&mut out).map_err(Self::invalid)?;
                        if !out.is_empty() {
                            return Ok(Piece::Data(Bytes::from(out)));
                        }
                    }
                    return Ok(Piece::End);
                }
            }
        }
    }

    /// Waits for the next octets from the source, or `None` at its end.
    async fn read(&mut self) -> Result<Option<Bytes>, std::io::Error> {
        std::future::poll_fn(|context| self.poll_read(context)).await
    }

    /// Polls the source for its next octets, holding them to the length.
    ///
    /// Once the length has been read the body ends there and then: the
    /// source is never waited on again, since a source that delivered
    /// exactly its length need not end — a [`BodySender`] kept alive, a
    /// socket left open — and waiting for it would hold the message open for
    /// good. What can be learnt without waiting is still checked; see
    /// [`BodyReader::next`]. A body arriving from a peer is the exception:
    /// it is read to the end its framing gives it, which is bounded, so that
    /// its trailer section is in hand and a body the peer cut off after its
    /// last octet is not taken for a complete one.
    fn poll_read(&mut self, context: &mut std::task::Context<'_>) -> std::task::Poll<Result<Option<Bytes>, std::io::Error>> {
        use std::task::Poll;

        if self.remaining == Some(0) {
            let overrun = match &mut self.source {
                // Asked once, with a waker that is never woken: a reader that
                // has nothing ready is taken as having ended.
                Source::Reader(reader) => {
                    let mut probe = [0u8; 1];
                    let mut window = tokio::io::ReadBuf::new(&mut probe);
                    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
                    matches!(reader.as_mut().poll_read(&mut context, &mut window), Poll::Ready(Ok(())) if !window.filled().is_empty())
                }
                Source::Channel(_, _, budget, _) => crate::helpers::sync::Lock::on(budget).overspent(),
                // Never what a reader reads from: BodyReader::new unwraps one.
                Source::Reading(_) => false,
                Source::Failed(reason) => return Poll::Ready(Err(Self::failed(reason))),
                // A body arriving from a peer is read to its end, which its
                // own framing bounds: it may still bring a trailer section
                // (an HTTP/2 or HTTP/3 one after a Content-Length body), and
                // it is not complete until the peer has ended it.
                Source::Incoming(body) => loop {
                    match body.poll_next(context) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Some(Ok(data))) if data.is_empty() => continue,
                        Poll::Ready(Some(Ok(_))) => break true,
                        Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(std::io::Error::other(error))),
                        Poll::Ready(None) => break false,
                    }
                },
            };

            return Poll::Ready(match overrun {
                true => Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "the stream delivered more than its length")),
                false => Ok(None),
            });
        }

        let room = match self.remaining {
            Some(remaining) => usize::try_from(remaining).unwrap_or(usize::MAX).min(self.chunk_size),
            None => self.chunk_size,
        };

        let read = match &mut self.source {
            Source::Reader(reader) => {
                use bytes::BufMut;
                use tokio::io::AsyncReadExt;

                self.buffer.clear();
                self.buffer.reserve(room);

                let mut window = (&mut self.buffer).limit(room);
                let filled = std::task::ready!(std::future::Future::poll(std::pin::pin!(reader.read_buf(&mut window)), context))?;

                // A piece holds on to the buffer it was read into for as long
                // as it is queued; a small one in a large buffer is copied
                // out instead, and the buffer read into again.
                match filled {
                    0 => None,
                    _ if filled < crate::body::BodyFeed::COPY_BELOW && filled < self.buffer.capacity() / 2 => Some(Bytes::copy_from_slice(&self.buffer)),
                    _ => Some(self.buffer.split().freeze()),
                }
            }
            // A loop rather than a recursive call, so that any number of
            // empty pieces in a row costs no stack.
            Source::Channel(receiver, aborted, _, _) => loop {
                if let Some(reason) = aborted.reason.get() {
                    return Poll::Ready(Err(std::io::Error::other(reason.clone())));
                }

                match receiver.poll_recv(context) {
                    Poll::Pending => {
                        let mut waiting = crate::helpers::sync::Lock::on(&aborted.waiting);
                        if aborted.reason.get().is_some() {
                            continue;
                        }
                        let previous = waiting.replace(context.waker().clone());
                        drop(waiting);
                        drop(previous);
                        return Poll::Pending;
                    }
                    Poll::Ready(None) if aborted.reason.get().is_some() => continue,
                    Poll::Ready(None) => break None,
                    Poll::Ready(Some(data)) if data.is_empty() => continue,
                    Poll::Ready(Some(data)) => break Some(data),
                }
            },
            Source::Incoming(body) => match body.poll_next(context) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(data))) => Some(data),
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(std::io::Error::other(error))),
                Poll::Ready(None) => None,
            },
            // Never what a reader reads from: BodyReader::new unwraps one.
            Source::Reading(_) => None,
            Source::Failed(reason) => return Poll::Ready(Err(Self::failed(reason))),
        };

        match (read, self.remaining) {
            (Some(data), Some(remaining)) if data.len() as u64 > remaining => {
                Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "the stream delivered more than its length")))
            }
            (Some(data), remaining) => {
                self.remaining = remaining.map(|remaining| remaining - data.len() as u64);
                Poll::Ready(Ok(Some(data)))
            }
            (None, None) => Poll::Ready(Ok(None)),
            (None, Some(remaining)) => {
                Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, format!("the stream ended {remaining} octets short of its length"))))
            }
        }
    }

    /// The error for a stream that failed earlier.
    fn failed(reason: &str) -> std::io::Error {
        std::io::Error::other(format!("the body could not be read earlier: {reason}"))
    }

    /// Wraps a coding failure as an I/O error, since it ends the body the same way.
    fn invalid(error: crate::codecs::compression::Error) -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string())
    }
}

impl fmt::Debug for BodyReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BodyReader")
            .field("remaining", &self.remaining)
            .field("encoder", &self.encoder)
            .field("chunk_size", &self.chunk_size)
            .finish_non_exhaustive()
    }
}

/// A field section: an ordered list of name and value pairs.
///
/// Order is preserved, and a name may repeat — HTTP allows several fields with
/// the same name, and `set-cookie` in particular must never be folded
/// together. Names are stored lowercase and compared case-insensitively.
///
/// Values are held as the octets themselves ([`Octets`]), never decoded: RFC
/// 9110 §5.5 allows `obs-text` (0x80 to 0xFF) in a value and has a recipient
/// treat it as opaque, so two values that differ on the wire stay different
/// here and go back out unchanged. The `&str` accessors ([`Headers::get`],
/// [`Headers::get_all`], [`Headers::iter`]) see only values that are UTF-8,
/// which is nearly every value; the `_bytes` accessors see every value as it
/// is. Nothing is checked on the way in: a value carrying CR, LF or NUL is
/// refused when the message is sent.
///
/// Two sections are equal when they hold the same fields in the same order,
/// octet for octet.
#[derive(Debug, Clone)]
pub struct Headers {
    fields: Vec<HeaderField>,
    present: u32,
}

impl Headers {
    /// `1 << index` when `matched`, and zero otherwise, as it is for an
    /// `index` past the last of the 32 bits.
    #[inline]
    pub fn bit(matched: bool, index: u32) -> u32 {
        (matched as u32).checked_shl(index).unwrap_or(0)
    }

    /// The presence bit that stands for a well-known field name, or zero.
    ///
    /// [`Headers`] keeps the bitwise or of these over every field it holds,
    /// which lets a lookup for one of these names rule itself out without
    /// walking the list. The name must already be lowercase. Names outside the
    /// set map to zero, and a zero always forces the full walk.
    #[inline]
    pub fn well_known(name: &str) -> u32 {
        let octets = name.as_bytes();

        let Some(first) = octets.first() else {
            return 0;
        };

        match (octets.len(), first) {
            (2, b't') => Self::bit(name == "te", 0),
            (4, b'h') => Self::bit(name == "host", 1),
            (4, b'd') => Self::bit(name == "date", 2),
            (6, b's') => Self::bit(name == "server", 3),
            (6, b'c') => Self::bit(name == "cookie", 4),
            (7, b'u') => Self::bit(name == "upgrade", 5),
            (8, b'l') => Self::bit(name == "location", 6),
            (10, b'c') => Self::bit(name == "connection", 7),
            (10, b'k') => Self::bit(name == "keep-alive", 8),
            (10, b's') => Self::bit(name == "set-cookie", 9),
            (12, b'c') => Self::bit(name == "content-type", 10),
            (14, b'c') => Self::bit(name == "content-length", 11),
            (15, b'a') => Self::bit(name == "accept-encoding", 12),
            (16, b'c') => Self::bit(name == "content-encoding", 13),
            (16, b'p') => Self::bit(name == "proxy-connection", 14),
            (17, b't') => Self::bit(name == "transfer-encoding", 15),
            (25, b's') => Self::bit(name == "strict-transport-security", 16),
            _ => 0,
        }
    }

    /// An empty section.
    pub fn new() -> Self {
        Self { fields: Vec::new(), present: 0 }
    }

    /// The most entries a section is ever asked to make room for in advance.
    ///
    /// Room is an optimisation and nothing more — a section grows past this as
    /// fields are added — so a caller asking for more than any field section
    /// could hold is asking for an allocation the machine will refuse, and a
    /// refused allocation ends the process rather than the call. Above this the
    /// ask is taken as this.
    pub const MAXIMUM_CAPACITY: usize = 64 * 1024;

    /// An empty section with room for `fields` entries.
    ///
    /// The room asked for is held to [`Headers::MAXIMUM_CAPACITY`].
    pub fn with_capacity(fields: usize) -> Self {
        Self { fields: Vec::with_capacity(fields.min(Self::MAXIMUM_CAPACITY)), present: 0 }
    }

    /// The number of fields, counting repeats separately.
    #[inline]
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// Whether the section holds no fields at all.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    /// Whether a stored name matches `name`, ignoring ASCII case.
    #[inline]
    pub fn named(stored: &str, name: &str) -> bool {
        if stored.len() != name.len() {
            return false;
        }

        match (stored.as_bytes().first(), name.as_bytes().first()) {
            (Some(stored), Some(name)) if !stored.eq_ignore_ascii_case(name) => return false,
            _ => {}
        }

        Scan::same(stored.as_bytes(), name.as_bytes()) || stored.eq_ignore_ascii_case(name)
    }

    /// Whether the presence bits prove `name` is not here.
    ///
    /// Answers `false` for any name outside the well-known set, in which case
    /// the caller still has to walk the list.
    #[inline]
    pub fn absent(&self, name: &str) -> bool {
        let bit = Self::well_known(name);
        bit != 0 && self.present & bit == 0
    }

    /// Whether any field carries this name.
    #[inline]
    pub fn contains(&self, name: &str) -> bool {
        !self.absent(name) && self.fields.iter().any(|field| Self::named(&field.name, name))
    }

    /// The value of the first field with this name, as a string.
    ///
    /// `None` when no field carries the name, and also when the first one's
    /// value is not UTF-8: a value is held as the octets that were sent
    /// (RFC 9110 §5.5 allows `obs-text`), and a string view of octets that
    /// are not UTF-8 would have to change them. The answer is always about
    /// the first field, as [`Headers::get_bytes`]'s is, never a later one
    /// that happens to be UTF-8; [`Headers::contains`] says whether the name
    /// is there at all.
    #[inline]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.first(name).and_then(Octets::to_str)
    }

    /// The value of the first field with this name, exactly as held.
    #[inline]
    pub fn get_bytes(&self, name: &str) -> Option<&[u8]> {
        self.first(name).map(Octets::as_bytes)
    }

    /// The value of the first field with this name, as the [`Octets`] it is
    /// held in.
    #[inline]
    pub fn first(&self, name: &str) -> Option<&Octets> {
        if self.absent(name) {
            return None;
        }

        self.fields.iter().find(|field| Self::named(&field.name, name)).map(|field| &field.value)
    }

    /// The values of every field with this name that is UTF-8, in order.
    ///
    /// A value that is not UTF-8 has no string view and is passed over, as
    /// [`Headers::get`] answers `None` for it. Code that must see every
    /// field — anything that decides how a message is framed or routed, a
    /// proxy, a signature — reads [`Headers::get_all_bytes`] instead.
    #[inline]
    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.get_all_bytes(name).filter_map(|value| std::str::from_utf8(value).ok())
    }

    /// The values of every field with this name, exactly as held, in order.
    #[inline]
    pub fn get_all_bytes<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> {
        let fields = if self.absent(name) { &self.fields[..0] } else { &self.fields[..] };

        fields.iter().filter(move |field| Self::named(&field.name, name)).map(|field| field.value.as_bytes())
    }

    /// The values of every field with this name as strings, or `None` when
    /// any of them is not UTF-8.
    ///
    /// For code that reads a field as a list (RFC 9110 §5.6.1) and must not
    /// act on part of it: a member that cannot be read makes the whole field
    /// unreadable rather than shorter.
    pub fn get_all_utf8<'a>(&'a self, name: &'a str) -> Option<impl Iterator<Item = &'a str>> {
        if self.get_all_bytes(name).any(|value| std::str::from_utf8(value).is_err()) {
            return None;
        }

        Some(self.get_all(name))
    }

    /// Adds a field, keeping any field that already carries this name.
    ///
    /// The name is lowercased on the way in.
    pub fn append(&mut self, name: impl Into<Text>, value: impl Into<Octets>) {
        let mut name = name.into();
        name.make_ascii_lowercase();

        self.present |= Self::well_known(&name);
        self.fields.push(HeaderField::new(name, value));
    }

    /// [`Headers::append`] for a name expected to be lowercase already.
    ///
    /// The expectation is checked rather than trusted: a name that does carry
    /// uppercase ASCII is lowercased, in release builds as in debug ones. A
    /// stored name that is not lowercase would be invisible to every lookup,
    /// so a `Content-Length` added this way could sit unseen beside one the
    /// serializer adds — two lengths in one message.
    pub fn append_lowercase(&mut self, name: impl Into<Text>, value: impl Into<Octets>) {
        let mut name = name.into();
        if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
            name.make_ascii_lowercase();
        }

        self.present |= Self::well_known(&name);
        self.fields.push(HeaderField::new(name, value));
    }

    /// [`Headers::append`], putting the field before every other.
    ///
    /// For a field whose place matters: RFC 9110 §7.2 has a user agent send
    /// `Host` first.
    pub fn prepend(&mut self, name: impl Into<Text>, value: impl Into<Octets>) {
        let mut name = name.into();
        name.make_ascii_lowercase();

        self.present |= Self::well_known(&name);
        self.fields.insert(0, HeaderField::new(name, value));
    }

    /// Adds a field, dropping every field that already carries this name.
    ///
    /// The new field goes at the end. The name is lowercased on the way in.
    pub fn set(&mut self, name: impl Into<Text>, value: impl Into<Octets>) {
        // Both are taken in before any field is dropped, so a value that was
        // read out of these very fields is copied while it still exists.
        let mut name = name.into();
        let value = value.into();
        name.make_ascii_lowercase();

        if !self.absent(&name) {
            self.fields.retain(|field| field.name != name);
        }

        self.present |= Self::well_known(&name);
        self.fields.push(HeaderField::new(name, value));
    }

    /// Drops every field with this name, reporting whether any were there.
    pub fn remove(&mut self, name: &str) -> bool {
        if self.absent(name) {
            return false;
        }

        let len_before = self.fields.len();
        self.fields.retain(|field| !Self::named(&field.name, name));

        if self.fields.len() == len_before {
            return false;
        }

        self.present = Self::presence(&self.fields);
        true
    }

    /// Every field whose value is UTF-8, in order, as name and value pairs.
    ///
    /// A field whose value is not UTF-8 is passed over, as
    /// [`Headers::get_all`] passes it over; [`Headers::iter_bytes`] yields
    /// every field.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.fields.iter().filter_map(|field| Some((field.name.as_str(), field.value.to_str()?)))
    }

    /// Every field in order, with each value exactly as held.
    #[inline]
    pub fn iter_bytes(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.fields.iter().map(|field| (field.name.as_str(), field.value.as_bytes()))
    }

    /// Every field in order, as the [`HeaderField`]s they are stored as.
    ///
    /// This is what the binary versions build their field lists from: a
    /// section holds exactly the type [`hpack`] and [`qpack`] encode, and
    /// cloning a [`Text`] shares a long value rather than copying it, which
    /// [`Headers::iter`] and `&str` cannot.
    ///
    /// [`hpack`]: crate::codecs::hpack
    /// [`qpack`]: crate::codecs::qpack
    #[inline]
    pub fn fields(&self) -> &[HeaderField] {
        &self.fields
    }

    /// The presence bits standing for every well-known name in `fields`.
    #[inline]
    pub fn presence(fields: &[HeaderField]) -> u32 {
        fields.iter().fold(0, |present, field| present | Self::well_known(&field.name))
    }

    /// Takes an already-built field list as the section itself.
    ///
    /// This is what a decoded field block becomes: [`hpack`] and [`qpack`]
    /// hand back exactly the list a section is made of, so it is moved in
    /// rather than copied field by field into a second one.
    ///
    /// A name that is not lowercase is lowercased on the way in. The codecs
    /// hand back whatever the peer wrote, so that a receiver can refuse an
    /// uppercase name as the protocol requires — but a section that kept one
    /// would answer [`Headers::contains`] with `false` for a field it holds,
    /// since the presence bits are keyed on the lowercase name, and a lookup
    /// that misses a `Content-Length` a message carries is how two ends come
    /// to read one message two ways.
    ///
    /// [`hpack`]: crate::codecs::hpack
    /// [`qpack`]: crate::codecs::qpack
    pub fn from_fields(fields: Vec<HeaderField>) -> Self {
        let mut fields = fields;

        for field in &mut fields {
            if field.name.bytes().any(|byte| byte.is_ascii_uppercase()) {
                field.name.make_ascii_lowercase();
            }
        }

        Self { present: Self::presence(&fields), fields }
    }

    /// A section over fields already known to be lowercase, with the presence
    /// bits already worked out.
    ///
    /// [`Headers::from_fields`] walks the list twice more than the caller
    /// already did: once to lowercase the names and once to gather
    /// [`Headers::presence`]. A section HTTP/2 or HTTP/3 delivered has been
    /// walked field by field on the way in — the format requires lowercase
    /// names and the section was held to it — so both answers are already
    /// there, and this takes them rather than working them out again.
    ///
    /// # Panics
    ///
    /// Debug builds assert that the names are lowercase and that `present` is
    /// what [`Headers::presence`] would have said; release builds trust the
    /// caller, and a wrong `present` makes lookups miss fields that are there.
    pub fn adopt(fields: Vec<HeaderField>, present: u32) -> Self {
        debug_assert!(
            !fields.iter().any(|field| field.name.bytes().any(|byte| byte.is_ascii_uppercase())),
            "a field name handed to Headers::adopt is not lowercase"
        );
        debug_assert_eq!(present, Self::presence(&fields), "the presence bits handed to Headers::adopt are not the fields'");

        Self { fields, present }
    }

    /// Gives up the field list the section holds.
    pub fn into_fields(self) -> Vec<HeaderField> {
        self.fields
    }
}

impl PartialEq for Headers {
    fn eq(&self, other: &Self) -> bool {
        self.fields == other.fields
    }
}

impl Eq for Headers {}

impl Default for Headers {
    fn default() -> Self {
        Self::new()
    }
}

/// A stream identifier within one connection.
///
/// HTTP/1.x has no streams and leaves this unset. HTTP/2 numbers streams from
/// 1, and HTTP/3 uses the QUIC stream identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StreamID(pub u64);

/// An opaque label for one connection, used to tell connections apart in logs
/// and to key state a handler wants to keep per peer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConnectionID(pub Bytes);

/// One HTTP request or response, whichever version framed it.
///
/// A message is a request when it carries a [`Message::method`] and a response
/// when it carries a [`Message::status_code`]; exactly one of the two is set
/// on a well-formed message. The remaining fields describe the connection the
/// message arrived on or is going out over, and are filled in by whichever
/// connection handled it.
#[derive(Debug, PartialEq, Eq)]
pub struct Message {
    /// The version that framed this message, or is about to.
    pub version: Version,

    /// The payload, if there is one.
    pub body: Option<Body>,
    /// The content coding the body is to go out in, if any.
    ///
    /// Set this before sending to have the body encoded on the way out, which
    /// is what [`Message::compress`] does and what every connection calls it
    /// for. On a message that was received it is stamped by the connection
    /// with the coding it took off the body, so it reads as what the body
    /// arrived in rather than what it will leave in.
    ///
    /// This is `Content-Encoding` and nothing else. `Transfer-Encoding` frames
    /// a body rather than codes it, and is left alone.
    pub compression: Option<Compression>,

    /// The field section that precedes the body.
    pub headers: Headers,
    /// The field section that follows the body, if the peer sent one.
    pub trailers: Option<Headers>,

    // Connection
    /// The stream this message belongs to, for HTTP/2 and HTTP/3.
    ///
    /// A server answering a request must echo the request's stream identifier
    /// back on the response, so the two are matched up.
    pub stream_id: Option<StreamID>,
    /// The connection this message arrived on.
    pub connection_id: Option<ConnectionID>,
    /// The address the request was received from, and its port.
    ///
    /// Stamped on by whichever connection received it, alongside
    /// [`Message::security`], and so set only on a request a server took off a
    /// connection. A response carries none, and neither does a message the
    /// caller built. A Unix socket connection carries none either: the address
    /// of an accepted Unix socket names nothing.
    pub client: Option<std::net::SocketAddr>,

    /// What the transport the message crossed turned out to be.
    ///
    /// Stamped on by whichever connection received it, by [`Security::apply`].
    /// A message the caller built has crossed nothing, so everything here
    /// reads as absent on one until it does.
    pub security: Security,

    // Request
    /// The request method, set on requests only.
    pub method: Option<Method>,
    /// The request target, set on requests only.
    ///
    /// Ordinarily a path; for a `CONNECT` without `:protocol`, an authority.
    pub target: Option<Text>,

    // Response
    /// The status code, set on responses only.
    pub status_code: Option<u16>,
    /// The informational (1xx) responses that came before this one, in the
    /// order they arrived: a `103 Early Hints` (RFC 8297), a `100 Continue`
    /// (RFC 9110 §15.2.1). Filled in on a final response a client received
    /// through [`AnyConnection::request`], which reads past them; empty
    /// otherwise, and never sent. At most [`Message::MAX_INFORMATIONAL`]
    /// are kept.
    ///
    /// [`AnyConnection::request`]: crate::versions::connection::AnyConnection::request
    pub informational: Vec<Message>,
    /// Where informational responses to this request go ahead of the final
    /// one; see [`Interim`]. Set on a request a server's default loop
    /// receives over HTTP/1.1, HTTP/2 or HTTP/3, and `None` otherwise.
    ///
    /// On a request a client sends, it is where the informational
    /// responses that answer it are posted as they arrive; see
    /// [`AnyConnection::request`]. A request a server received keeps its
    /// own when it is sent on, so a proxy passes the next hop's interim
    /// responses back to its client.
    ///
    /// [`AnyConnection::request`]: crate::versions::connection::AnyConnection::request
    pub interim: Option<Interim>,
}

impl Message {
    /// The most interim responses kept in [`Message::informational`]; any
    /// past this are read and dropped. The count a server may send at all is
    /// bounded separately, by the client's `max_informational_responses` and
    /// each version's idle budget.
    pub const MAX_INFORMATIONAL: usize = 16;

    /// Whether this message leaves its stream open as a tunnel.
    ///
    /// `method` is the method of the request the stream carries. A `CONNECT`
    /// whose response succeeded is followed by tunnelled octets rather than by
    /// the end of the stream, which is what HTTP/2 and HTTP/3 both have to
    /// account for.
    pub fn opens_tunnel(&self, method: Option<Method>) -> bool {
        method == Some(Method::CONNECT) && (self.is_request() || matches!(self.status_code, Some(200..=299)))
    }

    /// An empty message with an empty field section and nothing else set.
    ///
    /// It is neither a request nor a response until a method or a status code
    /// is set; [`Message::request`] and [`Message::response`] do that for you.
    pub fn new(version: Version) -> Self {
        Self {
            version,

            body: None,
            compression: None,

            headers: Headers::new(),
            trailers: None,

            stream_id: None,
            connection_id: None,
            client: None,

            security: Security::default(),

            method: None,
            target: None,

            status_code: None,
            informational: Vec::new(),
            interim: None,
        }
    }

    /// A request for `target`.
    pub fn request(method: Method, target: impl Into<Text>, version: Version) -> Self {
        Self { method: Some(method), target: Some(target.into()), ..Self::new(version) }
    }

    /// A response carrying `status_code`.
    pub fn response(status_code: u16, version: Version) -> Self {
        Self { status_code: Some(status_code), ..Self::new(version) }
    }

    /// Whether this message is a request.
    pub fn is_request(&self) -> bool {
        self.method.is_some()
    }

    /// A copy of the message, when its body can be sent again; see
    /// [`Body::try_clone`]. Everything else is copied as it is.
    pub fn try_clone(&self) -> Option<Self> {
        let body = match &self.body {
            Some(body) => Some(body.try_clone()?),
            None => None,
        };

        Some(Self {
            version: self.version,
            body,
            compression: self.compression,
            headers: self.headers.clone(),
            trailers: self.trailers.clone(),
            stream_id: self.stream_id,
            connection_id: self.connection_id.clone(),
            client: self.client,
            security: self.security.clone(),
            method: self.method,
            target: self.target.clone(),
            status_code: self.status_code,
            informational: self.informational.iter().filter_map(Self::try_clone).collect(),
            interim: self.interim.clone(),
        })
    }

    /// Whether this message is a response.
    pub fn is_response(&self) -> bool {
        self.status_code.is_some()
    }

    /// Whether this is a 1xx response, which precedes the real one.
    pub fn is_informational(&self) -> bool {
        matches!(self.status_code, Some(100..=199))
    }

    /// Whether the message ends at its field section, whatever it carries.
    ///
    /// A 1xx, a 204 and a 304 carry no content by definition, and neither does
    /// any response to `HEAD`, however it is labelled — RFC 9112 §6.3 and RFC
    /// 9110 §9.3.2. `method` is the method of the request being answered, and
    /// is the only way to tell the last of those apart from an ordinary
    /// response; pass `None` on a request, which is never bodyless in this
    /// sense.
    ///
    /// Every version asks this before it writes a body, since a body written
    /// past a message that ends here is octets the peer will read as the next
    /// message.
    pub fn is_bodyless(&self, method: Option<Method>) -> bool {
        match self.status_code {
            Some(status_code) => matches!(status_code, 100..=199 | 204 | 304) || method == Some(Method::HEAD),
            None => false,
        }
    }

    /// Whether the body is currently carried compressed.
    ///
    /// Judged from `Content-Encoding` alone, which is the only thing that says
    /// so. A body this crate decoded has had the field taken off it, so a
    /// message that still carries one is still coded — including when the
    /// coding is one this crate does not implement, which is exactly the case
    /// a caller needs to be told about. A coding that is not even UTF-8 is
    /// one of those.
    pub fn is_compressed(&self) -> bool {
        match self.headers.get_all_utf8("content-encoding") {
            Some(values) => Compression::encoded(values),
            None => true,
        }
    }

    /// The best coding this message's `Accept-Encoding` permits.
    ///
    /// Asked of a request by the connection that received it, so that the
    /// response it is answered with can be coded in something the peer reads.
    pub fn accepted(&self) -> Option<Compression> {
        Compression::accepted(self.headers.get_all("accept-encoding"))
    }

    /// Whether the message may carry content at all.
    ///
    /// A 1xx, a 204 and a 304 carry none by definition, and a partial response
    /// carries a range of a representation rather than the representation, so
    /// coding it afterwards would leave the range naming nothing.
    pub fn is_codable(&self) -> bool {
        let bodyless = matches!(self.status_code, Some(100..=199 | 204 | 304));
        let partial = self.status_code == Some(206) || self.headers.contains("content-range");

        !bodyless && !partial && self.method != Some(Method::CONNECT)
    }

    /// Reads the body into memory.
    ///
    /// A [`Body::File`] or a [`Body::Stream`] becomes a [`Body::Data`];
    /// anything else is left as it is. No connection needs this — each sends
    /// a file or a stream a piece at a time — so it is for a caller that
    /// wants the whole body at hand, at the cost of holding it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the file or the stream cannot be read.
    pub async fn materialize(&mut self) -> Result<(), Error> {
        // A body arriving from a peer brings its trailer section with it.
        self.collect_body(u64::MAX).await?;

        // Read before it is replaced, so that a call cut off part-way
        // leaves the file to be read again.
        if let Some(file @ Body::File(_)) = &mut self.body {
            *file = Body::Data(file.bytes().await?);
        }

        self.body = self.body.take().map(|body| body.into_inline().map_or_else(|body| body, Body::Data));
        Ok(())
    }

    /// Takes the next piece of the body, or `None` once there is no more.
    ///
    /// A body arriving from a peer comes a piece at a time, as it arrives;
    /// once it has ended, the trailer section it ended with is put in
    /// [`Message::trailers`] and the body is gone. Any other body is taken
    /// whole, as one piece. This is how a caller that cannot hold a
    /// [`BodyStream`] of its own — across the C ABI, say — reads a body as it
    /// arrives.
    ///
    /// # Errors
    ///
    /// The error a body arriving from a peer ended with if it ended short,
    /// and [`Error::IO`] when a file or a stream cannot be read.
    pub async fn next_body_piece(&mut self) -> Result<Option<Bytes>, Error> {
        Body::next_piece(&mut self.body, &mut self.trailers).await
    }

    /// Opens a [`Body::File`] as a [`Body::Stream`], ready to be sent a piece
    /// at a time.
    ///
    /// The first half of sending a body that is read as it is sent; see
    /// [`Body::open`]. The file is opened whatever the message is, so a file
    /// that cannot be opened fails the send even of a response that would
    /// carry no content (to `HEAD`, or a `304`); nothing is read from it then.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the file cannot be opened.
    pub async fn open_body(&mut self) -> Result<(), Error> {
        // The path stays in place until the file is open, so that neither a
        // cancelled call nor a failed one leaves a message without content.
        if let Some(Body::File(path)) = &self.body {
            self.body = Some(Body::Stream(Box::pin(BodyStream::file(path)).await?));
        }

        Ok(())
    }

    /// Takes a [`Body::Stream`] off the message, as the reader it is sent
    /// through, coded as [`Message::compress`] settled.
    ///
    /// The second half of sending a body that is read as it is sent, after
    /// [`Message::open_body`] and [`Message::compress`]. A body held in
    /// memory, and an absent one, are left where they are and `None` is
    /// returned.
    ///
    /// # Errors
    ///
    /// As [`BodyReader::new`].
    pub fn take_stream(&mut self, chunk_size: u64) -> Result<Option<BodyReader>, Error> {
        if !matches!(self.body, Some(Body::Stream(_))) {
            return Ok(None);
        }

        let Some(Body::Stream(stream)) = self.body.take() else {
            return Ok(None);
        };

        let chunk_size = usize::try_from(chunk_size).unwrap_or(usize::MAX);
        BodyReader::new(stream, chunk_size).map(Some)
    }

    /// Encodes the body in [`Message::compression`], ready for it to go out.
    ///
    /// A body held in memory is encoded here. A [`Body::Stream`] is marked
    /// with the coding ([`BodyStream::set_coding`]) and its octets are coded
    /// as they are read, by the [`BodyReader`] a connection sends them
    /// through; the field section is settled here, and any `Content-Length`
    /// is taken off, since the coded length is not known until the body has
    /// been sent. A [`Body::File`] has to be opened first, with
    /// [`Message::open_body`] — which every connection does before it codes —
    /// or read with [`Message::materialize`].
    ///
    /// `accepted` is the coding the exchange permits, which is what
    /// [`Compression::Auto`] settles on; a client request has no exchange to
    /// consult and passes `None`, so `Auto` sends such a body as it stands
    /// rather than guessing at what an origin can read. An explicit coding is
    /// applied whatever `accepted` says, because the caller asked for it.
    ///
    /// Nothing is done to a body that already carries a `Content-Encoding`, to
    /// an absent or empty body, or to a message [`Message::is_codable`] refuses.
    /// `Content-Length` is corrected where the message carries one, and a
    /// response whose coding was settled from `Accept-Encoding`, no coding
    /// included, is given `Vary: Accept-Encoding`, without which a shared
    /// cache would hand one peer's coding to another. A response's strong `ETag` is made weak and
    /// its `Accept-Ranges` taken off, since both spoke of the octets before
    /// they were coded (RFC 9110 §8.8.1, §14.3). [`Message::compression`] ends up as the
    /// coding that was applied, or `None` when none was.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a [`Body::File`] that has not been
    /// opened, and otherwise as [`Compression::encode`].
    pub fn compress(&mut self, accepted: Option<Compression>) -> Result<(), Error> {
        self.compress_with(accepted, &EncoderSettings::default())
    }

    /// [`Message::compress`], encoding with `settings` rather than the
    /// defaults; what a connection does, with its own [`Limits::encoder`].
    ///
    /// # Errors
    ///
    /// As [`Message::compress`], with [`Compression::encode_with`].
    pub fn compress_with(&mut self, accepted: Option<Compression>, settings: &EncoderSettings) -> Result<(), Error> {
        let Some(compression) = self.compression else {
            return Ok(());
        };

        if self.is_compressed() || !self.is_codable() || self.body.as_ref().is_none_or(Body::is_empty) {
            self.compression = None;
            return Ok(());
        }

        // RFC 9110 §12.5.5: a response chosen by Accept-Encoding has to say
        // so, or a shared cache hands the coded body to clients that never
        // asked for it, or the plain one to clients that did; so the answer
        // that came out uncoded says it too. An existing `Vary` is extended,
        // not trusted to cover it.
        if compression == Compression::Auto && self.is_response() {
            let headers = &mut self.headers;
            let covered =
                headers.get_all("vary").any(|value| value.split(',').map(str::trim).any(|token| token == "*" || token.eq_ignore_ascii_case("accept-encoding")));

            if !covered {
                headers.append_lowercase("vary", "Accept-Encoding");
            }
        }

        let settled = match compression {
            Compression::Auto => accepted,
            coding => Some(coding),
        };

        let Some(coding) = settled else {
            self.compression = None;
            return Ok(());
        };

        // A stream is coded as it is read, by the `BodyReader` a connection
        // sends it through, so its coded length is not known until it has
        // gone; any length it claimed was the uncoded one. The coding is kept
        // on the stream itself, so that nothing done to the message later can
        // leave the field naming a coding the octets never went through.
        let length = match &mut self.body {
            Some(Body::File(_)) => {
                return Err(Error::Invalid("a file body is opened before it is coded; see Message::open_body".into()));
            }
            Some(Body::Stream(stream)) => {
                stream.set_coding(Some(coding));
                stream.set_encoder(*settings);
                None
            }
            Some(body) => {
                let Some(inline) = body.inline() else {
                    return Err(Error::Protocol("the body is neither in memory nor a stream".into()));
                };
                let encoded = coding.encode_with(&inline, settings)?;
                let length = encoded.len();
                *body = Body::Data(encoded);
                Some(length)
            }
            None => None,
        };

        self.compression = Some(coding);

        let headers = &mut self.headers;
        headers.append_lowercase("content-encoding", coding.as_str());

        match length {
            Some(length) if headers.contains("content-length") => headers.set("content-length", length.to_string()),
            Some(_) => {}
            None => drop(headers.remove("content-length")),
        }

        // RFC 9110 §8.8.1: a strong validator changes with any octet of the
        // content, and a coding changes them all. Left strong, it would let a
        // client resume the coded body with a range of the uncoded one
        // (§13.1.5), which is also what the ranges on offer are of.
        if self.status_code.is_some() {
            let headers = &mut self.headers;
            let weakened = headers.get_bytes("etag").filter(|tag| !tag.starts_with(b"W/")).map(|tag| [b"W/", tag].concat());
            if let Some(tag) = weakened {
                headers.set("etag", tag);
            }
            headers.remove("accept-ranges");
        }

        Ok(())
    }

    /// Reads a streamed body into memory, with the trailer section that
    /// followed it, so the message holds both whole.
    ///
    /// A body already in memory, or with nothing to read, is left as it is.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] once more than `max` octets have arrived, and
    /// the error the body ended with if it ended short.
    pub async fn collect_body(&mut self, max: u64) -> Result<(), Error> {
        let Some(body) = &mut self.body else {
            return Ok(());
        };

        if let Some(trailers) = body.read_in(max).await? {
            self.trailers = Some(trailers);
        }

        if self.body.as_ref().is_some_and(Body::is_empty) {
            self.body = None;
        }

        Ok(())
    }

    /// Decodes a body that arrived coded, and takes the field off it.
    ///
    /// The counterpart of [`Message::compress`]: whatever `Content-Encoding`
    /// names is decoded, the field is removed, `Content-Length` is corrected,
    /// and [`Message::compression`] is stamped with what came off. A coding
    /// this crate does not implement, a field naming several, and an absent
    /// body are each left exactly as they arrived, so [`Message::is_compressed`]
    /// keeps answering yes for them.
    ///
    /// A body still arriving from a peer is decoded as it is read, in pieces
    /// of up to [`BodyReader::CHUNK_SIZE`]; see
    /// [`Message::decompress_in_pieces`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] once the decoded body passes `max`, and
    /// otherwise as [`Compression::decode`].
    pub fn decompress(&mut self, max: u64) -> Result<(), Error> {
        self.decompress_in_pieces(max, BodyReader::CHUNK_SIZE as u64)
    }

    /// [`Message::decompress`], handing a body still arriving from a peer
    /// over in decoded pieces of at most `piece` octets.
    ///
    /// Such a body is not read in: it is decoded as it is read
    /// ([`IncomingBody::decode`](crate::body::IncomingBody::decode)), so a
    /// coded body streams the way an uncoded one does, and a failure to
    /// decode, or a decoded body past `max`, is the error its reader gets.
    /// `Content-Length` is taken off, since the decoded length is not known
    /// until the body has been read. A [`Body::Stream`] that reads from
    /// anywhere else is left as it is, as a file is.
    ///
    /// # Errors
    ///
    /// As [`Message::decompress`]; a body decoded as it is read fails only
    /// as it is read.
    pub fn decompress_in_pieces(&mut self, max: u64, piece: u64) -> Result<(), Error> {
        // A partial response carries a range of the coded representation
        // (RFC 9110 §14), which cannot be decoded on its own.
        if self.status_code == Some(206) {
            return Ok(());
        }

        let headers = &mut self.headers;

        if headers.contains("content-range") {
            return Ok(());
        }

        // A coding that is not UTF-8 is one this crate cannot remove, so the
        // body is left as it came, as for any other coding it does not know.
        let Some(coding) = headers.get_all_utf8("content-encoding").and_then(Compression::applied) else {
            return Ok(());
        };

        if let Some(Body::Stream(stream)) = &mut self.body {
            if !stream.decode(coding, max, usize::try_from(piece).unwrap_or(usize::MAX))? {
                return Ok(());
            }

            self.compression = Some(coding);
            headers.remove("content-encoding");
            headers.remove("content-length");
            return Ok(());
        }

        let Some(body) = self.body.as_ref().and_then(Body::inline) else {
            return Ok(());
        };

        let decoded = coding.decode(&body, max)?;
        let length = decoded.len();

        self.body = Some(Body::Data(decoded));
        self.compression = Some(coding);

        headers.remove("content-encoding");

        if headers.contains("content-length") {
            headers.set("content-length", length.to_string());
        }

        Ok(())
    }
}

impl<N: Into<Text>, V: Into<Octets>> FromIterator<(N, V)> for Headers {
    /// A section holding these fields in order, as [`Headers::append`] adds them.
    fn from_iter<I: IntoIterator<Item = (N, V)>>(fields: I) -> Self {
        let mut headers = Self::new();
        headers.extend(fields);
        headers
    }
}

impl<N: Into<Text>, V: Into<Octets>> Extend<(N, V)> for Headers {
    /// Appends these fields in order, as [`Headers::append`] does.
    fn extend<I: IntoIterator<Item = (N, V)>>(&mut self, fields: I) {
        for (name, value) in fields {
            self.append(name, value);
        }
    }
}

impl<N: Into<Text>, V: Into<Octets>, const COUNT: usize> From<[(N, V); COUNT]> for Headers {
    /// A section holding these fields in order: `Headers::from([("content-type", "text/plain")])`.
    fn from(fields: [(N, V); COUNT]) -> Self {
        fields.into_iter().collect()
    }
}

impl From<Bytes> for Body {
    fn from(data: Bytes) -> Self {
        Self::Data(data)
    }
}

impl From<Vec<u8>> for Body {
    fn from(data: Vec<u8>) -> Self {
        Self::Data(Bytes::from(data))
    }
}

impl From<&[u8]> for Body {
    fn from(data: &[u8]) -> Self {
        Self::Data(Bytes::copy_from_slice(data))
    }
}

impl From<String> for Body {
    fn from(text: String) -> Self {
        Self::Text(text)
    }
}

impl From<&str> for Body {
    fn from(text: &str) -> Self {
        Self::Text(text.to_owned())
    }
}

impl Body {
    /// A body read from the file at `path` when it is sent.
    pub fn file(path: impl Into<String>) -> Self {
        Self::File(path.into())
    }

    /// Takes the next piece of the body in `body`, or `None` once there is
    /// no more; what [`Request::chunk`], [`Response::chunk`] and
    /// [`Message::next_body_piece`] do with their own body and trailers.
    ///
    /// A body arriving from a peer comes a piece at a time, as it arrives;
    /// once it has ended, the trailer section it ended with is put in
    /// `trailers` and `body` is left empty. Any other body is taken whole, as
    /// one piece, and an empty one gives no piece at all. A call that is
    /// cancelled loses nothing: the next one carries on where it was.
    ///
    /// # Errors
    ///
    /// The error a body arriving from a peer ended with if it ended short,
    /// and [`Error::IO`] when a file or a stream cannot be read. `None` is
    /// only ever the end of a whole body, so a call after an error fails
    /// again.
    pub async fn next_piece(body: &mut Option<Self>, trailers: &mut Option<Headers>) -> Result<Option<Bytes>, Error> {
        // Borrow the incoming reader across the wait. Taking it out here
        // would abandon the whole stream if a select! arm lost the race.
        if let Some(Self::Stream(stream)) = body
            && let Source::Incoming(incoming) = stream.source.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            // What a read into memory had taken when it was cut off.
            if !stream.gathered.is_empty() {
                return Ok(Some(std::mem::take(&mut stream.gathered).finish()));
            }

            return match incoming.next().await {
                Some(Ok(piece)) => Ok(Some(piece)),
                Some(Err(error)) => {
                    stream.fail(&error);
                    Err(error)
                }
                None => {
                    if let Some(received) = incoming.trailers() {
                        *trailers = Some(received);
                    }
                    *body = None;
                    Ok(None)
                }
            };
        }

        // Read where it is, and only then taken, for the same reason.
        if let Some(held) = body {
            if let Some(received) = held.read_in(u64::MAX).await? {
                *trailers = Some(received);
            }
            if matches!(held, Self::File(_)) {
                *held = Self::Data(held.bytes().await?);
            }
        }

        let data = body.take().and_then(|held| held.into_inline().ok()).unwrap_or_default();
        Ok((!data.is_empty()).then_some(data))
    }

    /// Reads a [`Body::Stream`] in, so that the body holds the octets it
    /// delivered, and returns the trailer section it ended with, if one came.
    ///
    /// Any other body is left as it is. This holds the whole body in memory;
    /// it is what [`Request::bytes`] and [`Response::bytes`] do for a body
    /// still arriving. A call that is cancelled loses nothing: what it had
    /// read stays in the body, and the next call carries on from there.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] once more than `max` octets have arrived, and
    /// the error the stream ended with if it ended short. What had been read
    /// is let go then, and every later read of the body fails with
    /// [`Error::IO`], so that a body cut short is never taken for an empty
    /// one.
    pub async fn read_in(&mut self, max: u64) -> Result<Option<Headers>, Error> {
        let Self::Stream(stream) = self else {
            return Ok(None);
        };

        let (data, trailers) = stream.read_in(max).await?;
        *self = Self::Data(data);
        Ok(trailers)
    }

    /// The body as UTF-8 text, reading the file if there is one.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when a [`Body::File`] cannot be read, and
    /// [`Error::Protocol`] when the octets are not UTF-8.
    pub async fn text(&self) -> Result<String, Error> {
        match self {
            Self::Text(text) => Ok(text.clone()),
            _ => String::from_utf8(self.bytes().await?.to_vec()).map_err(|_| Error::Protocol("the body is not UTF-8".into())),
        }
    }
}

/// One informational response on its way, and where to report how sending
/// it went.
pub type InterimSend = (Message, tokio::sync::oneshot::Sender<Result<(), Error>>);

/// Where a handler sends informational (1xx) responses to one request ahead
/// of the final response.
///
/// A server's default loop gives each request it hands to a handler one of
/// these ([`Request::interim`]) and, while the handler runs, sends what
/// arrives through it on the request's connection and stream, in the
/// request's version. Once the final response has gone, the other end is
/// gone, and [`Interim::send`] fails.
///
/// It is also what answers `Expect: 100-continue`: the loop sends
/// `100 Continue` the first time the handler reads the body, unless one went
/// out through here first, and never when the handler answers without
/// reading it (RFC 9110 §10.1.1). [`Interim::continued`] says whether it has
/// gone.
///
/// On a request a client sends, it is where the informational responses to
/// that request are delivered as they arrive, ahead of the final response
/// ([`AnyConnection::request`]). A proxy that sends a request it received
/// on as one of its own, its `interim` with it, so passes the next hop's
/// interim responses back as they come, as RFC 9110 §15.2 asks of it; one
/// that wants to see them first gives its request an [`Interim::channel`]
/// or an [`Interim::hook`] of its own.
///
/// [`AnyConnection::request`]: crate::versions::connection::AnyConnection::request
#[derive(Clone)]
pub struct Interim {
    delivery: InterimDelivery,
}

/// Where an [`Interim`] puts what it is given.
#[derive(Clone)]
enum InterimDelivery {
    /// Queued for an [`InterimReceiver`].
    Queue(std::sync::Arc<InterimShared>),
    /// Handed to a function there and then.
    Hook(std::sync::Arc<dyn Fn(Response) + Send + Sync>),
}

impl fmt::Debug for Interim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.delivery {
            InterimDelivery::Queue(shared) => f.debug_struct("Interim").field("shared", shared).finish(),
            InterimDelivery::Hook(_) => f.debug_struct("Interim").field("hook", &"Fn(Response)").finish(),
        }
    }
}

/// What an [`Interim`] and its [`InterimReceiver`] share.
#[derive(Debug, Default)]
struct InterimShared {
    /// What has been sent and not yet taken; empty, and holding nothing,
    /// unless the handler sends.
    queue: std::sync::Mutex<std::collections::VecDeque<InterimSend>>,
    /// Wakes the receiver when something is queued.
    queued: tokio::sync::Notify,
    /// The receiver is gone: the final response has been sent.
    closed: std::sync::atomic::AtomicBool,
    continued: std::sync::atomic::AtomicBool,
}

impl PartialEq for Interim {
    fn eq(&self, other: &Self) -> bool {
        match (&self.delivery, &other.delivery) {
            (InterimDelivery::Queue(one), InterimDelivery::Queue(other)) => std::sync::Arc::ptr_eq(one, other),
            (InterimDelivery::Hook(one), InterimDelivery::Hook(other)) => std::sync::Arc::ptr_eq(one, other),
            _ => false,
        }
    }
}

impl Eq for Interim {}

impl Interim {
    /// A sending end, and the receiving end that sends what it is given on.
    ///
    /// One small allocation; nothing more is held until something is sent.
    pub fn channel() -> (Self, InterimReceiver) {
        let shared = std::sync::Arc::new(InterimShared::default());
        (Self { delivery: InterimDelivery::Queue(shared.clone()) }, InterimReceiver { shared })
    }

    /// A sending end that hands each response to `hook` as it is sent, on
    /// the sender's own thread, and has nothing to receive it.
    ///
    /// For whoever only needs to see interim responses: a client that
    /// shows a `103 Early Hints` to its user, or passes one on by a means of
    /// its own. `hook` must not block, since it runs where the response was
    /// sent from, which for a client is the task reading the connection. A
    /// `100 Continue` is handed over as often as it is sent;
    /// [`Interim::continued`] stays `false`.
    pub fn hook(hook: impl Fn(Response) + Send + Sync + 'static) -> Self {
        Self { delivery: InterimDelivery::Hook(std::sync::Arc::new(hook)) }
    }

    /// Sends `response`, an informational response, and waits until it has
    /// gone out.
    ///
    /// Its body, if it has one, is not sent: an informational response has
    /// none (RFC 9110 §15.2). Nor are pseudo-header fields, which a response
    /// received over HTTP/2 or HTTP/3 carries and which belong to the version
    /// it arrived in, nor connection-specific fields (`Connection`, the
    /// fields it names, `Keep-Alive`, `Transfer-Encoding`, `Upgrade`,
    /// `Proxy-Connection`; RFC 9110 §7.6.1), which belonged to the
    /// connection it arrived on. A `100 Continue` already sent is not sent
    /// again. Adding `Via` to one passed on is the proxy's business.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a status outside 100 to 199, and for
    /// `101 Switching Protocols`, which only an upgrade sends; and
    /// [`Error::Closed`] once the final response has been sent. Otherwise the
    /// error sending it on the connection failed with.
    pub async fn send(&self, response: Response) -> Result<(), Error> {
        self.post(response)?.await.map_err(|_| Error::Closed)?
    }

    /// [`Interim::send`] without the wait: queues `response` and returns at
    /// once, with where to learn how sending it went.
    ///
    /// For a sender that cannot wait — a connection reading what a server
    /// sent, which must go on reading — and for one that sends several and
    /// waits once. Responses go out in the order they were posted, and any
    /// still queued when the final response is ready go out before it.
    ///
    /// # Errors
    ///
    /// As [`Interim::send`], for what can be known before it is sent.
    pub fn post(&self, response: Response) -> Result<tokio::sync::oneshot::Receiver<Result<(), Error>>, Error> {
        let status = response.status_code;
        if !(100..=199).contains(&status) || status == 101 {
            return Err(Error::Invalid(format!("{status} is not an informational status a handler can send")));
        }

        // The start line of the version it arrived in, if it arrived, and
        // what belonged to that connection alone (RFC 9110 §7.6.1): the
        // status says the one, and whatever sends it frames its own and
        // speaks for its own connection.
        let mut response = response;
        let named: Vec<String> = response
            .headers
            .get_all("connection")
            .flat_map(|value| value.split(','))
            .map(|name| name.trim().to_ascii_lowercase())
            .filter(|name| !name.is_empty())
            .collect();
        let dropped: Vec<Text> = response
            .headers
            .fields()
            .iter()
            .map(|field| field.name.clone())
            .filter(|name| {
                crate::versions::common::Fields::pseudo(name)
                    || crate::versions::common::Fields::connection_specific(name)
                    || named.iter().any(|named| named == name.as_str())
            })
            .collect();
        for name in dropped {
            while response.headers.remove(&name) {}
        }

        let (reply, replied) = tokio::sync::oneshot::channel();

        let shared = match &self.delivery {
            InterimDelivery::Hook(hook) => {
                hook(Response { body: None, trailers: None, informational: Vec::new(), ..response });
                let _ = reply.send(Ok(()));
                return Ok(replied);
            }
            InterimDelivery::Queue(shared) => shared,
        };

        if status == 100 && self.continued() {
            let _ = reply.send(Ok(()));
            return Ok(replied);
        }

        let mut message = Message::from(response);
        message.body = None;
        message.trailers = None;
        message.interim = None;
        message.informational = Vec::new();

        {
            let mut queue = crate::helpers::sync::Lock::on(&shared.queue);
            if shared.closed.load(std::sync::atomic::Ordering::Acquire) {
                return Err(Error::Closed);
            }
            queue.push_back((message, reply));
        }
        shared.queued.notify_one();

        Ok(replied)
    }

    /// [`Interim::post`] for an interim response a connection received,
    /// copied out of `message` (its fields, without its body); for a client
    /// that keeps the message as well. Whether it was taken is not
    /// reported: one that is not interim, or arrives once the final
    /// response has gone, is simply not posted.
    pub fn post_message(&self, message: &Message) {
        let Some(status_code) = message.status_code else {
            return;
        };

        let response = Response { status_code, version: message.version, headers: message.headers.clone(), ..Response::new(status_code) };
        let _ = self.post(response);
    }

    /// Whether `100 Continue` has been sent.
    pub fn continued(&self) -> bool {
        match &self.delivery {
            InterimDelivery::Queue(shared) => shared.continued.load(std::sync::atomic::Ordering::Acquire),
            InterimDelivery::Hook(_) => false,
        }
    }
}

/// The receiving end of an [`Interim`], held by whatever sends on the
/// connection. Dropping it closes the channel: every send still waiting,
/// and every later one, fails with [`Error::Closed`].
#[derive(Debug)]
pub struct InterimReceiver {
    shared: std::sync::Arc<InterimShared>,
}

impl InterimReceiver {
    /// The next informational response to send, and where to report how it
    /// went. Waits for as long as nothing is sent, which may be forever.
    pub async fn receive(&self) -> InterimSend {
        loop {
            let queued = self.shared.queued.notified();
            if let Some(sent) = crate::helpers::sync::Lock::on(&self.shared.queue).pop_front() {
                return sent;
            }
            queued.await;
        }
    }

    /// The next informational response to send, if one is queued; never
    /// waits.
    ///
    /// For whoever is about to send the final response, which must not
    /// overtake one sent ahead of it.
    pub fn try_receive(&self) -> Option<InterimSend> {
        crate::helpers::sync::Lock::on(&self.shared.queue).pop_front()
    }

    /// Records that `100 Continue` has been sent, and says whether it had
    /// been already.
    pub fn mark_continued(&self) -> bool {
        self.shared.continued.swap(true, std::sync::atomic::Ordering::AcqRel)
    }

    /// Whether `100 Continue` has been sent.
    pub fn continued(&self) -> bool {
        self.shared.continued.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl Drop for InterimReceiver {
    fn drop(&mut self) {
        let mut queue = crate::helpers::sync::Lock::on(&self.shared.queue);
        self.shared.closed.store(true, std::sync::atomic::Ordering::Release);
        queue.clear();
    }
}

/// An HTTP request, as a handler receives it and a client sends it.
///
/// The application-level view of a [`Message`] that carries a method: every
/// field a request always has is a plain value rather than an `Option`. It
/// converts from and into [`Message`] by moving its fields, so nothing is
/// copied on the way.
///
/// ```
/// use soyokaze::{Method, Request};
///
/// let request = Request::new(Method::GET, "/search?q=soyokaze&page=2").with_header("accept", "text/html");
///
/// assert_eq!(request.path(), "/search");
/// assert_eq!(request.param("q").as_deref(), Some("soyokaze"));
/// assert_eq!(request.headers.get("Accept"), Some("text/html"));
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    /// The request method.
    pub method: Method,
    /// The request target as it was written: ordinarily a path with an
    /// optional query, `*` for a server-wide `OPTIONS`, an authority for a
    /// `CONNECT`, or an absolute URL. A [`crate::Client`] also accepts an
    /// absolute URL here, and sends it on in the form the connection needs.
    pub target: Text,
    /// The version that framed the request, or is about to.
    ///
    /// A [`crate::Client`] replaces it with the version it negotiated.
    pub version: Version,
    /// The field section that precedes the body.
    pub headers: Headers,
    /// The payload, if there is one.
    pub body: Option<Body>,
    /// The field section that follows the body, if the peer sent one.
    pub trailers: Option<Headers>,
    /// The content coding the body goes out in; see [`Message::compression`].
    pub compression: Option<Compression>,
    /// The connection the request arrived on; set on a request a server
    /// received.
    pub connection_id: Option<ConnectionID>,
    /// The address the request came from; set on a request a server received
    /// over TCP or QUIC.
    pub client: Option<std::net::SocketAddr>,
    /// What the transport the request crossed turned out to be.
    pub security: Security,
    /// Where informational responses go ahead of the final one; see
    /// [`Request::send_interim`]. On a request a client sends, where the
    /// informational responses that answer it are posted as they arrive;
    /// see [`Message::interim`].
    pub interim: Option<Interim>,
}

impl Request {
    /// A request for `target` with no fields and no body, framed as HTTP/1.1
    /// until a connection says otherwise.
    pub fn new(method: Method, target: impl Into<Text>) -> Self {
        Self {
            method,
            target: target.into(),
            version: Version::V1_1,
            headers: Headers::new(),
            body: None,
            trailers: None,
            compression: None,
            connection_id: None,
            client: None,
            security: Security::default(),
            interim: None,
        }
    }

    /// Sends an informational (1xx) response ahead of the final one: a
    /// `103 Early Hints` (RFC 8297), say, or a `100 Continue` before the body
    /// is read.
    ///
    /// Returns whether it went out. `false` where there is nowhere to send
    /// it: an HTTP/1.0 request, to which a 1xx must not be sent (RFC 9110
    /// §15.2), and a request that did not come through a server's default
    /// loop. A `100 Continue` already sent — by an earlier call, or by the
    /// server when the body was first read — is not sent again, and counts
    /// as sent.
    ///
    /// # Errors
    ///
    /// As [`Interim::send`].
    pub async fn send_interim(&self, response: impl Into<Response>) -> Result<bool, Error> {
        match &self.interim {
            Some(interim) => interim.send(response.into()).await.map(|()| true),
            None => Ok(false),
        }
    }

    /// This request with a field added, keeping any already under the name.
    pub fn with_header(mut self, name: impl Into<Text>, value: impl Into<Octets>) -> Self {
        self.headers.append(name, value);
        self
    }

    /// This request with `body` as its payload.
    pub fn with_body(mut self, body: impl Into<Body>) -> Self {
        self.body = Some(body.into());
        self
    }

    /// This request with `pairs` added to the query of its target; see
    /// [`Request::add_params`].
    ///
    /// ```
    /// use soyokaze::{Method, Request};
    ///
    /// let request = Request::new(Method::GET, "https://example.com/search").with_params(&[("q", "soyokaze"), ("page", "2")]);
    ///
    /// assert_eq!(request.target.as_str(), "https://example.com/search?q=soyokaze&page=2");
    /// ```
    pub fn with_params<N: AsRef<str>, V: AsRef<str>>(mut self, pairs: &[(N, V)]) -> Self {
        self.add_params(pairs);
        self
    }

    /// Adds `pairs` to the end of the target's query, encoded as
    /// `application/x-www-form-urlencoded`, keeping what the query already
    /// held; see [`Form::extend`]. [`Request::params`] reads them back.
    ///
    /// [`Form::extend`]: crate::codecs::percent::Form::extend
    pub fn add_params<N: AsRef<str>, V: AsRef<str>>(&mut self, pairs: &[(N, V)]) {
        if !pairs.is_empty() {
            self.target = Text::from(crate::codecs::percent::Form::extend(self.target.as_str(), pairs));
        }
    }

    /// The path the target names, without its query: [`URL::target_path`].
    ///
    /// For an origin-form target (`/a/b?c`) this is `/a/b`; for an absolute
    /// URL it is the path after the authority, or `/` when there is none; a
    /// `*` target answers `*`; and an authority-form target (a `CONNECT`) has
    /// no path and answers the empty string. Nothing is percent-decoded,
    /// since `%2F` and `/` mean different things in a path.
    pub fn path(&self) -> &str {
        URL::target_path(self.target.as_str())
    }

    /// The query the target carries, without its `?`, if there is one:
    /// [`URL::target_query`].
    pub fn query(&self) -> Option<&str> {
        URL::target_query(self.target.as_str())
    }

    /// The name and value pairs in the query, decoded, in order.
    ///
    /// Read as `application/x-www-form-urlencoded`; see [`Form::parse`].
    /// A name may appear more than once.
    ///
    /// [`Form::parse`]: crate::codecs::percent::Form::parse
    pub fn params(&self) -> Vec<(String, String)> {
        URL::target_params(self.target.as_str())
    }

    /// The decoded value of the first query parameter called `name`.
    pub fn param(&self, name: &str) -> Option<String> {
        self.params().into_iter().find(|(key, _)| key == name).map(|(_, value)| value)
    }

    /// The cookies the request carries.
    ///
    /// Every `Cookie` field is read, in order: HTTP/2 and HTTP/3 allow the
    /// field to be split into several (RFC 9113 §8.2.3, RFC 9114 §4.2.1).
    /// A cookie that is not UTF-8 is left out, and the others are kept.
    pub fn cookies(&self) -> crate::cookies::Cookie {
        let joined = self.headers.get_all_bytes("cookie").collect::<Vec<_>>().join(&b"; "[..]);
        crate::cookies::Cookie::parse_bytes(&joined)
    }

    /// Whether the request asks to be turned into a WebSocket; see
    /// [`Handshake::requested`].
    ///
    /// [`Handshake::requested`]: crate::websocket::Handshake::requested
    pub fn is_websocket(&self) -> bool {
        crate::websocket::Handshake::requested_by(self.version, Some(self.method), &self.headers)
    }

    /// The protocol this request asks to open a tunnel for, if it asks for
    /// one: an HTTP/1.1 upgrade or an extended `CONNECT`; see
    /// [`Tunnel::requested`].
    ///
    /// [`Tunnel::requested`]: crate::tunnel::Tunnel::requested
    pub fn tunnel_protocol(&self) -> Option<&str> {
        crate::tunnel::Tunnel::requested_by(self.version, Some(self.method), &self.headers)
    }

    /// Whether this request asks to proxy UDP (RFC 9298): a tunnel for
    /// `connect-udp`.
    pub fn is_udp_proxy(&self) -> bool {
        self.tunnel_protocol().is_some_and(|protocol| protocol.eq_ignore_ascii_case(crate::connectudp::ConnectUDP::PROTOCOL))
    }

    /// The priority the request asks its response to be sent at: its
    /// `Priority` fields, or the defaults (RFC 9218 §5).
    pub fn priority(&self) -> crate::priority::Priority {
        crate::priority::Priority::of(&self.headers)
    }

    /// The next piece of the body, waiting for it to arrive, or `None` once
    /// there is no more.
    ///
    /// For reading a body as it arrives without holding all of it: a body
    /// arriving from the peer comes a piece at a time, and once it has ended
    /// the trailer section it ended with is put in `trailers`. Any other body
    /// comes whole, as one piece. The body is used up as it is read, so
    /// `bytes` and `text` find only what is left.
    ///
    /// ```no_run
    /// # async fn example(response: &mut soyokaze::Response) -> Result<(), soyokaze::Error> {
    /// let mut total = 0;
    /// while let Some(piece) = response.chunk().await? {
    ///     total += piece.len();
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// As [`Body::next_piece`].
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, Error> {
        Body::next_piece(&mut self.body, &mut self.trailers).await
    }

    /// The body as octets, empty when there is none.
    ///
    /// A body still arriving is read in first and kept, so it can be asked
    /// for again, and the trailer section it ended with is put in
    /// `trailers`. This takes `&mut self` for that reason, so it cannot be
    /// called inside an expression that also borrows another field: read
    /// the body into a variable first.
    ///
    /// ```no_run
    /// # async fn example(client: &soyokaze::Client) -> Result<(), soyokaze::Error> {
    /// let mut response = client.get("https://example.com/").await?;
    /// let text = response.text().await?;
    /// println!("{} {text}", response.status_code);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when a [`Body::File`] cannot be read, and the
    /// error a body still arriving ended with if it ended short.
    pub async fn bytes(&mut self) -> Result<Bytes, Error> {
        let Some(body) = &mut self.body else {
            return Ok(Bytes::new());
        };

        if let Some(trailers) = body.read_in(u64::MAX).await? {
            self.trailers = Some(trailers);
        }

        match &self.body {
            Some(body) => Ok(body.bytes().await?),
            None => Ok(Bytes::new()),
        }
    }

    /// The body as UTF-8 text, empty when there is none.
    ///
    /// # Errors
    ///
    /// As the `bytes` method, and [`Error::Protocol`] when the octets are not
    /// UTF-8.
    pub async fn text(&mut self) -> Result<String, Error> {
        if let Some(Body::Text(text)) = &self.body {
            return Ok(text.clone());
        }

        String::from_utf8(self.bytes().await?.to_vec()).map_err(|_| Error::Protocol("the body is not UTF-8".into()))
    }

    /// The fields of the HTML form the body carries: an
    /// `application/x-www-form-urlencoded` body, or a `multipart/form-data`
    /// one (RFC 7578), read under `limits`.
    ///
    /// A multipart body is parsed a piece at a time as it is read, so only
    /// the fields themselves are held; a URL-encoded one is read whole, up
    /// to [`MultipartLimits::max_size`]. The body is used up either way.
    /// For an upload too large to hold, read the body with
    /// [`Request::chunk`] into a [`MultipartParser`] instead.
    ///
    /// [`MultipartLimits::max_size`]: crate::multipart::MultipartLimits::max_size
    /// [`MultipartParser`]: crate::multipart::MultipartParser
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the `Content-Type` is neither form
    /// type, or names multipart with no usable boundary, or when the body
    /// carries a `Content-Encoding` and so is not a form until
    /// it has been decoded ([`Message::decompress`]), and otherwise as
    /// [`Form::urlencoded`](crate::multipart::Form::urlencoded),
    /// [`FormReader::push`](crate::multipart::FormReader::push) and
    /// [`Request::chunk`].
    pub async fn form(&mut self, limits: &crate::multipart::MultipartLimits) -> Result<crate::multipart::Form, Error> {
        use crate::multipart::{Form, FormReader, MultipartParser};

        let content_type = self.headers.get("content-type").unwrap_or_default().to_string();
        let media = content_type.split(';').next().unwrap_or_default().trim();

        if self.headers.get_all_utf8("content-encoding").is_none_or(Compression::encoded) {
            return Err(Error::Protocol("the request body is coded; decode it before reading a form".into()));
        }

        if media.eq_ignore_ascii_case(Form::URLENCODED) {
            let mut body = bytes::BytesMut::new();
            while let Some(piece) = self.chunk().await? {
                if (body.len() + piece.len()) as u64 > limits.max_size {
                    return Err(Error::Limit(format!("a form is longer than {}", limits.max_size)));
                }
                body.extend_from_slice(&piece);
            }
            return Form::urlencoded(&body, limits);
        }

        let boundary = MultipartParser::boundary(&content_type, "form-data").ok_or_else(|| Error::Protocol("the request body is not a form".into()))?;
        let mut reader = FormReader::new(&boundary, *limits)?;
        while let Some(piece) = self.chunk().await? {
            reader.push(&piece)?;
        }
        reader.finish()
    }
}

impl From<Request> for Message {
    fn from(request: Request) -> Self {
        Self {
            body: request.body,
            compression: request.compression,
            headers: request.headers,
            trailers: request.trailers,
            connection_id: request.connection_id,
            client: request.client,
            security: request.security,
            method: Some(request.method),
            target: Some(request.target),
            interim: request.interim,
            ..Self::new(request.version)
        }
    }
}

impl TryFrom<Message> for Request {
    type Error = Error;

    /// The request a message carries.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when the message has no method, which is to
    /// say it is not a request, or has a method but no target: every request
    /// names one (RFC 9110 §7.1), and inventing `/` in its place would answer
    /// a request for a resource it never asked for.
    fn try_from(message: Message) -> Result<Self, Error> {
        let Some(method) = message.method else {
            return Err(Error::Invalid("the message is not a request".into()));
        };

        let Some(target) = message.target else {
            return Err(Error::Invalid("the request has no target".into()));
        };

        Ok(Self {
            method,
            target,
            version: message.version,
            headers: message.headers,
            body: message.body,
            trailers: message.trailers,
            compression: message.compression,
            connection_id: message.connection_id,
            client: message.client,
            security: message.security,
            interim: message.interim,
        })
    }
}

/// An HTTP response, as a handler returns it and a client receives it.
///
/// The application-level view of a [`Message`] that carries a status code.
/// The ready-made responses in [`crate::responses`] build one with its
/// `Content-Type` already set:
///
/// ```
/// use soyokaze::{PlainTextResponse, Response};
///
/// let response: Response = PlainTextResponse::new("not here").with_status_code(404).with_header("cache-control", "no-store");
///
/// assert_eq!(response.status_code, 404);
/// assert_eq!(response.headers.get("content-type"), Some("text/plain; charset=utf-8"));
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Response {
    /// The status code.
    pub status_code: u16,
    /// The version that framed the response.
    ///
    /// A server replaces it with the version of the request being answered,
    /// so a handler never needs to set it.
    pub version: Version,
    /// The field section that precedes the body.
    pub headers: Headers,
    /// The payload, if there is one.
    pub body: Option<Body>,
    /// The field section that follows the body, if there is one.
    pub trailers: Option<Headers>,
    /// The content coding the body goes out in; see [`Message::compression`].
    ///
    /// `None` by default, which sends the body as it is.
    /// [`Compression::Auto`] picks the best coding the request's
    /// `Accept-Encoding` allows.
    pub compression: Option<Compression>,
    /// What the transport the response crossed turned out to be; set on a
    /// response a client received.
    pub security: Security,
    /// The informational (1xx) responses the server sent before this one,
    /// in order — `103 Early Hints` among them; see
    /// [`Message::informational`]. Empty on a response built to be sent.
    pub informational: Vec<Response>,
}

impl Response {
    /// A response with this status code, no fields and no body.
    pub fn new(status_code: u16) -> Self {
        Self {
            status_code,
            version: Version::V1_1,
            headers: Headers::new(),
            body: None,
            trailers: None,
            compression: None,
            security: Security::default(),
            informational: Vec::new(),
        }
    }

    /// This response with another status code.
    pub fn with_status_code(mut self, status_code: u16) -> Self {
        self.status_code = status_code;
        self
    }

    /// This response with a field added, keeping any already under the name.
    pub fn with_header(mut self, name: impl Into<Text>, value: impl Into<Octets>) -> Self {
        self.headers.append(name, value);
        self
    }

    /// This response with `body` as its payload.
    pub fn with_body(mut self, body: impl Into<Body>) -> Self {
        self.body = Some(body.into());
        self
    }

    /// This response with its body to be sent in `compression`.
    pub fn with_compression(mut self, compression: Compression) -> Self {
        self.compression = Some(compression);
        self
    }

    /// The reason phrase conventionally paired with the status code.
    pub fn reason(&self) -> &'static str {
        crate::responses::Status::reason(self.status_code)
    }

    /// Whether the status code is 1xx.
    pub fn is_informational(&self) -> bool {
        (100..200).contains(&self.status_code)
    }

    /// Whether the status code is 2xx.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status_code)
    }

    /// Whether the status code is 3xx.
    pub fn is_redirection(&self) -> bool {
        (300..400).contains(&self.status_code)
    }

    /// Whether the status code is 4xx.
    pub fn is_client_error(&self) -> bool {
        (400..500).contains(&self.status_code)
    }

    /// Whether the status code is 5xx.
    pub fn is_server_error(&self) -> bool {
        (500..600).contains(&self.status_code)
    }

    /// Adds a `Set-Cookie` field, keeping any already on the response.
    ///
    /// # Errors
    ///
    /// Returns whatever [`SetCookie::build`] rejects the cookie with.
    ///
    /// [`SetCookie::build`]: crate::cookies::SetCookie::build
    pub fn set_cookie(&mut self, cookie: &crate::cookies::SetCookie) -> Result<(), Error> {
        self.headers.append("set-cookie", cookie.build()?);
        Ok(())
    }

    /// Adds a `Set-Cookie` field that tells the client to drop the cookie;
    /// see [`SetCookie::expired`].
    ///
    /// [`SetCookie::expired`]: crate::cookies::SetCookie::expired
    ///
    /// # Errors
    ///
    /// As [`Response::set_cookie`].
    pub fn delete_cookie(&mut self, cookie: crate::cookies::SetCookie) -> Result<(), Error> {
        self.set_cookie(&cookie.expired())
    }

    /// The next piece of the body, waiting for it to arrive, or `None` once
    /// there is no more.
    ///
    /// For reading a body as it arrives without holding all of it: a body
    /// arriving from the peer comes a piece at a time, and once it has ended
    /// the trailer section it ended with is put in `trailers`. Any other body
    /// comes whole, as one piece. The body is used up as it is read, so
    /// `bytes` and `text` find only what is left.
    ///
    /// ```no_run
    /// # async fn example(response: &mut soyokaze::Response) -> Result<(), soyokaze::Error> {
    /// let mut total = 0;
    /// while let Some(piece) = response.chunk().await? {
    ///     total += piece.len();
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// As [`Body::next_piece`].
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, Error> {
        Body::next_piece(&mut self.body, &mut self.trailers).await
    }

    /// The body as octets, empty when there is none.
    ///
    /// A body still arriving is read in first and kept, so it can be asked
    /// for again, and the trailer section it ended with is put in
    /// `trailers`. This takes `&mut self` for that reason, so it cannot be
    /// called inside an expression that also borrows another field: read
    /// the body into a variable first.
    ///
    /// ```no_run
    /// # async fn example(client: &soyokaze::Client) -> Result<(), soyokaze::Error> {
    /// let mut response = client.get("https://example.com/").await?;
    /// let text = response.text().await?;
    /// println!("{} {text}", response.status_code);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when a [`Body::File`] cannot be read, and the
    /// error a body still arriving ended with if it ended short.
    pub async fn bytes(&mut self) -> Result<Bytes, Error> {
        let Some(body) = &mut self.body else {
            return Ok(Bytes::new());
        };

        if let Some(trailers) = body.read_in(u64::MAX).await? {
            self.trailers = Some(trailers);
        }

        match &self.body {
            Some(body) => Ok(body.bytes().await?),
            None => Ok(Bytes::new()),
        }
    }

    /// The body as UTF-8 text, empty when there is none.
    ///
    /// # Errors
    ///
    /// As the `bytes` method, and [`Error::Protocol`] when the octets are not
    /// UTF-8.
    pub async fn text(&mut self) -> Result<String, Error> {
        if let Some(Body::Text(text)) = &self.body {
            return Ok(text.clone());
        }

        String::from_utf8(self.bytes().await?.to_vec()).map_err(|_| Error::Protocol("the body is not UTF-8".into()))
    }
}

impl From<Response> for Message {
    fn from(response: Response) -> Self {
        Self {
            body: response.body,
            compression: response.compression,
            headers: response.headers,
            trailers: response.trailers,
            security: response.security,
            status_code: Some(response.status_code),
            informational: response.informational.into_iter().map(Self::from).collect(),
            ..Self::new(response.version)
        }
    }
}

impl TryFrom<Message> for Response {
    type Error = Error;

    /// The response a message carries.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when the message has no status code, which
    /// is to say it is not a response.
    fn try_from(message: Message) -> Result<Self, Error> {
        let Some(status_code) = message.status_code else {
            return Err(Error::Invalid("the message is not a response".into()));
        };

        Ok(Self {
            status_code,
            version: message.version,
            headers: message.headers,
            body: message.body,
            trailers: message.trailers,
            compression: message.compression,
            security: message.security,
            informational: message.informational.into_iter().filter_map(|interim| Self::try_from(interim).ok()).collect(),
        })
    }
}

impl<E: fmt::Display> From<Result<Response, E>> for Response {
    /// The response, or a bare `500 Internal Server Error` in place of an
    /// error.
    ///
    /// This is what lets a function handler use `?`. The error is not sent to
    /// the peer, whose business it is not.
    fn from(result: Result<Response, E>) -> Self {
        result.unwrap_or_else(|_| Self::new(500))
    }
}

/// What one connection is allowed to spend on the peer's behalf.
///
/// Every field is a ceiling: exceeding one produces [`Error::Limit`] and, for
/// the counters that exist to blunt floods, tears the connection down. The
/// defaults are meant to be usable as they stand for a public-facing server.
///
/// Timeouts are in seconds, and zero means wait forever.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limits {
    /// In bytes, the total size of the HTTP message allowed for reception.
    pub max_message_size: u64,
    /// In bytes, the size of the HTTP message body allowed for reception.
    pub max_message_body_size: u64,
    /// In bytes, the size a received body may reach once its content coding is undone.
    ///
    /// The wire limit counts the encoded octets. This separate ceiling
    /// applies to all decoded output, including a response read in pieces.
    /// Reading in pieces reduces peak memory use. It still returns
    /// [`Error::Limit`] if the cumulative output exceeds this limit.
    /// The default is 64 MiB, the same as [`Limits::max_message_body_size`].
    pub max_decompressed_body_size: u64,

    /// In bytes, the request/status line ceiling.
    pub max_start_line_size: u32,
    /// In bytes, the whole header (or trailer) block.
    pub max_headers_size: u64,
    /// The number of header fields allowed in one block.
    pub max_header_count: u16,
    /// In bytes, the chunk-size line ceiling for chunked transfer encoding.
    pub max_chunk_header_size: u32,

    /// In bytes, how much room each read from a transport is given.
    ///
    /// Reads start at a fraction of this and ramp up to it as long as they
    /// keep coming back full, so a small message costs a small read while a
    /// large body reaches the full size. It sizes the read rather than capping
    /// it: a read that finds spare room already in the buffer may return more.
    /// See [`Buffer::set_chunk_size`].
    ///
    /// [`Buffer::set_chunk_size`]: crate::versions::common::Buffer::set_chunk_size
    pub read_chunk_size: u64,
    /// In bytes, the largest piece a streamed body is read and sent in.
    ///
    /// A [`Body::File`] or a [`Body::Stream`] is read this much at a time
    /// while it is sent, so this is also about the most of such a body a
    /// connection holds in memory at once.
    pub stream_chunk_size: u64,
    /// In bytes, the buffer size above which an idle connection gives memory back.
    pub idle_capacity: u64,

    /// The number of connections a listener may negotiate at once (mitigates slow handshake floods).
    pub max_pending_handshakes: u32,

    /// In seconds, how long one connection may take to negotiate (0 waits forever).
    ///
    /// The deadline on everything between an accepted transport and a
    /// connection a handler can be given: the TLS handshake, or the wait for
    /// the first octets on a plaintext port. It is what bounds how long one of
    /// the [`Limits::max_pending_handshakes`] slots may be held, which is why
    /// it is shorter than [`Limits::read_timeout`] — a peer that has not begun
    /// speaking has not yet earned the patience given to one that has.
    pub handshake_timeout: f64,

    /// In seconds, how long one read may wait for the peer to deliver more octets (0 waits forever).
    pub read_timeout: f64,
    /// In seconds, how long one write may wait for the peer to accept more octets (0 waits forever).
    pub write_timeout: f64,
    /// In seconds, how long one whole message head may take to arrive (0 waits forever).
    ///
    /// The start line and field section, and over HTTP/1.x a body small
    /// enough to arrive with them; a body that streams is held to
    /// [`Limits::min_body_rate`] instead. Over HTTP/2 and HTTP/3 the wait for
    /// the next message on the connection counts too.
    ///
    /// 60 s is nginx's `client_header_timeout`. A per-read deadline alone
    /// ([`Limits::read_timeout`]) is no bound on a head: a peer can send one
    /// octet just before each read would give up, and hold the connection
    /// for as long as it pleases.
    pub receive_timeout: f64,
    /// In seconds, how long one whole message may take to send (0 waits forever).
    pub send_timeout: f64,
    /// Octets per second a body being received must keep up, once [`Limits::body_rate_grace`] is spent (0 sets no floor).
    ///
    /// Only the time the body's reader spends waiting for more counts, so a
    /// reader that is slow to ask is never blamed on the peer. A body that
    /// falls behind ends short with [`Error::Timeout`]: the reader is told,
    /// an HTTP/1.x connection is closed (the rest of the body would arrive
    /// just as slowly), and over HTTP/2 and HTTP/3 the rest is discarded and
    /// the peer is asked to stop sending it once this end has answered, as
    /// when a reader drops a body. Tunnels (`CONNECT`, WebSocket over HTTP/2
    /// and HTTP/3) are not held to it.
    ///
    /// Without a floor, [`Limits::read_timeout`] is the only bound on a body,
    /// and a peer sending one octet every few seconds never trips it. The
    /// default, 500, is Apache's `mod_reqtimeout` (`body=20,MinRate=500`).
    /// [`ClientLimits`](crate::api::client::ClientLimits) turns it off by
    /// default: a client chose its server, and responses that trickle on
    /// purpose (server-sent events, streamed generation) are common.
    ///
    /// [`Error::Timeout`]: crate::errors::Error::Timeout
    pub min_body_rate: u64,
    /// In seconds, how long a body's reader may wait before [`Limits::min_body_rate`] applies; each octet that arrives earns `1 / min_body_rate` seconds more.
    ///
    /// 20 s is `mod_reqtimeout`'s `body=20`.
    pub body_rate_grace: f64,
    /// In seconds, how long a connection may go without hearing from its peer before it asks the peer to answer (0 never asks).
    ///
    /// HTTP/2 asks with a PING frame (RFC 9113 §6.7) and HTTP/3 with a QUIC
    /// PING frame (RFC 9000 §19.2); HTTP/1 has nothing to ask with, and
    /// relies on [`Limits::read_timeout`] and TCP. What it is for is a peer
    /// that vanished without closing — a laptop that went to sleep, a NAT
    /// that forgot the mapping — whose connection would otherwise be held
    /// until something is sent on it, and keeping such a mapping alive.
    /// Off by default.
    pub keepalive_interval: f64,
    /// In seconds, how long a keepalive question waits for an answer before the connection is closed as dead (0 waits as long as it takes).
    ///
    /// Anything heard from the peer is an answer, not only the PING's
    /// acknowledgement.
    pub keepalive_timeout: f64,

    // HTTP/1
    /// In bytes, the body size up to which the head and the body go out as one write.
    ///
    /// Below this, coalescing saves a syscall and a round trip; above it,
    /// copying the body into the head buffer costs more than the extra write.
    pub inline_body_size: u64,

    // HTTP/2 and HTTP/3
    /// The number of streams a peer may have open at once, per connection.
    pub max_concurrent_streams: u32,
    /// In bytes, the unread message data one connection may hold across all of its streams.
    pub max_connection_buffer_size: u64,
    /// The number of streams that may end early, per connection: reset by the peer before a response was sent, or reset by this end over something the peer sent on them (mitigates rapid reset and MadeYouReset floods).
    pub max_premature_resets: u32,

    /// In bytes, the largest field compression encoder table this end will keep, whatever the peer allows.
    ///
    /// The HPACK table for HTTP/2 and the QPACK one for HTTP/3; both are this
    /// end's own ceiling, held to whether or not the peer permits more.
    pub max_encoder_table_size: u64,

    // HTTP/2
    /// The number of frames a peer may send without advancing a stream, per connection (mitigates PING and SETTINGS floods). Over HTTP/3, the number of interim responses.
    pub max_idle_frames: u32,
    /// In bytes, how much payload buys back one frame of the [`Limits::max_idle_frames`] budget, over HTTP/2 and HTTP/3 alike.
    ///
    /// A frame of control traffic costs this end about as much as this many
    /// octets of body, so a peer has to move that much data for each frame it
    /// is let off.
    pub h2_progress_octets: u64,
    /// In seconds, how long an HTTP/2 connection keeps reading and discarding what the peer still sends once it has sent everything and closed its side (0 does not linger).
    ///
    /// A socket closed with unread input is reset, and the reset can overtake
    /// the GOAWAY that explains a connection error, or the end of the last
    /// response. It ends as soon as the peer closes, or has sent nothing for
    /// [`Linger::QUIET`](crate::versions::common::Linger::QUIET).
    pub h2_linger_timeout: f64,
    /// In seconds, how long an HTTP/1.x server keeps reading and discarding what the client still sends once it has closed its side (0 does not linger).
    ///
    /// The staged close of RFC 9112 §9.6, done only when the client has sent,
    /// or may still be sending, something that was not read: a body the
    /// handler did not take, or the rest of a request that was refused. It
    /// ends as [`Limits::h2_linger_timeout`] does.
    pub h1_linger_timeout: f64,
    /// In bytes, the buffered output size at which a body write flushes rather than growing.
    pub output_high_water: u64,
    /// One frame in this many goes to the stream that has waited longest for its turn, whatever its priority (0 leaves the order to priority alone).
    ///
    /// A server sends the most urgent responses first (RFC 9218 §10), so a
    /// steady supply of urgent ones could hold a less urgent one back for
    /// good; §10 asks that no stream be starved. Each such turn costs the
    /// urgent streams one frame in this many.
    pub h2_fair_share: u32,
    /// In bytes, the flow control window each HTTP/2 stream gives the peer, advertised as `SETTINGS_INITIAL_WINDOW_SIZE` (RFC 9113 §6.5.2).
    ///
    /// How much of one body may be in flight before its reader has taken
    /// any, and so how fast one stream can go over a long path: a window of
    /// 64 KiB caps an upload 100 ms away at about 650 KB/s. The default,
    /// 1 MiB, is what Go's HTTP/2 server gives each stream
    /// (`MaxUploadBufferPerStream`); the connection's window,
    /// [`Limits::max_connection_buffer_size`], still bounds what all of them
    /// hold together. Values are held to 1 and 2^31-1 (RFC 9113 §6.9.1).
    /// One below 65,535 takes effect once the peer acknowledges it: until
    /// then the peer may send by RFC 9113 §6.9.2's 65,535, which this end
    /// accepts (§6.9.3).
    pub h2_initial_window_size: u32,
    /// In bytes, the largest HTTP/2 frame this end sends, below whatever the peer's `SETTINGS_MAX_FRAME_SIZE` allows (0 is read as one octet).
    ///
    /// A peer may allow frames of up to 16 MiB, but one frame is written
    /// whole before any other stream's, so a large one holds every other
    /// stream back for as long as it takes to send, and costs as much memory
    /// in the output buffer. The default, 16,384, is the size every peer
    /// accepts (RFC 9113 §4.2); nginx sends DATA in pieces of half that
    /// (`http2_chunk_size`). A larger frame saves only its nine-octet header.
    pub h2_max_send_frame_size: u32,

    // HTTP/2 and HTTP/3
    /// The number of requests one connection may serve over its lifetime before it is wound down with GOAWAY (0 serves forever).
    ///
    /// Distinct from [`Limits::max_concurrent_streams`], which bounds how many
    /// are open at once: this bounds the total. The QUIC stack underneath
    /// keeps a trace of every stream a connection has ever closed, so a
    /// connection that never ends grows without bound under continuous load;
    /// winding it down lets a well-behaved peer reconnect and gives all of
    /// that back. Over HTTP/2 every stream the peer opens counts, refused or
    /// not, so the streams one connection can make this end decode and reset
    /// are bounded too. Only a server winds a connection down this way; the
    /// GOAWAY names the last stream it took, so none of those is abandoned
    /// (RFC 9113 §6.8, RFC 9114 §5.2). The default, 10,000, is above nginx's
    /// `keepalive_requests` (1000).
    pub max_requests_per_connection: u64,

    // HTTP/3
    /// In seconds, how long to wait for a blocking QPACK reference to resolve before failing the connection.
    pub qpack_block_timeout: f64,
    /// In seconds, how long QPACK decoder feedback waits to be batched before it goes out with the next acknowledgement (0 sends it at once).
    ///
    /// Section Acknowledgments, Insert Count Increments and Stream
    /// Cancellations are not tied to any deadline (RFC 9204 §2.2.2), and
    /// `quiche` carries one stream per packet, so feedback written on every
    /// request makes every acknowledgement this end sends ack-eliciting and
    /// costs the peer a packet in reply. Held this long and then sent on a pass
    /// that acknowledges stream data anyway, the feedback of many requests
    /// shares one packet.
    pub qpack_feedback_delay: f64,
    /// In seconds, the longest QPACK decoder feedback is held when no stream data arrives to carry it (never less than [`Limits::qpack_feedback_delay`]).
    ///
    /// Past this, the feedback is sent on its own packet, so a connection
    /// that has gone quiet still lets the peer's encoder learn what was
    /// received and evict.
    pub qpack_feedback_timeout: f64,
    /// In seconds, how long a QUIC connection that has just handed a request to its handler may hold back its acknowledgement for the response, so both leave in one packet (0 sends at once).
    ///
    /// See [`QUICConfig::ack_hold`]: without it every HTTP/3 request costs an
    /// acknowledgement-only packet before its response. Capped at 5 ms; a
    /// handler slower than this pays the hold once on its acknowledgement,
    /// never on its response.
    ///
    /// [`QUICConfig::ack_hold`]: crate::versions::quic::QUICConfig::ack_hold
    pub quic_ack_hold: f64,
    /// Whether this end sends values of no meaning where a protocol reserves them, so a peer that gives them one is found out rather than relied upon; on by default.
    ///
    /// For HTTP/3 this is a reserved setting in SETTINGS, of a random
    /// identifier `0x1f * N + 0x21` and a random value, which RFC 9114
    /// §7.2.4.1 says an endpoint SHOULD send. Off only to talk to a peer
    /// that fails on one, which is that peer's bug.
    pub grease: bool,
    /// The number of unidirectional streams a peer may open at once, per connection.
    pub max_peer_uni_streams: u32,
    /// The number of unacknowledged QPACK field sections the encoder may track before it stops referencing the dynamic table.
    pub max_outstanding_sections: u32,
    /// The number of streams that may wait QPACK-blocked at once, advertised as `SETTINGS_QPACK_BLOCKED_STREAMS`.
    pub max_blocked_streams: u32,
    /// The number of reads or writes a tunnel will hold before it applies back pressure.
    pub tunnel_backlog: u32,
    /// The number of commands or events queued between a connection handle and the worker driving it.
    pub command_backlog: u32,

    // WebSocket
    /// In seconds, how long a close waits for the peer to echo it back before the transport is shut down.
    pub websocket_linger_timeout: f64,
    /// The number of continuation frames allowed in one message.
    pub websocket_max_fragments: u32,
    /// Whether WebSocket connections offer (a client) and accept (a server) permessage-deflate (RFC 7692); off by default.
    ///
    /// Off because compression is not free to turn on everywhere: each
    /// connection that uses it holds a compressor and a decompressor (about
    /// 300 KiB and 45 KiB with the window kept), and compressing a secret
    /// beside data an attacker chooses can leak the secret through the
    /// length of the messages (the CRIME and BREACH class of attack). Only
    /// the `deflate` feature can compress; without it this is ignored.
    /// Messages are compressed at [`Limits::deflate_level`], and a message is
    /// held to [`Limits::max_message_size`] once decompressed, too.
    pub websocket_deflate: bool,
    /// Whether a WebSocket connection gives up its compression window between messages, in both directions (permessage-deflate's `no_context_takeover`).
    ///
    /// Compresses less, and frees both codecs once each message is done, so
    /// an idle connection holds none of their memory.
    pub websocket_deflate_no_context_takeover: bool,

    // HTTP Datagrams
    /// In bytes, the largest HTTP Datagram payload sent or accepted (RFC 9297), whether it travels in a QUIC DATAGRAM frame or a DATAGRAM capsule.
    ///
    /// A larger one received is dropped, as RFC 9297 §5 permits for any
    /// datagram; one this end is asked to send is refused, except one a UDP
    /// proxy relays from its target, which is dropped.
    pub max_datagram_size: u64,
    /// The number of received HTTP Datagrams one stream may hold unread before newer ones are dropped.
    ///
    /// Datagrams are unreliable by design (RFC 9297 §5), so dropping is the
    /// back pressure they get, rather than flow control.
    pub max_queued_datagrams: u32,
    /// In bytes, the longest capsule accepted on a stream that uses the Capsule Protocol (RFC 9297 §3.2), its type and length included.
    ///
    /// A capsule is read whole before it is acted on, so this bounds what one
    /// stream holds; a longer one is skipped as it arrives, without being
    /// buffered (RFC 9297 §3.5).
    pub max_capsule_size: u64,

    // Client state
    /// The number of cookies one jar may hold across all origins.
    pub max_cookies: u32,
    /// The number of cookies one jar may hold for a single registrable
    /// domain; see [`CookieLimits::max_cookies_per_domain`].
    ///
    /// [`CookieLimits::max_cookies_per_domain`]: crate::cookies::CookieLimits::max_cookies_per_domain
    pub max_cookies_per_domain: u16,
    /// The number of hosts one HSTS store may remember.
    pub max_hsts_entries: u32,

    // Content coding
    /// The zstd level a body this end codes is encoded at; see [`EncoderSettings::zstd_level`].
    pub zstd_level: i32,
    /// The brotli quality a body this end codes is encoded at; see [`EncoderSettings::brotli_quality`].
    pub brotli_quality: u32,
    /// The base-2 logarithm of the brotli window a body this end codes is encoded with; see [`EncoderSettings::brotli_window`].
    ///
    /// Most of what a brotli encoder holds is its window, and a body being
    /// coded as it is sent holds one for as long as it is sent.
    pub brotli_window: u32,
    /// The gzip and deflate level a body this end codes is encoded at, and the level permessage-deflate compresses WebSocket messages at; see [`EncoderSettings::deflate_level`].
    pub deflate_level: u32,
    /// Whether a client connection negotiates content codings on its own; on by default.
    ///
    /// On, a [`Role::UserAgent`] connection adds `Accept-Encoding` naming
    /// every coding this crate decodes to a request that has none
    /// ([`Message::finalize_request`]), and decodes a coded response before
    /// handing it over ([`Message::decode_received`]). Off, it does neither:
    /// a request goes out with the fields the caller gave it, and a response
    /// comes back as it was sent, body and `Content-Encoding` included,
    /// whatever the request asked for. For a caller that stores or forwards
    /// the coded representation, checks a digest of it (RFC 9530), or
    /// decodes for itself. Nothing else reads it: a server never decodes a
    /// request on its own, nor a proxy a response.
    pub content_codings: bool,
}

impl Limits {
    /// Limits for small memory: a device with little RAM, or a server that
    /// holds many connections that are mostly idle.
    ///
    /// Each value that changes, and why it is safe to lower (every other one
    /// is [`Limits::default`]'s):
    ///
    /// | Field | Default | Compact | Why |
    /// |---|---|---|---|
    /// | [`max_message_size`](Limits::max_message_size), [`max_message_body_size`](Limits::max_message_body_size), [`max_decompressed_body_size`](Limits::max_decompressed_body_size) | 64 MiB | 1 MiB | limits on received messages, body octets and decoded output, including streamed bodies |
    /// | [`max_headers_size`](Limits::max_headers_size) | 64 KiB | 16 KiB | twice nginx's 8 KiB per header line, and above the 8 KiB a field section usually stays within |
    /// | [`read_chunk_size`](Limits::read_chunk_size) | 16 KiB | 4 KiB | one page; a request's field section usually fits in it, and a larger one takes more reads |
    /// | [`stream_chunk_size`](Limits::stream_chunk_size), [`inline_body_size`](Limits::inline_body_size), [`output_high_water`](Limits::output_high_water), [`idle_capacity`](Limits::idle_capacity) | 64 KiB | 16 KiB | the largest TLS record, so a piece still fills one |
    /// | [`max_pending_handshakes`](Limits::max_pending_handshakes) | 256 | 64 | handshakes in flight per port, each holding a TLS state |
    /// | [`max_concurrent_streams`](Limits::max_concurrent_streams) | 100 | 32 | below the 100 RFC 9113 §6.5.2 recommends, on purpose: each open stream is a task and its buffers; a browser opens few at once on one page |
    /// | [`max_connection_buffer_size`](Limits::max_connection_buffer_size) | 64 MiB | 1 MiB | the unread data one connection may hold; it bounds the flow-control window, so a fast, distant peer sends slower |
    /// | [`h2_initial_window_size`](Limits::h2_initial_window_size) | 1 MiB | 65,535 | RFC 9113 §6.9.2's initial window; a stream's unread body is held to it |
    /// | [`max_encoder_table_size`](Limits::max_encoder_table_size) | 64 KiB | 4 KiB | the 4096 octets an HPACK table starts at (`SETTINGS_HEADER_TABLE_SIZE`, RFC 9113 §6.5.2) |
    /// | [`max_outstanding_sections`](Limits::max_outstanding_sections) | 512 | 64 | QPACK sections tracked until acknowledged |
    /// | [`tunnel_backlog`](Limits::tunnel_backlog) | 32 | 8 | reads or writes a tunnel queues |
    /// | [`max_queued_datagrams`](Limits::max_queued_datagrams) | 32 | 8 | datagrams a stream holds unread; a datagram past them is dropped, which RFC 9297 §5 allows for any |
    /// | [`command_backlog`](Limits::command_backlog) | 256 | 32 | one block of the channel underneath, which is allocated whole |
    /// | [`zstd_level`](Limits::zstd_level), [`brotli_quality`](Limits::brotli_quality), [`brotli_window`](Limits::brotli_window), [`deflate_level`](Limits::deflate_level) | see [`EncoderSettings::default`] | [`EncoderSettings::compact`] | a body coded as it is sent holds its encoder's window for as long as it is sent |
    /// | [`websocket_deflate_no_context_takeover`](Limits::websocket_deflate_no_context_takeover) | false | true | a compressed WebSocket otherwise holds both codecs' windows for as long as it is open |
    ///
    /// The timeouts, the cookie and HSTS ceilings (which grow only with use,
    /// and whose defaults are RFC 6265 §6.1's minimums) and the other
    /// WebSocket limits are left as they are.
    pub fn compact() -> Self {
        let encoder = EncoderSettings::compact();

        Self {
            max_message_size: 1024 * 1024,
            max_message_body_size: 1024 * 1024,
            max_decompressed_body_size: 1024 * 1024,
            max_headers_size: 16 * 1024,
            read_chunk_size: 4 * 1024,
            stream_chunk_size: 16 * 1024,
            idle_capacity: 16 * 1024,
            max_pending_handshakes: 64,
            inline_body_size: 16 * 1024,
            max_concurrent_streams: 32,
            max_connection_buffer_size: 1024 * 1024,
            h2_initial_window_size: 65_535,
            max_encoder_table_size: 4 * 1024,
            output_high_water: 16 * 1024,
            max_outstanding_sections: 64,
            tunnel_backlog: 8,
            command_backlog: 32,
            max_queued_datagrams: 8,
            zstd_level: encoder.zstd_level,
            brotli_quality: encoder.brotli_quality,
            brotli_window: encoder.brotli_window,
            deflate_level: encoder.deflate_level,
            websocket_deflate_no_context_takeover: true,
            ..Self::default()
        }
    }

    /// How a body this end codes is encoded: [`Limits::zstd_level`],
    /// [`Limits::brotli_quality`], [`Limits::brotli_window`] and
    /// [`Limits::deflate_level`] together.
    pub fn encoder(&self) -> EncoderSettings {
        EncoderSettings {
            zstd_level: self.zstd_level,
            brotli_quality: self.brotli_quality,
            brotli_window: self.brotli_window,
            deflate_level: self.deflate_level,
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_message_size: 64 * 1024 * 1024,
            max_message_body_size: 64 * 1024 * 1024,
            max_decompressed_body_size: 64 * 1024 * 1024,

            max_start_line_size: 8 * 1024,
            max_headers_size: 64 * 1024,
            max_header_count: 100,
            max_chunk_header_size: 128,

            read_chunk_size: 16 * 1024,
            stream_chunk_size: 64 * 1024,
            idle_capacity: 64 * 1024,

            max_pending_handshakes: 256,

            handshake_timeout: 10.0,
            read_timeout: 30.0,
            write_timeout: 30.0,
            receive_timeout: 60.0,
            send_timeout: 1800.0,
            min_body_rate: 500,
            body_rate_grace: 20.0,
            keepalive_interval: 0.0,
            keepalive_timeout: 20.0,

            inline_body_size: 64 * 1024,

            max_concurrent_streams: 100,
            max_connection_buffer_size: 64 * 1024 * 1024,
            max_premature_resets: 1000,
            max_encoder_table_size: 64 * 1024,
            max_idle_frames: 1000,
            h2_progress_octets: 1024,
            h2_linger_timeout: 10.0,
            h1_linger_timeout: 10.0,
            output_high_water: 64 * 1024,
            h2_fair_share: 8,
            h2_initial_window_size: 1024 * 1024,
            h2_max_send_frame_size: 16_384,

            max_requests_per_connection: 10_000,
            qpack_block_timeout: 5.0,
            qpack_feedback_delay: 0.002,
            qpack_feedback_timeout: 0.1,
            quic_ack_hold: 0.001,
            grease: true,
            max_peer_uni_streams: 32,
            max_outstanding_sections: 512,
            max_blocked_streams: 16,
            tunnel_backlog: 32,
            command_backlog: 256,

            websocket_linger_timeout: 10.0,
            websocket_max_fragments: 4096,
            websocket_deflate: false,
            websocket_deflate_no_context_takeover: false,

            max_datagram_size: 65_535,
            max_queued_datagrams: 32,
            max_capsule_size: 65_600,

            max_cookies: 3000,
            max_cookies_per_domain: 50,
            max_hsts_entries: 4096,

            zstd_level: Compression::ZSTD_LEVEL,
            brotli_quality: Compression::BROTLI_QUALITY as u32,
            brotli_window: Compression::BROTLI_WINDOW as u32,
            deflate_level: Compression::DEFLATE_LEVEL,
            content_codings: true,
        }
    }
}
