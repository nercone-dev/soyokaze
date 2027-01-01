//! Proxies on the client side: which proxy to use, and how to open a tunnel
//! through it.
//!
//! [`Proxy`] is one proxy, read from a URL such as `http://proxy.example:3128`.
//! [`ProxyEnvironment`] reads the `http_proxy` family of environment
//! variables the way curl does and picks the proxy for a target, with
//! [`NoProxy`] holding the hosts that go direct. [`ProxyTunnel`] runs the
//! handshake over a transport that is already connected to the proxy (TCP,
//! or TLS over TCP for an `https://` proxy): HTTP `CONNECT` (RFC 9110 §9.3.6)
//! or SOCKS5 (RFC 1928, with RFC 1929 username and password). When it
//! returns, the transport carries the target's octets.
//!
//! Nothing here dials or resolves names, and nothing here has a deadline:
//! the caller dials, and bounds the whole dial (handshake included) with its
//! own timeout.
//!
//! Credentials are never written into an error message, and the `Debug` form
//! of [`ProxyCredentials`] leaves the password out, so a proxy URL can be
//! logged through `{:?}` and an error can be shown without leaking it.

use std::fmt;
use std::net::IpAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::codecs::base64::Base64;
use crate::codecs::percent::Percent;
use crate::errors::Error;

/// How a client talks to a proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProxyScheme {
    /// An HTTP proxy over plain TCP, tunnelled with `CONNECT`
    /// (RFC 9110 §9.3.6).
    HTTP,
    /// An HTTP proxy reached over TLS, tunnelled with `CONNECT`.
    HTTPS,
    /// SOCKS5 (RFC 1928) where the client resolves the target's name and
    /// hands the proxy an address.
    SOCKS5,
    /// SOCKS5 where the proxy resolves the target's name (the client sends
    /// the name itself), so the client's resolver never sees it.
    SOCKS5H,
}

impl ProxyScheme {
    /// The scheme named `name` (`http`, `https`, `socks5`, `socks5h`),
    /// compared case-insensitively as RFC 3986 §3.1 has schemes compared, or
    /// `None` for any other.
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::HTTP, Self::HTTPS, Self::SOCKS5, Self::SOCKS5H].into_iter().find(|scheme| scheme.name().eq_ignore_ascii_case(name))
    }

    /// The scheme's name in a URL, in lowercase.
    pub fn name(self) -> &'static str {
        match self {
            Self::HTTP => "http",
            Self::HTTPS => "https",
            Self::SOCKS5 => "socks5",
            Self::SOCKS5H => "socks5h",
        }
    }

    /// The port used when a proxy URL names none.
    ///
    /// 80 and 443 for `http` and `https`, the ports those URL schemes default
    /// to (RFC 9110 §4.2.1 and §4.2.2), and 1080 for SOCKS5, the port IANA
    /// assigns to SOCKS. curl differs for `http`: it defaults an HTTP proxy
    /// to 1080 as well. Name the port in the URL to be independent of either.
    pub fn default_port(self) -> u16 {
        match self {
            Self::HTTP => 80,
            Self::HTTPS => 443,
            Self::SOCKS5 | Self::SOCKS5H => 1080,
        }
    }

    /// Whether the proxy resolves the target's name, so the client hands it
    /// the name as given. `false` only for [`ProxyScheme::SOCKS5`], where
    /// the client resolves the name and hands the proxy an IP address.
    pub fn resolves_remotely(self) -> bool {
        self != Self::SOCKS5
    }
}

/// A username and password for a proxy.
///
/// The `Debug` form leaves the password out.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyCredentials {
    /// The username (RFC 7617's user-id, RFC 1929's UNAME).
    pub username: String,
    /// The password.
    pub password: String,
}

impl ProxyCredentials {
    /// Reads the userinfo of a URL (`user[:password]`, RFC 3986 §3.2.1):
    /// the first `:` separates the two, and each is percent-decoded.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when a part does not decode to UTF-8.
    pub fn from_userinfo(userinfo: &str) -> Result<Self, Error> {
        let (username, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
        let decode = |part: &str| {
            String::from_utf8(Percent::decode(part.as_bytes())).map_err(|_| Error::Invalid("the proxy credentials are not UTF-8 once percent-decoded".into()))
        };

        Ok(Self { username: decode(username)?, password: decode(password)? })
    }

    /// The `Proxy-Authorization` value for the Basic scheme:
    /// `Basic base64(user-id ":" password)` (RFC 7617 §2, sent as RFC 9110
    /// §11.7.2 describes), with the credentials encoded as UTF-8.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when the username holds a `:` (RFC 7617 §2
    /// makes such a user-id invalid, since the colon separates the two) or
    /// either part holds a control character (which RFC 7617 §2 forbids).
    pub fn basic(&self) -> Result<String, Error> {
        if self.username.contains(':') {
            return Err(Error::Invalid("a Basic user-id cannot contain a colon (RFC 7617 §2)".into()));
        }

        if self.username.chars().chain(self.password.chars()).any(char::is_control) {
            return Err(Error::Invalid("Basic credentials cannot contain control characters (RFC 7617 §2)".into()));
        }

        let pair = format!("{}:{}", self.username, self.password);

        Ok(format!("Basic {}", Base64::encode(pair.as_bytes())))
    }
}

impl fmt::Debug for ProxyCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyCredentials").field("username", &self.username).field("password", &"<redacted>").finish()
    }
}

/// One proxy: how to talk to it, where it is, and what to log in with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proxy {
    /// How to talk to the proxy.
    pub scheme: ProxyScheme,
    /// The proxy's host: a name, an IPv4 address, or an IPv6 address
    /// without brackets.
    pub host: String,
    /// The proxy's port.
    pub port: u16,
    /// What to log in with, if anything.
    pub credentials: Option<ProxyCredentials>,
}

impl Proxy {
    /// Reads a proxy URL: `scheme://[user[:password]@]host[:port][/]`.
    ///
    /// The scheme is `http`, `https`, `socks5` or `socks5h`; a value with no
    /// scheme (`proxy.example:3128`) is read as `http://`, as curl and most
    /// tools that take `http_proxy` read it. A missing port is the scheme's
    /// [`ProxyScheme::default_port`]. The userinfo is percent-decoded
    /// (RFC 3986 §3.2.1); an empty one (`http://@host`) means no
    /// credentials. An IPv6 address is written in brackets (RFC 3986 §3.2.2)
    /// and stored without them. Whitespace around the value is ignored.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for an unknown scheme; a path other than
    /// `/`, a query or a fragment; an empty or malformed host (a name is
    /// ASCII letters, digits, `-`, `.` and `_`: an internationalised name
    /// must be given as its A-label); a port that is not 1 to 65535; and, for
    /// an HTTP proxy, credentials that Basic cannot carry
    /// ([`ProxyCredentials::basic`]). The message never repeats the
    /// credentials.
    ///
    /// ```
    /// use soyokaze::proxy::{Proxy, ProxyScheme};
    ///
    /// let proxy = Proxy::parse("socks5h://[::1]:9050").unwrap();
    /// assert_eq!(proxy.scheme, ProxyScheme::SOCKS5H);
    /// assert_eq!((proxy.host.as_str(), proxy.port), ("::1", 9050));
    /// ```
    pub fn parse(url: &str) -> Result<Self, Error> {
        let url = url.trim_ascii();
        let (scheme, rest) = match url.split_once("://") {
            Some((name, rest)) => {
                (ProxyScheme::from_name(name).ok_or_else(|| Error::Invalid("the proxy URL's scheme is not http, https, socks5 or socks5h".into()))?, rest)
            }
            None => (ProxyScheme::HTTP, url),
        };

        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);

        if !tail.is_empty() && tail != "/" {
            return Err(Error::Invalid("a proxy URL has no path, query or fragment".into()));
        }

        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((userinfo, hostport)) => (userinfo, hostport),
            None => ("", authority),
        };

        let (host, port) = Self::split_host_port(hostport)?;
        let credentials = match userinfo {
            "" => None,
            userinfo => Some(ProxyCredentials::from_userinfo(userinfo)?),
        };

        if let (ProxyScheme::HTTP | ProxyScheme::HTTPS, Some(credentials)) = (scheme, &credentials) {
            credentials.basic()?;
        }

        Ok(Self { scheme, host: host.to_owned(), port: port.unwrap_or(scheme.default_port()), credentials })
    }

    /// The `Proxy-Authorization` field value for this proxy's credentials
    /// (Basic, [`ProxyCredentials::basic`]), or `None` when it has none or
    /// Basic cannot carry them ([`Proxy::parse`] refuses those for an HTTP
    /// proxy already).
    pub fn authorization(&self) -> Option<String> {
        self.credentials.as_ref().and_then(|credentials| credentials.basic().ok())
    }

    fn split_host_port(hostport: &str) -> Result<(&str, Option<u16>), Error> {
        let (host, port) = match hostport.strip_prefix('[') {
            Some(bracketed) => {
                let (host, after) = bracketed.split_once(']').ok_or_else(|| Error::Invalid("the proxy's IPv6 address has no closing bracket".into()))?;

                if host.parse::<std::net::Ipv6Addr>().is_err() {
                    return Err(Error::Invalid("the proxy's bracketed host is not an IPv6 address".into()));
                }

                match after {
                    "" => (host, None),
                    after => (
                        host,
                        Some(
                            after
                                .strip_prefix(':')
                                .ok_or_else(|| Error::Invalid("the proxy's IPv6 address is followed by something other than a port".into()))?,
                        ),
                    ),
                }
            }
            None => match hostport.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (hostport, None),
            },
        };

        if host.is_empty() {
            return Err(Error::Invalid("the proxy URL has no host".into()));
        }

        if !hostport.starts_with('[') && !ProxyTarget::is_name(host) {
            return Err(Error::Invalid(
                "the proxy's host is not a host name or address (an IPv6 address goes in brackets, an international name as its A-label)".into(),
            ));
        }

        let port = match port {
            None | Some("") => None,
            Some(port) => Some(ProxyTarget::parse_port(port).ok_or_else(|| Error::Invalid("the proxy's port is not a number from 1 to 65535".into()))?),
        };

        Ok((host, port))
    }
}

/// Where a tunnel leads: an IP address or a host name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyTarget {
    /// An IPv4 or IPv6 address.
    IP(IpAddr),
    /// A host name.
    Name(String),
}

impl ProxyTarget {
    /// The longest host name accepted, in octets: the most DNS allows
    /// (RFC 1035 §2.3.4) and the most a SOCKS5 request can carry (RFC 1928
    /// §5, a one-octet length).
    pub const MAX_NAME: usize = 255;

    /// Reads a target host: an IPv4 address, an IPv6 address with or without
    /// brackets, or a host name (ASCII letters, digits, `-`, `.` and `_`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for anything else: an empty host, a longer
    /// name than [`ProxyTarget::MAX_NAME`], or one with any other character
    /// (which is what keeps a host from smuggling a line into a `CONNECT`).
    pub fn parse(host: &str) -> Result<Self, Error> {
        if let Some(inner) = host.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
            return inner
                .parse::<std::net::Ipv6Addr>()
                .map(|address| Self::IP(address.into()))
                .map_err(|_| Error::Invalid("the bracketed target host is not an IPv6 address".into()));
        }

        if let Ok(address) = host.parse::<IpAddr>() {
            return Ok(Self::IP(address));
        }

        if host.len() > Self::MAX_NAME {
            return Err(Error::Invalid(format!("the target host is longer than {} octets", Self::MAX_NAME)));
        }

        if !Self::is_name(host) {
            return Err(Error::Invalid("the target host is not a host name or address (an international name goes as its A-label)".into()));
        }

        Ok(Self::Name(host.to_owned()))
    }

    /// The authority-form `host:port` a `CONNECT` names (RFC 9112 §3.2.3),
    /// with an IPv6 address in brackets (RFC 3986 §3.2.2).
    pub fn authority(&self, port: u16) -> String {
        match self {
            Self::IP(IpAddr::V6(address)) => format!("[{address}]:{port}"),
            Self::IP(IpAddr::V4(address)) => format!("{address}:{port}"),
            Self::Name(name) => format!("{name}:{port}"),
        }
    }

    /// Whether `host` is a non-empty run of ASCII letters, digits, `-`, `.`
    /// and `_`, the characters a DNS host name is written in.
    pub fn is_name(host: &str) -> bool {
        !host.is_empty() && host.bytes().all(|octet| octet.is_ascii_alphanumeric() || matches!(octet, b'-' | b'.' | b'_'))
    }

    /// Reads a decimal port from 1 to 65535 (at most five digits), or `None`.
    pub fn parse_port(port: &str) -> Option<u16> {
        if port.is_empty() || port.len() > 5 || !port.bytes().all(|octet| octet.is_ascii_digit()) {
            return None;
        }

        port.parse::<u16>().ok().filter(|port| *port != 0)
    }
}

/// One entry of a `no_proxy` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoProxyEntry {
    /// `*`: every host.
    All,
    /// A host name and its subdomains, held in lowercase without a leading
    /// or trailing dot, on one port or on all.
    Name {
        /// The name.
        name: String,
        /// The port, or `None` for every port.
        port: Option<u16>,
    },
    /// The addresses whose first `prefix` bits equal `address`'s: a CIDR
    /// block, or one address when `prefix` is the full width.
    Network {
        /// The network's address.
        address: IpAddr,
        /// The length of the network prefix, in bits.
        prefix: u8,
        /// The port, or `None` for every port.
        port: Option<u16>,
    },
}

impl NoProxyEntry {
    /// Reads one entry: `*`; a host name (`example.com`, `.example.com` and
    /// `*.example.com` all mean the name and its subdomains); an IP address;
    /// a CIDR block (`10.0.0.0/8`, `fd00::/8`); each but `*` optionally with
    /// `:port` (an IPv6 address or block then goes in brackets:
    /// `[::1]:8080`, `[fd00::/8]:443`). Surrounding whitespace is ignored.
    ///
    /// Returns `None` for an empty or malformed entry.
    pub fn parse(entry: &str) -> Option<Self> {
        let entry = entry.trim_ascii();

        if entry == "*" {
            return Some(Self::All);
        }

        let (body, port, bracketed) = match entry.strip_prefix('[') {
            Some(rest) => {
                let (body, after) = rest.split_once(']')?;
                let port = match after {
                    "" => None,
                    after => Some(ProxyTarget::parse_port(after.strip_prefix(':')?)?),
                };

                (body, port, true)
            }
            None if entry.matches(':').count() == 1 => {
                let (body, port) = entry.split_once(':')?;

                (body, Some(ProxyTarget::parse_port(port)?), false)
            }
            None => (entry, None, false),
        };

        let parsed = match body.split_once('/') {
            Some((address, prefix)) => {
                let address = address.parse::<IpAddr>().ok()?;
                let prefix = prefix.parse::<u8>().ok().filter(|prefix| *prefix <= Self::width(address))?;

                Self::Network { address, prefix, port }
            }
            None => match body.parse::<IpAddr>() {
                Ok(address) => Self::Network { address, prefix: Self::width(address), port },
                Err(_) => {
                    let name = body.strip_prefix('*').unwrap_or(body);
                    let name = name.strip_prefix('.').unwrap_or(name);
                    let name = name.strip_suffix('.').unwrap_or(name);

                    if !ProxyTarget::is_name(name) {
                        return None;
                    }

                    Self::Name { name: name.to_ascii_lowercase(), port }
                }
            },
        };

        match (&parsed, bracketed) {
            (Self::Network { address: IpAddr::V6(_), .. }, true) | (_, false) => Some(parsed),
            _ => None,
        }
    }

    /// Whether this entry covers `target` on `port`.
    ///
    /// A name covers the same name and every name ending in `.` and it, case
    /// ignored and a trailing dot ignored (so `example.com` covers
    /// `a.example.com` but not `badexample.com`); a name never covers an IP
    /// address. A network covers the addresses of its own family inside it
    /// (an IPv4 address is not matched against an IPv6 block, nor the other
    /// way around).
    pub fn matches(&self, target: &ProxyTarget, port: u16) -> bool {
        match (self, target) {
            (Self::All, _) => true,
            (Self::Name { name, port: only }, ProxyTarget::Name(host)) => only.is_none_or(|only| only == port) && Self::covers(name, host),
            (Self::Network { address, prefix, port: only }, ProxyTarget::IP(host)) => {
                only.is_none_or(|only| only == port) && Self::inside(*address, *prefix, *host)
            }
            _ => false,
        }
    }

    fn covers(name: &str, host: &str) -> bool {
        let host = host.strip_suffix('.').unwrap_or(host).as_bytes();
        let name = name.as_bytes();

        if host.len() == name.len() {
            return host.eq_ignore_ascii_case(name);
        }

        host.len() > name.len() && host[host.len() - name.len() - 1] == b'.' && host[host.len() - name.len()..].eq_ignore_ascii_case(name)
    }

    fn inside(network: IpAddr, prefix: u8, host: IpAddr) -> bool {
        match (network, host) {
            (IpAddr::V4(network), IpAddr::V4(host)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);

                u32::from(network) & mask == u32::from(host) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(host)) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);

                u128::from(network) & mask == u128::from(host) & mask
            }
            _ => false,
        }
    }

    fn width(address: IpAddr) -> u8 {
        match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        }
    }
}

/// The hosts that bypass the proxy: a `no_proxy` list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NoProxy {
    entries: Vec<NoProxyEntry>,
}

impl NoProxy {
    /// The most entries kept. A list is written by the user, not a peer,
    /// but every list here has a bound; entries past this one are ignored.
    pub const MAX_ENTRIES: usize = 1024;

    /// Reads a comma-separated list of [`NoProxyEntry`] (the format curl
    /// reads `no_proxy` in), skipping entries that are empty or malformed.
    pub fn parse(list: &str) -> Self {
        Self { entries: list.split(',').filter_map(NoProxyEntry::parse).take(Self::MAX_ENTRIES).collect() }
    }

    /// The entries, in the order they were written.
    pub fn entries(&self) -> &[NoProxyEntry] {
        &self.entries
    }

    /// Whether `host` on `port` bypasses the proxy: whether any entry
    /// [matches](NoProxyEntry::matches) it. `host` is a name, an IP address,
    /// or a bracketed IPv6 address; a host that is none of these matches
    /// nothing.
    pub fn matches(&self, host: &str, port: u16) -> bool {
        match ProxyTarget::parse(host) {
            Ok(target) => self.entries.iter().any(|entry| entry.matches(&target, port)),
            Err(_) => false,
        }
    }
}

/// The proxies the environment names, read as curl reads them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyEnvironment {
    /// The proxy for `http` and `ws` targets.
    pub http: Option<Proxy>,
    /// The proxy for `https` and `wss` targets.
    pub https: Option<Proxy>,
    /// The proxy for targets the other two leave out.
    pub all: Option<Proxy>,
    /// The hosts that go direct.
    pub no_proxy: NoProxy,
}

impl ProxyEnvironment {
    /// The variables [`ProxyEnvironment::http`] is read from.
    ///
    /// Only the lowercase name. A CGI server hands a request's header fields
    /// to its script as `HTTP_*` variables, so a request carrying a `Proxy:`
    /// field sets `HTTP_PROXY` in the script's environment, and a client in
    /// that script would send its requests through a proxy the attacker
    /// chose ("httpoxy", CVE-2016-5385). curl reads only `http_proxy` for
    /// this reason; so does this.
    pub const HTTP: &[&str] = &["http_proxy"];
    /// The variables [`ProxyEnvironment::https`] is read from, the first set
    /// one winning.
    pub const HTTPS: &[&str] = &["https_proxy", "HTTPS_PROXY"];
    /// The variables [`ProxyEnvironment::all`] is read from.
    pub const ALL: &[&str] = &["all_proxy", "ALL_PROXY"];
    /// The variables [`ProxyEnvironment::no_proxy`] is read from.
    pub const NO_PROXY: &[&str] = &["no_proxy", "NO_PROXY"];

    /// Reads the process environment ([`ProxyEnvironment::from_lookup`] over
    /// it). A value that is not UTF-8 is read with U+FFFD in place of what
    /// does not decode, so it fails to parse instead of being taken as
    /// unset.
    ///
    /// # Errors
    ///
    /// As [`ProxyEnvironment::from_lookup`].
    pub fn read() -> Result<Self, Error> {
        Self::from_lookup(|name| std::env::var_os(name).map(|value| value.to_string_lossy().into_owned()))
    }

    /// Reads the proxies from `lookup`, which returns a variable's value.
    ///
    /// For each setting the names in [`ProxyEnvironment::HTTP`],
    /// [`HTTPS`](ProxyEnvironment::HTTPS), [`ALL`](ProxyEnvironment::ALL) and
    /// [`NO_PROXY`](ProxyEnvironment::NO_PROXY) are tried in order, so the
    /// lowercase name wins when both are set; a value that is empty or only
    /// whitespace counts as unset.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`], naming the variable, when a proxy variable
    /// does not hold a URL [`Proxy::parse`] reads. A malformed `no_proxy`
    /// entry is skipped rather than refused, as curl skips it.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, Error> {
        let value =
            |names: &[&'static str]| names.iter().find_map(|name| lookup(name).filter(|value| !value.trim_ascii().is_empty()).map(|value| (*name, value)));
        let proxy = |names: &[&'static str]| match value(names) {
            None => Ok(None),
            Some((name, url)) => Proxy::parse(&url).map(Some).map_err(|error| match error {
                Error::Invalid(reason) => Error::Invalid(format!("{name}: {reason}")),
                error => error,
            }),
        };

        Ok(Self {
            http: proxy(Self::HTTP)?,
            https: proxy(Self::HTTPS)?,
            all: proxy(Self::ALL)?,
            no_proxy: value(Self::NO_PROXY).map(|(_, list)| NoProxy::parse(&list)).unwrap_or_default(),
        })
    }

    /// The proxy for a request to `scheme://host:port`, or `None` to go
    /// direct.
    ///
    /// `http` and `ws` use [`ProxyEnvironment::http`], `https` and `wss` use
    /// [`ProxyEnvironment::https`] (a WebSocket URL is dialled as its HTTP
    /// counterpart, RFC 6455 §3), each falling back to
    /// [`ProxyEnvironment::all`]. A host [`ProxyEnvironment::no_proxy`]
    /// matches goes direct, and so does any other scheme.
    pub fn select(&self, scheme: &str, host: &str, port: u16) -> Option<&Proxy> {
        let proxy = if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("ws") {
            self.http.as_ref()
        } else if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("wss") {
            self.https.as_ref()
        } else {
            return None;
        };

        let proxy = proxy.or(self.all.as_ref())?;

        if self.no_proxy.matches(host, port) { None } else { Some(proxy) }
    }
}

/// Opens a tunnel through a proxy over a transport already connected to it.
///
/// After a successful handshake the transport carries the target's octets;
/// nothing past the proxy's reply has been read from it. A failed one leaves
/// the transport in an unknown state: close it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyTunnel {
    /// The most octets an HTTP proxy's response head may take, interim
    /// responses included, before the handshake fails with
    /// [`Error::Limit`]. Defaults to [`ProxyTunnel::MAX_HEAD`].
    pub max_head: usize,
}

impl Default for ProxyTunnel {
    fn default() -> Self {
        Self { max_head: Self::MAX_HEAD }
    }
}

impl ProxyTunnel {
    /// The default [`ProxyTunnel::max_head`]: 16 KiB, the compact
    /// `max_headers_size` of this crate's `Limits` (twice nginx's 8 KiB per
    /// header line), and far more than a `CONNECT` reply needs.
    pub const MAX_HEAD: usize = 16 * 1024;

    const SOCKS5_VERSION: u8 = 0x05;
    const SOCKS5_NO_AUTHENTICATION: u8 = 0x00;
    const SOCKS5_USERNAME_PASSWORD: u8 = 0x02;
    const SOCKS5_NO_ACCEPTABLE_METHODS: u8 = 0xFF;
    const SOCKS5_CONNECT: u8 = 0x01;
    const SOCKS5_IPV4: u8 = 0x01;
    const SOCKS5_DOMAIN: u8 = 0x03;
    const SOCKS5_IPV6: u8 = 0x04;
    const USERNAME_PASSWORD_VERSION: u8 = 0x01;

    /// Opens a tunnel to `host:port` through `proxy` over `io`, with the
    /// handshake `proxy.scheme` calls for: [`ProxyTunnel::http`] for HTTP
    /// and HTTPS (the caller has already wrapped `io` in TLS for HTTPS),
    /// [`ProxyTunnel::socks5`] for SOCKS5 and SOCKS5H (for SOCKS5 the caller
    /// passes an address it resolved; see [`ProxyScheme::resolves_remotely`]).
    ///
    /// # Errors
    ///
    /// As the handshake called.
    pub async fn open<T: AsyncRead + AsyncWrite + Unpin>(&self, io: &mut T, proxy: &Proxy, host: &str, port: u16) -> Result<(), Error> {
        match proxy.scheme {
            ProxyScheme::HTTP | ProxyScheme::HTTPS => self.http(io, host, port, proxy.credentials.as_ref()).await,
            ProxyScheme::SOCKS5 | ProxyScheme::SOCKS5H => self.socks5(io, host, port, proxy.credentials.as_ref()).await,
        }
    }

    /// Opens a tunnel with HTTP `CONNECT` (RFC 9110 §9.3.6): writes the
    /// request ([`ProxyTunnel::write_http_request`]), reads the reply
    /// ([`ProxyTunnel::read_http_reply`]), and succeeds on any 2xx.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for a final status other than 2xx, with
    /// the message `the proxy refused the tunnel: <status>` followed by a
    /// hint for 407; a caller that needs the status as a number (to retry
    /// with credentials after a 407, say) calls the two halves itself.
    /// Otherwise as the two halves.
    pub async fn http<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: &mut T,
        host: &str,
        port: u16,
        credentials: Option<&ProxyCredentials>,
    ) -> Result<(), Error> {
        Self::write_http_request(io, host, port, credentials).await?;

        match self.read_http_reply(io).await? {
            200..=299 => Ok(()),
            407 if credentials.is_some() => {
                Err(Error::Protocol("the proxy refused the tunnel: 407 Proxy Authentication Required (the proxy did not accept the credentials)".into()))
            }
            407 => Err(Error::Protocol("the proxy refused the tunnel: 407 Proxy Authentication Required (the proxy wants credentials)".into())),
            status => Err(Error::Protocol(format!("the proxy refused the tunnel: {status}"))),
        }
    }

    /// Writes `CONNECT host:port HTTP/1.1`, a `Host` field with the same
    /// authority (RFC 9112 §3.2.3, §3.2), and `Proxy-Authorization: Basic`
    /// when there are credentials (RFC 9110 §11.7.2), then flushes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`], before anything is written, for a host
    /// [`ProxyTarget::parse`] refuses, port 0, or credentials Basic cannot
    /// carry; [`Error::IO`] when the write fails.
    pub async fn write_http_request<T: AsyncWrite + Unpin>(io: &mut T, host: &str, port: u16, credentials: Option<&ProxyCredentials>) -> Result<(), Error> {
        if port == 0 {
            return Err(Error::Invalid("the target port is 0".into()));
        }

        let authority = ProxyTarget::parse(host)?.authority(port);
        let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");

        if let Some(credentials) = credentials {
            request.push_str("Proxy-Authorization: ");
            request.push_str(&credentials.basic()?);
            request.push_str("\r\n");
        }

        request.push_str("\r\n");
        io.write_all(request.as_bytes()).await?;
        io.flush().await?;

        Ok(())
    }

    /// Reads a proxy's reply to `CONNECT` and returns its final status code,
    /// whatever it is.
    ///
    /// Interim (1xx) responses before it are read and skipped, as RFC 9110
    /// §15.2 has a client do, except 101, which is returned: switching
    /// protocols is no answer to `CONNECT`. The header fields are checked
    /// for form and otherwise ignored: a 2xx reply has no content and its
    /// `Content-Length` or `Transfer-Encoding` is to be ignored (RFC 9110
    /// §9.3.6), and the body of any other is left unread.
    ///
    /// The head is read one octet at a time. After a 2xx the next octet
    /// belongs to the target, so nothing past the blank line may be read
    /// into a buffer that would then have to be handed back; a head is a few
    /// hundred octets, read once per connection, so the cost is small.
    ///
    /// Lines end in CRLF only. RFC 9112 §2.2 lets a recipient take a bare LF
    /// as a line end, but this crate's HTTP/1 refuses it, since two readers
    /// that split lines differently read one stream as two different
    /// messages; this does the same.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] when the head runs past
    /// [`ProxyTunnel::max_head`]; [`Error::Protocol`] for a malformed status
    /// line (not `HTTP/1.x SP 3DIGIT [SP reason]`, or a status outside 100
    /// to 599), a bare CR or LF, or a malformed field line;
    /// [`Error::Closed`] when the proxy closes before the head ends.
    pub async fn read_http_reply<T: AsyncRead + Unpin>(&self, io: &mut T) -> Result<u16, Error> {
        let mut used = 0;
        let mut line = Vec::new();

        loop {
            self.read_line(io, &mut line, &mut used).await?;
            let status = Self::parse_status_line(&line)?;

            loop {
                self.read_line(io, &mut line, &mut used).await?;

                if line.is_empty() {
                    break;
                }

                Self::check_field_line(&line)?;
            }

            if !(100..=199).contains(&status) || status == 101 {
                return Ok(status);
            }
        }
    }

    /// Reads one line, without its CRLF, into `line`, counting its octets
    /// in `used`.
    async fn read_line<T: AsyncRead + Unpin>(&self, io: &mut T, line: &mut Vec<u8>, used: &mut usize) -> Result<(), Error> {
        line.clear();

        loop {
            match self.read_octet(io, used).await? {
                b'\n' => return Err(Error::Protocol("the proxy's reply has a bare LF".into())),
                b'\r' => {
                    return match self.read_octet(io, used).await? {
                        b'\n' => Ok(()),
                        _ => Err(Error::Protocol("the proxy's reply has a bare CR".into())),
                    };
                }
                octet => line.push(octet),
            }
        }
    }

    async fn read_octet<T: AsyncRead + Unpin>(&self, io: &mut T, used: &mut usize) -> Result<u8, Error> {
        if *used >= self.max_head {
            return Err(Error::Limit(format!("the proxy's response head is longer than {} octets", self.max_head)));
        }

        *used += 1;
        let mut octet = [0u8];

        match io.read(&mut octet).await? {
            0 => Err(Error::Closed),
            _ => Ok(octet[0]),
        }
    }

    /// RFC 9112 §4: `HTTP-version SP status-code SP [ reason-phrase ]`.
    ///
    /// A line that ends right after the status code is read as having an
    /// empty reason phrase, as this crate's HTTP/1 reads it: RFC 9112 §4 has
    /// a client ignore the phrase, and the three-digit code still reads one
    /// way only.
    fn parse_status_line(line: &[u8]) -> Result<u16, Error> {
        let malformed = || {
            Error::Protocol(format!("the proxy's status line {:?} is not HTTP/1.x SP 3DIGIT SP reason", String::from_utf8_lossy(&line[..line.len().min(64)])))
        };
        let Some([minor, b' ', hundreds, tens, units, reason @ ..]) = line.strip_prefix(b"HTTP/1.") else {
            return Err(malformed());
        };

        if !minor.is_ascii_digit() || ![hundreds, tens, units].iter().all(|digit| digit.is_ascii_digit()) {
            return Err(malformed());
        }

        // RFC 9112 §4: reason-phrase = 1*( HTAB / SP / VCHAR / obs-text ).
        let reason_is_valid = match reason {
            [] => true,
            [b' ', phrase @ ..] => phrase.iter().all(|octet| *octet == b'\t' || *octet == b' ' || (0x21..=0x7E).contains(octet) || *octet >= 0x80),
            _ => false,
        };

        if !reason_is_valid {
            return Err(malformed());
        }

        let status = u16::from(hundreds - b'0') * 100 + u16::from(tens - b'0') * 10 + u16::from(units - b'0');

        // RFC 9110 §15: status codes are 100 to 599.
        if !(100..=599).contains(&status) {
            return Err(malformed());
        }

        Ok(status)
    }

    /// RFC 9112 §5: `field-name ":" OWS field-value OWS`, where the name is
    /// a token and the value holds no control octet but HTAB. A line that
    /// starts with SP or HTAB continues the field before it (obs-fold, RFC
    /// 9112 §5.2); since the fields are ignored, it is only checked for
    /// control octets.
    fn check_field_line(line: &[u8]) -> Result<(), Error> {
        let is_text = |octet: &u8| *octet == b'\t' || !octet.is_ascii_control();
        let is_tchar = |octet: &u8| octet.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(octet);

        let valid = match line {
            [b' ' | b'\t', ..] => line.iter().all(is_text),
            _ => match line.iter().position(|octet| *octet == b':') {
                Some(colon) if colon > 0 => line[..colon].iter().all(is_tchar) && line[colon + 1..].iter().all(is_text),
                _ => false,
            },
        };

        if valid { Ok(()) } else { Err(Error::Protocol("the proxy's reply has a malformed header field line".into())) }
    }

    /// Opens a tunnel with SOCKS5 (RFC 1928): offers no authentication, and
    /// username and password (RFC 1929) too when there are credentials;
    /// logs in if the proxy picks that; then asks to `CONNECT` to
    /// `host:port` and reads the reply, discarding the bound address.
    ///
    /// An IP address is sent as one (ATYP 01 or 04) and a name as a domain
    /// name (ATYP 03), for the proxy to resolve; for [`ProxyScheme::SOCKS5`]
    /// the caller resolves the name first and passes the address.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`], before anything is written, for a host
    /// [`ProxyTarget::parse`] refuses, port 0, or a username or password that
    /// is empty or longer than 255 octets (RFC 1929 §2 gives each 1 to 255);
    /// [`Error::Protocol`] when the proxy answers with another version,
    /// accepts none of the methods offered (or picks one not offered),
    /// refuses the credentials, or refuses the connection (the message
    /// carries the reply code and its RFC 1928 §6 meaning), or sends a
    /// malformed reply; [`Error::Closed`] when it closes mid-handshake.
    pub async fn socks5<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: &mut T,
        host: &str,
        port: u16,
        credentials: Option<&ProxyCredentials>,
    ) -> Result<(), Error> {
        match self.socks5_connect(io, host, port, credentials).await? {
            0x00 => Ok(()),
            code => Err(Self::refused(code)),
        }
    }

    /// The [`Error::Protocol`] for a SOCKS5 proxy that answered a `CONNECT`
    /// with `code` (RFC 1928 §6).
    pub fn refused(code: u8) -> Error {
        Error::Protocol(format!("the SOCKS5 proxy refused the connection: {code:#04x} {}", Self::socks5_reply(code)))
    }

    /// [`ProxyTunnel::socks5`], returning the reply code (RFC 1928 §6) when
    /// the proxy refuses the connection, for a caller that has another
    /// address to try. The tunnel is open when it is zero; after any other
    /// the proxy closes the connection.
    ///
    /// # Errors
    ///
    /// As [`ProxyTunnel::socks5`], less the refusal.
    pub async fn socks5_connect<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: &mut T,
        host: &str,
        port: u16,
        credentials: Option<&ProxyCredentials>,
    ) -> Result<u8, Error> {
        if port == 0 {
            return Err(Error::Invalid("the target port is 0".into()));
        }

        // RFC 1928 §4: VER CMD RSV ATYP DST.ADDR DST.PORT.
        let mut request = vec![Self::SOCKS5_VERSION, Self::SOCKS5_CONNECT, 0x00];

        match ProxyTarget::parse(host)? {
            ProxyTarget::IP(IpAddr::V4(address)) => {
                request.push(Self::SOCKS5_IPV4);
                request.extend_from_slice(&address.octets());
            }
            ProxyTarget::IP(IpAddr::V6(address)) => {
                request.push(Self::SOCKS5_IPV6);
                request.extend_from_slice(&address.octets());
            }
            ProxyTarget::Name(name) => {
                // `ProxyTarget::parse` holds a name to MAX_NAME, 255 octets.
                let length = u8::try_from(name.len()).map_err(|_| Error::Invalid("the target host is longer than 255 octets".into()))?;

                request.push(Self::SOCKS5_DOMAIN);
                request.push(length);
                request.extend_from_slice(name.as_bytes());
            }
        }

        request.extend_from_slice(&port.to_be_bytes());

        let login = credentials.map(Self::username_password_request).transpose()?;
        // RFC 1928 §3: VER NMETHODS METHODS.
        let greeting: &[u8] = match login {
            Some(_) => &[Self::SOCKS5_VERSION, 2, Self::SOCKS5_NO_AUTHENTICATION, Self::SOCKS5_USERNAME_PASSWORD],
            None => &[Self::SOCKS5_VERSION, 1, Self::SOCKS5_NO_AUTHENTICATION],
        };

        io.write_all(greeting).await?;
        io.flush().await?;

        let mut choice = [0u8; 2];
        Self::read_exact(io, &mut choice).await?;

        if choice[0] != Self::SOCKS5_VERSION {
            return Err(Error::Protocol(format!("the SOCKS5 proxy answered with version {:#04x}", choice[0])));
        }

        match (choice[1], &login) {
            (Self::SOCKS5_NO_AUTHENTICATION, _) => {}
            (Self::SOCKS5_USERNAME_PASSWORD, Some(login)) => {
                io.write_all(login).await?;
                io.flush().await?;

                // RFC 1929 §2: VER STATUS, where 0 is success.
                let mut status = [0u8; 2];
                Self::read_exact(io, &mut status).await?;

                if status[0] != Self::USERNAME_PASSWORD_VERSION {
                    return Err(Error::Protocol(format!("the SOCKS5 proxy answered the login with version {:#04x}", status[0])));
                }

                if status[1] != 0x00 {
                    return Err(Error::Protocol("the SOCKS5 proxy refused the username and password".into()));
                }
            }
            (Self::SOCKS5_NO_ACCEPTABLE_METHODS, _) => {
                return Err(Error::Protocol("the SOCKS5 proxy accepts none of the authentication methods offered".into()));
            }
            (method, _) => return Err(Error::Protocol(format!("the SOCKS5 proxy chose method {method:#04x}, which was not offered"))),
        }

        io.write_all(&request).await?;
        io.flush().await?;

        // RFC 1928 §6: VER REP RSV ATYP BND.ADDR BND.PORT.
        let mut reply = [0u8; 4];
        Self::read_exact(io, &mut reply).await?;

        if reply[0] != Self::SOCKS5_VERSION {
            return Err(Error::Protocol(format!("the SOCKS5 proxy replied with version {:#04x}", reply[0])));
        }

        if reply[1] != 0x00 {
            return Ok(reply[1]);
        }

        if reply[2] != 0x00 {
            return Err(Error::Protocol("the SOCKS5 proxy's reply has a non-zero reserved octet".into()));
        }

        let length = match reply[3] {
            Self::SOCKS5_IPV4 => 4,
            Self::SOCKS5_IPV6 => 16,
            Self::SOCKS5_DOMAIN => {
                let mut length = [0u8];
                Self::read_exact(io, &mut length).await?;
                usize::from(length[0])
            }
            atyp => return Err(Error::Protocol(format!("the SOCKS5 proxy's reply has address type {atyp:#04x}"))),
        };

        // The bound address and port: at most 255 + 2 octets.
        let mut bound = [0u8; 257];
        Self::read_exact(io, &mut bound[..length + 2]).await?;

        Ok(0x00)
    }

    /// What a SOCKS5 reply code means (RFC 1928 §6).
    pub fn socks5_reply(code: u8) -> &'static str {
        match code {
            0x00 => "succeeded",
            0x01 => "general SOCKS server failure",
            0x02 => "connection not allowed by ruleset",
            0x03 => "network unreachable",
            0x04 => "host unreachable",
            0x05 => "connection refused",
            0x06 => "TTL expired",
            0x07 => "command not supported",
            0x08 => "address type not supported",
            _ => "unassigned reply code",
        }
    }

    /// RFC 1929 §2: VER ULEN UNAME PLEN PASSWD, each field 1 to 255 octets.
    fn username_password_request(credentials: &ProxyCredentials) -> Result<Vec<u8>, Error> {
        let field = |value: &str, what: &str| match u8::try_from(value.len()) {
            Ok(length) if length > 0 => Ok(length),
            _ => Err(Error::Invalid(format!("a SOCKS5 {what} is 1 to 255 octets (RFC 1929 §2)"))),
        };
        let username = field(&credentials.username, "username")?;
        let password = field(&credentials.password, "password")?;

        let mut request = Vec::with_capacity(3 + credentials.username.len() + credentials.password.len());
        request.push(Self::USERNAME_PASSWORD_VERSION);
        request.push(username);
        request.extend_from_slice(credentials.username.as_bytes());
        request.push(password);
        request.extend_from_slice(credentials.password.as_bytes());

        Ok(request)
    }

    async fn read_exact<T: AsyncRead + Unpin>(io: &mut T, buffer: &mut [u8]) -> Result<(), Error> {
        match io.read_exact(buffer).await {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Err(Error::Closed),
            Err(error) => Err(Error::IO(error)),
        }
    }
}
