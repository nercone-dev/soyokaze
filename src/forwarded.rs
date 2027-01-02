//! Who a request came from when it passed through proxies.
//!
//! A reverse proxy connects to the server itself, so [`Request::client`] is
//! the proxy's address. The proxy says who it was talking to in a field: the
//! standard `Forwarded` (RFC 7239), or the older `X-Forwarded-For`,
//! `X-Forwarded-Proto` and `X-Forwarded-Host` that came before it. Anyone can
//! send those fields, so they say nothing unless the connection came from a
//! proxy that is trusted to have written them — which is what
//! [`TrustedProxies`] is for: [`TrustedProxies::resolve`] reads the fields
//! only when the peer is one of the configured proxies, and walks back
//! through further trusted proxies to the first address that is not one.
//!
//! [`Forwarded::parse`] and [`ForwardedNode::parse`] are the parsers
//! underneath, usable on their own.
//!
//! [`Request::client`]: crate::types::Request::client

use std::net::{IpAddr, SocketAddr};

use crate::errors::Error;
use crate::types::{Headers, Request};

/// One element of a `Forwarded` field: what one proxy saw of the request it
/// passed on (RFC 7239 §4).
///
/// Each parameter is kept as it arrived, with any quoting taken off;
/// [`ForwardedNode::parse`] reads the two that name nodes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForwardedElement {
    /// `by`: the interface the proxy received the request on (§5.1).
    pub forwarded_by: Option<String>,
    /// `for`: the node that sent the proxy the request (§5.2).
    pub forwarded_for: Option<String>,
    /// `host`: the `Host` the proxy received (§5.3).
    pub host: Option<String>,
    /// `proto`: the scheme the proxy received the request over (§5.4),
    /// lowercased.
    pub proto: Option<String>,
}

/// The `Forwarded` field (RFC 7239).
pub struct Forwarded;

impl Forwarded {
    /// The most elements read from the fields of one request; see
    /// [`TrustedProxies::max_hops`].
    pub const MAX_ELEMENTS: usize = 32;

    /// Reads one `Forwarded` field value into its elements, first (the one
    /// nearest the client) to last.
    ///
    /// Parameter names are matched without regard to case (§4), and a
    /// parameter this does not know is skipped, as §5.5 lets extensions be.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for a value that does not follow the
    /// grammar of §4, a parameter given twice in one element (§5), a `proto`
    /// that is not a URI scheme (§5.4), a `host` that holds characters no
    /// `Host` can, and a value of more than `max` elements.
    pub fn parse(value: &str, max: usize) -> Result<Vec<ForwardedElement>, Error> {
        let mut elements = Vec::new();
        Self::each(value, |element| Self::push(&mut elements, element, max))?;
        Ok(elements)
    }

    /// Reads one `Forwarded` field value as [`Forwarded::parse`] does, but
    /// hands each element to `element` as soon as it is read instead of
    /// collecting them, so the caller decides which to keep.
    ///
    /// # Errors
    ///
    /// As [`Forwarded::parse`], less its limit, and whatever `element`
    /// returns, which stops the reading.
    pub fn each(value: &str, mut element: impl FnMut(ForwardedElement) -> Result<(), Error>) -> Result<(), Error> {
        let mut current = ForwardedElement::default();
        let mut rest = value.as_bytes();
        let mut empty = true;

        loop {
            rest = Self::skip_whitespace(rest);

            match rest.first() {
                None => break,
                Some(b',') => {
                    if !empty {
                        element(std::mem::take(&mut current))?;
                    }
                    empty = true;
                    rest = &rest[1..];
                    continue;
                }
                Some(b';') => {
                    rest = &rest[1..];
                    continue;
                }
                Some(_) => {}
            }

            let name_length = rest.iter().position(|octet| !Self::is_tchar(*octet)).unwrap_or(rest.len());
            if name_length == 0 || rest.get(name_length) != Some(&b'=') {
                return Err(Error::Protocol("a Forwarded element holds something other than a token=value pair".into()));
            }

            let name = std::str::from_utf8(&rest[..name_length]).map_err(|_| Error::Protocol("a Forwarded parameter name is not text".into()))?;
            rest = &rest[name_length + 1..];

            let (parameter, after) = Self::value(rest)?;
            rest = after;

            // RFC 7239 §4: pairs are separated by `;` and elements by `,`;
            // whitespace alone separates nothing.
            rest = crate::helpers::scan::Scan::trim_whitespace(rest);
            match rest.first() {
                None | Some(b',' | b';') => {}
                Some(_) => return Err(Error::Protocol("a Forwarded value runs into the next parameter".into())),
            }

            let slot = match name.to_ascii_lowercase().as_str() {
                "by" => &mut current.forwarded_by,
                "for" => &mut current.forwarded_for,
                "host" => {
                    if !Self::is_host(&parameter) {
                        return Err(Error::Protocol("a Forwarded host is not a host".into()));
                    }
                    &mut current.host
                }
                "proto" => {
                    if !Self::is_scheme(&parameter) {
                        return Err(Error::Protocol("a Forwarded proto is not a URI scheme".into()));
                    }
                    &mut current.proto
                }
                _ => {
                    empty = false;
                    continue;
                }
            };

            if slot.is_some() {
                return Err(Error::Protocol(format!("a Forwarded element names `{name}` twice")));
            }

            *slot = Some(if name.eq_ignore_ascii_case("proto") { parameter.to_ascii_lowercase() } else { parameter });
            empty = false;
        }

        if !empty {
            element(current)?;
        }

        Ok(())
    }

    /// Every element of every `Forwarded` field in `headers`, in order.
    ///
    /// Several field lines are one list (RFC 9110 §5.3).
    ///
    /// # Errors
    ///
    /// As [`Forwarded::parse`], and [`Error::Protocol`] for a value that is
    /// not UTF-8; `max` bounds the elements of all the lines together.
    pub fn from_headers(headers: &Headers, max: usize) -> Result<Vec<ForwardedElement>, Error> {
        let mut elements = Vec::new();

        for value in headers.get_all_bytes("forwarded") {
            let value = std::str::from_utf8(value).map_err(|_| Error::Protocol("a Forwarded field is not text".into()))?;
            let left = max.saturating_sub(elements.len());
            let parsed = Self::parse(value, left)?;
            elements.extend(parsed);
        }

        Ok(elements)
    }

    /// Splits the last element off a `Forwarded` field value: what comes
    /// before its comma, if there is one, and the element, not yet checked.
    ///
    /// A list grows at its end, one proxy after another, so an element is
    /// told apart by what stands to its right, which nearer proxies wrote. A
    /// value read from the front can be spoilt for every proxy by the
    /// client's own part, an unclosed quote, say.
    pub fn split_last(value: &[u8]) -> (Option<&[u8]>, &[u8]) {
        let mut end = value.len();

        while let Some(at) = value[..end].iter().rposition(|octet| matches!(octet, b',' | b'"')) {
            if value[at] == b',' {
                return (Some(&value[..at]), &value[at + 1..]);
            }

            // A closing quote: its string opens at the nearest quote before
            // it that is not a quoted-pair, one behind an odd number of
            // backslashes (RFC 9110 §5.6.4). With none, nothing further left
            // can be told apart.
            let mut opening = at;
            loop {
                match value[..opening].iter().rposition(|octet| *octet == b'"') {
                    None => return (None, value),
                    Some(quote) => {
                        opening = quote;
                        let escapes = value[..quote].iter().rev().take_while(|octet| **octet == b'\\').count();
                        if escapes % 2 == 0 {
                            break;
                        }
                    }
                }
            }
            end = opening;
        }

        (None, value)
    }

    fn push(elements: &mut Vec<ForwardedElement>, element: ForwardedElement, max: usize) -> Result<(), Error> {
        if elements.len() >= max {
            return Err(Error::Limit(format!("more than {max} Forwarded elements")));
        }
        elements.push(element);
        Ok(())
    }

    /// A token or a quoted-string, and what follows it.
    fn value(input: &[u8]) -> Result<(String, &[u8]), Error> {
        if input.first() != Some(&b'"') {
            let length = input.iter().position(|octet| !Self::is_tchar(*octet)).unwrap_or(input.len());
            if length == 0 {
                return Err(Error::Protocol("a Forwarded parameter has no value".into()));
            }
            // Tokens are ASCII.
            return Ok((String::from_utf8_lossy(&input[..length]).into_owned(), &input[length..]));
        }

        let mut value = Vec::new();
        let mut index = 1;

        while let Some(&octet) = input.get(index) {
            match octet {
                b'"' => {
                    let value = String::from_utf8(value).map_err(|_| Error::Protocol("a Forwarded value is not UTF-8".into()))?;
                    return Ok((value, &input[index + 1..]));
                }
                b'\\' => {
                    // RFC 9110 §5.6.4: quoted-pair = "\" ( HTAB / SP / VCHAR / obs-text )
                    let escaped = *input.get(index + 1).ok_or_else(|| Error::Protocol("a Forwarded value ends inside an escape".into()))?;
                    if !(escaped == b'\t' || escaped == b' ' || escaped >= 0x21) || escaped == 0x7f {
                        return Err(Error::Protocol("a Forwarded value escapes a control character".into()));
                    }
                    value.push(escaped);
                    index += 2;
                }
                b'\t' | b' ' | 0x21 | 0x23..=0x5b | 0x5d..=0x7e | 0x80..=0xff => {
                    value.push(octet);
                    index += 1;
                }
                _ => return Err(Error::Protocol("a Forwarded value holds a control character".into())),
            }
        }

        Err(Error::Protocol("a Forwarded value has no closing quote".into()))
    }

    fn skip_whitespace(input: &[u8]) -> &[u8] {
        let start = input.iter().position(|octet| *octet != b' ' && *octet != b'\t').unwrap_or(input.len());
        &input[start..]
    }

    /// RFC 9110 §5.6.2: tchar.
    pub fn is_tchar(octet: u8) -> bool {
        octet.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&octet)
    }

    /// RFC 3986 §3.1: scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )
    pub fn is_scheme(value: &str) -> bool {
        let mut octets = value.bytes();
        octets.next().is_some_and(|first| first.is_ascii_alphabetic()) && octets.all(|octet| octet.is_ascii_alphanumeric() || b"+-.".contains(&octet))
    }

    /// Whether `value` could be a `Host` (RFC 9110 §7.2): an authority with
    /// no userinfo, so nothing outside visible ASCII and none of the
    /// delimiters that would end one.
    pub fn is_host(value: &str) -> bool {
        !value.is_empty() && value.bytes().all(|octet| octet.is_ascii_graphic() && !b"/?#@\\\"".contains(&octet))
    }
}

/// A node as `for` and `by` name it (RFC 7239 §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardedNode {
    /// An address, and its port when one was given as digits.
    IP(IpAddr, Option<u16>),
    /// `unknown`: the proxy does not know, or will not say (§6.2).
    Unknown,
    /// An obfuscated identifier, starting with `_` (§6.3).
    Obfuscated(String),
}

impl ForwardedNode {
    /// Reads a node: `192.0.2.43`, `192.0.2.43:47011`, `"[2001:db8::17]:4711"`
    /// (the quoting already taken off), `unknown` or `_hidden`, each with an
    /// optional port, which may itself be obfuscated.
    ///
    /// `None` when it is none of these. An IPv6 address must be in brackets,
    /// as §6 asks, so it cannot be mistaken for an address and a port.
    pub fn parse(value: &str) -> Option<Self> {
        let (name, port) = match value.strip_prefix('[') {
            Some(rest) => {
                let (address, after) = rest.split_once(']')?;
                let port = match after {
                    "" => None,
                    _ => Some(after.strip_prefix(':')?),
                };
                (address, port)
            }
            None => match value.split_once(':') {
                Some((name, port)) => (name, Some(port)),
                None => (value, None),
            },
        };

        let port = match port {
            None => None,
            Some(port) if Self::obfuscated(port) => None,
            Some(port) if !port.is_empty() && port.len() <= 5 && port.bytes().all(|octet| octet.is_ascii_digit()) => Some(port.parse::<u16>().ok()?),
            Some(_) => return None,
        };

        if value.starts_with('[') {
            return name.parse::<std::net::Ipv6Addr>().ok().map(|address| Self::IP(IpAddr::V6(address), port));
        }

        if name.eq_ignore_ascii_case("unknown") {
            return Some(Self::Unknown);
        }

        if Self::obfuscated(name) {
            return Some(Self::Obfuscated(name.to_string()));
        }

        name.parse::<std::net::Ipv4Addr>().ok().map(|address| Self::IP(IpAddr::V4(address), port))
    }

    /// RFC 7239 §6.3: `"_" 1*( ALPHA / DIGIT / "." / "_" / "-" )`.
    pub fn obfuscated(value: &str) -> bool {
        value.len() > 1 && value.starts_with('_') && value.bytes().all(|octet| octet.is_ascii_alphanumeric() || b"._-".contains(&octet))
    }

    /// The address, when the node names one.
    pub fn address(&self) -> Option<IpAddr> {
        match self {
            Self::IP(address, _) => Some(*address),
            _ => None,
        }
    }
}

/// A network, as an address and how many of its leading bits count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IPNetwork {
    /// Any address in the network; the bits past `prefix` are ignored.
    pub address: IpAddr,
    /// How many leading bits name the network: up to 32 for IPv4, 128 for
    /// IPv6.
    pub prefix: u8,
}

impl IPNetwork {
    /// Reads `10.0.0.0/8`, `2001:db8::/32`, or a lone address, which is a
    /// network of one.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for anything else, for a prefix longer
    /// than the address, and for an IPv4-mapped address with a prefix below
    /// 96: `::ffff:10.0.0.0/8` is every IPv4 address and more, where whoever
    /// wrote it meant `10.0.0.0/8`, and as a trusted network would trust
    /// everyone.
    pub fn parse(value: &str) -> Result<Self, Error> {
        let invalid = || Error::Invalid(format!("`{value}` is not an address or a network"));
        let (address, prefix) = match value.trim().split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (value.trim(), None),
        };

        let address: IpAddr = address.parse().map_err(|_| invalid())?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(prefix) if !prefix.is_empty() && prefix.bytes().all(|octet| octet.is_ascii_digit()) => prefix.parse::<u8>().map_err(|_| invalid())?,
            Some(_) => return Err(invalid()),
            None => width,
        };

        let mapped = matches!(address, IpAddr::V6(address) if address.to_ipv4_mapped().is_some());
        if prefix > width || (mapped && prefix < 96) {
            return Err(invalid());
        }

        Ok(Self { address, prefix })
    }

    /// Whether `address` is in the network.
    ///
    /// An IPv4 address mapped into IPv6 (`::ffff:192.0.2.1`), as a socket
    /// bound to `::` reports IPv4 peers, is compared as the IPv4 address it
    /// carries.
    pub fn contains(&self, address: IpAddr) -> bool {
        // A network written in the mapped form (`::ffff:10.0.0.0/104`) counts
        // the 96 bits of the mapping in its prefix. One that ends inside them
        // is compared in full, the address mapped as the network is.
        let (network, prefix, mapped) = match self.address {
            IpAddr::V6(network) => match network.to_ipv4_mapped() {
                Some(carried) if self.prefix >= 96 => (IpAddr::V4(carried), self.prefix - 96, false),
                carried => (self.address, self.prefix, carried.is_some()),
            },
            IpAddr::V4(_) => (self.address, self.prefix, false),
        };
        let address = match address.to_canonical() {
            IpAddr::V4(address) if mapped => IpAddr::V6(address.to_ipv6_mapped()),
            address => address,
        };

        match (network, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let prefix = u32::from(prefix.min(32));
                let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
                u32::from(network) & mask == u32::from(address) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let prefix = u32::from(prefix.min(128));
                let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
                u128::from(network) & mask == u128::from(address) & mask
            }
            _ => false,
        }
    }
}

/// Which forwarding fields the trusted proxies write, and so the only ones
/// [`TrustedProxies::resolve`] reads.
///
/// A proxy appends to the field it writes and passes every other through as
/// the client sent it, so reading any field but that one believes the
/// client. The choice is the operator's to make, once, for the proxies they
/// run: it is never made from what a request carries.
#[repr(u8)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ForwardingFields {
    /// `X-Forwarded-For`, with `X-Forwarded-Proto` and `X-Forwarded-Host`:
    /// what nginx, HAProxy, Envoy and most load balancers write. The default.
    #[default]
    XForwarded = 0,
    /// `Forwarded` (RFC 7239).
    Forwarded = 1,
}

/// The proxies whose forwarding fields are believed.
///
/// Empty by default, which believes nobody: [`TrustedProxies::resolve`]
/// then reports the peer itself, whatever the request says. Only list
/// proxies that append to [`TrustedProxies::fields`] themselves; one that
/// passes a client's own field through untouched lets that client claim any
/// address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedProxies {
    /// The networks the trusted proxies connect from.
    pub networks: Vec<IPNetwork>,
    /// Whether a peer on a Unix socket, which has no address, is a trusted
    /// proxy. Only a process on this machine can be one, and only one the
    /// socket's mode lets in. Off by default.
    pub unix: bool,
    /// The most forwarding elements (or `X-Forwarded-For` entries) read from
    /// one request, counted from the nearest hop. Entries further out are
    /// not read. [`Forwarded::MAX_ELEMENTS`] by default.
    pub max_hops: usize,
    /// The fields the trusted proxies write;
    /// [`ForwardingFields::XForwarded`] by default.
    pub fields: ForwardingFields,
}

impl Default for TrustedProxies {
    fn default() -> Self {
        Self { networks: Vec::new(), unix: false, max_hops: Forwarded::MAX_ELEMENTS, fields: ForwardingFields::default() }
    }
}

/// Who a request came from, as [`TrustedProxies::resolve`] works it out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForwardedClient {
    /// The client's address; `None` when the nearest untrusted hop is not
    /// an address (`unknown`, an obfuscated name, or nothing at all), when
    /// it lies beyond the hops read or beyond an entry that does not parse,
    /// and for a peer on a Unix socket that forwarded nothing.
    pub address: Option<IpAddr>,
    /// The client's port, when a trusted proxy reported one.
    pub port: Option<u16>,
    /// The scheme the client used, when a trusted proxy reported one.
    pub proto: Option<String>,
    /// The `Host` the client asked for, when a trusted proxy reported one.
    pub host: Option<String>,
    /// How many hops were read; zero when the fields were not, or when the
    /// nearest does not parse.
    pub hops: usize,
}

impl TrustedProxies {
    /// Trusts the networks listed, each as [`IPNetwork::parse`] reads it.
    ///
    /// # Errors
    ///
    /// As [`IPNetwork::parse`].
    pub fn parse<S: AsRef<str>>(networks: &[S]) -> Result<Self, Error> {
        let networks = networks.iter().map(|network| IPNetwork::parse(network.as_ref())).collect::<Result<Vec<_>, _>>()?;
        Ok(Self { networks, ..Self::default() })
    }

    /// Whether a peer is a trusted proxy: `None` is a Unix socket peer.
    pub fn trusts(&self, peer: Option<IpAddr>) -> bool {
        match peer {
            Some(address) => self.networks.iter().any(|network| network.contains(address)),
            None => self.unix,
        }
    }

    /// [`TrustedProxies::resolve`] for a request a server received.
    pub fn origin(&self, request: &Request) -> ForwardedClient {
        self.resolve(request.client, &request.headers)
    }

    /// Who sent a request received from `peer` with `headers`.
    ///
    /// When `peer` is not trusted, it is the answer, and nothing in the
    /// fields is read. Otherwise [`TrustedProxies::fields`] is walked from
    /// the last hop back, and no other field is looked at. Every hop that is
    /// itself a trusted proxy is passed over, and the first that is not — or
    /// the first entry of all, when every one is trusted — is the client. Its
    /// `proto` and `host` come from the same element; with the older fields,
    /// from `X-Forwarded-Proto` and `X-Forwarded-Host` at the same position
    /// when those lists are as long as `X-Forwarded-For`, and from their last
    /// entry otherwise.
    ///
    /// Only the nearest [`TrustedProxies::max_hops`] entries are read. When
    /// every one of those is a trusted proxy, whoever is further out is not
    /// known, and the address is `None`.
    ///
    /// A trusted peer that sends none of its fields is the client itself.
    /// An entry that does not parse is no address, so the walk that reaches
    /// one ends with a client that is not known (`None`), rather than with
    /// the proxy's own address, which would pass every such request off as
    /// the proxy's. Entries nearer than it are read all the same: whatever a
    /// client writes ahead of what a trusted proxy adds changes nothing.
    pub fn resolve(&self, peer: Option<SocketAddr>, headers: &Headers) -> ForwardedClient {
        let direct = ForwardedClient { address: peer.map(|peer| peer.ip()), port: peer.map(|peer| peer.port()), ..ForwardedClient::default() };

        if !self.trusts(peer.map(|peer| peer.ip())) {
            return direct;
        }

        let read = match self.fields {
            ForwardingFields::Forwarded => self.forwarded(headers),
            ForwardingFields::XForwarded => self.legacy(headers),
        };

        let Some((hops, truncated)) = read else {
            return direct;
        };

        let mut client = ForwardedClient::default();
        for (index, element) in hops.into_iter().enumerate() {
            let node = element.forwarded_for.as_deref().and_then(ForwardedNode::parse);
            let address = node.as_ref().and_then(ForwardedNode::address);
            let port = match node {
                Some(ForwardedNode::IP(_, port)) => port,
                _ => None,
            };

            client = ForwardedClient { address, port, proto: element.proto, host: element.host, hops: index + 1 };

            if !address.is_some_and(|address| self.trusts(Some(address))) {
                return client;
            }
        }

        // Every entry read is a trusted proxy, so the furthest is the client
        // only if nothing lies beyond it: an entry left unread, or one that
        // cannot be read, means whoever sent the request is further out than
        // this end can tell.
        match truncated {
            true => ForwardedClient { hops: client.hops, ..ForwardedClient::default() },
            false => client,
        }
    }

    /// The nearest [`TrustedProxies::max_hops`] elements of `Forwarded`,
    /// nearest first, and whether anything lies beyond them: further
    /// elements, or one that does not parse. `None` when the field is absent
    /// or empty.
    ///
    /// Read from the end, as [`Forwarded::split_last`] explains, and no
    /// further than the first element that does not parse, so what a client
    /// wrote cannot spoil what the proxies added after it.
    fn forwarded(&self, headers: &Headers) -> Option<(Vec<ForwardedElement>, bool)> {
        let keep = self.max_hops.max(1);
        let lines: Vec<&[u8]> = headers.get_all_bytes("forwarded").collect();
        let mut nearest = Vec::new();

        for line in lines.into_iter().rev() {
            let mut rest = Some(line);

            while let Some(value) = rest {
                let (before, element) = Forwarded::split_last(value);
                rest = before;

                let element = std::str::from_utf8(element).ok().and_then(|element| Forwarded::parse(element, 1).ok());
                match element.map(|mut parsed| parsed.pop()) {
                    None => return Some((nearest, true)),
                    Some(Some(_)) if nearest.len() == keep => return Some((nearest, true)),
                    Some(Some(element)) => nearest.push(element),
                    Some(None) => {}
                }
            }
        }

        (!nearest.is_empty()).then_some((nearest, false))
    }

    /// The nearest [`TrustedProxies::max_hops`] entries of `X-Forwarded-For`,
    /// `X-Forwarded-Proto` and `X-Forwarded-Host` as elements, nearest first,
    /// and whether any further out were left unread. `None` when
    /// `X-Forwarded-For` is absent or empty.
    ///
    /// Each entry is read on its own: one that is no address, scheme or host
    /// says nothing, and takes nothing from the entries beside it, which
    /// someone else may have written.
    fn legacy(&self, headers: &Headers) -> Option<(Vec<ForwardedElement>, bool)> {
        let keep = self.max_hops.max(1);

        // Every entry is counted, but only the nearest `keep` are kept, so a
        // long list costs no more memory than a short one.
        let list = |name: &'static str| -> (Vec<&[u8]>, usize) {
            let lines: Vec<&[u8]> = headers.get_all_bytes(name).collect();
            let mut nearest = Vec::new();
            let mut count = 0usize;

            for line in lines.into_iter().rev() {
                for entry in line.rsplit(|octet| *octet == b',').map(<[u8]>::trim_ascii).filter(|entry| !entry.is_empty()) {
                    count += 1;
                    if nearest.len() < keep {
                        nearest.push(entry);
                    }
                }
            }

            (nearest, count)
        };

        let (addresses, count) = list("x-forwarded-for");
        if count == 0 {
            return None;
        }

        let (protos, protos_count) = list("x-forwarded-proto");
        let (hosts, hosts_count) = list("x-forwarded-host");

        // A list as long as X-Forwarded-For lines up with it entry for entry,
        // and was cut to the same nearest entries; any other gives its last.
        let pick = |entries: &[&[u8]], total: usize, index: usize, valid: fn(&str) -> bool| {
            let entry = entries.get(if total == count { index } else { 0 })?;
            std::str::from_utf8(entry).ok().filter(|entry| valid(entry)).map(str::to_string)
        };

        let elements = addresses
            .iter()
            .enumerate()
            .map(|(index, address)| ForwardedElement {
                forwarded_by: None,
                // X-Forwarded-For carries bare IPv6 addresses, which a node
                // would read as an address and a port; bracket them.
                forwarded_for: std::str::from_utf8(address).ok().map(|address| match address.parse::<std::net::Ipv6Addr>() {
                    Ok(_) => format!("[{address}]"),
                    Err(_) => address.to_string(),
                }),
                host: pick(&hosts, hosts_count, index, Forwarded::is_host),
                proto: pick(&protos, protos_count, index, Forwarded::is_scheme).map(|proto| proto.to_ascii_lowercase()),
            })
            .collect();

        Some((elements, count > addresses.len()))
    }
}
