//! Proxying UDP in HTTP (RFC 9298).
//!
//! A client asks a proxy to relay UDP to a target with a request for a
//! `connect-udp` tunnel ([`crate::tunnel`]) to a path the proxy's URI
//! template ([`UDPTemplate`]) builds from the target's host and port; once
//! the proxy accepts, each UDP payload travels as an HTTP Datagram
//! ([`crate::datagram`]) whose Context ID is 0 (RFC 9298 §5).
//!
//! [`ConnectUDP`] builds and checks those requests and responses,
//! [`UDPProxySession`] sends and receives payloads once the tunnel is open,
//! and [`UDPProxyRequest`] is what a server holds while it decides whether
//! to accept. [`UDPForwarder`] is an optional relay a server can run for an
//! accepted request; it sends nowhere [`UDPProxyPolicy`] does not permit,
//! and the default policy permits nothing, so turning it on is a decision
//! about where, and not only whether.

use std::net::{IpAddr, SocketAddr};

use bytes::{Bytes, BytesMut};

use crate::capsule::CapsuleProtocol;
use crate::codecs::percent::Percent;
use crate::codecs::structured::{BareItem, Item};
use crate::codecs::varint::Varint;
use crate::datagram::HTTPDatagrams;
use crate::errors::Error;
use crate::forwarded::IPNetwork;
use crate::helpers::sync::{Lock, Timeout};
use crate::tunnel::Tunnel;
use crate::types::{Headers, Limits, Message, StreamID, Version};
use crate::versions::connection::{AnyConnection, Connection};

/// Where a client wants its UDP relayed: a host and a port (RFC 9298 §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UDPTarget {
    /// A DNS name, or an IP address literal without brackets.
    pub host: String,
    /// The UDP port, never zero.
    pub port: u16,
}

impl UDPTarget {
    /// A target, checked.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a port of zero, and for a host that is
    /// neither an IP address nor a DNS name (letters, digits, hyphens and
    /// dots, no label empty or longer than 63 octets, 253 octets at most).
    pub fn new(host: &str, port: u16) -> Result<Self, Error> {
        let host = host.strip_prefix('[').and_then(|host| host.strip_suffix(']')).unwrap_or(host);

        if port == 0 {
            return Err(Error::Invalid("a UDP target needs a port other than 0".into()));
        }

        if host.parse::<IpAddr>().is_err() && !Self::dns_name(host) {
            return Err(Error::Invalid(format!("{host:?} is neither an IP address nor a DNS name")));
        }

        Ok(Self { host: host.to_ascii_lowercase(), port })
    }

    /// Whether `host` is a DNS name a resolver can be asked for.
    fn dns_name(host: &str) -> bool {
        let host = host.strip_suffix('.').unwrap_or(host);
        !host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label.bytes().all(|octet| octet.is_ascii_alphanumeric() || octet == b'-')
                    && !label.starts_with('-')
                    && !label.ends_with('-')
            })
    }
}

/// One piece of a [`UDPTemplate`].
#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    /// Text that stands for itself.
    Literal(String),
    /// `{name,name}`: a simple string expansion (RFC 6570 §3.2.2).
    Simple(Vec<String>),
    /// `{?name,name}`, a form-style query expansion (RFC 6570 §3.2.8), or
    /// with `continuation`, `{&name,name}`, its continuation (§3.2.9).
    Query {
        /// Whether the expression continues a query rather than starts one.
        continuation: bool,
        /// The variables it names.
        names: Vec<String>,
    },
}

/// The URI template a proxy is reached through (RFC 9298 §2), which names
/// `target_host` and `target_port`.
///
/// The template is held to RFC 9298 §2: a level 3 template at most, of
/// ASCII 0x21 to 0x7E only, whose expressions are simple (`{name}`,
/// RFC 6570 §3.2.2) or form-style query ones (`{?name}` and `{&name}`,
/// §3.2.8 and §3.2.9), and which sit in the path or the query. Variables
/// other than `target_host` and `target_port` may be named; they are
/// undefined, and expand to nothing, as RFC 6570 §3.2.1 says.
///
/// A template may be a whole URI — scheme, authority and a path starting
/// with `/` — which is what a client needs (RFC 9298 §2), or start at its
/// path, which is all a server compares a request against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UDPTemplate {
    text: String,
    pieces: Vec<Piece>,
}

impl UDPTemplate {
    /// The path of the default template (RFC 9298 §3): what a proxy is
    /// reached through when nothing else was configured.
    pub const DEFAULT_PATH: &'static str = "/.well-known/masque/udp/{target_host}/{target_port}/";

    /// Reads a template.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a template that breaks RFC 9298 §2: a
    /// character outside 0x21 to 0x7E, an expression that is not closed or
    /// names a malformed variable, an operator other than none, `?` and `&`
    /// (`+`, `#`, `.`, `/` and `;` are forbidden, and the rest are reserved
    /// by RFC 6570), a level 4 modifier, a fragment, a variable in the scheme
    /// or authority, a URI without a scheme, an authority or a path starting
    /// with `/`, or a template that does not name both `target_host` and
    /// `target_port`.
    pub fn new(text: &str) -> Result<Self, Error> {
        let invalid = |reason: &str| Error::Invalid(format!("URI template {text:?}: {reason}"));

        if text.bytes().any(|octet| !(0x21..=0x7e).contains(&octet)) {
            return Err(invalid("only the ASCII characters 0x21 to 0x7E may appear"));
        }

        let mut pieces = Vec::new();
        let mut rest = text;
        while !rest.is_empty() {
            let literal = rest.find('{').unwrap_or(rest.len());
            if literal > 0 {
                let text = &rest[..literal];
                if text.contains('}') {
                    return Err(invalid("a '}' stands outside an expression"));
                }
                // RFC 9298 §2: an absolute URI, which has no fragment.
                if text.contains('#') {
                    return Err(invalid("a URI template for a UDP proxy carries no fragment"));
                }
                pieces.push(Piece::Literal(text.to_owned()));
                rest = &rest[literal..];
                continue;
            }

            let end = rest.find('}').ok_or_else(|| invalid("an expression is not closed"))?;
            let expression = &rest[1..end];
            if expression.contains('{') {
                return Err(invalid("an expression is not closed"));
            }
            let (operator, names) = match expression.as_bytes().first() {
                Some(b'?' | b'&') => (expression.as_bytes()[0], &expression[1..]),
                Some(b'+' | b'#' | b'.' | b'/' | b';') => return Err(invalid("RFC 9298 §2 forbids the +, #, ., / and ; operators")),
                Some(b'=' | b',' | b'!' | b'@' | b'|') => return Err(invalid("RFC 6570 reserves the =, ,, !, @ and | operators")),
                _ => (b'\0', expression),
            };
            let names: Vec<String> = names.split(',').map(str::to_owned).collect();
            if names.iter().any(|name| name.ends_with('*') || name.contains(':')) {
                return Err(invalid("RFC 9298 §2 allows a level 3 template at most, and prefix and explode modifiers are level 4"));
            }
            if !names.iter().all(|name| Self::varname(name)) {
                return Err(invalid("a variable name is malformed (RFC 6570 §2.3)"));
            }
            pieces.push(match operator {
                b'?' => Piece::Query { continuation: false, names },
                b'&' => Piece::Query { continuation: true, names },
                _ => Piece::Simple(names),
            });
            rest = &rest[end + 1..];
        }

        // RFC 9298 §2: absolute, with a scheme, an authority and a path
        // starting with "/", and every variable in the path or the query.
        // A template that starts at its path is what a server compares.
        if !text.starts_with('/') {
            let Some(Piece::Literal(first)) = pieces.first() else {
                return Err(invalid("it needs a scheme and an authority, or to start with '/'"));
            };
            let Some((scheme, after)) = first.split_once("://") else {
                return Err(invalid("it needs a scheme and an authority, or to start with '/'"));
            };
            if !Self::scheme(scheme) {
                return Err(invalid("the scheme is malformed"));
            }
            let Some(slash) = after.find('/') else {
                return Err(invalid("variables belong in the path or the query, and the path must start with '/'"));
            };
            let authority = &after[..slash];
            if authority.is_empty() || authority.contains('?') {
                return Err(invalid("the authority is empty, or the URI has no path"));
            }
        }

        let named = |wanted: &str| {
            pieces.iter().any(|piece| match piece {
                Piece::Simple(names) | Piece::Query { names, .. } => names.iter().any(|name| name == wanted),
                Piece::Literal(_) => false,
            })
        };
        if !named("target_host") || !named("target_port") {
            return Err(invalid("target_host and target_port must both appear"));
        }

        Ok(Self { text: text.to_owned(), pieces })
    }

    /// The template as it was written.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Whether the template is a whole URI, as a client needs, rather than
    /// a path.
    pub fn is_absolute(&self) -> bool {
        !self.text.starts_with('/')
    }

    /// The URI the template makes for `target`: the host percent-encoded
    /// as RFC 6570 encodes a value, so an IPv6 address's colons become
    /// `%3A` (RFC 9298 §2). Variables other than `target_host` and
    /// `target_port` are undefined and expand to nothing (RFC 6570 §3.2.1).
    pub fn expand(&self, target: &UDPTarget) -> String {
        let value = |name: &str| match name {
            "target_host" => Some(Percent::encode(target.host.as_bytes(), Self::unreserved)),
            "target_port" => Some(target.port.to_string()),
            _ => None,
        };

        let mut out = String::new();
        for piece in &self.pieces {
            match piece {
                Piece::Literal(text) => out.push_str(text),
                Piece::Simple(names) => {
                    for (index, value) in names.iter().filter_map(|name| value(name)).enumerate() {
                        if index > 0 {
                            out.push(',');
                        }
                        out.push_str(&value);
                    }
                }
                Piece::Query { continuation, names } => {
                    for (index, (name, value)) in names.iter().filter_map(|name| value(name).map(|value| (name, value))).enumerate() {
                        out.push(Self::lead(*continuation || index > 0));
                        out.push_str(name);
                        out.push('=');
                        out.push_str(&value);
                    }
                }
            }
        }
        out
    }

    /// The target a request's `target` (its path and query) names under
    /// this template, or `None` when it does not fit it.
    ///
    /// Only the part of the template from its path on is compared, so a
    /// whole URI and a path match alike.
    pub fn matches(&self, target: &str) -> Option<UDPTarget> {
        let mut host: Option<String> = None;
        let mut port: Option<String> = None;
        // Records a value read for `name`, failing when the variable was
        // already read with a different one; undefined ones are skipped.
        let mut set = |name: &str, value: String| {
            let slot = match name {
                "target_host" => &mut host,
                "target_port" => &mut port,
                _ => return Some(()),
            };
            match slot {
                Some(held) if *held != value => None,
                _ => {
                    *slot = Some(value);
                    Some(())
                }
            }
        };
        let mut rest = target;
        let mut in_query = false;

        let pieces = self.path_pieces();
        for (index, piece) in pieces.iter().enumerate() {
            // A value runs to the next literal or query expression, or else
            // to the query when it is in the path, or to the end. It holds
            // no '?' or '&' itself, which expansion percent-encodes (RFC
            // 6570 §3.2.2, §3.2.8, §3.2.9).
            let stop = |rest: &str, in_query: bool| match pieces.get(index + 1) {
                Some(Piece::Literal(next)) => rest.find(next.as_str()),
                Some(Piece::Query { continuation, .. }) => rest.find(Self::lead(*continuation)),
                _ if in_query => Some(rest.len()),
                _ => Some(rest.find('?').unwrap_or(rest.len())),
            };

            match piece {
                Piece::Literal(text) => {
                    rest = rest.strip_prefix(text.as_str())?;
                    in_query |= text.contains('?');
                }
                Piece::Simple(names) => {
                    let (value, after) = rest.split_at(stop(rest, in_query)?);
                    let mut values = value.split(',');
                    for name in names.iter().filter(|name| Self::defined(name)) {
                        let value = values.next().filter(|value| !value.is_empty() && !value.contains('/'))?;
                        set(name, Percent::decode_text(value))?;
                    }
                    if values.next().is_some() {
                        return None;
                    }
                    rest = after;
                }
                Piece::Query { continuation, names } => {
                    let query = rest.strip_prefix(Self::lead(*continuation))?;
                    let (query, after) = query.split_at(stop(query, true)?);
                    for (name, value) in crate::codecs::percent::Form::parse(query) {
                        if names.contains(&name) {
                            set(&name, value)?;
                        }
                    }
                    in_query = true;
                    rest = after;
                }
            }
        }

        if !rest.is_empty() {
            return None;
        }

        let port = port?;
        if port.is_empty() || !port.bytes().all(|octet| octet.is_ascii_digit()) {
            return None;
        }
        UDPTarget::new(&host?, port.parse().ok()?).ok()
    }

    /// The pieces a request's target is read against: those from the path on,
    /// since a target carries no scheme or authority, but for expressions
    /// whose every variable is undefined, which expand to nothing (RFC 6570
    /// §3.2.1).
    ///
    /// A query expression and the continuations right after it are one piece:
    /// `{?a}{&b}` expands to what `{?a,b}` does (§3.2.8, §3.2.9).
    fn path_pieces(&self) -> Vec<Piece> {
        let mut pieces = self.pieces.clone();
        if let Some(Piece::Literal(first)) = pieces.first_mut()
            && let Some(after_scheme) = first.find("://").map(|at| at + 3)
        {
            match first[after_scheme..].find('/') {
                Some(slash) => *first = first[after_scheme + slash..].to_owned(),
                None => *first = String::new(),
            }
        }
        pieces.retain(|piece| match piece {
            Piece::Literal(text) => !text.is_empty(),
            Piece::Simple(names) | Piece::Query { names, .. } => names.iter().any(|name| Self::defined(name)),
        });
        pieces.dedup_by(|next, piece| match (piece, next) {
            (Piece::Query { names, .. }, Piece::Query { continuation: true, names: more }) => {
                names.append(more);
                true
            }
            _ => false,
        });
        pieces
    }

    /// What a query expression expands to first: `&` for a continuation
    /// (RFC 6570 §3.2.9), and `?` otherwise (§3.2.8).
    fn lead(continuation: bool) -> char {
        if continuation { '&' } else { '?' }
    }

    /// Whether `name` is one of the variables a template is expanded with.
    fn defined(name: &str) -> bool {
        name == "target_host" || name == "target_port"
    }

    /// Whether `name` is an RFC 6570 §2.3 `varname`: `varchar`s — letters,
    /// digits, `_` and percent-encoded octets — with single dots between.
    fn varname(name: &str) -> bool {
        let octets = name.as_bytes();
        let mut index = 0;
        let mut after_dot = true;
        while index < octets.len() {
            match octets[index] {
                b'.' if !after_dot => after_dot = true,
                b'%' if octets.get(index + 1..index + 3).is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit)) => {
                    index += 2;
                    after_dot = false;
                }
                octet if octet.is_ascii_alphanumeric() || octet == b'_' => after_dot = false,
                _ => return false,
            }
            index += 1;
        }
        !after_dot
    }

    /// Whether `scheme` is an RFC 3986 §3.1 scheme: a letter, then
    /// letters, digits, `+`, `-` and `.`.
    fn scheme(scheme: &str) -> bool {
        scheme.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            && scheme.bytes().all(|octet| octet.is_ascii_alphanumeric() || matches!(octet, b'+' | b'-' | b'.'))
    }

    /// RFC 3986 §2.3's unreserved characters, which RFC 6570 leaves as they
    /// are in a simple expansion.
    fn unreserved(octet: u8) -> bool {
        octet.is_ascii_alphanumeric() || matches!(octet, b'-' | b'.' | b'_' | b'~')
    }
}

impl Default for UDPTemplate {
    /// The template of [`UDPTemplate::DEFAULT_PATH`].
    fn default() -> Self {
        Self::new(Self::DEFAULT_PATH).expect("the default template is valid")
    }
}

/// The requests and responses of RFC 9298 §3.
pub struct ConnectUDP;

impl ConnectUDP {
    /// The protocol a UDP proxying tunnel is asked for under (RFC 9298 §3).
    pub const PROTOCOL: &'static str = "connect-udp";
    /// The Context ID UDP payloads travel under (RFC 9298 §4).
    pub const CONTEXT_UDP: u64 = 0;

    /// The longest UDP payload a datagram may carry under Context ID 0
    /// (RFC 9298 §5): a UDP datagram's 16-bit length less its 8-octet
    /// header (RFC 768).
    pub const MAX_PAYLOAD: usize = 65_527;

    /// The request that asks the proxy at `authority` to relay UDP to
    /// `target`, at the path `template` makes for it, announcing the
    /// Capsule Protocol (RFC 9298 §3).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a template that is not a whole URI:
    /// RFC 9298 §2 has a client refuse it without sending anything; and
    /// otherwise as [`Tunnel::request`].
    pub fn request(template: &UDPTemplate, authority: &str, target: &UDPTarget, version: Version) -> Result<Message, Error> {
        if !template.is_absolute() {
            return Err(Error::Invalid(format!("URI template {:?}: a client needs a whole URI (RFC 9298 §2)", template.as_str())));
        }

        let mut path = template.expand(target);
        if let Some(after_scheme) = path.find("://").map(|at| at + 3) {
            path = match path[after_scheme..].find('/') {
                Some(slash) => path[after_scheme + slash..].to_owned(),
                None => "/".to_owned(),
            };
        }

        let mut request = Tunnel::request(Self::PROTOCOL, authority, &path, version)?;
        CapsuleProtocol::announce(&mut request.headers);
        Ok(request)
    }

    /// Checks a request for a UDP proxying tunnel and returns the target it
    /// names under `template`.
    ///
    /// The Capsule Protocol is not required to be announced: RFC 9298 §3
    /// says a client sends it, and the tunnel uses capsules either way.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the request asks for no
    /// `connect-udp` tunnel, or carries `Content-Length`, `Content-Type` or
    /// `Transfer-Encoding`, which a request starting the Capsule Protocol
    /// may not (RFC 9297 §3.2); and [`Error::Invalid`] when its target does
    /// not fit `template` or names no usable host and port.
    pub fn verify_request(request: &Message, template: &UDPTemplate) -> Result<UDPTarget, Error> {
        let asked = Tunnel::requested(request).is_some_and(|protocol| protocol.eq_ignore_ascii_case(Self::PROTOCOL));
        if !asked {
            return Err(Error::Protocol("the request asks for no connect-udp tunnel".into()));
        }
        CapsuleProtocol::check(request)?;

        let target = request.target.as_deref().unwrap_or("");
        template.matches(target).ok_or_else(|| Error::Invalid(format!("{target:?} names no UDP target under {:?}", template.as_str())))
    }

    /// Checks the answer to a request for a UDP proxying tunnel: it must
    /// accept the tunnel as [`Tunnel::verify_response`] says, and may start
    /// the Capsule Protocol (RFC 9298 §3.3, §3.5).
    ///
    /// # Errors
    ///
    /// As [`Tunnel::verify_response`] and [`CapsuleProtocol::check`]: the
    /// client then treats the attempt as failed and aborts it.
    pub fn verify_response(response: &Message) -> Result<(), Error> {
        Tunnel::verify_response(response, Self::PROTOCOL)?;
        CapsuleProtocol::check(response)
    }

    /// The answer that accepts `request`, announcing the Capsule Protocol.
    ///
    /// # Errors
    ///
    /// As [`Tunnel::response`].
    pub fn response(request: &Message) -> Result<Message, Error> {
        let mut response = Tunnel::response(request)?;
        CapsuleProtocol::announce(&mut response.headers);
        Ok(response)
    }
}

/// An open UDP proxying tunnel, from either end: what one end sends, the
/// other receives (RFC 9298 §5).
pub struct UDPProxySession {
    datagrams: HTTPDatagrams,
    target: UDPTarget,
}

impl UDPProxySession {
    /// A session over `datagrams`, relaying to `target`.
    pub fn new(datagrams: HTTPDatagrams, target: UDPTarget) -> Self {
        Self { datagrams, target }
    }

    /// Where the UDP is relayed.
    pub fn target(&self) -> &UDPTarget {
        &self.target
    }

    /// Whether payloads can travel outside the stream, in QUIC DATAGRAM
    /// frames; see [`HTTPDatagrams::unreliable`].
    pub fn unreliable(&self) -> bool {
        self.datagrams.unreliable()
    }

    /// Sends one UDP payload, under Context ID 0.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a payload longer than
    /// [`ConnectUDP::MAX_PAYLOAD`], which RFC 9298 §5 forbids sending, and
    /// otherwise as [`HTTPDatagrams::send`].
    pub async fn send(&self, payload: &[u8]) -> Result<(), Error> {
        self.datagrams.send(Self::datagram(payload)?).await
    }

    /// Sends one UDP payload, under Context ID 0, as a proxy relays one
    /// from its target: one longer than [`Limits::max_datagram_size`] allows
    /// is dropped, and so, when the tunnel uses QUIC DATAGRAM frames, is one
    /// that will not fit a frame, rather than sent in a DATAGRAM capsule, as
    /// RFC 9298 §6.1 asks of a proxy. Returns whether it was sent; see
    /// [`HTTPDatagrams::send_or_drop`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a payload longer than
    /// [`ConnectUDP::MAX_PAYLOAD`], and otherwise as
    /// [`HTTPDatagrams::send_or_drop`].
    pub async fn send_or_drop(&self, payload: &[u8]) -> Result<bool, Error> {
        self.datagrams.send_or_drop(Self::datagram(payload)?).await
    }

    /// The HTTP Datagram that carries `payload` under Context ID 0.
    fn datagram(payload: &[u8]) -> Result<Bytes, Error> {
        if payload.len() > ConnectUDP::MAX_PAYLOAD {
            return Err(Error::Invalid(format!("a UDP payload of {} octets is longer than {} (RFC 9298 §5)", payload.len(), ConnectUDP::MAX_PAYLOAD)));
        }
        let mut datagram = BytesMut::with_capacity(1 + payload.len());
        Varint::encode(&mut datagram, ConnectUDP::CONTEXT_UDP);
        datagram.extend_from_slice(payload);
        Ok(datagram.freeze())
    }

    /// The next UDP payload, or `None` once the tunnel has closed.
    ///
    /// A datagram under any Context ID but 0, or with none, is dropped:
    /// RFC 9298 §5 leaves the others to extensions, and this end has
    /// registered none.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for a payload under Context ID 0 longer
    /// than [`ConnectUDP::MAX_PAYLOAD`], after aborting the tunnel's stream
    /// as RFC 9298 §5 requires ([`HTTPDatagrams::abort`]); and otherwise as
    /// [`HTTPDatagrams::receive`].
    pub async fn receive(&self) -> Result<Option<Bytes>, Error> {
        loop {
            let Some(datagram) = self.datagrams.receive().await? else {
                return Ok(None);
            };

            let (consumed, context) = Varint::decode(&datagram);
            if consumed == 0 || context != ConnectUDP::CONTEXT_UDP {
                continue;
            }

            let payload = datagram.slice(consumed..);
            if payload.len() > ConnectUDP::MAX_PAYLOAD {
                self.datagrams.abort().await;
                return Err(Error::Protocol(format!("a UDP payload of {} octets is longer than {} (RFC 9298 §5)", payload.len(), ConnectUDP::MAX_PAYLOAD)));
            }
            return Ok(Some(payload));
        }
    }

    /// Closes the tunnel in this direction.
    ///
    /// # Errors
    ///
    /// As [`HTTPDatagrams::close`].
    pub async fn close(&self) -> Result<(), Error> {
        self.datagrams.close().await
    }

    /// Ends the tunnel at once, whatever the peer is doing; see
    /// [`HTTPDatagrams::abort`].
    pub async fn abort(&self) {
        self.datagrams.abort().await;
    }
}

/// A request for a UDP proxying tunnel a server holds while it decides:
/// what [`crate::Handler::on_udp_proxy`] is given.
///
/// Dropping it unanswered refuses the request with `500`, as a handler that
/// failed would.
pub struct UDPProxyRequest {
    connection: Option<AnyConnection>,
    request: Message,
    target: UDPTarget,
    limits: Limits,
}

impl UDPProxyRequest {
    /// A request on `connection`, already checked with
    /// [`ConnectUDP::verify_request`] to name `target`.
    pub fn new(connection: AnyConnection, request: Message, target: UDPTarget, limits: Limits) -> Self {
        Self { connection: Some(connection), request, target, limits }
    }

    /// The request, for its fields and its client.
    pub fn request(&self) -> &Message {
        &self.request
    }

    /// Where the client wants its UDP relayed.
    pub fn target(&self) -> &UDPTarget {
        &self.target
    }

    /// Accepts, and opens the tunnel.
    ///
    /// # Errors
    ///
    /// As [`AnyConnection::accept_tunnel`] and [`HTTPDatagrams::open`].
    pub async fn accept(mut self) -> Result<UDPProxySession, Error> {
        let connection = self.connection.take().ok_or(Error::Closed)?;
        let shared = connection.share();
        let stream_id: Option<StreamID> = self.request.stream_id;
        let response = ConnectUDP::response(&self.request)?;

        let (transport, buffered) = connection.accept_tunnel(&mut self.request, response).await?;
        let datagrams = HTTPDatagrams::open(transport, buffered, shared, stream_id, &self.limits).await?;
        Ok(UDPProxySession::new(datagrams, self.target.clone()))
    }

    /// Refuses with `status`, which should be a 4xx or 5xx; over HTTP/1.1
    /// the connection then closes, since the client may already be sending
    /// what it meant for the tunnel.
    ///
    /// # Errors
    ///
    /// As [`Connection::send`].
    pub async fn refuse(self, status: u16) -> Result<(), Error> {
        self.refuse_with(status, Headers::new()).await
    }

    /// [`UDPProxyRequest::refuse`], with `headers` on the response — a
    /// `Proxy-Status` saying why, for one ([`UDPForwarder::proxy_status`]).
    ///
    /// # Errors
    ///
    /// As [`Connection::send`].
    pub async fn refuse_with(mut self, status: u16, headers: Headers) -> Result<(), Error> {
        let Some(connection) = self.connection.take() else {
            return Ok(());
        };
        Self::answer(connection, &self.request, status, headers).await
    }

    async fn answer(mut connection: AnyConnection, request: &Message, status: u16, headers: Headers) -> Result<(), Error> {
        let mut response = Message::response(status, connection.version());
        response.headers = headers;
        response.stream_id = request.stream_id;
        // Over HTTP/2 and HTTP/3 the refusal ends its own stream, and the
        // connection carries others.
        let closing = connection.version().major() == 1;
        if closing {
            response.headers.set("connection", "close");
        }
        connection.send(response).await?;
        if closing {
            connection.close().await;
        }
        Ok(())
    }
}

impl Drop for UDPProxyRequest {
    fn drop(&mut self) {
        let Some(connection) = self.connection.take() else {
            return;
        };
        let request = std::mem::replace(&mut self.request, Message::new(Version::V1_1));
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = Self::answer(connection, &request, 500, Headers::new()).await;
            });
        }
    }
}

/// Where a [`UDPForwarder`] may send.
///
/// An address is permitted when no network in `deny` holds it and one in
/// `allow` does; one in the ranges [`UDPProxyPolicy::internal`] names —
/// loopback, private, link-local and the like — only when `allow_internal`
/// is set as well. The default permits nothing, and
/// [`UDPProxyPolicy::internet`] everything outside those ranges.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UDPProxyPolicy {
    /// The networks that may be sent to.
    pub allow: Vec<IPNetwork>,
    /// The networks that may never be sent to, whatever `allow` says.
    pub deny: Vec<IPNetwork>,
    /// Whether an address in an internal range may be permitted by `allow`.
    pub allow_internal: bool,
}

impl UDPProxyPolicy {
    /// Every address outside the internal ranges: the policy of a proxy to
    /// the public Internet.
    pub fn internet() -> Self {
        let any = |address: IpAddr| IPNetwork { address, prefix: 0 };
        Self { allow: vec![any(IpAddr::from([0, 0, 0, 0])), any(IpAddr::from([0u16; 8]))], deny: Vec::new(), allow_internal: false }
    }

    /// Whether `address` is in a range a proxy would reach only from the
    /// inside, or that is reachable nowhere: the blocks the IANA IPv4 and
    /// IPv6 Special-Purpose Address Registries mark as not globally
    /// reachable, and a few more held back as well.
    ///
    /// For IPv4: unspecified and "this network" (0.0.0.0/8), loopback,
    /// private (RFC 1918), shared (RFC 6598), link-local, IETF protocol
    /// assignments (192.0.0.0/24), documentation, the deprecated 6to4
    /// relay anycast block (192.88.99.0/24), benchmarking, multicast,
    /// reserved (240.0.0.0/4) and broadcast.
    ///
    /// For IPv6: unspecified, loopback, the discard-only and dummy prefixes
    /// (100::/64, 100:0:0:1::/64), IETF protocol assignments (2001::/23,
    /// Teredo and ORCHID among them, whose globally reachable anycast
    /// entries are held back with the rest), documentation (2001:db8::/32,
    /// 3fff::/20), NAT64 (64:ff9b::/32, both the well-known and the
    /// local-use prefixes), SRv6 SIDs (5f00::/16), unique-local, link-local,
    /// the deprecated site-local block (fec0::/10) and multicast.
    ///
    /// An IPv4 address carried in IPv6 is judged as the IPv4 address it
    /// carries: IPv4-mapped (::ffff:0:0/96), IPv4-translated
    /// (::ffff:0:0:0/96), the deprecated IPv4-compatible block (::/96) and
    /// 6to4 (2002::/16).
    pub fn internal(address: IpAddr) -> bool {
        match address.to_canonical() {
            IpAddr::V4(v4) => {
                let [a, b, c, _] = v4.octets();
                v4.is_unspecified()
                    || v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || v4.is_documentation()
                    || a == 0
                    || (a == 100 && (64..128).contains(&b))
                    || (a == 192 && b == 0 && c == 0)
                    || (a == 192 && b == 88 && c == 99)
                    || (a == 198 && (18..20).contains(&b))
                    || a >= 240
            }
            IpAddr::V6(v6) => {
                let segments = v6.segments();
                let [first, second, third, fourth, ..] = segments;
                let [.., seventh, eighth] = segments;
                let embedded = |high: u16, low: u16| Self::internal(IpAddr::from(std::net::Ipv4Addr::from((u32::from(high) << 16) | u32::from(low))));

                // ::/96, IPv4-compatible (RFC 4291 §2.5.5.1), which holds
                // :: and ::1 as well.
                if segments[..6] == [0; 6] {
                    return embedded(seventh, eighth);
                }
                // ::ffff:0:0:0/96, IPv4-translated (RFC 2765 §2.1).
                if segments[..5] == [0, 0, 0, 0, 0xffff] {
                    return embedded(seventh, eighth);
                }
                // 2002::/16, 6to4 (RFC 3056 §2): the IPv4 address follows.
                if first == 0x2002 {
                    return embedded(second, third);
                }

                v6.is_multicast()
                    || (first & 0xfe00) == 0xfc00
                    || (first & 0xffc0) == 0xfe80
                    || (first & 0xffc0) == 0xfec0
                    || (first == 0x0100 && second == 0 && third == 0 && fourth <= 1)
                    || (first == 0x2001 && second < 0x0200)
                    || (first == 0x2001 && second == 0x0db8)
                    || (first == 0x3fff && second < 0x1000)
                    || (first == 0x0064 && second == 0xff9b)
                    || first == 0x5f00
            }
        }
    }

    /// Whether `address` may be sent to.
    pub fn permits(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        if self.deny.iter().any(|network| network.contains(address)) {
            return false;
        }
        if Self::internal(address) && !self.allow_internal {
            return false;
        }
        self.allow.iter().any(|network| network.contains(address))
    }
}

/// A relay between an accepted UDP proxying tunnel and the target it names.
///
/// It is used only when a handler calls it: nothing in the server forwards
/// UDP on its own.
#[derive(Debug, Clone)]
pub struct UDPForwarder {
    /// Where it may send.
    pub policy: UDPProxyPolicy,
    /// In seconds, how long the relay waits without anything to relay before
    /// it closes the tunnel (0, or a value too large for a timer, waits
    /// forever); [`UDPForwarder::IDLE_TIMEOUT`] unless set.
    pub idle_timeout: f64,
}

impl Default for UDPForwarder {
    /// A forwarder that sends nowhere, since the default policy permits
    /// nothing.
    fn default() -> Self {
        Self::new(UDPProxyPolicy::default())
    }
}

impl UDPForwarder {
    /// The longest UDP payload the relay reads from its target:
    /// [`ConnectUDP::MAX_PAYLOAD`], which over IPv6 a datagram can carry.
    pub const MAX_PAYLOAD: usize = ConnectUDP::MAX_PAYLOAD;

    /// How long, in seconds, a relay is held with nothing to relay unless
    /// set otherwise: a socket and a stream are held for every one, and a
    /// client that goes away without closing its tunnel should not hold
    /// them for ever. Two minutes, the least RFC 9298 §3.1 advises.
    pub const IDLE_TIMEOUT: f64 = 120.0;

    /// A forwarder that sends only where `policy` permits.
    pub fn new(policy: UDPProxyPolicy) -> Self {
        Self { policy, idle_timeout: Self::IDLE_TIMEOUT }
    }

    /// How long, in seconds, a name is given to resolve: what a system's
    /// resolver spends on two servers that do not answer, at the usual five
    /// seconds each.
    pub const RESOLVE_TIMEOUT: f64 = 10.0;

    /// How many names every forwarder of the process resolves at once; one
    /// more waits its turn, within [`UDPForwarder::RESOLVE_TIMEOUT`].
    ///
    /// The system's resolver holds a thread until it is done, whoever has
    /// given up on it, and the runtime has a few hundred for everything that
    /// blocks. Without a ceiling, clients naming hosts whose servers do not
    /// answer could take them all.
    pub const MAX_RESOLVING: usize = 64;

    /// Resolves `target` and returns the addresses `policy` permits, in the
    /// order the resolver prefers them.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the name does not resolve, or resolves to
    /// no address, [`Error::Timeout`] when it takes longer than
    /// [`UDPForwarder::RESOLVE_TIMEOUT`], and [`Error::Invalid`] when no
    /// address it resolves to is permitted.
    pub async fn addresses(&self, target: &UDPTarget) -> Result<Vec<SocketAddr>, Error> {
        static RESOLVING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(UDPForwarder::MAX_RESOLVING);

        let resolved = match target.host.parse::<IpAddr>() {
            Ok(address) => vec![SocketAddr::new(address, target.port)],
            Err(_) => {
                let (host, port) = (target.host.clone(), target.port);
                let lookup = async {
                    let permit = RESOLVING.acquire().await;
                    // On a task of its own, so the permit is held for as long
                    // as the thread is, even once the wait is given up.
                    let lookup = tokio::spawn(async move {
                        let _permit = permit;
                        tokio::net::lookup_host((host, port)).await.map(Vec::from_iter)
                    });
                    lookup.await.map_err(std::io::Error::other)?
                };
                Timeout::within(Self::RESOLVE_TIMEOUT, lookup).await??
            }
        };
        if resolved.is_empty() {
            return Err(Error::IO(std::io::Error::new(std::io::ErrorKind::NotFound, format!("{} resolves to no address", target.host))));
        }

        let permitted: Vec<SocketAddr> = resolved.into_iter().filter(|address| self.policy.permits(address.ip())).collect();
        if permitted.is_empty() {
            return Err(Error::Invalid(format!("no address of {} is permitted", target.host)));
        }
        Ok(permitted)
    }

    /// Resolves `target` and takes the first address `policy` permits.
    ///
    /// # Errors
    ///
    /// As [`UDPForwarder::addresses`].
    pub async fn resolve(&self, target: &UDPTarget) -> Result<SocketAddr, Error> {
        self.addresses(target).await.map(|addresses| addresses[0])
    }

    /// A UDP socket connected to `address`, that never has the IP layer
    /// fragment what it sends; see [`UDPForwarder::unfragmented`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the socket cannot be made or connected.
    pub async fn open(address: SocketAddr) -> Result<tokio::net::UdpSocket, Error> {
        let local: SocketAddr = match address {
            SocketAddr::V4(_) => (IpAddr::from([0, 0, 0, 0]), 0).into(),
            SocketAddr::V6(_) => (IpAddr::from([0u16; 8]), 0).into(),
        };
        let socket = tokio::net::UdpSocket::bind(local).await?;
        // RFC 9298 §3.1 asks for DF only where it can be set: a system
        // without the option still relays.
        let _ = Self::unfragmented(&socket);
        socket.connect(address).await?;
        Ok(socket)
    }

    /// A socket to the first of `addresses` one can be opened to: a name may
    /// resolve to an address of a version this host has no route for.
    ///
    /// # Errors
    ///
    /// As [`UDPForwarder::open`] for the last address, and [`Error::Invalid`]
    /// when there is none.
    pub async fn open_any(addresses: &[SocketAddr]) -> Result<tokio::net::UdpSocket, Error> {
        let mut outcome = Err(Error::Invalid("there is no address to open a socket to".into()));
        for address in addresses {
            outcome = Self::open(*address).await;
            if outcome.is_ok() {
                break;
            }
        }
        outcome
    }

    /// Resolves `target` and opens a socket to the first address
    /// [`UDPForwarder::addresses`] gives that one can be opened to.
    ///
    /// # Errors
    ///
    /// As [`UDPForwarder::addresses`] and [`UDPForwarder::open_any`].
    pub async fn connect(&self, target: &UDPTarget) -> Result<tokio::net::UdpSocket, Error> {
        Self::open_any(&self.addresses(target).await?).await
    }

    /// Has the kernel send `socket`'s datagrams whole or not at all: never
    /// fragmented at the IP layer, and over IPv4 with the Don't Fragment
    /// bit set (RFC 9298 §3.1). A datagram longer than the path allows is
    /// then refused with `EMSGSIZE`, which [`UDPForwarder::forward`] drops
    /// silently, as the RFC says.
    ///
    /// `IP_MTU_DISCOVER` and `IPV6_MTU_DISCOVER` set to `PMTUDISC_DO` on
    /// Linux and Android, `IP_DONTFRAG` and `IPV6_DONTFRAG` on Apple's
    /// systems and FreeBSD, and `IPV6_DONTFRAG` alone on the other BSDs.
    /// An IPv6 socket gets the IPv4 option as well where there is one, for
    /// an IPv4-mapped peer.
    ///
    /// # Errors
    ///
    /// Returns the error of the first option the kernel refuses, and
    /// [`std::io::ErrorKind::Unsupported`] on a system with none of them.
    pub fn unfragmented(socket: &tokio::net::UdpSocket) -> std::io::Result<()> {
        let v6 = socket.local_addr()?.is_ipv6();

        // The option, and the value it is set to, for each version.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let (v4_option, v6_option) = (Some((libc::IP_MTU_DISCOVER, libc::IP_PMTUDISC_DO)), Some((libc::IPV6_MTU_DISCOVER, libc::IPV6_PMTUDISC_DO)));
        #[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
        let (v4_option, v6_option) = (Some((libc::IP_DONTFRAG, 1)), Some((libc::IPV6_DONTFRAG, 1)));
        #[cfg(any(target_os = "netbsd", target_os = "openbsd", target_os = "dragonfly"))]
        let (v4_option, v6_option) = (None::<(i32, i32)>, Some((libc::IPV6_DONTFRAG, 1)));
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        )))]
        let (v4_option, v6_option) = (None::<(i32, i32)>, None::<(i32, i32)>);

        use std::os::fd::AsRawFd;

        let set = |level: i32, (name, value): (i32, i32)| {
            // SAFETY: `value` lives for the call, and its size is the
            // length passed; the descriptor is the socket's own, open
            // for as long as `socket` is borrowed.
            let done =
                unsafe { libc::setsockopt(socket.as_raw_fd(), level, name, (&value as *const i32).cast(), std::mem::size_of::<i32>() as libc::socklen_t) };
            if done == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
        };

        match (v6, v4_option, v6_option) {
            (false, Some(v4), _) => set(libc::IPPROTO_IP, v4),
            (true, v4, Some(v6)) => {
                set(libc::IPPROTO_IPV6, v6)?;
                // Only an IPv4-mapped peer needs it, and a kernel may
                // refuse it on an IPv6 socket.
                if let Some(v4) = v4 {
                    let _ = set(libc::IPPROTO_IP, v4);
                }
                Ok(())
            }
            _ => Err(std::io::ErrorKind::Unsupported.into()),
        }
    }

    /// The `Proxy-Status` field (RFC 9209) a refusal of `request` carries,
    /// naming `error` — one of the Proxy Error Types of RFC 9209 §2.3, such
    /// as `dns_error` or `destination_ip_prohibited` — or empty when it
    /// cannot be written.
    ///
    /// The proxy is identified by the authority the client reached it by,
    /// as a String (RFC 9209 §2 allows a hostname there); a request with
    /// none gets no field.
    pub fn proxy_status(request: &Message, error: &str) -> Headers {
        let mut headers = Headers::new();
        let Some(name) = request.headers.get("host") else {
            return headers;
        };

        let mut item = Item::new(BareItem::String(name.to_owned()));
        item.parameters.set("error", BareItem::Token(error.to_owned()));
        if item.bare.check().is_ok() && item.parameters.0.iter().all(|(_, value)| value.check().is_ok()) {
            headers.set("proxy-status", item.to_string());
        }
        headers
    }

    /// Answers a request: resolves its target before replying, as RFC 9298
    /// §3.1 requires of a name, and refuses with `502` and a
    /// [`UDPForwarder::proxy_status`] when the name will not resolve
    /// (`dns_error`) or the policy permits none of its addresses
    /// (`destination_ip_prohibited`, as RFC 9298 §7 suggests; `502` is what
    /// RFC 9209 recommends for both), with `504` when it takes too long to
    /// resolve (`dns_timeout`), and with `500` (`proxy_internal_error`)
    /// when no socket can be opened. Otherwise accepts and relays until
    /// either side ends, the socket fails, or the relay goes idle.
    ///
    /// # Errors
    ///
    /// As [`UDPProxyRequest::accept`] and [`UDPForwarder::forward`].
    pub async fn serve(&self, request: UDPProxyRequest) -> Result<(), Error> {
        let addresses = match self.addresses(request.target()).await {
            Ok(addresses) => addresses,
            Err(error) => {
                let (status, kind) = match error {
                    Error::Invalid(_) => (502, "destination_ip_prohibited"),
                    Error::Timeout(_) => (504, "dns_timeout"),
                    _ => (502, "dns_error"),
                };
                let headers = Self::proxy_status(request.request(), kind);
                return request.refuse_with(status, headers).await;
            }
        };
        let socket = match Self::open_any(&addresses).await {
            Ok(socket) => socket,
            Err(_) => {
                let headers = Self::proxy_status(request.request(), "proxy_internal_error");
                return request.refuse_with(500, headers).await;
            }
        };

        let session = request.accept().await?;
        self.forward(&session, &socket).await
    }

    /// Whether a socket error leaves the socket usable, so the relay goes
    /// on: the target or the path refused one datagram — an ICMP error
    /// came back (`ECONNREFUSED`, `EHOSTUNREACH`, `ENETUNREACH`), the
    /// datagram was longer than the path allows (`EMSGSIZE`), or a queue
    /// was full (`ENOBUFS`) — or the call is to be tried again. Anything
    /// else means the socket can no longer be used, and RFC 9298 §3.1 has
    /// the request stream closed.
    pub fn transient(error: &std::io::Error) -> bool {
        use std::io::ErrorKind;

        if matches!(error.raw_os_error(), Some(libc::EMSGSIZE | libc::ENOBUFS)) {
            return true;
        }
        matches!(
            error.kind(),
            ErrorKind::ConnectionRefused
                | ErrorKind::ConnectionReset
                | ErrorKind::HostUnreachable
                | ErrorKind::NetworkUnreachable
                | ErrorKind::WouldBlock
                | ErrorKind::Interrupted
        )
    }

    /// Relays between `session` and `socket` until the tunnel closes, the
    /// relay goes idle for [`UDPForwarder::idle_timeout`], the socket
    /// becomes unusable, or either side fails; the tunnel is closed on the
    /// way out, as RFC 9298 §3.1 requires when the socket goes.
    ///
    /// A payload the socket refuses for the moment — see
    /// [`UDPForwarder::transient`] — is dropped, as UDP would, and so is one
    /// from the target that will not fit a QUIC DATAGRAM frame on a tunnel
    /// that uses them ([`UDPProxySession::send_or_drop`]).
    ///
    /// The two directions run side by side, so a client that is slow to read
    /// what comes from the target does not hold up what it sends there. What
    /// the target sends meanwhile waits in the socket's receive buffer, and
    /// past that the kernel drops it, as UDP loses what a path cannot carry.
    ///
    /// The end waits for what the client is part way through reading, for no
    /// longer than the idle timeout; past that the stream is aborted.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the socket fails in a way
    /// [`UDPForwarder::transient`] does not forgive, and otherwise as
    /// [`UDPProxySession::receive`] and [`UDPProxySession::send_or_drop`].
    pub async fn forward(&self, session: &UDPProxySession, socket: &tokio::net::UdpSocket) -> Result<(), Error> {
        let idle = Timeout::duration(self.idle_timeout);
        let relayed_at = std::sync::Mutex::new(tokio::time::Instant::now());
        let relayed = || *Lock::on(&relayed_at) = tokio::time::Instant::now();

        let to_target = async {
            while let Some(payload) = session.receive().await? {
                match socket.send(&payload).await {
                    Err(error) if !Self::transient(&error) => return Err(Error::IO(error)),
                    _ => relayed(),
                }
            }
            Ok(())
        };

        let to_client = async {
            let mut buffer = vec![0u8; Self::MAX_PAYLOAD];
            loop {
                match socket.recv(&mut buffer).await {
                    Ok(len) => {
                        session.send_or_drop(&buffer[..len]).await?;
                        relayed();
                    }
                    Err(error) if Self::transient(&error) => relayed(),
                    Err(error) => return Err(Error::IO(error)),
                }
            }
        };

        let idled = async {
            // One timer that is set again only when it fires, rather than
            // one per datagram.
            loop {
                let since = *Lock::on(&relayed_at);
                let Some(deadline) = idle.and_then(|idle| since.checked_add(idle)) else {
                    return std::future::pending().await;
                };
                if deadline <= tokio::time::Instant::now() {
                    return;
                }
                tokio::time::sleep_until(deadline).await;
            }
        };

        let outcome = tokio::select! {
            ended = to_target => ended,
            ended = to_client => ended,
            () = idled => Ok(()),
        };

        if Timeout::within(self.idle_timeout, session.close()).await.is_err() {
            session.abort().await;
        }
        outcome
    }
}
