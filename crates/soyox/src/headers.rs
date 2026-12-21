//! Field handling a gateway owes the messages it forwards, and the field
//! changes a route configures.

use std::net::IpAddr;

use soyokaze::{Headers, Text};

use crate::config::{ForwardedMode, HeaderRulesSection};

/// The connection-specific fields of RFC 9110 §7.6.1, which an
/// intermediary must not forward.
pub struct HopByHop;

impl HopByHop {
    /// The fields that are always connection-specific: those RFC 9110
    /// §7.6.1 names, `Transfer-Encoding` (a hop's framing, RFC 9112 §6.1),
    /// and `Proxy-Authorization` and `Proxy-Authenticate`, which are
    /// addressed to the proxy itself (RFC 9110 §11.7) and so are consumed
    /// here rather than passed on to an origin. `Trailer` is end to end
    /// (RFC 9110 §6.6.2) and goes on with the trailer section it announces.
    pub const FIELDS: [&'static str; 8] = ["connection", "proxy-connection", "keep-alive", "te", "transfer-encoding", "upgrade", "proxy-authorization", "proxy-authenticate"];

    /// Whether `TE` says the sender takes a trailer section (RFC 9110
    /// §10.1.4): a `trailers` member, whatever its case or parameters.
    ///
    /// `TE` is connection-specific and removed with the rest, but a proxy
    /// that forwards trailer sections may say the same to the next hop on
    /// its client's behalf, which a gRPC server requires.
    pub fn accepts_trailers(headers: &Headers) -> bool {
        headers.get_all("te").flat_map(|value| value.split(',')).any(|member| member.split(';').next().is_some_and(|name| name.trim().eq_ignore_ascii_case("trailers")))
    }

    /// Removes the connection-specific fields: the fixed list, every field
    /// `Connection` names (RFC 9110 §7.6.1: "the intermediary MUST ...
    /// remove ... each connection option"), and any pseudo-field.
    pub fn remove(headers: &mut Headers) {
        let listed: Vec<String> = headers.get_all("connection").flat_map(|value| value.split(',')).map(|name| name.trim().to_ascii_lowercase()).filter(|name| !name.is_empty()).collect();
        for name in listed.iter().map(String::as_str).chain(Self::FIELDS) {
            while headers.remove(name) {}
        }
        let pseudo: Vec<String> = headers.iter().map(|(name, _)| name).filter(|name| name.starts_with(':')).map(str::to_owned).collect();
        for name in pseudo {
            while headers.remove(&name) {}
        }
    }
}

/// Fields added, replaced and removed, in that order of application:
/// removed first, then replaced, then added.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeaderRules {
    /// Removed.
    pub remove: Vec<String>,
    /// Replacing whatever is there.
    pub set: Vec<(String, String)>,
    /// Appended beside whatever is there.
    pub add: Vec<(String, String)>,
}

impl HeaderRules {
    /// The rules a section configures.
    ///
    /// # Errors
    ///
    /// Returns a message for a name that is not a field name token, or a
    /// value carrying a control character, which could split a message.
    pub fn from_section(section: &HeaderRulesSection) -> Result<Self, String> {
        for name in section.remove.iter().chain(section.set.keys()).chain(section.add.keys()) {
            if !Self::is_token(name) {
                return Err(format!("{name:?} is not a field name"));
            }
        }
        for value in section.set.values().chain(section.add.values()) {
            if value.bytes().any(|octet| (octet < 0x20 && octet != b'\t') || octet == 0x7f) {
                return Err(format!("{value:?} holds a control character"));
            }
        }
        let lower = |(name, value): (&String, &String)| (name.to_ascii_lowercase(), value.clone());
        Ok(Self {
            remove: section.remove.iter().map(|name| name.to_ascii_lowercase()).collect(),
            set: section.set.iter().map(lower).collect(),
            add: section.add.iter().map(lower).collect(),
        })
    }

    /// Whether `name` is a field name: an RFC 9110 §5.6.2 token.
    pub fn is_token(name: &str) -> bool {
        !name.is_empty() && name.bytes().all(|octet| octet.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&octet))
    }

    /// Applies the rules to `headers`.
    pub fn apply(&self, headers: &mut Headers) {
        for name in &self.remove {
            while headers.remove(name) {}
        }
        for (name, value) in &self.set {
            headers.set(Text::from(name.as_str()), value.as_str());
        }
        for (name, value) in &self.add {
            headers.append(Text::from(name.as_str()), value.as_str());
        }
    }
}

/// What a gateway knows of the client when it forwards a request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForwardingFacts {
    /// The immediate peer, `None` over a Unix socket.
    pub peer: Option<IpAddr>,
    /// Whether the peer is a trusted proxy, whose forwarding fields are kept
    /// and appended to rather than replaced.
    pub peer_trusted: bool,
    /// The scheme the request arrived with at soyox.
    pub proto: &'static str,
    /// The host the request named.
    pub host: Option<String>,
}

/// Writing the forwarding fields onto a request that leaves for an upstream.
pub struct Forwarding;

impl Forwarding {
    /// Writes the fields `mode` asks for.
    ///
    /// Fields from a peer that is not a trusted proxy are dropped first, so
    /// a client cannot pass a forged address to the upstream; a trusted
    /// peer's are kept and the peer appended, as RFC 7239 §4 and the
    /// `X-Forwarded-For` convention have each hop do. Forwarding fields of a
    /// kind the mode does not write are always dropped, so an upstream never
    /// reads a field that nobody vouched for.
    pub fn apply(mode: ForwardedMode, facts: &ForwardingFacts, headers: &mut Headers) {
        let legacy = matches!(mode, ForwardedMode::XForwarded | ForwardedMode::Both);
        let standard = matches!(mode, ForwardedMode::Forwarded | ForwardedMode::Both);

        if !(legacy && facts.peer_trusted) {
            for name in ["x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"] {
                while headers.remove(name) {}
            }
        }
        if !(standard && facts.peer_trusted) {
            while headers.remove("forwarded") {}
        }

        if legacy {
            let peer = facts.peer.map_or_else(|| "unknown".to_owned(), |peer| peer.to_string());
            let joined = match Self::joined(headers, "x-forwarded-for") {
                Some(previous) => format!("{previous}, {peer}"),
                None => peer,
            };
            headers.set("x-forwarded-for", joined);
            if !headers.contains("x-forwarded-proto") {
                headers.set("x-forwarded-proto", facts.proto);
            }
            if let Some(host) = &facts.host
                && !headers.contains("x-forwarded-host")
            {
                headers.set("x-forwarded-host", host.as_str());
            }
        }

        if standard {
            let element = Self::element(facts);
            let joined = match Self::joined(headers, "forwarded") {
                Some(previous) => format!("{previous}, {element}"),
                None => element,
            };
            headers.set("forwarded", joined);
        }
    }

    /// Every line of field `name` joined into one list, or `None` without
    /// one.
    pub fn joined(headers: &Headers, name: &str) -> Option<String> {
        let lines: Vec<&str> = headers.get_all(name).collect();
        (!lines.is_empty()).then(|| lines.join(", "))
    }

    /// The `Forwarded` element for this hop (RFC 7239 §4): `for` the peer,
    /// `proto` and `host`, each quoted where it is not a token (§6: an IPv6
    /// address is written bracketed and quoted).
    pub fn element(facts: &ForwardingFacts) -> String {
        let node = match facts.peer {
            Some(IpAddr::V6(address)) => format!("\"[{address}]\""),
            Some(IpAddr::V4(address)) => address.to_string(),
            None => "unknown".to_owned(),
        };
        let mut element = format!("for={node};proto={}", facts.proto);
        if let Some(host) = &facts.host {
            element.push_str(";host=");
            element.push_str(&Self::value(host));
        }
        element
    }

    /// `value` as a `Forwarded` parameter value: itself when it is a token,
    /// a quoted string otherwise (RFC 7239 §4, RFC 9110 §5.6.4).
    pub fn value(value: &str) -> String {
        if HeaderRules::is_token(value) {
            return value.to_owned();
        }
        let mut quoted = String::with_capacity(value.len() + 2);
        quoted.push('"');
        for character in value.chars() {
            if character == '"' || character == '\\' {
                quoted.push('\\');
            }
            quoted.push(character);
        }
        quoted.push('"');
        quoted
    }
}

/// The `Via` field (RFC 9110 §7.6.3).
pub struct Via;

impl Via {
    /// Appends this hop to `headers`' `Via`: the protocol the message was
    /// received with (`1.1`, `2`, `3`; the `HTTP/` name is omitted, as
    /// §7.6.3 allows) and `pseudonym` for soyox itself.
    pub fn append(headers: &mut Headers, version: soyokaze::Version, pseudonym: &str) {
        let protocol = match version {
            soyokaze::Version::V1_0 => "1.0",
            soyokaze::Version::V1_1 => "1.1",
            soyokaze::Version::V2_0 => "2",
            soyokaze::Version::V3_0 => "3",
        };
        let hop = format!("{protocol} {pseudonym}");
        let joined = match Forwarding::joined(headers, "via") {
            Some(previous) => format!("{previous}, {hop}"),
            None => hop,
        };
        headers.set("via", joined);
    }
}
