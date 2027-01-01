//! What a `[[listener]]` becomes: a Soyokaze server configuration and the
//! ports it binds.
//!
//! Each listener is one Soyokaze [`Server`](soyokaze::Server), since the
//! library binds one address per server and its limits, TLS and PROXY
//! protocol settings are per server. Every listener runs on the same
//! runtime.

use std::net::SocketAddr;
use std::sync::Arc;

use soyokaze::{
    ForwardingFields, Identity, Limits, NamedIdentity, Port, ProxyProtocol, ServerConfig, ServerLimits, TLSConfig, TLSVersion, TrustedProxies, Version,
};

use crate::config::{ConnectionsSection, ForwardedFields, GlobalSection, ListenerProtocol, ListenerSection};

/// A listener ready to be served.
#[derive(Clone)]
pub struct ListenerPlan {
    /// Its name.
    pub name: String,
    /// The server configuration.
    pub config: ServerConfig,
    /// The ports to bind.
    pub ports: Vec<Port>,
    /// Whether it serves TLS.
    pub secure: bool,
    /// The `Alt-Svc` value its TCP responses carry, when it also serves
    /// HTTP/3.
    pub alt_svc: Option<String>,
    /// The proxies whose forwarding fields are believed on it.
    pub trusted: TrustedProxies,
}

impl std::fmt::Debug for ListenerPlan {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("ListenerPlan").field("name", &self.name).field("ports", &self.ports).field("secure", &self.secure).finish_non_exhaustive()
    }
}

impl ListenerPlan {
    /// The plan a section configures under `global`, loading and checking
    /// its certificates.
    ///
    /// # Errors
    ///
    /// Returns a message for anything that cannot be served.
    pub fn from_section(section: &ListenerSection, global: &GlobalSection) -> Result<Self, String> {
        if section.name.is_empty() {
            return Err("a listener needs a name".into());
        }

        let mut limits = Limits::default();
        global.limits.overlaid(&section.limits).apply(&mut limits)?;
        let server_limits = Self::server_limits(limits, &global.connections.overlaid(&section.connections))?;

        let trusted = Self::trusted(section.trusted_proxies.as_ref().unwrap_or(&global.trusted_proxies), global.forwarded_fields)?;

        let secure = section.protocol == ListenerProtocol::HTTPS;
        let (address, ports) = match (&section.address, &section.unix) {
            (Some(address), None) => {
                let address: SocketAddr = address.parse().map_err(|_| format!("address {address:?} is not ip:port (an IPv6 address goes in brackets)"))?;
                let mut ports = vec![Port::TCP(address.port())];
                if section.http3 {
                    if !secure {
                        return Err("http3 needs protocol = \"https\"".into());
                    }
                    if address.port() == 0 {
                        return Err("http3 needs a fixed port, since TCP and QUIC must share it".into());
                    }
                    ports.push(Port::QUIC(address.port()));
                }
                (address.ip(), ports)
            }
            (None, Some(path)) => {
                if section.http3 {
                    return Err("http3 cannot run over a Unix socket".into());
                }
                (ServerConfig::ADDRESS, vec![Port::UDS(path.into())])
            }
            _ => return Err("a listener has exactly one of address and unix".into()),
        };

        let mut versions = Vec::new();
        for name in &section.versions {
            let version = match name.as_str() {
                "http/1.1" => Version::V1_1,
                "h2" => Version::V2_0,
                "h3" => Version::V3_0,
                other => return Err(format!("version {other:?} is not one of \"http/1.1\", \"h2\", \"h3\"")),
            };
            versions.push(version);
        }
        if versions.is_empty() {
            versions = soyokaze::VERSIONS.to_vec();
        }
        if !ports.iter().all(|port| !port.offers(&versions).is_empty()) {
            return Err("versions leaves a port with nothing to offer".into());
        }

        let tls = TLSConfig {
            minimum_version: match section.tls.min_version.as_str() {
                "1.2" => TLSVersion::V1_2,
                "1.3" => TLSVersion::V1_3,
                other => return Err(format!("tls.min_version {other:?} is not \"1.2\" or \"1.3\"")),
            },
            ciphers: section.tls.ciphers.clone(),
            groups: section.tls.groups.clone(),
            session_tickets: section.tls.session_tickets,
            ..TLSConfig::default()
        };

        let (identity, server_names) = match secure {
            true => Self::identities(section, &tls)?,
            false if section.certificates.is_empty() => (None, Vec::new()),
            false => return Err("certificates are for protocol = \"https\"".into()),
        };

        let proxy_protocol = match &section.proxy_protocol {
            None => None,
            Some(proxy) => {
                let sources = match proxy.trusted.as_slice() {
                    [any] if any == "*" => None,
                    [] => return Err("proxy_protocol.trusted lists nobody; write [\"*\"] to believe any peer".into()),
                    list => Some(Self::trusted(list, global.forwarded_fields)?),
                };
                Some(ProxyProtocol { sources, timeout: proxy.timeout.0, ..ProxyProtocol::default() })
            }
        };

        let alt_svc = section
            .http3
            .then(|| {
                ports.first().and_then(|port| match port {
                    Port::TCP(number) => Some(format!("h3=\":{number}\"; ma=86400")),
                    _ => None,
                })
            })
            .flatten()
            .filter(|_| section.alt_svc);

        let config = ServerConfig {
            versions,
            limits: server_limits,
            identity,
            server_names,
            proxy_protocol,
            tls,
            server_header: false,
            uds_mode: section.unix_mode,
            address,
            ipv6_prefix: global.connections.overlaid(&section.connections).ipv6_prefix.unwrap_or(soyokaze::Gate::IPV6_PREFIX),
            shutdown_timeout: global.shutdown_timeout.0,
            ..ServerConfig::default()
        };

        Ok(Self { name: section.name.clone(), config, ports, secure, alt_svc, trusted })
    }

    /// Admission limits from `connections` over the library's defaults.
    ///
    /// # Errors
    ///
    /// Returns a message for a rate entry whose period is not positive.
    pub fn server_limits(message: Limits, connections: &ConnectionsSection) -> Result<ServerLimits, String> {
        let defaults = ServerLimits::default();
        let mut rate = Vec::new();
        for entry in connections.max_connection_rate.iter().flatten() {
            if entry.period.0 <= 0.0 || entry.count == 0 {
                return Err("max_connection_rate entries need a period above zero and a count above zero".into());
            }
            rate.push((entry.period.0, entry.count));
        }
        Ok(ServerLimits {
            message,
            backlog: connections.backlog.unwrap_or(defaults.backlog),
            max_connections: connections.max_connections.unwrap_or(defaults.max_connections),
            max_connections_per_ip: connections.max_connections_per_ip.unwrap_or(defaults.max_connections_per_ip),
            max_connection_rate: if connections.max_connection_rate.is_some() { rate } else { defaults.max_connection_rate },
            max_connection_history: connections.max_connection_history.unwrap_or(defaults.max_connection_history),
            ..defaults
        })
    }

    /// The proxies `networks` name, reading the fields `fields` names.
    ///
    /// # Errors
    ///
    /// Returns a message for an entry that is not a network.
    pub fn trusted(networks: &[String], fields: ForwardedFields) -> Result<TrustedProxies, String> {
        let mut trusted = TrustedProxies::parse(networks).map_err(|error| format!("trusted proxies: {error}"))?;
        trusted.fields = match fields {
            ForwardedFields::XForwarded => ForwardingFields::XForwarded,
            ForwardedFields::Forwarded => ForwardingFields::Forwarded,
        };
        Ok(trusted)
    }

    /// The default identity and the named ones of an `https` listener, each
    /// checked by building the TLS contexts they would be served with.
    ///
    /// # Errors
    ///
    /// Returns a message when a file cannot be read, a certificate or key
    /// does not load, two certificates are the default, or none is given.
    pub fn identities(section: &ListenerSection, tls: &TLSConfig) -> Result<(Option<Identity>, Vec<NamedIdentity>), String> {
        if section.certificates.is_empty() {
            return Err("protocol = \"https\" needs at least one [[listener.certificate]]".into());
        }
        let mut default = None;
        let mut named = Vec::new();
        for certificate in &section.certificates {
            let chain = std::fs::read(&certificate.certificate).map_err(|error| format!("certificate {:?}: {error}", certificate.certificate))?;
            let key = std::fs::read(&certificate.key).map_err(|error| format!("key {:?}: {error}", certificate.key))?;
            let identity = Identity::new(vec![chain], key);
            identity.chain().map_err(|error| format!("certificate {:?}: {error}", certificate.certificate))?;
            identity.private_key().map_err(|error| format!("key {:?}: {error}", certificate.key))?;
            if certificate.names.is_empty() {
                if default.replace(identity).is_some() {
                    return Err("two certificates name no server names; only one can be the default".into());
                }
                continue;
            }
            for name in &certificate.names {
                NamedIdentity::pattern(name).map_err(|error| format!("certificate name {name:?}: {error}"))?;
                named.push(NamedIdentity::new(name.clone(), identity.clone()));
            }
        }
        let store = soyokaze::IdentityStore::new();
        store.replace(default.as_ref(), &named, tls, None).map_err(|error| format!("certificates: {error}"))?;
        Ok((default, named))
    }

    /// A server for this plan, with `observer` told of its connections.
    pub fn server(&self, observer: Option<Arc<dyn soyokaze::Observer>>) -> soyokaze::Server {
        soyokaze::Server::new(ServerConfig { observer, ..self.config.clone() })
    }
}
