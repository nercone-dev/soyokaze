//! The configuration file, as it is written.
//!
//! These types mirror the TOML file one to one: each table is a struct, each
//! key a field, and every struct refuses keys it does not know
//! (`deny_unknown_fields`), so a misspelt key is an error at load time
//! rather than a setting that silently does nothing. Defaults are the
//! `Default` of each struct, filled in for keys left out.
//!
//! Nothing here is checked beyond its type; [`crate::generation::Generation`]
//! checks the meaning (names that refer to each other, paths that exist,
//! certificates that load) and builds what runs. The reference for every key
//! is `docs/soyox.md`.

use std::collections::BTreeMap;

use serde::Deserialize;
use toml::Spanned;

use crate::units::{Seconds, Size, Switch};

/// The whole file.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct ConfigFile {
    /// Process-wide settings.
    pub global: GlobalSection,
    /// Where the access and error logs go.
    pub log: LogSection,
    /// The metrics endpoint; off unless the table is present.
    pub metrics: Option<MetricsSection>,
    /// The sockets to listen on (`[[listener]]`).
    #[serde(rename = "listener")]
    pub listeners: Vec<Spanned<ListenerSection>>,
    /// The groups of origin servers to proxy to (`[[upstream]]`).
    #[serde(rename = "upstream")]
    pub upstreams: Vec<Spanned<UpstreamSection>>,
    /// The virtual hosts (`[[server]]`).
    #[serde(rename = "server")]
    pub servers: Vec<Spanned<ServerSection>>,
}

/// `[global]`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct GlobalSection {
    /// Worker threads; 0 takes one per core.
    pub workers: usize,
    /// How long a shutdown lets connections finish before aborting them.
    pub shutdown_timeout: Seconds,
    /// The `Server` field added to responses that carry none, or `false`
    /// for none.
    pub server_header: ServerHeader,
    /// The proxies in front of soyox whose forwarding fields are believed.
    pub trusted_proxies: Vec<String>,
    /// Which fields those proxies write: `"x-forwarded"` or `"forwarded"`.
    pub forwarded_fields: ForwardedFields,
    /// Request IDs.
    pub request_id: RequestIDSection,
    /// Per-connection ceilings for every listener (Soyokaze's `Limits`).
    pub limits: LimitsSection,
    /// Connection admission for every listener (Soyokaze's `ServerLimits`).
    pub connections: ConnectionsSection,
}

impl Default for GlobalSection {
    fn default() -> Self {
        Self {
            workers: 0,
            shutdown_timeout: Seconds(30.0),
            server_header: ServerHeader::default(),
            trusted_proxies: Vec::new(),
            forwarded_fields: ForwardedFields::XForwarded,
            request_id: RequestIDSection::default(),
            limits: LimitsSection::default(),
            connections: ConnectionsSection::default(),
        }
    }
}

/// The `Server` field soyox adds: a name, or `false` for none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerHeader {
    /// No `Server` field is added.
    Off,
    /// This value is added.
    Name(String),
}

impl Default for ServerHeader {
    /// `soyox`, without a version: a version number tells an attacker which
    /// vulnerabilities to try and tells a legitimate client nothing.
    fn default() -> Self {
        Self::Name("soyox".to_owned())
    }
}

impl<'de> Deserialize<'de> for ServerHeader {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ServerHeaderVisitor;

        impl serde::de::Visitor<'_> for ServerHeaderVisitor {
            type Value = ServerHeader;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a product name, or false")
            }

            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<ServerHeader, E> {
                match value {
                    false => Ok(ServerHeader::Off),
                    true => Err(E::custom("write the name to send, or false for none")),
                }
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<ServerHeader, E> {
                Ok(ServerHeader::Name(value.to_owned()))
            }
        }

        deserializer.deserialize_any(ServerHeaderVisitor)
    }
}

/// Which forwarding fields are read from trusted proxies.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ForwardedFields {
    /// `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host`.
    XForwarded,
    /// `Forwarded` (RFC 7239).
    Forwarded,
}

/// `[global.request_id]`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct RequestIDSection {
    /// Whether requests are given an ID at all.
    pub enabled: bool,
    /// The field it travels in.
    pub header: String,
    /// Whether an ID the request already carries is kept (when it is
    /// well-formed) rather than replaced.
    pub accept_incoming: bool,
    /// Whether the ID is sent back on the response.
    pub respond: bool,
}

impl Default for RequestIDSection {
    fn default() -> Self {
        Self { enabled: true, header: "x-request-id".to_owned(), accept_incoming: true, respond: true }
    }
}

/// Generates the section for Soyokaze's `Limits`, one optional key per
/// field, and the method that lays it over a `Limits`.
///
/// Written as a macro because the section is a list of sixty fields that
/// are each read and applied the same way; spelt out, a field added to one
/// half and forgotten in the other would compile and silently do nothing.
macro_rules! limits_section {
    ($($field:ident: $kind:ident),* $(,)?) => {
        /// `[global.limits]` and `[listener.limits]`: Soyokaze's
        /// per-connection ceilings (see `docs/limits.md` of the library).
        /// Every key is optional; one left out keeps the value beneath it.
        #[derive(Debug, Clone, Default, Deserialize, PartialEq)]
        #[serde(deny_unknown_fields, default)]
        pub struct LimitsSection {
            $(
                #[allow(missing_docs)]
                pub $field: Option<limits_section!(@type $kind)>,
            )*
        }

        impl LimitsSection {
            /// Lays the keys that are set over `limits`.
            ///
            /// # Errors
            ///
            /// Returns the name of a key whose value does not fit the field.
            pub fn apply(&self, limits: &mut soyokaze::Limits) -> Result<(), String> {
                $(
                    if let Some(value) = self.$field {
                        limits.$field = limits_section!(@convert $kind, value, stringify!($field))?;
                    }
                )*
                Ok(())
            }

            /// This section with every key `over` sets laid over it.
            pub fn overlaid(&self, over: &Self) -> Self {
                Self { $($field: over.$field.or(self.$field),)* }
            }
        }
    };
    (@type seconds) => { Seconds };
    (@type size) => { Size };
    (@type count) => { u64 };
    (@type flag) => { bool };
    (@type level) => { i64 };
    (@convert seconds, $value:expr, $name:expr) => { Ok::<_, String>($value.0) };
    (@convert size, $value:expr, $name:expr) => { $value.0.try_into().map_err(|_| format!("{} is too large", $name)) };
    (@convert count, $value:expr, $name:expr) => { $value.try_into().map_err(|_| format!("{} is too large", $name)) };
    (@convert flag, $value:expr, $name:expr) => { Ok::<_, String>($value) };
    (@convert level, $value:expr, $name:expr) => { $value.try_into().map_err(|_| format!("{} is out of range", $name)) };
}

limits_section! {
    max_message_size: size,
    max_message_body_size: size,
    max_decompressed_body_size: size,
    max_start_line_size: size,
    max_headers_size: size,
    max_header_count: count,
    max_chunk_header_size: size,
    read_chunk_size: size,
    stream_chunk_size: size,
    idle_capacity: size,
    max_pending_handshakes: count,
    handshake_timeout: seconds,
    read_timeout: seconds,
    write_timeout: seconds,
    receive_timeout: seconds,
    send_timeout: seconds,
    min_body_rate: size,
    body_rate_grace: seconds,
    keepalive_interval: seconds,
    keepalive_timeout: seconds,
    inline_body_size: size,
    max_concurrent_streams: count,
    max_connection_buffer_size: size,
    max_premature_resets: count,
    max_encoder_table_size: size,
    max_idle_frames: count,
    h2_progress_octets: size,
    h2_linger_timeout: seconds,
    output_high_water: size,
    h2_fair_share: count,
    h2_initial_window_size: size,
    h2_max_send_frame_size: size,
    max_requests_per_connection: count,
    qpack_block_timeout: seconds,
    qpack_feedback_delay: seconds,
    qpack_feedback_timeout: seconds,
    quic_ack_hold: seconds,
    grease: flag,
    max_peer_uni_streams: count,
    max_outstanding_sections: count,
    max_blocked_streams: count,
    tunnel_backlog: count,
    command_backlog: count,
    websocket_linger_timeout: seconds,
    websocket_max_fragments: count,
    websocket_deflate: flag,
    websocket_deflate_no_context_takeover: flag,
    max_datagram_size: size,
    max_queued_datagrams: count,
    max_capsule_size: size,
    zstd_level: level,
    brotli_quality: count,
    brotli_window: count,
    deflate_level: count,
}

/// `[global.connections]` and `[listener.connections]`: admission of
/// connections (Soyokaze's `ServerLimits`). Every key is optional; one left
/// out keeps the value beneath it.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct ConnectionsSection {
    /// Listen backlog.
    pub backlog: Option<u32>,
    /// Open connections at once; 0 is unbounded.
    pub max_connections: Option<u32>,
    /// Open connections from one address; 0 is unbounded.
    pub max_connections_per_ip: Option<u32>,
    /// New connections per address over sliding windows; every entry must
    /// hold.
    pub max_connection_rate: Option<Vec<ConnectionRate>>,
    /// Addresses whose connection history is remembered for the rate.
    pub max_connection_history: Option<usize>,
    /// How many bits of an IPv6 address name one peer.
    pub ipv6_prefix: Option<u8>,
}

impl ConnectionsSection {
    /// This section with every key `over` sets laid over it.
    pub fn overlaid(&self, over: &Self) -> Self {
        Self {
            backlog: over.backlog.or(self.backlog),
            max_connections: over.max_connections.or(self.max_connections),
            max_connections_per_ip: over.max_connections_per_ip.or(self.max_connections_per_ip),
            max_connection_rate: over.max_connection_rate.clone().or_else(|| self.max_connection_rate.clone()),
            max_connection_history: over.max_connection_history.or(self.max_connection_history),
            ipv6_prefix: over.ipv6_prefix.or(self.ipv6_prefix),
        }
    }
}

/// One entry of `max_connection_rate`: at most `count` connections per
/// `period`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ConnectionRate {
    /// The window.
    pub period: Seconds,
    /// The most connections one address may open within it.
    pub count: u32,
}

/// `[log]`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct LogSection {
    /// Where access log lines go: `"stderr"`, `"stdout"`, a path, or
    /// `false`.
    pub access: LogTarget,
    /// Where error log lines go.
    pub error: LogTarget,
    /// The least severe error log line written: `"error"`, `"warn"` or
    /// `"info"`.
    pub level: LogLevel,
    /// Whether the access log records the query string. Off by default:
    /// queries carry tokens, e-mail addresses and search terms.
    pub query: bool,
    /// Lines held for the log writer before new ones are dropped (and
    /// counted) rather than slowing requests down.
    pub buffer: usize,
}

impl Default for LogSection {
    fn default() -> Self {
        Self { access: LogTarget::Stderr, error: LogTarget::Stderr, level: LogLevel::Warn, query: false, buffer: 8192 }
    }
}

/// Where a log goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogTarget {
    /// Nowhere.
    Off,
    /// Standard error.
    Stderr,
    /// Standard output.
    Stdout,
    /// A file, appended to.
    File(String),
}

impl<'de> Deserialize<'de> for LogTarget {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct LogTargetVisitor;

        impl serde::de::Visitor<'_> for LogTargetVisitor {
            type Value = LogTarget;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("\"stderr\", \"stdout\", a file path, or false")
            }

            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<LogTarget, E> {
                match value {
                    false => Ok(LogTarget::Off),
                    true => Err(E::custom("write \"stderr\", \"stdout\" or a path, or false for none")),
                }
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<LogTarget, E> {
                match value {
                    "stderr" => Ok(LogTarget::Stderr),
                    "stdout" => Ok(LogTarget::Stdout),
                    "" => Err(E::custom("an empty path; write false for no log")),
                    path => Ok(LogTarget::File(path.to_owned())),
                }
            }
        }

        deserializer.deserialize_any(LogTargetVisitor)
    }
}

/// How severe an error log line is.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Something failed.
    Error,
    /// Something may need attention.
    Warn,
    /// Something happened.
    Info,
}

/// `[metrics]`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MetricsSection {
    /// The address the metrics listener binds, such as `"127.0.0.1:9100"`.
    pub address: String,
    /// The path metrics are served at.
    #[serde(default = "MetricsSection::default_path")]
    pub path: String,
}

impl MetricsSection {
    /// The default for [`MetricsSection::path`].
    pub fn default_path() -> String {
        "/metrics".to_owned()
    }
}

/// `[[listener]]`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ListenerSection {
    /// The name servers refer to it by.
    pub name: String,
    /// `"http"` or `"https"`.
    pub protocol: ListenerProtocol,
    /// `"ip:port"` to listen on over TCP (and UDP for HTTP/3).
    pub address: Option<String>,
    /// A Unix socket path to listen on instead.
    pub unix: Option<String>,
    /// The Unix socket's mode.
    #[serde(default = "ListenerSection::default_unix_mode")]
    pub unix_mode: u32,
    /// Whether an `https` listener also serves HTTP/3 over QUIC on the same
    /// port.
    #[serde(default)]
    pub http3: bool,
    /// Whether responses on a listener serving HTTP/3 announce it with
    /// `Alt-Svc`.
    #[serde(default = "ListenerSection::default_alt_svc")]
    pub alt_svc: bool,
    /// The versions offered, most preferred first: `"h3"`, `"h2"`,
    /// `"http/1.1"`; every one the protocol can carry by default.
    #[serde(default)]
    pub versions: Vec<String>,
    /// Certificates for an `https` listener (`[[listener.certificate]]`).
    #[serde(default, rename = "certificate")]
    pub certificates: Vec<CertificateSection>,
    /// TLS details for an `https` listener.
    #[serde(default)]
    pub tls: TLSSection,
    /// A PROXY protocol header is required on every connection.
    pub proxy_protocol: Option<ProxyProtocolSection>,
    /// The proxies in front of this listener, in place of the global list.
    pub trusted_proxies: Option<Vec<String>>,
    /// Ceilings laid over `[global.limits]`.
    #[serde(default)]
    pub limits: LimitsSection,
    /// Admission laid over `[global.connections]`.
    #[serde(default)]
    pub connections: ConnectionsSection,
}

impl ListenerSection {
    /// The default for [`ListenerSection::unix_mode`]: owner and group.
    pub fn default_unix_mode() -> u32 {
        0o660
    }

    /// The default for [`ListenerSection::alt_svc`].
    pub fn default_alt_svc() -> bool {
        true
    }

    /// The parts of this listener that a reload may not change: everything
    /// but its certificates, which a reload replaces in place.
    pub fn binding(&self) -> Self {
        Self { certificates: Vec::new(), ..self.clone() }
    }
}

/// What a listener speaks.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ListenerProtocol {
    /// Plaintext HTTP/1.x, and HTTP/2 with prior knowledge.
    HTTP,
    /// TLS, with the version chosen by ALPN.
    HTTPS,
}

/// `[[listener.certificate]]`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CertificateSection {
    /// The PEM certificate chain, leaf first.
    pub certificate: String,
    /// The PEM private key.
    pub key: String,
    /// The server names (SNI) it is served for, exact or `*.` wildcards;
    /// none makes it the certificate for clients that name nothing listed.
    #[serde(default)]
    pub names: Vec<String>,
}

/// `[listener.tls]`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct TLSSection {
    /// The oldest TLS version accepted: `"1.2"` or `"1.3"`.
    pub min_version: String,
    /// Cipher suites, OpenSSL list syntax; the library's list when unset.
    pub ciphers: Option<String>,
    /// Key exchange groups; the library's list when unset.
    pub groups: Option<String>,
    /// Whether sessions resume over tickets.
    pub session_tickets: bool,
}

impl Default for TLSSection {
    fn default() -> Self {
        Self { min_version: "1.2".to_owned(), ciphers: None, groups: None, session_tickets: true }
    }
}

/// `[listener.proxy_protocol]`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProxyProtocolSection {
    /// The load balancers allowed to send the header, as networks; `["*"]`
    /// believes any peer and is only safe on a socket nothing else reaches.
    pub trusted: Vec<String>,
    /// How long a connection has to deliver the header.
    #[serde(default = "ProxyProtocolSection::default_timeout")]
    pub timeout: Seconds,
}

impl ProxyProtocolSection {
    /// The default for [`ProxyProtocolSection::timeout`].
    pub fn default_timeout() -> Seconds {
        Seconds(5.0)
    }
}

/// `[[upstream]]`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UpstreamSection {
    /// The name routes refer to it by.
    pub name: String,
    /// Its servers (`[[upstream.server]]`).
    #[serde(rename = "server")]
    pub servers: Vec<UpstreamServerSection>,
    /// How a server is picked for each request.
    #[serde(default)]
    pub balance: Balance,
    /// The version spoken to the servers: `"http/1.1"`, `"h2"`, `"h3"`, or
    /// `"auto"` (ALPN over TLS, HTTP/1.1 otherwise).
    #[serde(default = "UpstreamSection::default_version")]
    pub version: String,
    /// TLS to `https` servers.
    #[serde(default)]
    pub tls: UpstreamTLSSection,
    /// Timeouts, which a route may override.
    #[serde(default)]
    pub timeouts: TimeoutsSection,
    /// Further servers tried after a failure that allows it.
    #[serde(default = "UpstreamSection::default_retries")]
    pub retries: u32,
    /// Consecutive failures that take a server out of rotation.
    #[serde(default = "UpstreamSection::default_max_fails")]
    pub max_fails: u32,
    /// How long a server stays out of rotation.
    #[serde(default = "UpstreamSection::default_fail_timeout")]
    pub fail_timeout: Seconds,
    /// Active health checks; none unless the table is present.
    pub health: Option<HealthSection>,
    /// Idle connections kept for reuse.
    #[serde(default)]
    pub pool: PoolSection,
    /// The largest response body taken from a server; 0 is unbounded.
    #[serde(default)]
    pub max_response_body_size: Size,
}

impl UpstreamSection {
    /// The default for [`UpstreamSection::version`].
    pub fn default_version() -> String {
        "http/1.1".to_owned()
    }

    /// The default for [`UpstreamSection::retries`].
    pub fn default_retries() -> u32 {
        1
    }

    /// The default for [`UpstreamSection::max_fails`].
    pub fn default_max_fails() -> u32 {
        3
    }

    /// The default for [`UpstreamSection::fail_timeout`].
    pub fn default_fail_timeout() -> Seconds {
        Seconds(10.0)
    }
}

/// `[[upstream.server]]`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UpstreamServerSection {
    /// `http://host:port` or `https://host:port`; with `unix`, the host is
    /// the name the server is addressed by.
    pub url: String,
    /// A Unix socket to reach it through instead of TCP.
    pub unix: Option<String>,
    /// Its share of the requests relative to the others.
    #[serde(default = "UpstreamServerSection::default_weight")]
    pub weight: u32,
}

impl UpstreamServerSection {
    /// The default for [`UpstreamServerSection::weight`].
    pub fn default_weight() -> u32 {
        1
    }
}

/// How an upstream picks a server.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Balance {
    /// In turn, by weight (smooth weighted round-robin).
    #[default]
    RoundRobin,
    /// The one with the fewest requests in flight for its weight.
    LeastRequests,
    /// The less loaded of two picked at random, by weight.
    RandomTwo,
}

/// `[upstream.tls]`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct UpstreamTLSSection {
    /// Whether the server's certificate is verified.
    pub verify: bool,
    /// A PEM bundle of roots to verify against instead of the platform's.
    pub ca: Option<String>,
    /// The name sent as SNI and verified, instead of the URL's host.
    pub server_name: Option<String>,
}

impl Default for UpstreamTLSSection {
    fn default() -> Self {
        Self { verify: true, ca: None, server_name: None }
    }
}

/// `[upstream.timeouts]` and `[server.route.proxy.timeouts]`.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct TimeoutsSection {
    /// Opening a connection, TLS included.
    pub connect: Option<Seconds>,
    /// From sending the request to the response's head.
    pub response: Option<Seconds>,
    /// One read of the response body (or a tunnel) waiting for more.
    pub idle: Option<Seconds>,
}

impl TimeoutsSection {
    /// This section with every key `over` sets laid over it.
    pub fn overlaid(&self, over: &Self) -> Self {
        Self { connect: over.connect.or(self.connect), response: over.response.or(self.response), idle: over.idle.or(self.idle) }
    }
}

/// `[upstream.health]`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct HealthSection {
    /// The path asked for.
    pub path: String,
    /// How often each server is asked.
    pub interval: Seconds,
    /// How long one check may take.
    pub timeout: Seconds,
    /// The statuses that count as healthy; 200 to 399 when empty.
    pub expect: Vec<u16>,
}

impl Default for HealthSection {
    fn default() -> Self {
        Self { path: "/".to_owned(), interval: Seconds(5.0), timeout: Seconds(2.0), expect: Vec::new() }
    }
}

/// `[upstream.pool]`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct PoolSection {
    /// Idle connections kept per server.
    pub idle_per_server: usize,
    /// How long an idle connection is kept.
    pub idle_timeout: Seconds,
}

impl Default for PoolSection {
    fn default() -> Self {
        Self { idle_per_server: 32, idle_timeout: Seconds(30.0) }
    }
}

/// `[[server]]`: a virtual host.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServerSection {
    /// The host names it answers, exact or `*.` wildcards.
    #[serde(default)]
    pub names: Vec<String>,
    /// The listeners it is served on; every one when empty.
    #[serde(default)]
    pub listeners: Vec<String>,
    /// Whether it answers requests whose host no server names, on its
    /// listeners.
    #[serde(default)]
    pub default: bool,
    /// Options every route inherits unless it sets its own.
    #[serde(default)]
    pub options: OptionsSection,
    /// Its routes, tried as `docs/soyox.md` describes.
    #[serde(default, rename = "route")]
    pub routes: Vec<Spanned<RouteSection>>,
}

/// `[[server.route]]`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RouteSection {
    /// Matches this path exactly.
    pub exact: Option<String>,
    /// Matches paths that begin with this.
    pub prefix: Option<String>,
    /// Matches paths that fit this pattern (`*`, `**`, `?`).
    pub glob: Option<String>,
    /// The methods it takes; every method when unset.
    pub methods: Option<Vec<String>>,
    /// Fields the request must carry.
    #[serde(default)]
    pub header_present: Vec<String>,
    /// Fields the request must carry with exactly this value.
    #[serde(default)]
    pub header_equals: BTreeMap<String, String>,
    /// Serves files.
    #[serde(rename = "static")]
    pub files: Option<StaticSection>,
    /// Proxies to an upstream.
    pub proxy: Option<ProxySection>,
    /// Redirects.
    pub redirect: Option<RedirectSection>,
    /// Answers with a fixed response.
    pub respond: Option<RespondSection>,
    /// Options, each replacing the server's.
    #[serde(default)]
    pub options: OptionsSection,
}

/// `[server.route.static]`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StaticSection {
    /// The directory files are served from.
    pub root: String,
    /// Whether the route's prefix is taken off the path before it is looked
    /// up under `root`.
    #[serde(default)]
    pub strip_prefix: bool,
    /// Files served for a directory, in order.
    #[serde(default = "StaticSection::default_index")]
    pub index: Vec<String>,
    /// Whether a directory without an index file is listed.
    #[serde(default)]
    pub listing: bool,
    /// Paths tried in order when the request's own is not a file; the last
    /// may be `"=404"` or another status.
    #[serde(default)]
    pub try_files: Vec<String>,
    /// Codings whose precompressed sibling (`.br`, `.zst`, `.gz`) is served
    /// when the client accepts it, in order of preference.
    #[serde(default)]
    pub precompressed: Vec<String>,
    /// Whether names starting with `.` are served.
    #[serde(default)]
    pub dotfiles: bool,
    /// Whether symbolic links leading outside `root` are followed.
    #[serde(default)]
    pub follow_symlinks_outside: bool,
    /// The most ranges answered in one response.
    #[serde(default = "StaticSection::default_max_ranges")]
    pub max_ranges: usize,
    /// A `Cache-Control` value added to files served.
    pub cache_control: Option<String>,
}

impl StaticSection {
    /// The default for [`StaticSection::index`].
    pub fn default_index() -> Vec<String> {
        vec!["index.html".to_owned()]
    }

    /// The default for [`StaticSection::max_ranges`], the library's.
    pub fn default_max_ranges() -> usize {
        soyokaze::FileResponse::MAX_RANGES
    }
}

/// `[server.route.proxy]`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProxySection {
    /// The upstream's name.
    pub upstream: String,
    /// Whether the route's prefix is taken off the path sent upstream.
    #[serde(default)]
    pub strip_prefix: bool,
    /// Whether the client's `Host` is sent on (otherwise the upstream
    /// server's own authority is).
    #[serde(default = "ProxySection::default_preserve_host")]
    pub preserve_host: bool,
    /// A `Host` to send instead of either.
    pub host: Option<String>,
    /// Which forwarding fields are added: `"x-forwarded"`, `"forwarded"`,
    /// `"both"` or `"none"`.
    #[serde(default)]
    pub forwarded: ForwardedMode,
    /// Whether requests sent upstream carry `Via` (RFC 9110 §7.6.3 makes it
    /// a MUST for a gateway).
    #[serde(default = "ProxySection::default_via")]
    pub via: bool,
    /// Whether responses sent back carry `Via`.
    #[serde(default)]
    pub via_response: bool,
    /// Whether WebSocket upgrades are proxied.
    #[serde(default = "ProxySection::default_websocket")]
    pub websocket: bool,
    /// Whether error pages replace the bodies of error responses from the
    /// upstream, as they do soyox's own.
    #[serde(default)]
    pub intercept_errors: bool,
    /// Timeouts in place of the upstream's.
    #[serde(default)]
    pub timeouts: TimeoutsSection,
    /// Retries in place of the upstream's.
    pub retries: Option<u32>,
}

impl ProxySection {
    /// The default for [`ProxySection::preserve_host`].
    pub fn default_preserve_host() -> bool {
        true
    }

    /// The default for [`ProxySection::via`].
    pub fn default_via() -> bool {
        true
    }

    /// The default for [`ProxySection::websocket`].
    pub fn default_websocket() -> bool {
        true
    }
}

/// Which forwarding fields a proxy route adds.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ForwardedMode {
    /// `X-Forwarded-For`, `-Proto` and `-Host`.
    #[default]
    XForwarded,
    /// `Forwarded` (RFC 7239).
    Forwarded,
    /// Both.
    Both,
    /// Neither; the client's are dropped too.
    None,
}

/// `[server.route.redirect]`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RedirectSection {
    /// 301, 302, 303, 307 or 308.
    pub status: u16,
    /// Where to, as a template (`https://$host$request_uri`).
    pub to: String,
}

/// `[server.route.respond]`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RespondSection {
    /// The status.
    pub status: u16,
    /// The body.
    #[serde(default)]
    pub body: String,
    /// Its `Content-Type`; `text/plain; charset=utf-8` for a body.
    pub content_type: Option<String>,
    /// Further fields.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

/// `[server.options]` and `[server.route.options]`.
///
/// Each key a route sets replaces the server's value for that key whole; a
/// key the route leaves out is the server's. Nothing is merged, so what a
/// route does is always readable from the two tables alone.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct OptionsSection {
    /// Fields changed on the request before the action.
    pub request_headers: Option<Switch<HeaderRulesSection>>,
    /// Fields changed on the response after the action.
    pub response_headers: Option<Switch<HeaderRulesSection>>,
    /// Addresses allowed and denied.
    pub access: Option<Switch<AccessSection>>,
    /// Requests per client address.
    pub rate_limit: Option<Switch<RateLimitSection>>,
    /// HTTP Basic authentication.
    pub auth: Option<Switch<AuthSection>>,
    /// The largest request body taken; 0 is the listener's ceiling.
    pub max_body_size: Option<Size>,
    /// Compression of responses.
    pub compression: Option<Switch<CompressionSection>>,
    /// Cross-origin resource sharing.
    pub cors: Option<Switch<CORSSection>>,
    /// `Strict-Transport-Security` on responses over TLS.
    pub hsts: Option<Switch<HSTSSection>>,
    /// Files whose content replaces the body of an error response, by
    /// status.
    pub error_pages: Option<Switch<BTreeMap<String, String>>>,
}

/// Field changes.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct HeaderRulesSection {
    /// Appended, beside any already there.
    pub add: BTreeMap<String, String>,
    /// Replacing any already there.
    pub set: BTreeMap<String, String>,
    /// Removed.
    pub remove: Vec<String>,
}

/// `access`.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct AccessSection {
    /// Networks allowed; when any are listed, every other address is denied.
    pub allow: Vec<String>,
    /// Networks denied, whatever `allow` says.
    pub deny: Vec<String>,
}

/// `rate_limit`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RateLimitSection {
    /// Requests per second one client may make, sustained.
    pub rate: f64,
    /// Requests one client may make at once above the rate.
    pub burst: u32,
    /// Clients remembered at once; the least recently seen are forgotten.
    #[serde(default = "RateLimitSection::default_max_clients")]
    pub max_clients: usize,
}

impl RateLimitSection {
    /// The default for [`RateLimitSection::max_clients`].
    pub fn default_max_clients() -> usize {
        65_536
    }
}

/// `auth`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AuthSection {
    /// The realm named in the challenge.
    #[serde(default = "AuthSection::default_realm")]
    pub realm: String,
    /// The password file (`soyox --hash-password` writes its lines).
    pub users: String,
}

impl AuthSection {
    /// The default for [`AuthSection::realm`].
    pub fn default_realm() -> String {
        "soyox".to_owned()
    }
}

/// `compression`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct CompressionSection {
    /// The codings offered, preferred first at equal quality.
    pub codings: Vec<String>,
    /// Bodies shorter than this are sent as they are.
    pub min_size: Size,
    /// Media types compressed; `type/*` covers a whole type.
    pub types: Vec<String>,
}

impl Default for CompressionSection {
    fn default() -> Self {
        Self {
            codings: vec!["zstd".to_owned(), "br".to_owned(), "gzip".to_owned()],
            min_size: Size(1024),
            types: ["text/*", "application/json", "application/javascript", "application/xml", "application/wasm", "image/svg+xml"].map(str::to_owned).to_vec(),
        }
    }
}

/// `cors`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CORSSection {
    /// The origins allowed, exactly as browsers send them, or `"*"`.
    pub origins: Vec<String>,
    /// Methods allowed in a preflight.
    #[serde(default = "CORSSection::default_methods")]
    pub methods: Vec<String>,
    /// Request fields allowed in a preflight.
    #[serde(default)]
    pub headers: Vec<String>,
    /// Response fields exposed to scripts.
    #[serde(default)]
    pub expose: Vec<String>,
    /// Whether credentials (cookies, authorization) may be sent.
    #[serde(default)]
    pub credentials: bool,
    /// How long a preflight may be cached.
    pub max_age: Option<Seconds>,
}

impl CORSSection {
    /// The default for [`CORSSection::methods`]: the CORS-safelisted ones.
    pub fn default_methods() -> Vec<String> {
        vec!["GET".to_owned(), "HEAD".to_owned(), "POST".to_owned()]
    }
}

/// `hsts`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HSTSSection {
    /// How long browsers keep to HTTPS.
    pub max_age: Seconds,
    /// Whether subdomains are covered.
    #[serde(default)]
    pub include_subdomains: bool,
    /// Whether to ask for preload listing.
    #[serde(default)]
    pub preload: bool,
}
