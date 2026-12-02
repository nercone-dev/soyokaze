//! Dialling an origin and issuing requests.
//!
//! [`Client`] is the entry point. Build one with [`Client::new`] from a
//! [`ClientConfig`] — or [`Client::default`] to take every default — then use
//! [`Client::get`] and friends for one-off requests, or [`Client::connect`]
//! when the connection itself is wanted — to pipeline over it, multiplex
//! several streams, or hold it open.
//!
//! Which HTTP version is used follows from where the connection goes: a QUIC
//! port carries HTTP/3, and a TLS handshake negotiates between HTTP/2 and
//! HTTP/1.1 by ALPN. A plaintext connection cannot negotiate, so it takes the
//! version [`ClientConfig::versions`] pinned or HTTP/1.1.
//!
//! A client keeps a [`CookieJar`] and an [`HSTSStore`] unless told not to, and
//! both are consulted by [`Client::send`] and updated from what comes back.

use std::sync::Arc;
use std::time::Instant;

use boring::ssl::SslConnector;
use boring::x509::store::X509Store;
use bytes::Bytes;
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;

use crate::api::common::VERSIONS;
use crate::api::pool::{Pool, PoolLimits};
use crate::cookies::CookieJar;
use crate::hsts::HSTSStore;
use crate::helpers::text::Text;
use crate::types::{ALPN, Body, ConnectionID, Headers, Limits, Message, Method, Port, Request, Response, TransportKind, URL, Version};
use crate::tls::Security;
use crate::versions::connection::{AnyConnection, Connection, Transport};
use crate::versions::common::Error;
use crate::versions::h1::H1Connection;
use crate::versions::h2::H2Connection;
use crate::versions::h3::{H3Connection, H3Session};
use crate::versions::negotiation::ALPNCheckedApplication;
use crate::versions::quic;
use crate::helpers::sync;

/// How a [`Client`] is configured.
///
/// Every field has a working default: every supported version offered, TLS on,
/// cookies kept, HSTS remembered, and the platform trust store.
#[derive(Clone)]
pub struct ClientConfig {
    /// The versions to offer, in the order they are preferred.
    ///
    /// Exactly one entry pins the version instead of negotiating one, and
    /// [`Version::V3_0`] alone makes [`Client::open`] dial QUIC rather than
    /// TCP.
    pub versions: Vec<Version>,

    /// The limits every connection this client makes will hold itself to.
    pub limits: ClientLimits,

    /// Whether [`Client::connect`] wraps a stream transport in TLS.
    ///
    /// This does not affect [`Client::open`] and [`Client::send`], which
    /// decide from the URL's scheme.
    pub secure: bool,

    /// The certificates to trust instead of the platform store.
    ///
    /// Each entry is DER or PEM, so a whole bundle of roots may be one entry.
    pub roots: Option<Vec<Vec<u8>>>,

    /// The TLS details every context is built with: cipher suites, groups,
    /// signature algorithms, session tickets, early data and certificate
    /// compression.
    pub tls: crate::tls::TLSConfig,

    /// The ECH configuration list to use when dialling each host.
    ///
    /// A host of `*` applies wherever no exact entry matches. Each list is
    /// what [`ECHKeys::config_list`] produces.
    ///
    /// [`ECHKeys::config_list`]: crate::tls::ECHKeys::config_list
    pub ech: std::collections::HashMap<String, Vec<u8>>,

    /// Whether to keep a [`CookieJar`] across requests.
    pub cookies: bool,

    /// Whether to keep an [`HSTSStore`] across requests.
    pub hsts: bool,

    /// How many interim responses [`Client::request`] reads past before it
    /// gives up on a final one.
    ///
    /// Informational (1xx) responses are counted, and so is anything that
    /// arrives for a stream other than the request's. Each one restarts the
    /// connection's receive timeout, so without a ceiling a server that keeps
    /// sending `100 Continue` holds the request open forever.
    pub max_informational_responses: u32,

    /// In seconds, how long [`Client::request`] may take as a whole, from
    /// sending the request to the final response's head. A body is read
    /// after that, held to the per-read timeouts.
    /// [`ClientConfig::REQUEST_TIMEOUT`] (5 minutes) by default; zero waits
    /// forever.
    ///
    /// The per-read timeouts in [`ClientLimits::message`] bound each step;
    /// this bounds their sum.
    pub request_timeout: f64,

    /// In seconds, how long a dial waits on one address before it also tries
    /// the next — RFC 8305's "Connection Attempt Delay".
    ///
    /// A host that resolves to several addresses is dialled the Happy
    /// Eyeballs way ([`Client::race`]): the addresses are interleaved by
    /// family, one attempt starts, and each further one starts once this
    /// passes or the attempt before it fails, whichever comes first; the
    /// first to succeed wins and the rest are abandoned. Without it an
    /// address that never answers — an IPv6 address the server does not
    /// listen on, over QUIC above all, where nothing refuses the packet —
    /// holds the dial for the whole handshake timeout before the next one is
    /// tried. [`ClientConfig::CONNECTION_ATTEMPT_DELAY`] (250 ms, RFC 8305
    /// §8's recommendation) by default. Zero starts every attempt at once.
    pub connection_attempt_delay: f64,

    /// How many idle connections [`Client::send`] keeps for reuse, and for
    /// how long; see [`Pool`]. On by default; a
    /// [`PoolLimits::per_origin`] of zero turns reuse off, so every request
    /// dials a connection of its own and closes it.
    pub pool: PoolLimits,

    /// How many redirects [`Client::send`] follows before it returns the
    /// redirect it is given. Zero, the default, follows none: every response
    /// comes back as it came.
    ///
    /// Following one rewrites the request as RFC 9110 §15.4 describes; see
    /// [`Client::redirect`].
    pub max_redirects: u32,
}

impl ClientConfig {
    /// The default for [`ClientConfig::request_timeout`], in seconds.
    ///
    /// The per-step timeouts in [`Limits`] each allow a server to stretch one
    /// step out, so their sum can run to over half an hour; this bounds what a
    /// caller waits for one answer. Five minutes is the same as
    /// [`Limits::receive_timeout`] for one whole message. An upload that takes
    /// longer than that to send, which [`Limits::send_timeout`] (30 minutes)
    /// would allow, needs this raised.
    ///
    /// [`Limits::receive_timeout`]: crate::types::Limits::receive_timeout
    /// [`Limits::send_timeout`]: crate::types::Limits::send_timeout
    pub const REQUEST_TIMEOUT: f64 = 300.0;

    /// The default for [`ClientConfig::connection_attempt_delay`], in
    /// seconds: RFC 8305 §8 recommends 250 ms.
    pub const CONNECTION_ATTEMPT_DELAY: f64 = 0.25;

    /// The default for [`ClientConfig::max_informational_responses`].
    ///
    /// RFC 9110 §15.2 lets a server send any number of 1xx responses, but in
    /// practice a request sees at most a `100 Continue` and a `103 Early
    /// Hints` or two; eight leaves room for that and little else.
    pub const MAX_INFORMATIONAL_RESPONSES: u32 = 8;
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            versions: VERSIONS.to_vec(),
            limits: ClientLimits::default(),
            secure: true,
            roots: None,
            tls: crate::tls::TLSConfig::default(),
            ech: std::collections::HashMap::new(),
            cookies: true,
            hsts: true,
            max_informational_responses: Self::MAX_INFORMATIONAL_RESPONSES,
            request_timeout: Self::REQUEST_TIMEOUT,
            connection_attempt_delay: Self::CONNECTION_ATTEMPT_DELAY,
            pool: PoolLimits::default(),
            max_redirects: 0,
        }
    }
}

/// The limits a client applies on top of the per-message [`Limits`].
#[derive(Debug, Clone)]
pub struct ClientLimits {
    /// The limits each connection holds itself to.
    pub message: Limits,
    /// In seconds, how long establishing one connection may take, TLS
    /// handshake included. Zero waits forever.
    pub connection_timeout: f64,
}

impl Default for ClientLimits {
    fn default() -> Self {
        Self { message: Limits::default(), connection_timeout: 10.0 }
    }
}

/// An HTTP client.
///
/// Holds the configuration a connection is made with, the cookie and HSTS
/// state that outlives one request, and the idle connections
/// [`Client::send`] reuses. Use [`Client::connect`] or [`Client::open`] to
/// hold a connection of your own.
pub struct Client {
    /// How this client is configured.
    pub config: ClientConfig,
    /// The cookie jar, unless [`ClientConfig::cookies`] turned it off.
    pub jar: Option<Arc<CookieJar>>,
    /// The HSTS store, unless [`ClientConfig::hsts`] turned it off.
    pub store: Option<Arc<HSTSStore>>,
    /// The TLS configuration dials go out with, built by [`Client::connector`]
    /// on the first secure dial and reused for every one after it.
    pub connector: std::sync::OnceLock<SslConnector>,
    /// The certificates QUIC dials verify against, built by
    /// [`Client::trust_store`] on the first QUIC dial and shared by every one
    /// after it.
    pub trusted: std::sync::OnceLock<Arc<X509Store>>,
    /// The idle connections [`Client::send`] reuses, held to
    /// [`ClientConfig::pool`].
    pub pool: Arc<Pool>,
}

impl Default for Client {
    fn default() -> Self {
        Self::new(ClientConfig::default())
    }
}

impl Client {
    /// A client with this configuration.
    pub fn new(config: ClientConfig) -> Self {
        let jar = config.cookies.then(|| Arc::new(CookieJar::new().with_limits(config.limits.message)));
        let store = config.hsts.then(|| Arc::new(HSTSStore::new().with_limits(config.limits.message)));

        let pool = Pool::new(config.pool);

        Self { config, jar, store, connector: std::sync::OnceLock::new(), trusted: std::sync::OnceLock::new(), pool }
    }

    /// The TLS configuration this client dials with.
    ///
    /// Built from [`ClientConfig::tls`], [`ClientConfig::roots`] and the
    /// stream-capable [`ClientConfig::versions`] on the first call, and reused
    /// for every dial after it — loading the trust store and building a
    /// context are far more expensive than the per-dial handshake state, so
    /// they are paid once per client rather than once per connection.
    /// Changing the configuration after the first dial does not rebuild it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Version`] when no configured version runs over a
    /// stream transport, and otherwise as [`TLSConfig::client`].
    ///
    /// [`TLSConfig::client`]: crate::tls::TLSConfig::client
    pub fn connector(&self) -> Result<&SslConnector, Error> {
        if let Some(connector) = self.connector.get() {
            return Ok(connector);
        }

        let versions: Vec<Version> = self.config.versions.iter().copied().filter(|version| version.transport() == TransportKind::Stream).collect();
        if versions.is_empty() {
            return Err(Error::Version("no configured version runs over a stream transport".into()));
        }

        let connector = self.config.tls.client(self.config.roots.as_deref().unwrap_or(&[]), &versions)?;
        Ok(self.connector.get_or_init(|| connector))
    }

    /// The certificates a QUIC dial verifies the server against.
    ///
    /// Built from [`ClientConfig::roots`] — or the platform store — on the
    /// first call and shared by every QUIC dial after it, the way
    /// [`Client::connector`] is for TCP. The QUIC stack needs a fresh TLS
    /// context for every connection, so the context itself cannot be kept,
    /// but loading the roots is most of its cost, and a store can be shared.
    /// Changing the configuration after the first QUIC dial does not rebuild
    /// it.
    ///
    /// # Errors
    ///
    /// As [`TLSConfig::trust_store`].
    ///
    /// [`TLSConfig::trust_store`]: crate::tls::TLSConfig::trust_store
    pub fn trust_store(&self) -> Result<&Arc<X509Store>, Error> {
        if let Some(store) = self.trusted.get() {
            return Ok(store);
        }

        let store = Arc::new(crate::tls::TLSConfig::trust_store(self.config.roots.as_deref().unwrap_or(&[]))?);
        Ok(self.trusted.get_or_init(|| store))
    }

    /// The ECH configuration list to use for a host, if one was configured.
    ///
    /// Falls back to the `*` entry.
    pub fn ech(&self, host: &str) -> Option<&Vec<u8>> {
        self.config.ech.get(host).or_else(|| self.config.ech.get("*"))
    }

    /// The identifier given to a connection to this host and port.
    pub fn id(&self, host: &str, target: &Port) -> ConnectionID {
        ConnectionID(Bytes::from(format!("{host}/{target:?}")))
    }

    /// The authority a request over a connection to this host and port carries.
    ///
    /// The scheme comes from [`ClientConfig::secure`], since that is what
    /// decides whether the connection is wrapped in TLS, and the port is
    /// omitted when it is the one that scheme implies. A Unix socket has no
    /// port to name, so the host stands alone.
    pub fn authority(&self, host: &str, target: &Port) -> String {
        let scheme = if self.config.secure { "https" } else { "http" };

        match target {
            Port::UDS(_) => host.to_owned(),
            Port::TCP(port) | Port::QUIC(port) => URL::authority_of(scheme, host, *port),
        }
    }

    /// The finalisation every connection this client makes applies to the
    /// requests it sends.
    ///
    /// This is where `Host` — and so, above HTTP/1.1, `:authority` — comes
    /// from: the client knows what it dialled and the connection does not, so
    /// the client is what tells it.
    pub fn request_finalizer(&self, authority: impl Into<Text>) -> crate::finalizer::RequestFinalizer {
        crate::finalizer::RequestFinalizer::new(Some(authority.into()))
    }

    /// Opens a connection to a host on a given port.
    ///
    /// The port decides the transport, and so the versions available: QUIC
    /// carries HTTP/3, TCP carries HTTP/1.1 or HTTP/2 over TLS when
    /// [`ClientConfig::secure`] is set, and a Unix socket is always plaintext.
    /// The whole dial, TLS handshake included, is held to
    /// [`ClientLimits::connection_timeout`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the transport cannot be established,
    /// [`Error::TLS`] when the handshake fails, [`Error::Version`] when no
    /// usable version is agreed, and [`Error::Timeout`] when the dial takes too
    /// long.
    pub async fn connect(&self, host: &str, target: Port) -> Result<AnyConnection, Error> {
        let id = self.id(host, &target);
        let authority = self.authority(host, &target);

        sync::Timeout::within(self.config.limits.connection_timeout, async move {
            match target {
                Port::QUIC(port) => self.connect_quic(host, port, id, &authority).await,

                Port::TCP(port) => {
                    let transport = self.dial_tcp(host, port).await?;
                    self.connect_stream(host, Box::new(transport), id, &authority).await
                }

                #[cfg(unix)]
                Port::UDS(ref path) => {
                    let transport = UnixStream::connect(path).await?;
                    self.assemble(self.prior_version()?, Box::new(transport), id, &authority).await
                }

                #[cfg(not(unix))]
                Port::UDS(_) => Err(Error::IO(std::io::Error::new(std::io::ErrorKind::Unsupported, "unix domain sockets need a unix platform"))),
            }
        })
        .await?
    }

    /// Builds a connection over a transport the caller already has.
    ///
    /// Wraps it in TLS when [`ClientConfig::secure`] is set.
    ///
    /// # Errors
    ///
    /// As [`Client::prior_version`], [`Client::assemble`] and
    /// [`Client::connect_stream_tls`].
    pub async fn connect_stream(&self, host: &str, transport: Box<dyn Transport>, id: ConnectionID, authority: &str) -> Result<AnyConnection, Error> {
        if !self.config.secure {
            return self.assemble(self.prior_version()?, transport, id, authority).await;
        }

        self.connect_stream_tls(host, transport, id, authority).await
    }

    /// Runs the TLS handshake over a transport and builds the negotiated
    /// connection.
    ///
    /// HTTP/3 is filtered out of what is offered, since it needs QUIC.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Version`] when HTTP/3 is the only version configured,
    /// or when nothing usable is negotiated, and [`Error::TLS`] when the
    /// handshake fails.
    pub async fn connect_stream_tls(&self, host: &str, transport: Box<dyn Transport>, id: ConnectionID, authority: &str) -> Result<AnyConnection, Error> {
        let versions: Vec<Version> = self.config.versions.iter().copied().filter(|version| version.transport() == TransportKind::Stream).collect();
        if versions.is_empty() {
            return Err(Error::Version("no configured version runs over a stream transport".into()));
        }

        let connector = self.connector()?;
        let mut config = connector.configure().map_err(|err| Error::TLS(err.to_string()))?;

        if let Some(list) = self.ech(host) {
            config.set_ech_config_list(list).map_err(|err| Error::TLS(err.to_string()))?;
        }

        let stream = tokio_boring::connect(config, host, transport).await.map_err(|err| Error::TLS(err.to_string()))?;
        let version = ALPN::negotiated(stream.ssl().selected_alpn_protocol(), &versions)?;
        let security = Security::of(stream.ssl());

        Ok(self.assemble(version, Box::new(stream), id, authority).await?.with_security(security))
    }

    /// Opens a connection over QUIC.
    ///
    /// The addresses the host resolves to are raced the Happy Eyeballs way
    /// ([`Client::race`]), each attempt held to [`Limits::handshake_timeout`],
    /// so an address that never answers costs
    /// [`ClientConfig::connection_attempt_delay`] rather than the whole
    /// handshake timeout. The version is settled before the handshake
    /// rather than after it — the QUIC driver fixes the application first — so
    /// a QUIC port offers the one version it will run, per [`Port::offers`],
    /// and [`Client::dial_quic`] matches over every version rather than
    /// assuming the one that runs over QUIC today.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the host resolves to nothing or the socket
    /// cannot be set up, [`Error::Version`] when no configured version runs
    /// over QUIC, and [`Error::TLS`] when the QUIC handshake fails, or when an
    /// ECH configuration applies to `host` — the QUIC stack offers no way to
    /// encrypt the ClientHello, and dialling anyway would send in the clear
    /// the very name the caller asked to hide. When every address fails, the
    /// last failure is returned.
    pub async fn connect_quic(&self, host: &str, port: u16, id: ConnectionID, authority: &str) -> Result<AnyConnection, Error> {
        let addresses: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
        self.connect_quic_to(host, &addresses, id, authority).await
    }

    /// [`Client::connect_quic`], over addresses already resolved.
    ///
    /// `host` is still what the certificate is checked against and what is
    /// sent as SNI; `addresses` are raced in the order [`Client::interleave`]
    /// puts them in.
    ///
    /// # Errors
    ///
    /// As [`Client::connect_quic`].
    pub async fn connect_quic_to(&self, host: &str, addresses: &[std::net::SocketAddr], id: ConnectionID, authority: &str) -> Result<AnyConnection, Error> {
        if self.ech(host).is_some() {
            return Err(Error::TLS(format!("ECH is configured for {host}, and HTTP/3 cannot offer it, so the name would be sent in the clear")));
        }

        let port = addresses.first().map_or(0, |address| address.port());
        let versions = Port::QUIC(port).offers(&self.config.versions);
        let Some(version) = versions.first().copied() else {
            return Err(Error::Version("no configured version runs over QUIC".into()));
        };

        let failure = || Error::IO(std::io::Error::other(format!("{host} resolved to no address")));
        let attempt = |address| self.dial_quic(host, address, version, &versions, id.clone(), authority);

        Self::race(&Self::interleave(addresses), self.config.connection_attempt_delay, attempt, failure).await
    }

    /// Opens a TCP connection to `host`, racing the addresses it resolves to
    /// the Happy Eyeballs way ([`Client::race`]), with `TCP_NODELAY` set.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the host resolves to nothing or no address
    /// accepts the connection; the last failure is returned.
    pub async fn dial_tcp(&self, host: &str, port: u16) -> Result<TcpStream, Error> {
        let addresses: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
        self.dial_tcp_to(host, &addresses).await
    }

    /// [`Client::dial_tcp`], over addresses already resolved.
    ///
    /// # Errors
    ///
    /// As [`Client::dial_tcp`].
    pub async fn dial_tcp_to(&self, host: &str, addresses: &[std::net::SocketAddr]) -> Result<TcpStream, Error> {
        let failure = || Error::IO(std::io::Error::other(format!("{host} resolved to no address")));
        let attempt = |address| async move {
            let transport = TcpStream::connect(address).await?;
            let _ = transport.set_nodelay(true);
            Ok(transport)
        };

        Self::race(&Self::interleave(addresses), self.config.connection_attempt_delay, attempt, failure).await
    }

    /// Orders addresses for [`Client::race`], as RFC 8305 §4 asks.
    ///
    /// The families alternate, starting with the family of the first address
    /// — the resolver's preference — and each family keeps its own order. So
    /// an unreachable family costs one attempt delay at a time rather than
    /// one per address in it.
    pub fn interleave(addresses: &[std::net::SocketAddr]) -> Vec<std::net::SocketAddr> {
        let Some(first) = addresses.first() else {
            return Vec::new();
        };

        let preferred = first.is_ipv6();
        let (mut ours, mut others): (std::collections::VecDeque<_>, std::collections::VecDeque<_>) = addresses.iter().copied().partition(|address| address.is_ipv6() == preferred);

        let mut ordered = Vec::with_capacity(addresses.len());
        while !ours.is_empty() || !others.is_empty() {
            ordered.extend(ours.pop_front());
            ordered.extend(others.pop_front());
        }

        ordered
    }

    /// Races connection attempts, as RFC 8305 §5 describes.
    ///
    /// One attempt starts with the first address. Each further address is
    /// tried once `delay` seconds pass with no attempt succeeding, or at once
    /// when an attempt fails, so a fast failure (a refused TCP port) loses no
    /// time and a silent address (a blackholed one, or a UDP port nobody
    /// listens on) loses `delay`. The first attempt to succeed wins and every
    /// other one still running is dropped, which abandons it. A `delay` of
    /// zero starts every attempt at once.
    ///
    /// # Errors
    ///
    /// When every attempt fails, the last failure; with no address at all,
    /// what `empty` makes.
    pub async fn race<T, F, A, E>(addresses: &[std::net::SocketAddr], delay: f64, attempt: A, empty: E) -> Result<T, Error>
    where
        A: Fn(std::net::SocketAddr) -> F,
        F: std::future::Future<Output = Result<T, Error>>,
        E: FnOnce() -> Error,
    {
        use std::task::Poll;

        if addresses.is_empty() {
            return Err(empty());
        }

        let delay = sync::Timeout::duration(delay);
        let mut pending: Vec<std::pin::Pin<Box<F>>> = Vec::with_capacity(addresses.len());
        let mut next = 0;
        let mut timer: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
        let mut failed = false;
        let mut failure: Option<Error> = None;

        std::future::poll_fn(|context| {
            loop {
                if next < addresses.len() {
                    let due = failed || pending.is_empty() || timer.as_mut().is_none_or(|timer| timer.as_mut().poll(context).is_ready());

                    if due {
                        pending.push(Box::pin(attempt(addresses[next])));
                        next += 1;
                        failed = false;
                        timer = delay.map(|delay| Box::pin(tokio::time::sleep(delay)));
                        continue;
                    }
                }

                let mut index = 0;
                while index < pending.len() {
                    match pending[index].as_mut().poll(context) {
                        Poll::Ready(Ok(value)) => return Poll::Ready(Ok(value)),
                        Poll::Ready(Err(error)) => {
                            drop(pending.swap_remove(index));
                            failure = Some(error);
                            failed = true;
                        }
                        Poll::Pending => index += 1,
                    }
                }

                if failed && next < addresses.len() {
                    continue;
                }

                if pending.is_empty() && next >= addresses.len() {
                    // Every address was tried and every attempt failed, so
                    // a failure is always recorded by now.
                    return Poll::Ready(Err(failure.take().unwrap_or(Error::Closed)));
                }

                return Poll::Pending;
            }
        })
        .await
    }

    /// Opens a QUIC connection to one address of `host`, speaking `version`.
    ///
    /// The host is sent as SNI and the certificate is checked against it,
    /// unless the host is an IP literal: RFC 6066 §3 forbids an address in
    /// SNI, so none is sent, and the certificate is checked against the
    /// address instead.
    ///
    /// # Errors
    ///
    /// As [`Client::connect_quic`].
    pub async fn dial_quic(&self, host: &str, address: std::net::SocketAddr, version: Version, versions: &[Version], id: ConnectionID, authority: &str) -> Result<AnyConnection, Error> {
        let bind = match address {
            std::net::SocketAddr::V4(_) => std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
            std::net::SocketAddr::V6(_) => std::net::SocketAddr::from(([0u16; 8], 0)),
        };

        let udp = tokio::net::UdpSocket::bind(bind).await?;
        udp.connect(address).await?;

        let literal = host.parse::<std::net::IpAddr>().ok();
        let server_name = if literal.is_some() { None } else { Some(host) };

        match version {
            Version::V3_0 => {
                let config = quic::QUICConfig {
                    versions: versions.to_vec(),
                    idle_timeout: self.config.limits.message.read_timeout,
                    handshake_timeout: self.config.limits.message.handshake_timeout,
                    // RFC 9114 §6.1: a server never opens a bidirectional
                    // stream, so a client has none to allow it.
                    max_streams_bidi: Some(0),
                    enable_dgram: false,
                    ..quic::QUICConfig::default()
                };
                let tls = quic::QUICClientTLS {
                    store: self.trust_store()?.clone(),
                    tls: self.config.tls.clone(),
                    ip: literal,
                };

                let session = H3Session::new(crate::types::Role::UserAgent, id, self.config.limits.message);
                let (connection, worker) = H3Connection::pair(session);
                let connection = connection.with_request_finalizer(self.request_finalizer(authority));
                let application = ALPNCheckedApplication::new(versions.to_vec(), version, worker);

                quic::QUICDialer::connect(server_name, udp, &config, &tls, application).await?;
                Ok(AnyConnection::H3(connection))
            }

            Version::V1_0 | Version::V1_1 | Version::V2_0 => Err(Error::Version(format!("{version} needs a stream transport"))),
        }
    }

    /// The version to use where nothing can be negotiated.
    ///
    /// A plaintext port and a Unix socket have no ALPN, so the version cannot
    /// be agreed on and has to be settled in advance. One configured version
    /// that runs over a stream is taken as prior knowledge — HTTP/2 that way is
    /// h2c, and [`H2Connection`] sends the preface RFC 9113 §3.4 requires.
    /// Where several are configured, only HTTP/1.x can be assumed of a peer
    /// that was never asked, so the most preferred HTTP/1.x is used.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Version`] when no configured version can be spoken
    /// without negotiating — pinning HTTP/3 alone and then dialling a stream,
    /// for instance. A version the caller pinned is never silently exchanged
    /// for another.
    pub fn prior_version(&self) -> Result<Version, Error> {
        let mut stream = self.config.versions.iter().copied().filter(|version| version.transport() == TransportKind::Stream);

        let Some(first) = stream.next() else {
            return Err(Error::Version("no configured version runs over a stream transport".into()));
        };

        if stream.next().is_none() {
            return Ok(first);
        }

        self.config
            .versions
            .iter()
            .copied()
            .find(|version| version.major() == 1)
            .ok_or_else(|| Error::Version("several versions are configured and none of them is HTTP/1.x, which is the only one a peer that cannot negotiate may be assumed to speak".into()))
    }

    /// Wraps a transport in the connection type for a version.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Version`] for [`Version::V3_0`], which cannot run over
    /// a stream transport.
    pub async fn assemble(&self, version: Version, transport: Box<dyn Transport>, id: ConnectionID, authority: &str) -> Result<AnyConnection, Error> {
        let role = crate::types::Role::UserAgent;
        let finalizer = self.request_finalizer(authority);

        match version {
            Version::V1_0 | Version::V1_1 => {
                let connection = H1Connection::new(transport, role, id, self.config.limits.message).with_version(version).with_request_finalizer(finalizer);
                Ok(AnyConnection::H1(connection))
            }
            Version::V2_0 => {
                let connection = H2Connection::new(transport, role, id, self.config.limits.message).with_request_finalizer(finalizer);
                Ok(AnyConnection::H2(connection))
            }
            Version::V3_0 => Err(Error::Version("HTTP/3 needs a QUIC port".into())),
        }
    }

    /// Sends a request and waits for the response.
    ///
    /// Informational (1xx) responses are read past, so what comes back is the
    /// real one — but no more than
    /// [`ClientConfig::max_informational_responses`] of them, and the whole
    /// exchange is held to [`ClientConfig::request_timeout`].
    ///
    /// Over HTTP/2 and HTTP/3 the request goes out on a stream of its own and
    /// only that stream's response answers it, so several requests can be in
    /// flight on one connection — from as many tasks, each with a handle from
    /// [`AnyConnection::share`]. HTTP/1.x carries one exchange at a time.
    /// See [`AnyConnection::request`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] when the server sends more interim responses
    /// than allowed, [`Error::Timeout`] when the exchange runs past
    /// [`ClientConfig::request_timeout`], and otherwise any [`Error`] the
    /// connection raises. After any error on HTTP/1.x the exchange is left unfinished,
    /// and what the connection reads next may belong to it; close the
    /// connection rather than send another request over it.
    pub async fn request(&self, connection: &mut AnyConnection, request: Message) -> Result<Message, Error> {
        let allowed = self.config.max_informational_responses;

        sync::Timeout::within(self.config.request_timeout, connection.request(request, allowed))
        .await?
    }

    /// Whether every version on offer runs over QUIC, and so QUIC is the
    /// only transport to dial.
    pub fn only_quic(&self) -> bool {
        !self.config.versions.is_empty() && self.config.versions.iter().all(|version| version.transport() == TransportKind::QUIC)
    }

    /// Opens a connection for a URL, taking the transport from its scheme.
    ///
    /// A secure scheme dials QUIC when the client offers only HTTP/3, and TLS
    /// over TCP otherwise. An insecure scheme dials plain TCP. The whole dial
    /// is held to [`ClientLimits::connection_timeout`].
    ///
    /// # Errors
    ///
    /// As [`Client::connect`].
    pub async fn open(&self, url: &URL) -> Result<AnyConnection, Error> {
        let id = self.id(&url.host, &Port::TCP(url.port));
        let authority = url.authority();

        sync::Timeout::within(self.config.limits.connection_timeout, async move {
            if !url.is_secure() {
                let transport = self.dial_tcp(&url.host, url.port).await?;
                return self.assemble(self.prior_version()?, Box::new(transport), id, &authority).await;
            }

            if self.only_quic() {
                return self.connect_quic(&url.host, url.port, id, &authority).await;
            }

            let transport = self.dial_tcp(&url.host, url.port).await?;
            self.connect_stream_tls(&url.host, Box::new(transport), id, &authority).await
        })
        .await?
    }

    /// Upgrades a URL to its secure scheme when the store says the host insists.
    ///
    /// `http` becomes `https` and `ws` becomes `wss`, and a default port of 80
    /// moves to 443. Does nothing when HSTS is off or the host is not stored.
    pub fn apply_hsts(&self, url: &mut URL, now: Instant) {
        if let Some(store) = &self.store
            && matches!(url.scheme.as_str(), "http" | "ws")
            && store.is_known_host(&url.host, now)
        {
            url.scheme = if url.scheme == "http" { "https".to_owned() } else { "wss".to_owned() };
            if url.port == 80 {
                url.port = 443;
            }
        }
    }

    /// Sends one request and returns the response.
    ///
    /// `request.target` is the absolute URL to fetch (`https://example.com/a?b`);
    /// it is sent on as the path and query the connection needs, and the
    /// request is framed in whichever version the connection negotiates.
    /// HSTS is applied to the URL first; `Cookie` is filled in from the jar
    /// unless the request carries one, and `Host` by the connection's own
    /// [`Client::request_finalizer`]; and any `Set-Cookie` and
    /// `Strict-Transport-Security` on the response are taken into the
    /// client's state.
    ///
    /// The connection comes from [`Client::pool`] when one to the same origin
    /// is idle there, and goes back to it once the exchange is over — for
    /// HTTP/1.x, once the response body has been read or let go of — so a
    /// run of requests to one origin pays for one handshake. A pooled
    /// connection the server has closed meanwhile fails the request before
    /// any response arrives; the request is then sent again on a fresh
    /// connection, but only when that is safe: its method is idempotent
    /// (RFC 9110 §9.2.2), which RFC 9112 §9.3.1 makes the condition for
    /// retrying automatically, and its body can be sent again (not a
    /// [`Body::Stream`]).
    ///
    /// Redirects are followed up to [`ClientConfig::max_redirects`] times —
    /// none by default — as [`Client::redirect`] describes; past that, or for
    /// a redirect that cannot be followed, the redirect is returned as it
    /// came. `response.is_redirection()` and `response.headers.get("location")`
    /// say where it points.
    ///
    /// ```no_run
    /// # async fn example() -> Result<(), soyokaze::Error> {
    /// use soyokaze::{Client, Method, Request};
    ///
    /// let client = Client::default();
    /// let request = Request::new(Method::POST, "https://example.com/items").with_header("content-type", "application/json").with_body(r#"{"name":"soyokaze"}"#);
    /// let mut response = client.send(request).await?;
    ///
    /// let text = response.text().await?;
    /// println!("{} {text}", response.status_code);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the target is not an absolute URL
    /// this client can dial, and otherwise as [`Client::open`] and
    /// [`Client::request`].
    pub async fn send(&self, request: Request) -> Result<Response, Error> {
        let mut url = URL::parse(&request.target)?;
        let mut request = Message::from(request);
        let mut followed = 0;

        loop {
            self.apply_hsts(&mut url, Instant::now());

            if followed >= self.config.max_redirects {
                return Response::try_from(self.exchange(&url, request).await?);
            }

            // Kept before the jar adds its cookies, so a redirect starts from
            // what the caller sent. The fields are kept apart from the rest,
            // so a request whose body cannot be sent again can still be
            // redirected to a `GET`.
            let method = request.method.unwrap_or(Method::GET);
            let headers = request.headers.clone();
            let kept = request.try_clone();
            let response = self.exchange(&url, request).await?;

            match Self::redirect(&url, method, &headers, kept.as_ref(), &response) {
                Some((next, onward)) => {
                    drop(response);
                    url = next;
                    request = onward;
                    followed += 1;
                }
                None => return Response::try_from(response),
            }
        }
    }

    /// One exchange of [`Client::send`]: the request to `url` on a pooled or
    /// fresh connection, retried once when that is safe, with the cookie and
    /// HSTS state read before and learnt after.
    ///
    /// # Errors
    ///
    /// As [`Client::send`].
    pub async fn exchange(&self, url: &URL, request: Message) -> Result<Message, Error> {
        let now = Instant::now();
        let origin = url.origin();
        let mut request = request;

        if let Some(jar) = &self.jar
            && !request.headers.contains("cookie")
            && let Some(cookie) = jar.cookie(url, now)
        {
            request.headers.append("cookie", cookie);
        }

        request.target = Some(Text::from(url.target.as_str()));
        request.security.secure = url.is_secure();

        // A file that cannot be opened fails here, before a connection is
        // involved, rather than as an I/O error on a pooled connection that
        // would be taken for one the server had closed.
        if let Some(Body::File(path)) = &request.body {
            tokio::fs::metadata(path.as_str()).await?;
        }

        let pooled = self.pool.take(&origin);
        let reused = pooled.is_some();
        let mut connection = match pooled {
            Some(connection) => connection,
            None => self.open(url).await?,
        };

        let retry = reused && request.method.is_some_and(|method| method.is_idempotent());
        let replay = retry.then(|| request.try_clone()).flatten();

        request.version = connection.version();
        let mut response = self.request(&mut connection, request).await;

        if let (Err(error), Some(mut replay)) = (&response, replay)
            && Self::stale(error)
        {
            connection.close().await;
            connection = self.open(url).await?;
            replay.version = connection.version();
            response = self.request(&mut connection, replay).await;
        }

        let response = match response {
            Ok(response) => response,
            Err(error) => {
                connection.close().await;
                return Err(error);
            }
        };

        self.release(&origin, connection, &response).await;

        if let Some(jar) = &self.jar {
            let set: Vec<&str> = response.headers.get_all("set-cookie").collect();
            if !set.is_empty() {
                jar.learn(url, &set, now);
            }
        }
        if let Some(store) = &self.store
            && let Some(policy) = response.headers.get("strict-transport-security")
        {
            store.learn(&url.host, policy, url.is_secure(), now);
        }

        Ok(response)
    }

    /// Whether a request that failed with `error` on a pooled connection
    /// failed because the connection had gone — closed by the peer while it
    /// sat idle — rather than because of the request.
    ///
    /// Only a closed or broken transport counts. A timeout may mean the
    /// server is still working on the request, and a protocol error that the
    /// response was wrong; sending again on either could act twice.
    pub fn stale(error: &Error) -> bool {
        matches!(error, Error::Closed | Error::IO(_))
    }

    /// Hands a connection back after an exchange: to the pool when it can
    /// carry another request, and closed otherwise.
    ///
    /// An HTTP/1.x response whose body is still arriving holds the
    /// connection until the body has been read or let go of, so the
    /// connection goes back from a task of its own once it has ([`AnyConnection::settle`]).
    pub async fn release(&self, origin: &str, connection: AnyConnection, response: &Message) {
        let mut connection = connection;

        if !self.pool.enabled() || !connection.reusable() {
            connection.close().await;
            return;
        }

        let arriving = matches!(connection, AnyConnection::H1(_)) && matches!(response.body, Some(Body::Stream(_)));
        if !arriving {
            self.pool.put(origin, connection);
            return;
        }

        let pool = Arc::downgrade(&self.pool);
        let origin = origin.to_owned();

        tokio::spawn(async move {
            connection.settle().await;
            match pool.upgrade() {
                Some(pool) => pool.put(&origin, connection),
                None => connection.close().await,
            }
        });
    }

    /// The URL and request a redirect leads to, or `None` when `response`
    /// is not one this client follows.
    ///
    /// A 301, 302, 303, 307 or 308 with a `Location` is followed (RFC 9110
    /// §15.4), resolved against `url` (§10.2.2) and only to `http` or
    /// `https`. The request is `previous`, what the caller sent the last time,
    /// rewritten as §15.4 asks:
    ///
    /// - The method becomes `GET` on a 303 (a `HEAD` stays `HEAD`), and on a
    ///   301 or 302 that answered a `POST` (§15.4.2, §15.4.3, which allow
    ///   it, as every browser does). The content goes with it: the body,
    ///   trailers and the content-specific fields §15.4 lists.
    /// - Otherwise the method and content are sent again, which needs a body
    ///   that can be ([`Body::try_clone`]); a streamed one cannot be, and the
    ///   redirect is not followed. `previous` is the request that was sent,
    ///   `None` when it could not be copied; `headers` are its fields, which
    ///   a rewritten request keeps either way.
    /// - Sent to another origin, `Authorization`, `Proxy-Authorization`,
    ///   `Cookie` and `Host` are taken off: they were meant for the origin
    ///   that redirected (§15.4 items 2 and 3). The jar fills in `Cookie`
    ///   again for wherever the request goes.
    pub fn redirect(url: &URL, method: Method, headers: &Headers, previous: Option<&Message>, response: &Message) -> Option<(URL, Message)> {
        let status = response.status_code?;
        if !matches!(status, 301 | 302 | 303 | 307 | 308) {
            return None;
        }

        let location = response.headers.get("location")?;
        let next = url.resolve(location).ok()?;
        if !matches!(next.scheme.as_str(), "http" | "https") {
            return None;
        }

        let rewritten = match (status, method) {
            (303, Method::HEAD) => None,
            (303, _) | (301 | 302, Method::POST) => Some(Method::GET),
            _ => None,
        };

        let mut onward = match (rewritten, previous) {
            (Some(method), _) => {
                let mut onward = Message::request(method, next.target.as_str(), Version::V1_1);
                onward.headers = headers.clone();
                for field in Self::CONTENT_FIELDS {
                    onward.headers.remove(field);
                }
                onward
            }
            (None, Some(previous)) => previous.try_clone()?,
            (None, None) => return None,
        };

        if next.origin() != url.origin() {
            for field in ["authorization", "proxy-authorization", "cookie", "host"] {
                onward.headers.remove(field);
            }
        }

        onward.target = Some(Text::from(next.target.as_str()));
        Some((next, onward))
    }

    /// The content-specific fields RFC 9110 §15.4 item 5 has taken off a
    /// redirected request whose method became `GET` or `HEAD`, with the
    /// framing fields the dropped body was sent with.
    pub const CONTENT_FIELDS: [&'static str; 11] = [
        "content-encoding",
        "content-language",
        "content-location",
        "content-type",
        "content-length",
        "digest",
        "content-digest",
        "repr-digest",
        "last-modified",
        "transfer-encoding",
        "trailer",
    ];

    /// A `GET` of `url`; see [`Client::send`].
    ///
    /// # Errors
    ///
    /// As [`Client::send`].
    pub async fn get(&self, url: &str) -> Result<Response, Error> {
        self.send(Request::new(Method::GET, url)).await
    }

    /// A `HEAD` of `url`; see [`Client::send`].
    ///
    /// # Errors
    ///
    /// As [`Client::send`].
    pub async fn head(&self, url: &str) -> Result<Response, Error> {
        self.send(Request::new(Method::HEAD, url)).await
    }

    /// A `POST` of `body` to `url`; see [`Client::send`].
    ///
    /// # Errors
    ///
    /// As [`Client::send`].
    pub async fn post(&self, url: &str, body: impl Into<Body>) -> Result<Response, Error> {
        self.send(Request::new(Method::POST, url).with_body(body)).await
    }

    /// A `PUT` of `body` to `url`; see [`Client::send`].
    ///
    /// # Errors
    ///
    /// As [`Client::send`].
    pub async fn put(&self, url: &str, body: impl Into<Body>) -> Result<Response, Error> {
        self.send(Request::new(Method::PUT, url).with_body(body)).await
    }

    /// A `PATCH` of `body` to `url`; see [`Client::send`].
    ///
    /// # Errors
    ///
    /// As [`Client::send`].
    pub async fn patch(&self, url: &str, body: impl Into<Body>) -> Result<Response, Error> {
        self.send(Request::new(Method::PATCH, url).with_body(body)).await
    }

    /// A `DELETE` of `url`; see [`Client::send`].
    ///
    /// # Errors
    ///
    /// As [`Client::send`].
    pub async fn delete(&self, url: &str) -> Result<Response, Error> {
        self.send(Request::new(Method::DELETE, url)).await
    }

    /// An `OPTIONS` of `url`; see [`Client::send`].
    ///
    /// # Errors
    ///
    /// As [`Client::send`].
    pub async fn options(&self, url: &str) -> Result<Response, Error> {
        self.send(Request::new(Method::OPTIONS, url)).await
    }

    /// Opens a WebSocket connection.
    ///
    /// The handshake follows whichever version was negotiated: an HTTP/1.1
    /// upgrade, or extended CONNECT over HTTP/2 and HTTP/3.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the URL will not parse or the server's
    /// handshake does not check out, and otherwise as [`Client::open`] and
    /// [`AnyConnection::open_websocket`].
    pub async fn websocket(&self, url: &str) -> Result<crate::websocket::WebSocketConnection<Box<dyn Transport>>, Error> {
        let mut url = URL::parse(url)?;
        self.apply_hsts(&mut url, Instant::now());

        let connection = self.open(&url).await?;
        connection.open_websocket(&url.authority(), &url.target, self.config.limits.message).await
    }
}
