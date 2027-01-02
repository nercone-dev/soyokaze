//! Binding ports, accepting connections and dispatching to a handler.
//!
//! [`Server`] holds a [`ServerConfig`]; [`Server::serve`] binds ports and runs
//! an accept loop on the current runtime, and [`Server::run`] runs
//! one runtime per thread instead, each with its own listener under
//! `SO_REUSEPORT` so the kernel spreads connections between them.
//!
//! Which version a connection speaks is settled before a handler sees it: by
//! ALPN over TLS, by sniffing the HTTP/2 preface on a plaintext port, and by
//! the port itself for QUIC. Handlers are written against
//! [`AnyConnection`], so they do not need to care which it was.
//!
//! Admission control lives in [`Gate`], and runs the moment a connection is
//! accepted, before it is negotiated: a total connection count, a per-address
//! count, and a set of sliding-window rate limits. Doing it there is what makes
//! the limits mean anything against a peer that never speaks — a refused
//! stream is closed without a handshake, and takes none of the
//! [`Limits::max_pending_handshakes`] slots. Handshakes negotiate concurrently
//! within those slots, each bounded by [`Limits::handshake_timeout`], so a peer
//! that opens a connection and then goes quiet cannot hold up the accept loop.
//!
//! A failed accept never ends a port by itself. A failure that belongs to one
//! connection — the peer reset it before it was taken — is skipped, and one
//! that says the process is out of something — descriptors, buffers, memory —
//! pauses accepting for [`AcceptBackoff`] before trying again, so the port
//! comes back once the pressure lifts instead of being gone for good. Only an
//! endpoint that has itself shut down ends the loop.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use tokio::net::TcpListener;
use tokio::net::UnixListener;

use crate::api::cluster::Cluster;
use crate::api::common::VERSIONS;
use crate::api::gate::{Gate, Permit};
use crate::api::observer::{Observation, ObservedRequest, Observer};
use crate::connectudp::{ConnectUDP, UDPProxyRequest, UDPTemplate};
use crate::helpers::sync;
use crate::tls::{Identity, TicketKeys};
use crate::types::{Body, ConnectionID, Limits, Message, Port, Request, Response, TransportKind, Version};
use crate::versions::common::Error;
use crate::versions::connection::{AnyConnection, Connection};
use crate::versions::negotiation::{Incoming, Negotiation};
#[cfg(feature = "http3")]
use crate::versions::quic::{self, QUICIncomingStream};
use crate::websocket::{Answer, CloseCode, Handshake, WebSocketConnection, WebSocketLimits};

/// How a [`Server`] is configured.
///
/// Every field has a working default: every supported version offered, at
/// most 4096 connections open and 256 from one address ([`ServerLimits`]),
/// the IPv4 loopback address bound, so nothing beyond this machine reaches
/// the server until [`ServerConfig::address`] says so, `SO_REUSEPORT` allowed where
/// several workers share a port, a Unix socket only its owner and group may
/// connect to, and no identity, which leaves a TCP port in plaintext and a
/// QUIC port unservable.
#[derive(Clone)]
pub struct ServerConfig {
    /// The versions to offer. Each port narrows this to what it can carry.
    pub versions: Vec<Version>,

    /// The limits this server and every connection it accepts hold themselves
    /// to.
    pub limits: ServerLimits,

    /// The certificate chain and key to serve.
    ///
    /// Required for TLS and for any QUIC port; without one, a TCP port is
    /// served in plaintext.
    ///
    /// Each blob [`Identity::new`] takes is DER or PEM, so the chain may be
    /// one PEM bundle or one certificate per entry, and the key PKCS#8, PKCS#1
    /// or SEC1. A PKCS#12 archive goes through [`Identity::from_pkcs12`].
    pub identity: Option<Identity>,

    /// Identities served for particular server names (SNI, RFC 6066 §3),
    /// exactly or by `*.` wildcard; see [`NamedIdentity`]. A client whose
    /// name matches none of them is served [`ServerConfig::identity`], and
    /// refused when there is none.
    ///
    /// Either this or [`ServerConfig::identity`] makes a TCP port TLS.
    /// Replace both while the server runs with [`Server::reload`].
    ///
    /// [`NamedIdentity`]: crate::tls::NamedIdentity
    pub server_names: Vec<crate::tls::NamedIdentity>,

    /// The PROXY protocol header every stream connection is read with before
    /// anything else, and whom it is believed from; see [`ProxyProtocol`].
    /// `None`, the default, reads none: a connection that begins with one is
    /// then an HTTP request that fails to parse.
    ///
    /// [`ProxyProtocol`]: crate::proxyprotocol::ProxyProtocol
    pub proxy_protocol: Option<crate::proxyprotocol::ProxyProtocol>,

    /// What is told of connections and exchanges as they open and close;
    /// see [`Observer`]. `None`, the default, tells nothing and costs
    /// nothing.
    pub observer: Option<Arc<dyn Observer>>,

    /// The TLS details every context is built with: cipher suites, groups,
    /// signature algorithms, suite preference, session tickets, early data
    /// and certificate compression.
    pub tls: crate::tls::TLSConfig,

    /// The keys to offer Encrypted Client Hello with.
    pub ech: Option<crate::tls::ECHKeys>,

    /// Whether clients are asked for a certificate (mutual TLS), and what
    /// it must chain to; see [`ClientAuth`]. `None`, the default, asks for
    /// none. Applies to TLS over TCP and to QUIC alike; a handler reads the
    /// certificate a client presented from
    /// [`Security::peer_certificate`](crate::tls::Security::peer_certificate).
    ///
    /// [`ClientAuth`]: crate::tls::ClientAuth
    pub client_auth: Option<crate::tls::ClientAuth>,

    /// The HSTS policy to attach to every secure response.
    pub hsts: Option<crate::hsts::HSTSPolicy>,

    /// Whether a response the handler gave no `Server` field is sent with
    /// `Server: Soyokaze` (RFC 9110 §10.2.4).
    ///
    /// On by default. Turning it off leaves the field out unless the handler
    /// sets one, which suits a server behind a reverse proxy that names
    /// itself, or one that would rather not say what software it runs.
    pub server_header: bool,

    /// Whether a port shared by several workers is opened with
    /// `SO_REUSEPORT`.
    ///
    /// On by default, and needed for [`Server::run`] to give each worker its
    /// own listener; turning it off makes the workers share one descriptor,
    /// and makes a QUIC port single-worker.
    ///
    /// Separate sockets only spread connections where the kernel balances
    /// among them, which Linux does. macOS hands every connection to one of
    /// them, so there the workers of [`Server::run`] sit idle but one; turn
    /// this off on macOS to have them share one socket and all accept from
    /// it. Measured on one machine, sharing spread the load over every
    /// worker but cost more CPU per request than one busy worker did, which
    /// is why it is not the default there. [`Server::open`] honours it as
    /// well, for a caller opening the same port several times itself.
    ///
    /// A socket that is the only one on its port — [`Server::bind`],
    /// [`Server::serve`], or [`Server::run`] with one worker — is never opened
    /// with it, whatever this says: it gains nothing there, and on Linux it
    /// would let any other process of the same user bind the same port and
    /// take a share of its connections.
    pub reuseport: bool,

    /// The filesystem mode a Unix socket is bound at.
    ///
    /// `0o660` by default: connecting to a Unix socket asks for write
    /// permission on it, so this lets the owner and the owner's group in — put
    /// a reverse proxy that runs as another user in that group — and leaves
    /// everyone else out. A wider mode such as `0o666` lets every local user
    /// talk to the server. Zero leaves the socket the mode the process umask
    /// gave it, which is what a server that keeps its socket in a directory of
    /// its own wants.
    pub uds_mode: u32,

    /// The address TCP and QUIC ports are bound to.
    ///
    /// [`ServerConfig::ADDRESS`], `127.0.0.1`, by default: a server reachable
    /// from this machine only, so starting one to try something out never
    /// exposes it to the network by accident. To serve other machines, name
    /// the address to serve on: `::` serves every interface, IPv4 as well as
    /// IPv6 (`IPV6_V6ONLY` is cleared on it, explicitly, rather than left to
    /// the system's default); `0.0.0.0` serves every interface over IPv4
    /// alone; and one interface's address serves that interface. `::1` is the
    /// IPv6 loopback address, which takes no IPv4.
    pub address: IpAddr,

    /// How many leading bits of an IPv6 address name one peer for the
    /// per-address limits; see [`Gate::key`]. [`Gate::IPV6_PREFIX`] by default.
    pub ipv6_prefix: u8,

    /// How long accepting pauses after a failure that says the process is out
    /// of a resource.
    pub accept_backoff: AcceptBackoff,

    /// In seconds, how long a session ticket key seals new tickets before the
    /// next takes over; see [`TicketKeys`]. [`TicketKeys::ROTATION`] (48
    /// hours) by default, and zero takes that default too.
    ///
    /// Read once, by [`Server::new`].
    pub ticket_rotation: f64,

    /// Whether a QUIC port validates each client's address with a Retry
    /// before it starts a handshake (RFC 9000 §8.1.2).
    ///
    /// On by default. Every new QUIC connection then costs one more round
    /// trip, and in exchange a flood from spoofed addresses — or a
    /// reflection aimed at someone else — costs the server one small packet
    /// per datagram and no state, rather than a handshake each. Turn it off
    /// where clients are known to come from addresses that cannot be
    /// spoofed, to save that round trip; see [`QUICConfig::address_validation`].
    ///
    /// [`QUICConfig::address_validation`]: quic::QUICConfig::address_validation
    pub quic_retry: bool,

    /// In seconds, how long [`ServerHandle::close`] given `None` lets
    /// connections finish once it has told them the server is closing,
    /// before it aborts those still running. [`ServerConfig::SHUTDOWN_TIMEOUT`]
    /// (30 s) by default; zero waits as long as they take.
    ///
    /// The default handler finishes the exchange in progress and closes, and
    /// a WebSocket is closed with `1001 Going Away`, so a connection that
    /// heeds the signal is gone well within this. What the bound is for is
    /// the one that does not: a [`Handler::on_connection`] of its own that
    /// never looks at [`Shutdown`], or an exchange that never ends. Without
    /// a bound, one idle keep-alive connection held by such a handler keeps
    /// the close waiting for as long as the peer cares to keep it open.
    pub shutdown_timeout: f64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            versions: VERSIONS.to_vec(),
            limits: ServerLimits::default(),
            identity: None,
            server_names: Vec::new(),
            proxy_protocol: None,
            observer: None,
            tls: crate::tls::TLSConfig::default(),
            ech: None,
            client_auth: None,
            hsts: None,
            server_header: true,
            reuseport: true,
            uds_mode: Self::UDS_MODE,
            address: Self::ADDRESS,
            ipv6_prefix: Gate::IPV6_PREFIX,
            accept_backoff: AcceptBackoff::default(),
            ticket_rotation: TicketKeys::ROTATION,
            quic_retry: true,
            shutdown_timeout: Self::SHUTDOWN_TIMEOUT,
        }
    }
}

impl ServerConfig {
    /// A configuration for small memory: [`ServerConfig::default`] with
    /// [`ServerLimits::compact`].
    pub fn compact() -> Self {
        Self { limits: ServerLimits::compact(), ..Self::default() }
    }

    /// The default for [`ServerConfig::uds_mode`]: read and write for the
    /// owner and the owner's group.
    pub const UDS_MODE: u32 = 0o660;

    /// The default for [`ServerConfig::shutdown_timeout`], in seconds.
    ///
    /// 30 s is Kubernetes' default `terminationGracePeriodSeconds`: how long
    /// a pod is given between being asked to stop and being killed, so
    /// waiting longer than this rarely buys anything where servers are
    /// deployed.
    pub const SHUTDOWN_TIMEOUT: f64 = 30.0;

    /// The default for [`ServerConfig::address`]: the IPv4 loopback address.
    ///
    /// Loopback, as uvicorn, Flask and Rails default to, so that a server
    /// started without naming an address answers this machine only. IPv4
    /// rather than `::1` because `localhost` resolves to `127.0.0.1` on
    /// every system, while some resolve it to IPv4 alone; a client that
    /// tries `::1` first falls back to it (RFC 8305).
    pub const ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    /// The admission [`Gate`] this configuration describes.
    ///
    /// [`ServerLimits::gate`] with the per-address grouping of
    /// [`ServerConfig::ipv6_prefix`]. A fresh one each time; [`Server::serve`]
    /// and [`Server::run`] build one and share it between every port and
    /// worker.
    pub fn gate(&self) -> Arc<Gate> {
        let limits = &self.limits;
        Gate::with_prefix(
            limits.max_connections,
            limits.max_connections_per_ip,
            limits.max_connection_rate.clone(),
            limits.max_connection_history,
            self.ipv6_prefix,
        )
    }
}

/// How long accepting pauses after a failure that says the process is out of
/// a resource, such as `EMFILE` when every descriptor is in use.
///
/// The first pause is [`AcceptBackoff::initial`], and each failure after it
/// doubles the pause up to [`AcceptBackoff::maximum`]; a successful accept
/// starts over. Pausing rather than retrying at once is what keeps a port
/// that cannot take connections from spinning a core on the same failure, and
/// pausing rather than giving up is what lets it recover once connections
/// close and give their descriptors back.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AcceptBackoff {
    /// In seconds, the first pause. Zero retries at once.
    pub initial: f64,
    /// In seconds, the longest pause.
    pub maximum: f64,
}

impl Default for AcceptBackoff {
    fn default() -> Self {
        Self { initial: 0.01, maximum: 1.0 }
    }
}

impl AcceptBackoff {
    /// The pause, in seconds, to take after a failure, given the one taken
    /// after the failure before it.
    pub fn next(&self, previous: Option<f64>) -> f64 {
        match previous {
            None => self.initial,
            Some(previous) => (previous * 2.0).min(self.maximum).max(self.initial),
        }
    }
}

/// What a failed accept means for the port it failed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptFailure {
    /// The failure belonged to one connection — the peer gave up before it
    /// was taken, or the call was interrupted — so the next accept may
    /// proceed at once.
    Retry,
    /// Anything else, most often the process or the system running out of
    /// descriptors, buffers or memory. Retrying at once would fail the same
    /// way, so accepting pauses for [`AcceptBackoff`] first.
    Pause,
    /// The endpoint itself has shut down; nothing more will arrive.
    Closed,
}

impl AcceptFailure {
    /// What an error from [`Socket::accept`] means.
    ///
    /// Only [`Error::Closed`] ends a port. An I/O error is never taken as the
    /// end of one, since the conditions that cause them — `EMFILE`, `ENFILE`,
    /// `ENOBUFS`, `ENOMEM`, a connection aborted before it was accepted —
    /// clear by themselves; one that is not known to belong to a single
    /// connection is paused on rather than retried at once.
    pub fn of(error: &Error) -> Self {
        use std::io::ErrorKind;

        match error {
            Error::Closed => Self::Closed,
            Error::IO(error) => match error.kind() {
                ErrorKind::ConnectionAborted
                | ErrorKind::ConnectionReset
                | ErrorKind::ConnectionRefused
                | ErrorKind::Interrupted
                | ErrorKind::WouldBlock
                | ErrorKind::TimedOut => Self::Retry,
                _ => Self::Pause,
            },
            _ => Self::Pause,
        }
    }
}

/// An HTTP server.
///
/// Holds the [`ServerConfig`] a listener is built from, and the session
/// ticket keys every TLS and QUIC context it builds seals tickets with. Cheap
/// to clone, since each worker in [`Server::run`] needs its own copy; clones
/// share the keys, which is what lets a client resume on whichever worker it
/// reaches.
#[derive(Clone)]
pub struct Server {
    /// How this server is configured.
    pub config: ServerConfig,
    /// The session ticket keys every context this server builds shares.
    ///
    /// Made by [`Server::new`] from [`ServerConfig::ticket_rotation`]. Put
    /// the same keys on another `Server` to let the two resume each other's
    /// sessions — only between servers that serve the same identity, and,
    /// with [`TLSConfig::early_data`] on, the same limits: 0-RTT is accepted
    /// under the ticket alone, so the server taking it must allow at least
    /// what the one that issued it advertised (RFC 9000 §7.4.1, RFC 9114
    /// §7.2.4.2).
    ///
    /// [`TLSConfig::early_data`]: crate::tls::TLSConfig::early_data
    pub tickets: Arc<TicketKeys>,
    /// The identities every TLS and QUIC context this server builds chooses
    /// from, filled from [`ServerConfig::identity`] and
    /// [`ServerConfig::server_names`] when the first is built, and replaced
    /// by [`Server::reload`]. Clones share it, so a reload reaches every
    /// worker.
    pub identities: Arc<crate::tls::IdentityStore>,
}

impl Default for Server {
    fn default() -> Self {
        Self::new(ServerConfig::default())
    }
}

/// # Serving
///
/// What most programs need: [`Server::serve`] binds the ports and runs on the
/// current runtime, [`Server::run`] spreads the work over worker threads, and
/// the [`ServerHandle`] or [`Cluster`] they hand back closes the server again.
impl Server {
    /// A server with this configuration, and session ticket keys of its own.
    pub fn new(config: ServerConfig) -> Self {
        let tickets = TicketKeys::new(config.ticket_rotation);
        Self { config, tickets, identities: crate::tls::IdentityStore::new() }
    }

    /// Replaces the identities this server presents while it runs.
    ///
    /// Handshakes that start afterwards, over TCP and QUIC alike and on
    /// every worker, are served the new identities; connections already
    /// established keep the ones they were given. `identity` and
    /// `server_names` take the places of [`ServerConfig::identity`] and
    /// [`ServerConfig::server_names`], and are checked as those are (see
    /// [`IdentityStore::replace`]) before anything is replaced.
    ///
    /// A ticket issued under one certificate is not resumed under another,
    /// so clients of a name whose certificate changed make a full
    /// handshake once.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a server configured without TLS — one
    /// without an identity cannot gain one, since its ports were bound in
    /// plaintext — and as [`IdentityStore::replace`] otherwise. On error,
    /// the identities served are left as they were.
    ///
    /// [`IdentityStore::replace`]: crate::tls::IdentityStore::replace
    pub fn reload(&self, identity: Option<Identity>, server_names: Vec<crate::tls::NamedIdentity>) -> Result<(), Error> {
        if !self.secure() {
            return Err(Error::Invalid("a server configured without TLS has no identity to replace".into()));
        }
        self.identities.replace(identity.as_ref(), &server_names, &self.config.tls, self.config.client_auth.as_ref())
    }

    /// Whether this server is configured to serve TLS: whether it has an
    /// identity, for any name.
    pub fn secure(&self) -> bool {
        self.config.identity.is_some() || !self.config.server_names.is_empty()
    }

    /// Fills [`Server::identities`] from the configuration, unless it is
    /// already filled.
    #[cfg(feature = "tls")]
    fn load_identities(&self) -> Result<(), Error> {
        self.identities.load(self.config.identity.as_ref(), &self.config.server_names, &self.config.tls, self.config.client_auth.as_ref())
    }

    /// Binds every port and starts serving on the current runtime.
    ///
    /// Returns as soon as the ports are bound; the accept loops keep running
    /// in the background. Use [`Server::run`] to spread the work
    /// across threads instead.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when `ports` is empty, since a server that
    /// listens nowhere can never be reached, and otherwise as
    /// [`Server::bind`]. Ports bound before the failure are closed when the
    /// error unwinds.
    pub async fn serve<H: Handler>(&self, handler: H, ports: &[Port]) -> Result<ServerHandle, Error> {
        Self::require_ports(ports)?;
        let gate = self.config.gate();

        let mut listeners = Vec::with_capacity(ports.len());
        for port in ports {
            listeners.push(self.bind(port.clone()).await?);
        }

        Ok(self.launch(Arc::new(handler), listeners, gate))
    }

    /// Starts serving on sockets already open, on the current runtime.
    ///
    /// The counterpart of [`Server::serve`] for sockets bound elsewhere: by
    /// [`Server::open`], perhaps in another process that handed them over
    /// ([`RawSocket::from_descriptor`]). Each socket serves the port
    /// [`RawSocket::target`] names, so the configuration's
    /// [`ServerConfig::address`], `reuseport` and `uds_mode`, which shape
    /// binding, do not apply; everything else does.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when `sockets` is empty, as [`Server::serve`]
    /// does for no ports, and otherwise as [`RawSocket::target`] and
    /// [`Server::attach`]. Sockets taken up before the failure are closed when
    /// the error unwinds.
    pub async fn adopt<H: Handler>(&self, handler: H, sockets: Vec<RawSocket>) -> Result<ServerHandle, Error> {
        if sockets.is_empty() {
            return Err(Error::Invalid("a server needs at least one socket to listen on".into()));
        }

        let gate = self.config.gate();

        let mut listeners = Vec::with_capacity(sockets.len());
        for socket in sockets {
            let target = socket.target()?;
            listeners.push(self.attach(&target, socket).await?);
        }

        Ok(self.launch(Arc::new(handler), listeners, gate))
    }

    /// Runs the server across several threads, each with its own runtime.
    ///
    /// Under `SO_REUSEPORT` each worker binds the port independently and the
    /// kernel spreads connections between them, which avoids the single accept
    /// loop that one shared listener would make. Where that is not possible —
    /// a Unix socket, or reuseport turned off — the descriptor is duplicated
    /// and the workers accept from the one socket.
    ///
    /// Every port is opened before any thread starts, and this waits for all
    /// the workers to report ready, so a bind failure surfaces here rather
    /// than in a thread nobody is watching.
    ///
    /// The admission [`Gate`] is shared, so its limits apply to the cluster as
    /// a whole.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when `ports` is empty, [`Error::IO`] when a
    /// QUIC port is asked for more than one worker without reuseport, when a socket cannot be opened, or when a
    /// thread or runtime cannot be created, [`Error::Closed`] when a worker
    /// dies before reporting, and otherwise as [`Server::attach`], whose
    /// failure on any worker is returned here. On failure every thread
    /// already started is wound down first.
    pub fn run<H: Handler>(&self, handler: H, ports: &[Port], workers: usize) -> Result<Cluster, Error> {
        self.run_with(handler, ports, workers, Self::BLOCKING_THREADS)
    }

    /// The most threads one worker's runtime starts for work that blocks
    /// (`spawn_blocking`, reading files, resolving names) unless
    /// [`Server::run_with`] says otherwise. Tokio's own default.
    pub const BLOCKING_THREADS: usize = 512;

    /// [`Server::run`], with at most `blocking_threads` threads on each
    /// worker for work that blocks, at least one.
    ///
    /// # Errors
    ///
    /// As [`Server::run`].
    pub fn run_with<H: Handler>(&self, handler: H, ports: &[Port], workers: usize, blocking_threads: usize) -> Result<Cluster, Error> {
        Self::require_ports(ports)?;
        let workers = workers.max(1);

        if !cfg!(feature = "http3") && ports.iter().any(|port| matches!(port, Port::QUIC(_))) {
            return Err(Error::without("http3", "a QUIC port"));
        }

        // A QUIC connection lives on the worker holding its state, so the
        // workers cannot share one UDP socket; each needs its own, which only
        // SO_REUSEPORT allows.
        if workers > 1 && !self.config.reuseport && ports.iter().any(|port| matches!(port, Port::QUIC(_))) {
            let reason = "a QUIC port needs reuseport to run on more than one worker";
            return Err(Error::IO(std::io::Error::other(reason)));
        }

        let handler = Arc::new(handler);
        let gate = self.config.gate();
        let reuseport = self.config.reuseport && workers > 1;

        let mut targets = Vec::with_capacity(ports.len());
        let mut acceptors = Vec::with_capacity(ports.len());
        let mut queues: Vec<Vec<RawSocket>> = Vec::with_capacity(ports.len());
        let mut addresses = Vec::new();

        for port in ports {
            let opened = self.open_with(port, reuseport)?;
            let address = opened.address().ok();

            let target = match (port, address) {
                (Port::TCP(_), Some(address)) => Port::TCP(address.port()),
                (Port::QUIC(_), Some(address)) => Port::QUIC(address.port()),
                _ => port.clone(),
            };

            addresses.extend(address);

            let independent = reuseport && !matches!(target, Port::UDS(_));

            let mut queue = Vec::with_capacity(workers);
            queue.push(opened);

            while queue.len() < workers {
                queue.push(if independent { self.open_with(&target, true)? } else { queue[0].share()? });
            }

            acceptors.push(self.acceptor(&target)?);
            targets.push(target);
            queues.push(queue);
        }

        let (shutdown, receiver) = tokio::sync::watch::channel(None::<f64>);
        let (ready, started) = std::sync::mpsc::channel();

        let mut threads = Vec::with_capacity(workers);
        let mut failure = None;

        for index in 0..workers {
            let sockets: Vec<RawSocket> = queues.iter_mut().filter_map(Vec::pop).collect();
            let targets = targets.clone();
            let acceptors = acceptors.clone();

            let server = self.clone();
            let handler = handler.clone();
            let gate = gate.clone();
            let mut receiver = receiver.clone();
            let ready = ready.clone();

            let worker = move || {
                let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(blocking_threads.max(1)).build() {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let _ = ready.send(Err(Error::IO(error)));
                        return;
                    }
                };

                let deadline = runtime.block_on(async move {
                    let mut listeners = Vec::with_capacity(targets.len());

                    for ((target, socket), acceptor) in targets.iter().zip(sockets).zip(acceptors) {
                        match server.attach_with(target, socket, acceptor).await {
                            Ok(listener) => listeners.push(listener),
                            Err(error) => {
                                let _ = ready.send(Err(error));
                                return None;
                            }
                        }
                    }

                    let handle = server.launch(handler, listeners, gate);
                    if ready.send(Ok(())).is_err() {
                        return None;
                    }
                    drop(ready);

                    // The cluster dropped without a close leaves the worker
                    // running, as it promises; only a close winds it down.
                    if receiver.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                    let timeout = *receiver.borrow_and_update();
                    let deadline =
                        sync::Timeout::duration(timeout.unwrap_or(handle.shutdown_timeout)).and_then(|wait| std::time::Instant::now().checked_add(wait));

                    handle.close(timeout).await;
                    deadline
                });

                // Dropping a runtime waits, without a bound, for what still
                // runs on its blocking threads. What is left of the timeout
                // bounds that too.
                match deadline {
                    Some(deadline) => runtime.shutdown_timeout(deadline.saturating_duration_since(std::time::Instant::now())),
                    None => drop(runtime),
                }
            };

            match std::thread::Builder::new().name(format!("soyokaze-{index}")).stack_size(self.config.limits.worker_stack_size).spawn(worker) {
                Ok(thread) => threads.push(thread),
                Err(error) => {
                    failure = Some(Error::IO(error));
                    break;
                }
            }
        }

        drop(ready);

        for _ in 0..threads.len() {
            match started.recv() {
                Ok(Ok(())) => continue,
                Ok(Err(error)) => failure = failure.or(Some(error)),
                Err(_) => failure = failure.or(Some(Error::Closed)),
            }
        }

        if let Some(error) = failure {
            let _ = shutdown.send(None);
            for thread in threads {
                let _ = thread.join();
            }
            return Err(error);
        }

        Ok(Cluster::new(shutdown, threads, addresses))
    }
}

/// # Building blocks
///
/// The steps serving is made of, each usable on its own: opening and binding
/// sockets, building listeners and TLS acceptors over them, and starting accept
/// loops. A program that binds a socket before dropping privileges, or hands
/// one to another process, starts here.
impl Server {
    /// Opens a port and makes a listener over it.
    ///
    /// # Errors
    ///
    /// As [`Server::open`] and [`Server::attach`].
    ///
    /// The socket is the only one on its port, so it is opened without
    /// `SO_REUSEPORT`; see [`ServerConfig::reuseport`].
    pub async fn bind(&self, target: Port) -> Result<Listener, Error> {
        let socket = self.open_with(&target, false)?;
        self.attach(&target, socket).await
    }

    /// Opens the socket for a port, without building a listener over it.
    ///
    /// Splitting this out lets several worker threads open the same port under
    /// `SO_REUSEPORT` before any of them starts a runtime, which is why this
    /// honours [`ServerConfig::reuseport`].
    ///
    /// # Errors
    ///
    /// As [`Server::open_with`].
    pub fn open(&self, target: &Port) -> Result<RawSocket, Error> {
        self.open_with(target, self.config.reuseport)
    }

    /// Opens the socket for a port, with `SO_REUSEPORT` or without it.
    ///
    /// `reuseport` means nothing to a Unix socket, which cannot be bound
    /// twice.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the socket cannot be created, bound, or, for
    /// a Unix socket, given [`ServerConfig::uds_mode`].
    pub fn open_with(&self, target: &Port, reuseport: bool) -> Result<RawSocket, Error> {
        Ok(match target {
            Port::UDS(path) => RawSocket::UDS(self.unix_socket(std::path::Path::new(path))?),
            Port::TCP(port) => RawSocket::TCP(self.socket(*port, socket2::Type::STREAM, reuseport)?.into()),
            Port::QUIC(port) => RawSocket::QUIC(self.socket(*port, socket2::Type::DGRAM, reuseport)?.into()),
        })
    }

    /// Binds a Unix socket and gives it [`ServerConfig::uds_mode`].
    ///
    /// A socket file left behind by a server that is gone is replaced, but
    /// only one that is provably stale ([`Server::stale`]): the path must be a
    /// socket itself rather than a link to one, with no server holding it. A
    /// path that is anything else, or a socket still held, is left
    /// alone and the bind fails, so a second server cannot take over the
    /// first one's socket and nothing that is not a socket is ever deleted.
    ///
    /// The mode is set without ever changing anything by a path someone else
    /// could redirect. The socket is bound inside a fresh directory beside
    /// `path` that only this process's user can enter or change
    /// ([`PrivateDirectory`]), given its mode there through a descriptor of
    /// that directory, and only then linked to `path` — a link that never
    /// follows a symbolic link and never replaces what is already there. So
    /// nobody can connect before the mode is in place, and no link swapped in
    /// anywhere can turn the mode change onto another file. A mode of zero
    /// binds at `path` directly and leaves the umask's mode.
    ///
    /// The temporary name is a little longer than `path` (by
    /// [`PrivateDirectory::OVERHEAD`] octets), and must fit the platform's
    /// limit on a socket path as well (104 octets on macOS, 108 on Linux).
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the socket cannot be bound, given its mode
    /// or linked into place, and when `path` has no parent directory.
    pub fn unix_socket(&self, path: &std::path::Path) -> Result<std::os::unix::net::UnixListener, Error> {
        if self.config.uds_mode == 0 {
            return match std::os::unix::net::UnixListener::bind(path) {
                Ok(listener) => Self::unblock(listener),
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                    Self::clear(path)?;
                    Self::unblock(std::os::unix::net::UnixListener::bind(path)?)
                }
                Err(error) => Err(error.into()),
            };
        }

        let directory = PrivateDirectory::beside(path)?;
        let listener = std::os::unix::net::UnixListener::bind(directory.path().join(PrivateDirectory::ENTRY))?;
        directory.set_mode(PrivateDirectory::ENTRY, self.config.uds_mode)?;

        match directory.link(PrivateDirectory::ENTRY, path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                Self::clear(path)?;
                directory.link(PrivateDirectory::ENTRY, path)?;
            }
            Err(error) => return Err(error.into()),
        }

        Self::unblock(listener)
    }

    /// Puts a freshly bound listener in non-blocking mode, as a runtime
    /// adopting it needs.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the mode cannot be set.
    pub fn unblock(listener: std::os::unix::net::UnixListener) -> Result<std::os::unix::net::UnixListener, Error> {
        listener.set_nonblocking(true)?;
        Ok(listener)
    }

    /// Makes way at `path` by removing the stale socket there.
    ///
    /// Two servers starting at once may both find the path stale, and the
    /// first may have bound its own socket there before the second removes
    /// it. So what is at the path is moved aside first and removed only if it
    /// is still the file that was found stale; anything else is put back.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] with [`std::io::ErrorKind::AddrInUse`] when what
    /// is there is not stale, and otherwise when it cannot be moved.
    pub fn clear(path: &std::path::Path) -> Result<(), Error> {
        use std::os::unix::fs::MetadataExt;

        // The modification time is set when a socket is bound and kept by a
        // rename, so it tells apart two files given the same inode in turn.
        let identity = |path: &std::path::Path| std::fs::symlink_metadata(path).map(|status| (status.dev(), status.ino(), status.mtime(), status.mtime_nsec()));
        let used = || Error::IO(std::io::Error::new(std::io::ErrorKind::AddrInUse, "the path is in use"));

        let found = match identity(path) {
            Ok(found) => found,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        if !Self::stale(path) {
            return Err(used());
        }

        let aside = PrivateDirectory::beside(path)?;
        let moved = aside.path().join(PrivateDirectory::ENTRY);
        match std::fs::rename(path, &moved) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        }

        if identity(&moved)? != found {
            aside.link(PrivateDirectory::ENTRY, path)?;
            return Err(used());
        }

        Ok(())
    }

    /// Whether a path is a Unix socket no server holds any more.
    ///
    /// True only when the path itself, not a link, is a socket, and
    /// connecting a datagram socket to it is refused. A socket still held is
    /// never connected to by that: a stream one is of another type
    /// (`EPROTOTYPE`, POSIX `connect`), whatever the state of its server. A
    /// stream connection would say less: with the backlog full, macOS refuses
    /// it as though nobody were there, and Linux waits for as long as the
    /// server takes no connection.
    pub fn stale(path: &std::path::Path) -> bool {
        use std::os::unix::fs::FileTypeExt;

        let Ok(metadata) = std::fs::symlink_metadata(path) else {
            return false;
        };

        if !metadata.file_type().is_socket() {
            return false;
        }

        matches!(std::os::unix::net::UnixDatagram::unbound().and_then(|probe| probe.connect(path)), Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused)
    }

    /// Creates and binds one socket on [`ServerConfig::address`].
    ///
    /// An IPv6 socket has `IPV6_V6ONLY` cleared when it is bound to the
    /// unspecified address, so it accepts IPv4 as well whatever the system's
    /// default is. `reuseport` sets `SO_REUSEPORT`; see
    /// [`ServerConfig::reuseport`] for when that is wanted.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the socket cannot be created, configured or
    /// bound.
    pub fn socket(&self, port: u16, kind: socket2::Type, reuseport: bool) -> Result<socket2::Socket, Error> {
        let address = SocketAddr::new(self.config.address, port);
        let socket = socket2::Socket::new(socket2::Domain::for_address(address), kind, None)?;

        if let IpAddr::V6(ip) = self.config.address
            && ip.is_unspecified()
        {
            socket.set_only_v6(false)?;
        }

        if reuseport {
            socket.set_reuse_port(true)?;
        }

        socket.set_nonblocking(true)?;

        if kind == socket2::Type::STREAM {
            socket.set_reuse_address(true)?;
        }

        socket.bind(&address.into())?;

        if kind == socket2::Type::STREAM {
            socket.listen(self.config.limits.backlog.min(i32::MAX as u32) as i32)?;
        }

        Ok(socket)
    }

    /// Builds a listener over an already-open socket.
    ///
    /// This is where the version list is narrowed to what the port offers, per
    /// [`Port::offers`], and where the TLS acceptor is built, if there is an
    /// identity to build one from. The same narrowed list is what goes out by
    /// ALPN and what the connection is then negotiated against, so a peer is
    /// never offered a version the port would go on to turn away.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Version`] when the port is offered no version it can
    /// carry, [`Error::IO`] when the socket cannot be adopted, and
    /// [`Error::TLS`] when a QUIC port has no identity or a TLS context
    /// cannot be built.
    pub async fn attach(&self, target: &Port, socket: RawSocket) -> Result<Listener, Error> {
        let acceptor = self.acceptor(target)?;
        self.attach_with(target, socket, acceptor).await
    }

    /// The TLS acceptor a port is served with, if it is served over TLS.
    ///
    /// A TCP port is, when there is an identity; nothing else is. Building it
    /// apart from [`Server::attach_with`] is what lets [`Server::run`] build
    /// one per port and share it between every worker. Its session tickets
    /// are sealed with [`Server::tickets`], the same keys every other context
    /// of this server uses, so a ticket one worker or port issued resumes on
    /// any other.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when the context cannot be built.
    /// Without the `tls` feature, an identity on a TCP port is
    /// [`Error::Invalid`]: the port would otherwise be served in plaintext
    /// while its configuration asks for TLS.
    pub fn acceptor(&self, target: &Port) -> Result<Option<Arc<crate::tls::Acceptor>>, Error> {
        match (self.secure(), target) {
            #[cfg(feature = "tls")]
            (true, Port::TCP(_)) => {
                self.load_identities()?;
                let versions = target.offers(&self.config.versions);
                Ok(Some(Arc::new(self.config.tls.server_selecting(
                    &self.identities,
                    &versions,
                    self.config.ech.as_ref(),
                    Some(&self.tickets),
                    self.config.client_auth.as_ref(),
                )?)))
            }
            #[cfg(not(feature = "tls"))]
            (true, Port::TCP(_)) => Err(Error::without("tls", "a TCP port with an identity")),
            _ => Ok(None),
        }
    }

    /// [`Server::attach`], with the TLS acceptor already built.
    ///
    /// # Errors
    ///
    /// As [`Server::attach`].
    pub async fn attach_with(&self, target: &Port, socket: RawSocket, acceptor: Option<Arc<crate::tls::Acceptor>>) -> Result<Listener, Error> {
        let versions = target.offers(&self.config.versions);
        if versions.is_empty() {
            return Err(Error::Version(format!("no configured version runs over {:?}", target.transport())));
        }

        let socket = match socket {
            RawSocket::UDS(listener) => Socket::UDS(UnixListener::from_std(listener)?),

            RawSocket::TCP(listener) => Socket::TCP(TcpListener::from_std(listener)?),

            #[cfg(not(feature = "http3"))]
            RawSocket::QUIC(_) => return Err(Error::without("http3", "a QUIC port")),

            #[cfg(feature = "http3")]
            RawSocket::QUIC(udp) => {
                let identity = self
                    .config
                    .identity
                    .as_ref()
                    .or_else(|| self.config.server_names.first().map(|named| &named.identity))
                    .ok_or_else(|| Error::TLS("a QUIC port needs a certificate and a key".into()))?;
                self.load_identities()?;

                let config = quic::QUICConfig {
                    versions: versions.clone(),
                    idle_timeout: self.config.limits.message.read_timeout,
                    handshake_timeout: self.config.limits.message.handshake_timeout,
                    max_streams_bidi: Some(self.config.limits.message.max_concurrent_streams as u64),
                    // SETTINGS_H3_DATAGRAM is advertised, and HTTP/3
                    // Datagrams travel only in QUIC DATAGRAM frames (RFC 9297 §2.1).
                    enable_dgram: true,
                    dgram_queue: self.config.limits.message.max_queued_datagrams as usize,
                    backlog: usize::try_from(self.config.limits.backlog).unwrap_or(usize::MAX),
                    address_validation: self.config.quic_retry,
                    ack_hold: self.config.limits.message.quic_ack_hold,
                    ..quic::QUICConfig::default()
                };
                let tls = quic::QUICServerTLS {
                    identity: identity.clone(),
                    ech: self.config.ech.clone(),
                    tls: self.config.tls.clone(),
                    tickets: Some(self.tickets.clone()),
                    client_auth: self.config.client_auth.clone(),
                    identities: Some(self.identities.clone()),
                };

                let (incoming, address) = quic::QUICListener::bind(udp, &config, &tls)?;
                Socket::QUIC { incoming: tokio::sync::Mutex::new(incoming), address }
            }
        };

        let acceptor = match &socket {
            Socket::TCP(_) => acceptor,
            _ => None,
        };

        let response_finalizer = crate::finalizer::ResponseFinalizer::new(self.config.hsts).with_server(self.config.server_header);
        // A PROXY header precedes a stream; a QUIC port has none to read.
        #[cfg(feature = "http3")]
        let stream = !matches!(socket, Socket::QUIC { .. });
        #[cfg(not(feature = "http3"))]
        let stream = true;
        let proxy_protocol = self.config.proxy_protocol.clone().filter(|_| stream);
        let negotiation = Negotiation { versions, limits: self.config.limits.message, acceptor, response_finalizer, proxy_protocol };
        let (negotiating, negotiated) = tokio::sync::mpsc::channel(negotiation.limits.max_pending_handshakes.max(1) as usize);

        let gate = self.config.gate();
        let negotiation = Arc::new(negotiation);
        let past_header = match negotiation.proxy_protocol {
            Some(_) => Arc::new(Negotiation { proxy_protocol: None, ..(*negotiation).clone() }),
            None => Arc::clone(&negotiation),
        };

        Ok(Listener {
            socket,
            gate,
            negotiation,
            past_header,
            negotiating,
            negotiated,
            negotiations: tokio::task::JoinSet::new(),
            share: self.config.limits.handshake_share(),
            queue: match self.config.limits.max_connections_per_ip {
                0 => self.config.limits.message.max_pending_handshakes.max(1) as usize,
                _ => usize::MAX,
            },
            peers: std::collections::HashMap::new(),
            backoff: self.config.accept_backoff,
            pause: None,
            resume: None,
        })
    }

    /// Refuses an empty list of ports: a server that listens nowhere can
    /// never be reached, so asking for one is a mistake rather than a wish.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when `ports` is empty.
    pub fn require_ports(ports: &[Port]) -> Result<(), Error> {
        match ports.is_empty() {
            true => Err(Error::Invalid("a server needs at least one port to listen on".into())),
            false => Ok(()),
        }
    }

    /// Starts an accept loop for each listener.
    ///
    /// Every listener is put behind the one `gate`, so the limits are the
    /// server's rather than each port's. Admission happens inside the listener,
    /// the moment a connection is accepted and before it negotiates; what
    /// arrives here is already admitted, and carries the permit its slot is
    /// held by. The permit is held for as long as the connection runs.
    ///
    /// A loop ends only when [`ServerHandle::close`] is called or its endpoint
    /// shuts down; dropping the handle leaves it running.
    pub fn launch<H: Handler>(&self, handler: Arc<H>, listeners: Vec<Listener>, gate: Arc<Gate>) -> ServerHandle {
        let (shutdown, receiver) = tokio::sync::watch::channel(false);
        let tasks = Arc::new(tokio::sync::Mutex::new(tokio::task::JoinSet::new()));

        let mut accept_loops = Vec::new();
        let mut addresses = Vec::new();

        for listener in listeners {
            if let Ok(address) = listener.address() {
                addresses.push(address);
            }

            let mut listener = listener.with_gate(gate.clone());

            let handler = handler.clone();
            let tasks = tasks.clone();
            let mut receiver = receiver.clone();
            let observer = self.config.observer.clone();

            accept_loops.push(tokio::spawn(async move {
                // Cleared once the handle is dropped without a close: the
                // server keeps running, as the handle promises, and nothing
                // is left to tell it otherwise.
                let mut watching = true;

                loop {
                    tokio::select! {
                        changed = receiver.changed(), if watching => match changed {
                            Ok(()) if *receiver.borrow_and_update() => break,
                            Ok(()) => continue,
                            Err(_) => watching = false,
                        },

                        result = listener.accept() => {
                            let Ok(Admitted { connection, permit }) = result else {
                                break;
                            };

                            let handler = handler.clone();
                            let observer = observer.clone();
                            let mut set = tasks.lock().await;

                            while set.try_join_next().is_some() {}

                            set.spawn(Shutdown::new(receiver.clone()).scope(async move {
                                match observer {
                                    Some(observer) => {
                                        let (id, client, version) = (connection.id(), connection.client(), connection.version());
                                        Observation::watch(observer, id, client, version, handler.on_connection(connection)).await;
                                    }
                                    None => handler.on_connection(connection).await,
                                }
                                drop(permit);
                            }));
                        }
                    }
                }
            }));
        }

        ServerHandle { shutdown, shutdown_timeout: self.config.shutdown_timeout, tasks, accept_loops, addresses }
    }
}

/// A fresh directory only this process's user can enter or change, reached
/// through a descriptor rather than by its name.
///
/// What it is for is changing a file's mode, or linking it elsewhere, without
/// a path anyone else could redirect: `chmod` by path follows symbolic links,
/// so a link swapped in at the right moment turns it onto another file.
/// Inside this directory nobody but the owner (and the superuser) can create,
/// rename or remove an entry, and every operation goes through the
/// descriptor opened when the directory was made, checked then to be a
/// directory, not a link, owned by this user and mode `0o700`. If someone
/// replaces the directory's *name* afterwards, an operation through the
/// descriptor still reaches the real directory, and one that went by the name
/// (such as a `bind`) simply leaves nothing there for it to find.
///
/// Dropping it removes the entries it was told about and the directory.
pub struct PrivateDirectory {
    path: std::path::PathBuf,
    descriptor: std::os::fd::OwnedFd,
}

impl PrivateDirectory {
    /// The name [`Server::unix_socket`] binds its socket at inside one.
    pub const ENTRY: &'static str = "s";
    /// How many octets longer than the final path the temporary socket path
    /// is: `/.uds-`, twelve hex digits, `/` and [`PrivateDirectory::ENTRY`].
    pub const OVERHEAD: usize = 6 + 12 + 1 + 1;

    /// Makes one in the directory `path` sits in, under a random name that
    /// starts with `.uds-`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when `path` has no parent, when the directory
    /// cannot be made or opened, or when what was opened is not the private
    /// directory just made.
    pub fn beside(path: &std::path::Path) -> Result<Self, Error> {
        use std::os::unix::fs::DirBuilderExt;

        let parent = match path.parent() {
            Some(parent) if parent.as_os_str().is_empty() => std::path::Path::new("."),
            Some(parent) => parent,
            None => return Err(Error::IO(std::io::Error::new(std::io::ErrorKind::InvalidInput, "a unix socket path needs a parent directory"))),
        };

        let mut attempts = 0;
        let path = loop {
            let mut random = [0u8; 6];
            crate::helpers::random::Random::fill(&mut random)?;
            let name: String = random.iter().map(|octet| format!("{octet:02x}")).collect();
            let candidate = parent.join(format!(".uds-{name}"));

            // mkdir never follows a link at the name it makes, and fails if
            // anything is already there.
            match std::fs::DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => break candidate,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && attempts < 8 => attempts += 1,
                Err(error) => return Err(error.into()),
            }
        };

        match Self::open(&path) {
            Ok(descriptor) => Ok(Self { path, descriptor }),
            Err(error) => {
                let _ = std::fs::remove_dir(&path);
                Err(error)
            }
        }
    }

    /// Opens a directory without following a link, and checks that it is a
    /// directory owned by this user that nobody else may enter.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when it cannot be opened or fails the check.
    pub fn open(path: &std::path::Path) -> Result<std::os::fd::OwnedFd, Error> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

        // The standard library opens every file close-on-exec already.
        let directory = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(path)?;
        let status = directory.metadata()?;

        // SAFETY: `geteuid` takes nothing, touches no memory and cannot fail.
        let user = unsafe { libc::geteuid() };
        if !status.is_dir() || status.uid() != user || status.permissions().mode() & 0o777 != 0o700 {
            return Err(Error::IO(std::io::Error::other("the private directory is not the one that was made")));
        }

        Ok(directory.into())
    }

    /// Where the directory is, by name.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// The name as C wants it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when `name` holds a NUL or a `/`, which would
    /// reach outside the directory.
    pub fn entry(name: &str) -> Result<std::ffi::CString, Error> {
        if name.contains('/') {
            return Err(Error::IO(std::io::Error::new(std::io::ErrorKind::InvalidInput, "an entry name cannot hold a slash")));
        }

        std::ffi::CString::new(name).map_err(|_| Error::IO(std::io::Error::new(std::io::ErrorKind::InvalidInput, "an entry name cannot hold a NUL")))
    }

    /// Sets the mode of one entry, through the directory's descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the entry is missing or its mode cannot be
    /// set.
    pub fn set_mode(&self, name: &str, mode: u32) -> Result<(), Error> {
        use std::os::fd::AsRawFd;

        let entry = Self::entry(name)?;
        // Only this user can have put anything here, so following a link is
        // moot; AT_SYMLINK_NOFOLLOW is left out because Linux before 6.6
        // refuses it. The standard library has no call relative to a
        // directory descriptor, which is what keeps the directory's name out
        // of it.
        //
        // SAFETY: `entry` is a NUL-terminated string that outlives the call,
        // and the descriptor is open for as long as `self` is.
        if unsafe { libc::fchmodat(self.descriptor.as_raw_fd(), entry.as_ptr(), mode as libc::mode_t, 0) } != 0 {
            return Err(Error::IO(std::io::Error::last_os_error()));
        }

        Ok(())
    }

    /// Links one entry to `target`, which must not exist yet.
    ///
    /// A hard link is made rather than a rename because it never replaces
    /// what is there: an existing `target` — a live socket, a file, a link —
    /// fails with [`std::io::ErrorKind::AlreadyExists`] and is left alone. A
    /// link at `target` is not followed.
    ///
    /// # Errors
    ///
    /// Returns the [`std::io::Error`] the link failed with.
    pub fn link(&self, name: &str, target: &std::path::Path) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;

        let entry = Self::entry(name).map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error.to_string()))?;
        let target =
            std::ffi::CString::new(target.as_os_str().as_bytes()).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "the path holds a NUL"))?;

        // SAFETY: `entry` and `target` are NUL-terminated strings that
        // outlive the call, and the descriptor is open for as long as `self`
        // is.
        if unsafe { libc::linkat(self.descriptor.as_raw_fd(), entry.as_ptr(), libc::AT_FDCWD, target.as_ptr(), 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }

        Ok(())
    }
}

impl Drop for PrivateDirectory {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;

        if let Ok(entry) = Self::entry(Self::ENTRY) {
            // SAFETY: as in `PrivateDirectory::link`.
            unsafe { libc::unlinkat(self.descriptor.as_raw_fd(), entry.as_ptr(), 0) };
        }

        // By name: if the name was swapped for something else, rmdir refuses
        // a link and anything that is not an empty directory.
        let _ = std::fs::remove_dir(&self.path);
    }
}

/// A bound socket that no runtime has adopted yet.
///
/// Sockets are opened before worker threads start, so this is deliberately
/// runtime-free; [`Server::attach`] turns one into a [`Socket`].
pub enum RawSocket {
    /// A bound Unix domain socket.
    UDS(std::os::unix::net::UnixListener),
    /// A bound and listening TCP socket.
    TCP(std::net::TcpListener),
    /// A bound UDP socket, for QUIC.
    QUIC(std::net::UdpSocket),
}

impl RawSocket {
    /// The address the socket is bound to.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] for a Unix socket, which has no address, and when
    /// the address cannot be read.
    pub fn address(&self) -> Result<SocketAddr, Error> {
        match self {
            Self::TCP(listener) => Ok(listener.local_addr()?),
            Self::QUIC(socket) => Ok(socket.local_addr()?),
            Self::UDS(_) => Err(Error::IO(std::io::Error::other("a unix socket has no address"))),
        }
    }

    /// Duplicates the descriptor, so several workers accept from one socket.
    ///
    /// This is the fallback when `SO_REUSEPORT` is off, or for a Unix socket,
    /// which cannot be bound twice.
    ///
    /// The duplicate is made non-blocking here, so that it can be adopted by a
    /// runtime whatever the mode of the original was.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the descriptor cannot be duplicated or made
    /// non-blocking.
    pub fn share(&self) -> Result<Self, Error> {
        Ok(match self {
            Self::UDS(listener) => {
                let shared = listener.try_clone()?;
                shared.set_nonblocking(true)?;
                Self::UDS(shared)
            }
            Self::TCP(listener) => {
                let shared = listener.try_clone()?;
                shared.set_nonblocking(true)?;
                Self::TCP(shared)
            }
            Self::QUIC(socket) => {
                let shared = socket.try_clone()?;
                shared.set_nonblocking(true)?;
                Self::QUIC(shared)
            }
        })
    }

    /// The port this socket serves, as [`Server::attach`] takes it.
    ///
    /// A TCP or QUIC socket is the port it is bound to; a Unix socket is the
    /// name it was bound under, empty for one bound at no path. That name is
    /// what the system reports, which for a socket [`Server::open`] gave a
    /// mode is the temporary one it was bound under before it was linked into
    /// place ([`Server::unix_socket`]); nothing serving it reads the path.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the bound address cannot be read.
    pub fn target(&self) -> Result<Port, Error> {
        Ok(match self {
            Self::UDS(listener) => {
                let address = listener.local_addr()?;
                Port::UDS(address.as_pathname().map(|path| path.to_string_lossy().into_owned()).unwrap_or_default())
            }
            Self::TCP(listener) => Port::TCP(listener.local_addr()?.port()),
            Self::QUIC(socket) => Port::QUIC(socket.local_addr()?.port()),
        })
    }

    /// Takes up a socket opened elsewhere and handed over by its descriptor:
    /// one a parent process opened with [`Server::open`] and left to its
    /// children, so that several processes accept from one Unix socket, which
    /// cannot be bound twice, or one a service manager opened.
    ///
    /// `transport` is what the socket is to carry, and the socket is checked
    /// against it rather than trusted: a stream socket must be listening (where
    /// the platform says, see [`RawSocket::listening`]), and
    /// is a Unix socket or a TCP one as its address family says; a QUIC socket
    /// must be a UDP one. A socket of another type or family is refused, so a
    /// descriptor handed over by mistake is not served as something it is not.
    ///
    /// The descriptor is duplicated, so the caller keeps its own and closes it
    /// when it likes. The duplicate is made non-blocking, as a runtime adopting
    /// it needs; the two share one open file description, so the caller's
    /// descriptor turns non-blocking too.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when the descriptor is not a socket, is a
    /// socket that does not fit `transport`, or is a stream socket that is not
    /// listening, and [`Error::IO`] when it cannot be read, duplicated or made
    /// non-blocking.
    pub fn from_descriptor(transport: TransportKind, descriptor: std::os::fd::BorrowedFd<'_>) -> Result<Self, Error> {
        let socket = socket2::SockRef::from(&descriptor);

        let kind = match socket.r#type() {
            Ok(kind) => kind,
            Err(error) if error.raw_os_error() == Some(libc::ENOTSOCK) => return Err(Error::Invalid("the descriptor is not a socket".into())),
            Err(error) => return Err(error.into()),
        };

        let address = socket.local_addr()?;
        let inet = address.is_ipv4() || address.is_ipv6();

        match transport {
            TransportKind::Stream => {
                if kind != socket2::Type::STREAM || !(inet || address.is_unix()) {
                    return Err(Error::Invalid("a stream port needs a TCP or Unix stream socket".into()));
                }
                // A platform that cannot say (macOS) lets the socket through,
                // and accepting from one that is not listening fails then.
                if Self::listening(descriptor)? == Some(false) {
                    return Err(Error::Invalid("the stream socket is not listening".into()));
                }
            }
            TransportKind::QUIC => {
                if kind != socket2::Type::DGRAM || !inet {
                    return Err(Error::Invalid("a QUIC port needs a UDP socket".into()));
                }
            }
        }

        let owned = descriptor.try_clone_to_owned()?;

        let socket = match transport {
            TransportKind::Stream if address.is_unix() => Self::UDS(std::os::unix::net::UnixListener::from(owned)),
            TransportKind::Stream => Self::TCP(std::net::TcpListener::from(owned)),
            TransportKind::QUIC => Self::QUIC(std::net::UdpSocket::from(owned)),
        };

        match &socket {
            Self::UDS(listener) => listener.set_nonblocking(true)?,
            Self::TCP(listener) => listener.set_nonblocking(true)?,
            Self::QUIC(udp) => udp.set_nonblocking(true)?,
        }

        Ok(socket)
    }

    /// Whether a stream socket is listening (`SO_ACCEPTCONN`), which is what
    /// accepting from it needs, or `None` where the platform does not say:
    /// Linux and FreeBSD answer, macOS refuses the option (`ENOPROTOOPT`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the option cannot be read for another reason.
    pub fn listening(descriptor: std::os::fd::BorrowedFd<'_>) -> Result<Option<bool>, Error> {
        use std::os::fd::AsRawFd;

        let mut value: libc::c_int = 0;
        let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;

        // SAFETY: the descriptor is borrowed for the length of the call, and
        // `value` and `length` are writable and describe an `int`, the size
        // `SO_ACCEPTCONN` is read as.
        let result = unsafe { libc::getsockopt(descriptor.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ACCEPTCONN, (&raw mut value).cast(), &raw mut length) };
        if result != 0 {
            let failure = std::io::Error::last_os_error();
            if failure.raw_os_error() == Some(libc::ENOPROTOOPT) {
                return Ok(None);
            }
            return Err(Error::IO(failure));
        }

        Ok(Some(value != 0))
    }
}

/// A listening socket a runtime has adopted.
pub enum Socket {
    /// A Unix domain socket.
    UDS(UnixListener),
    /// A TCP socket.
    TCP(TcpListener),
    /// A QUIC endpoint.
    ///
    /// The [`QUICListener`] owns the UDP socket and routes datagrams to
    /// connections, so what arrives here is a queue of connections rather
    /// than a socket to accept on.
    ///
    /// [`QUICListener`]: quic::QUICListener
    #[cfg(feature = "http3")]
    QUIC {
        /// Connections whose client's first Initial (after a Retry, when
        /// [`ServerConfig::quic_retry`] asks for one) has arrived.
        ///
        /// Their handshakes run once each is started, not before it arrives
        /// here, which is why one that is turned away has to be started far
        /// enough to close for its client to hear of it.
        incoming: tokio::sync::Mutex<QUICIncomingStream>,
        /// The address the UDP socket is bound to.
        address: std::net::SocketAddr,
    },
}

/// How many Unix socket connections the process has accepted.
static UNIX_CONNECTIONS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

impl Socket {
    /// The address the socket is bound to.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] for a Unix socket, which has no address, and when
    /// the address cannot be read.
    pub fn address(&self) -> Result<SocketAddr, Error> {
        match self {
            Self::TCP(listener) => Ok(listener.local_addr()?),
            #[cfg(feature = "http3")]
            Self::QUIC { address, .. } => Ok(*address),
            Self::UDS(_) => Err(Error::IO(std::io::Error::other("a unix socket has no address"))),
        }
    }

    /// Waits for the next connection.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] when a QUIC endpoint has shut down, and
    /// [`Error::IO`] when accepting fails.
    pub async fn accept(&self) -> Result<Incoming, Error> {
        match self {
            #[cfg(feature = "http3")]
            Self::QUIC { incoming, .. } => {
                let incoming = incoming.lock().await.recv().await.ok_or(Error::Closed)?;
                Ok(Incoming::QUIC(incoming))
            }

            Self::TCP(listener) => {
                let (transport, address) = listener.accept().await?;
                let _ = transport.set_nodelay(true);
                let id = ConnectionID(Bytes::from(address.to_string()));
                Ok(Incoming::Stream { transport: Box::new(transport), id, client: Some(address) })
            }

            Self::UDS(listener) => {
                let (transport, _) = listener.accept().await?;
                // The peer has no address to name the connection by, and an
                // ID shared by all of them would tell none apart.
                let id = ConnectionID(Bytes::from(format!("unix:{}", UNIX_CONNECTIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed))));
                Ok(Incoming::Stream { transport: Box::new(transport), id, client: None })
            }
        }
    }
}

/// A negotiated connection and the admission slot it holds.
///
/// The [`Permit`] was taken when the connection was accepted, before it was
/// negotiated, and belongs with the connection from then on: dropping it is
/// what gives the slot back, so it has to outlive the connection rather than
/// the handshake. Keeping the two together is what makes that hard to get
/// wrong.
pub struct Admitted {
    /// The connection, negotiated and ready for a handler.
    pub connection: AnyConnection,
    /// The gate slot it holds for as long as it lives.
    pub permit: Permit,
}

/// One bound port, admitting, accepting and negotiating connections.
///
/// A connection is put to the [`Gate`] as soon as it is accepted and before
/// anything is negotiated, so a refused stream costs an accept and nothing
/// more — no handshake, and none of the [`Limits::max_pending_handshakes`]
/// slots. That ordering is what lets the limits bite on a peer that never
/// speaks: admitting only what has finished negotiating would leave every
/// silent connection unlimited. What admission saves on a QUIC port is the
/// serving rather than the handshake, since a refused QUIC connection has to
/// be driven far enough to close it; [`Negotiation::refuse`] is what turns
/// either away.
///
/// Handshakes then run concurrently in their own tasks rather than in the
/// accept loop, so one slow peer does not hold up the rest. The channel
/// between them is what bounds that concurrency to
/// [`Limits::max_pending_handshakes`], and [`Limits::handshake_timeout`] is
/// what bounds how long one of those slots may be held. The tasks belong to
/// the listener: dropping it aborts every handshake still running, so a port
/// that is closed leaves nothing negotiating behind it.
pub struct Listener {
    socket: Socket,
    gate: Arc<Gate>,
    negotiation: Arc<Negotiation>,
    /// [`Listener::negotiation`] for a connection whose PROXY header has
    /// been read; the same one on a port that reads none.
    past_header: Arc<Negotiation>,
    negotiating: tokio::sync::mpsc::Sender<Settled>,
    negotiated: tokio::sync::mpsc::Receiver<Settled>,
    negotiations: tokio::task::JoinSet<()>,
    /// How many handshakes one address may have under way;
    /// [`ServerLimits::handshake_share`].
    share: u32,
    /// How many connections past its share one address may have waiting,
    /// where [`ServerLimits::max_connections_per_ip`] does not bound them.
    queue: usize,
    /// The addresses with handshakes under way, as [`Gate::key`] groups them.
    peers: std::collections::HashMap<IpAddr, Peer>,
    backoff: AcceptBackoff,
    pause: Option<f64>,
    resume: Option<tokio::time::Instant>,
}

/// One address's handshakes on a [`Listener`].
#[derive(Default)]
struct Peer {
    /// How many are under way.
    running: u32,
    /// The connections past its share, which hold no slot; each keeps its
    /// permit, so the [`Gate`] bounds them.
    waiting: std::collections::VecDeque<(Incoming, Permit)>,
}

/// What came of a handshake slot, and the address it was held for.
type Settled = (Option<IpAddr>, Progress);

/// How far a connection got in one handshake slot.
#[allow(clippy::large_enum_variant)]
enum Progress {
    /// Its PROXY header is read, so its client is known; it is still to be
    /// negotiated.
    Relayed(Incoming, Permit),
    /// Negotiated.
    Ready(Admitted),
    /// Nowhere; the connection is gone.
    Failed,
}

/// A handshake slot held by the task using it. Dropped without settling, by a
/// panic, say, it settles as failed, so the listener always hears of it.
struct Slot {
    permit: Option<tokio::sync::mpsc::OwnedPermit<Settled>>,
    peer: Option<IpAddr>,
}

impl Slot {
    fn settle(mut self, progress: Progress) {
        if let Some(permit) = self.permit.take() {
            permit.send((self.peer, progress));
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Some(permit) = self.permit.take() {
            permit.send((self.peer, Progress::Failed));
        }
    }
}

impl Listener {
    /// Puts this port behind `gate` rather than the one its configuration
    /// described.
    ///
    /// A listener built by [`Server::attach`] gates on a [`Gate`] of its own,
    /// so a port bound on its own still holds to the configured limits. This
    /// is how several listeners come to share one: [`Server::serve`] and
    /// [`Server::run`] hand the same gate to every port and every worker, so
    /// the limits are the server's rather than each port's.
    pub fn with_gate(mut self, gate: Arc<Gate>) -> Self {
        self.gate = gate;
        self
    }

    /// The versions this port offers.
    pub fn versions(&self) -> &[Version] {
        &self.negotiation.versions
    }

    /// The gate this port admits connections through.
    pub fn gate(&self) -> &Arc<Gate> {
        &self.gate
    }

    /// The limits each connection holds itself to.
    pub fn limits(&self) -> &Limits {
        &self.negotiation.limits
    }

    /// The socket underneath.
    pub fn socket(&self) -> &Socket {
        &self.socket
    }

    /// What this port negotiates with.
    pub fn negotiation(&self) -> &Negotiation {
        &self.negotiation
    }

    /// How many handshakes are in flight, not counting the connections that
    /// wait for one of their address's share.
    pub fn pending(&self) -> usize {
        self.negotiating.max_capacity() - self.negotiating.capacity()
    }

    /// The address this port is bound to.
    ///
    /// Useful when the port was bound to zero and the kernel chose one.
    ///
    /// # Errors
    ///
    /// As [`Socket::address`].
    pub fn address(&self) -> Result<SocketAddr, Error> {
        self.socket.address()
    }

    /// Waits for the next connection that has been admitted and has finished
    /// negotiating.
    ///
    /// Accepting, admitting and negotiating go on in the background while this
    /// waits, so a caller that is slow to take connections still lets
    /// handshakes progress. A connection the gate turns away is closed where it
    /// is accepted and never reaches here, and a handshake that fails is
    /// dropped rather than returned — neither a refused nor a failed peer is
    /// the listener's failure.
    ///
    /// The gate is consulted before a handshake slot is reserved, so a refused
    /// connection cannot crowd out one that would be admitted. Nor can one
    /// address crowd out the others with connections that never speak: past
    /// its share of the slots ([`ServerLimits::handshake_share`]), its
    /// connections wait for one of its own to finish.
    ///
    /// On a port that reads a PROXY header, only the total is checked at the
    /// accept; the per-address limits and the share apply once the header has
    /// named the client, to the client it names.
    ///
    /// A failed accept is not returned unless the endpoint has shut down:
    /// [`AcceptFailure::of`] decides whether to try again at once or to pause
    /// for [`ServerConfig::accept_backoff`] first. Handshakes already under
    /// way keep being handed out during a pause.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] when the endpoint has shut down.
    pub async fn accept(&mut self) -> Result<Admitted, Error> {
        loop {
            tokio::select! {
                biased;

                Some((peer, progress)) = self.negotiated.recv() => {
                    self.release(peer);
                    match progress {
                        Progress::Ready(admitted) => return Ok(admitted),
                        Progress::Relayed(incoming, permit) => {
                            let claimed = match incoming.client() {
                                Some(client) => permit.claim(client.ip(), std::time::Instant::now()),
                                None => Some(permit),
                            };
                            match claimed {
                                Some(permit) => self.negotiate(incoming, permit),
                                None => self.negotiation.refuse(incoming),
                            }
                        }
                        Progress::Failed => {}
                    }
                }

                _ = tokio::time::sleep_until(self.resume.unwrap_or_else(tokio::time::Instant::now)), if self.resume.is_some() => {
                    self.resume = None;
                }

                incoming = self.socket.accept(), if self.resume.is_none() && self.negotiating.capacity() > 0 => {
                    let incoming = match incoming {
                        Ok(incoming) => {
                            self.pause = None;
                            incoming
                        }
                        Err(error) => match AcceptFailure::of(&error) {
                            AcceptFailure::Retry => continue,
                            AcceptFailure::Pause => {
                                self.back_off();
                                continue;
                            }
                            AcceptFailure::Closed => return Err(error),
                        },
                    };

                    // Behind a load balancer the client is not known yet, and
                    // the balancer's own address stands for all of them: only
                    // the total is counted here.
                    let relayed = self.negotiation.proxy_protocol.is_some();
                    let address = incoming.client().map(|address| address.ip()).filter(|_| !relayed);

                    let Some(permit) = self.gate.admit(address, std::time::Instant::now()) else {
                        self.negotiation.refuse(incoming);
                        continue;
                    };

                    while self.negotiations.try_join_next().is_some() {}

                    match relayed {
                        true => self.relay(incoming, permit),
                        false => self.negotiate(incoming, permit),
                    }
                }
            }
        }
    }

    /// Takes a handshake slot for `peer`, if one is free.
    fn slot(&self, peer: Option<IpAddr>) -> Option<Slot> {
        let permit = self.negotiating.clone().try_reserve_owned().ok()?;
        Some(Slot { permit: Some(permit), peer })
    }

    /// Reads the PROXY header of a connection, which then comes back as
    /// [`Progress::Relayed`].
    fn relay(&mut self, incoming: Incoming, permit: Permit) {
        let Some(slot) = self.slot(None) else {
            return self.negotiation.refuse(incoming);
        };

        let negotiation = Arc::clone(&self.negotiation);
        self.negotiations.spawn(async move {
            let Some(proxy_protocol) = &negotiation.proxy_protocol else {
                return;
            };
            let reading = std::pin::pin!(proxy_protocol.relayed(incoming));
            if let Ok(Ok(incoming)) = sync::Timeout::within(negotiation.limits.handshake_timeout, reading).await {
                slot.settle(Progress::Relayed(incoming, permit));
            }
        });
    }

    /// Negotiates a connection, once its address has fewer than its share of
    /// handshakes under way.
    ///
    /// Waiting rather than refusing: a burst from one address, a crowd behind
    /// one NAT, say, is served in turn, and only what is left of its own
    /// share slows it down.
    fn negotiate(&mut self, incoming: Incoming, permit: Permit) {
        let key = incoming.client().map(|address| self.gate.key(address.ip()));

        if let Some(key) = key {
            let peer = self.peers.entry(key).or_default();
            if peer.running >= self.share {
                // Those waiting hold their place under `max_connections`, so
                // where no per-address limit bounds them this does.
                match peer.waiting.len() < self.queue {
                    true => peer.waiting.push_back((incoming, permit)),
                    false => self.negotiation.refuse(incoming),
                }
                return;
            }
            peer.running += 1;
        }

        match self.slot(key) {
            Some(slot) => self.start(slot, incoming, permit),
            None => {
                self.negotiation.refuse(incoming);
                self.release(key);
            }
        }
    }

    /// Takes one finished handshake off its address, handing its place to
    /// the address's next waiting connection.
    fn release(&mut self, key: Option<IpAddr>) {
        let Some(key) = key else {
            return;
        };

        if let Some((incoming, permit)) = self.peers.get_mut(&key).and_then(|peer| peer.waiting.pop_front()) {
            return match self.slot(Some(key)) {
                Some(slot) => self.start(slot, incoming, permit),
                None => {
                    self.negotiation.refuse(incoming);
                    self.release(Some(key));
                }
            };
        }

        if let std::collections::hash_map::Entry::Occupied(mut entry) = self.peers.entry(key) {
            entry.get_mut().running -= 1;
            if entry.get().running == 0 {
                entry.remove();
            }
        }
    }

    /// Runs one handshake in `slot`.
    fn start(&mut self, slot: Slot, incoming: Incoming, permit: Permit) {
        let negotiation = Arc::clone(&self.past_header);
        self.negotiations.spawn(async move {
            if let Ok(connection) = negotiation.accept(incoming).await {
                slot.settle(Progress::Ready(Admitted { connection, permit }));
            }
        });
    }

    /// Pauses accepting for the next step of [`ServerConfig::accept_backoff`].
    ///
    /// A pause of zero, as an [`AcceptBackoff::initial`] of zero asks for,
    /// takes none, and the next accept is tried at once.
    pub fn back_off(&mut self) {
        let pause = self.backoff.next(self.pause);
        self.pause = Some(pause);

        let now = tokio::time::Instant::now();
        self.resume = sync::Timeout::duration(pause).map(|wait| now.checked_add(wait).unwrap_or(now + std::time::Duration::from_secs(3600)));
    }
}

/// The limits a server applies on top of the per-message [`Limits`].
///
/// These are what the admission [`Gate`] enforces. The defaults bound how
/// many connections the server, and any one address, may hold open
/// ([`ServerLimits::MAX_CONNECTIONS`], [`ServerLimits::MAX_CONNECTIONS_PER_IP`]),
/// so one peer cannot hold every connection and a flood cannot grow memory
/// without bound; rates are left unlimited until asked for. The process's
/// file descriptor limit (`ulimit -n`) still applies underneath: keep
/// `max_connections` below it.
///
/// Behind a reverse proxy or load balancer every connection comes from the
/// proxy's address, so the per-address ceiling caps the proxy's upstream
/// connections at 256: set [`ServerLimits::max_connections_per_ip`] to zero
/// (or to what the proxy may open) there.
#[derive(Debug, Clone)]
pub struct ServerLimits {
    /// The limits each connection holds itself to.
    pub message: Limits,

    /// The listen backlog for a TCP socket, and for a QUIC port the number
    /// of connections that may have arrived and wait to be accepted (see
    /// [`QUICConfig::backlog`]).
    ///
    /// [`QUICConfig::backlog`]: quic::QUICConfig::backlog
    pub backlog: u32,
    /// The number of connections that may be open at once.
    /// [`ServerLimits::MAX_CONNECTIONS`] by default; zero is unbounded.
    ///
    /// Counted from the accept, so a connection still negotiating is one of
    /// them. A connection that never finishes negotiating is exactly what a
    /// ceiling is for, and one that only counted what had finished would not
    /// bound it.
    pub max_connections: u32,
    /// The number of connections one address may have open.
    /// [`ServerLimits::MAX_CONNECTIONS_PER_IP`] by default; zero is unbounded.
    ///
    /// Counted from the accept, as [`ServerLimits::max_connections`] is. An
    /// IPv6 address counts as its [`ServerConfig::ipv6_prefix`] network.
    pub max_connections_per_ip: u32,
    /// Rate limits as `[(period in seconds, count), ...]`; every entry must be
    /// satisfied, so several together shape both bursts and sustained rate.
    pub max_connection_rate: Vec<(f64, u32)>,
    /// The number of addresses whose connection history is remembered.
    pub max_connection_history: usize,
    /// The stack size for a [`Server::run`] worker thread.
    ///
    /// Handlers run on the worker's own runtime, so every future they nest is
    /// polled on this stack. The platform default for spawned threads
    /// (commonly 2 MiB) is too tight for handlers with deeply nested futures,
    /// so workers get the same 8 MiB a main thread usually has.
    pub worker_stack_size: usize,
    /// The number of [`Limits::max_pending_handshakes`] one address may hold
    /// on one port at once; its connections past that wait their turn.
    /// Without a [`ServerLimits::max_connections_per_ip`] to bound those, no
    /// more than [`Limits::max_pending_handshakes`] wait.
    ///
    /// Zero, the default, is a quarter of them, so that no fewer than four
    /// addresses that open connections and never speak could fill the port:
    /// 64 of 256. It then applies only while
    /// [`ServerLimits::max_connections_per_ip`] does, since a server that
    /// does not limit addresses is most often behind a proxy, whose address
    /// is everyone's. `u32::MAX` lets one address hold them all. An IPv6
    /// address counts as its [`ServerConfig::ipv6_prefix`] network.
    pub max_pending_handshakes_per_ip: u32,
}

impl ServerLimits {
    /// The handshakes one address may have under way on one port, as
    /// [`ServerLimits::max_pending_handshakes_per_ip`] says.
    pub fn handshake_share(&self) -> u32 {
        match (self.max_pending_handshakes_per_ip, self.max_connections_per_ip) {
            (0, 0) => u32::MAX,
            (0, _) => (self.message.max_pending_handshakes / 4).max(1),
            (share, _) => share,
        }
    }

    /// The default for [`ServerLimits::max_connections`].
    ///
    /// The order of what other servers allow by default: HAProxy 1.x 2000,
    /// later HAProxy the `ulimit -n` (commonly 1024), Apache's prefork 256
    /// and event MPM 400 workers. A connection that negotiates and then idles
    /// costs this crate buffers rather than a thread, so the ceiling sits
    /// above those, while still well below what a modest machine's memory
    /// holds at the default [`Limits`]. Where `ulimit -n` is lower, accepts
    /// fail first and pause the port ([`AcceptBackoff`]).
    pub const MAX_CONNECTIONS: u32 = 4096;

    /// The default for [`ServerLimits::max_connections_per_ip`].
    ///
    /// One browser opens at most 6 connections to one host over HTTP/1.1 and
    /// holds at most 256 in its whole pool (Chromium's defaults), and one
    /// HTTP/2 or HTTP/3 connection otherwise. 256 therefore never refuses one
    /// user, leaves room for dozens behind one NAT, and keeps any one address
    /// to a sixteenth of [`ServerLimits::MAX_CONNECTIONS`].
    pub const MAX_CONNECTIONS_PER_IP: u32 = 256;

    /// The admission [`Gate`] these limits describe.
    ///
    /// A fresh one each time, grouping IPv6 addresses by
    /// [`Gate::IPV6_PREFIX`]. A server builds its own through
    /// [`ServerConfig::gate`] instead, which groups them by
    /// [`ServerConfig::ipv6_prefix`], and hands it to every port and worker
    /// through [`Listener::with_gate`], which is what makes the limits the
    /// server's rather than each port's.
    pub fn gate(&self) -> Arc<Gate> {
        Gate::new(self.max_connections, self.max_connections_per_ip, self.max_connection_rate.clone(), self.max_connection_history)
    }

    /// Server limits for small memory: [`Limits::compact`] for each
    /// connection, and a server that holds fewer of them.
    ///
    /// | Field | Default | Compact | Why |
    /// |---|---|---|---|
    /// | [`message`](ServerLimits::message) | [`Limits::default`] | [`Limits::compact`] | see there |
    /// | [`backlog`](ServerLimits::backlog) | 1024 | 128 | Linux's `somaxconn` before 5.4; each queued connection holds kernel memory until accepted |
    /// | [`max_connections`](ServerLimits::max_connections) | 4096 | 1024 | what bounds the server's memory in the end: each connection costs at least its idle state |
    /// | [`max_connections_per_ip`](ServerLimits::max_connections_per_ip) | 256 | 64 | a sixteenth of the ceiling, as in the default |
    /// | [`max_connection_history`](ServerLimits::max_connection_history) | 1024 | 256 | addresses remembered for rate limits |
    ///
    /// [`ServerLimits::worker_stack_size`] stays at 8 MiB: a smaller stack
    /// would overflow on handlers that nest futures deeply, and the size is
    /// address space reserved, of which only what is touched takes memory.
    pub fn compact() -> Self {
        Self { message: Limits::compact(), backlog: 128, max_connections: 1024, max_connections_per_ip: 64, max_connection_history: 256, ..Self::default() }
    }
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            message: Limits::default(),
            backlog: 1024,
            max_connections: Self::MAX_CONNECTIONS,
            max_connections_per_ip: Self::MAX_CONNECTIONS_PER_IP,
            max_connection_rate: Vec::new(),
            max_connection_history: 1024,
            worker_stack_size: 8 * 1024 * 1024,
            max_pending_handshakes_per_ip: 0,
        }
    }
}

/// What a server does with the requests it receives.
///
/// [`Handler::on_request`] is the one method to write: it takes a
/// [`Request`] and returns the [`Response`] to answer it with. Everything
/// around it — reading requests off the connection, framing the response in
/// the request's version and stream, keeping the connection open while it is
/// reusable, and stopping when the server closes — is
/// [`Handler::on_connection`]'s job, which has a default that does it.
///
/// ```no_run
/// use soyokaze::{Handler, PlainTextResponse, Request, Response};
///
/// struct Hello;
///
/// impl Handler for Hello {
///     async fn on_request(&self, request: Request) -> Response {
///         PlainTextResponse::new(format!("Hello, {}!", request.path()))
///     }
/// }
/// ```
///
/// A function is a handler too, when all it does is answer requests:
///
/// ```no_run
/// use soyokaze::{PlainTextResponse, Request, Response};
///
/// async fn hello(request: Request) -> Response {
///     PlainTextResponse::new(format!("Hello, {}!", request.path()))
/// }
/// # async fn serve() -> Result<(), soyokaze::Error> {
/// let handle = soyokaze::Server::default().serve(hello, &[soyokaze::Port::TCP(8080)]).await?;
/// # Ok(()) }
/// ```
///
/// WebSockets are opted into per request with [`Handler::accept_websocket`],
/// and run by [`Handler::on_websocket`].
///
/// A handler is used from many tasks at once, so it takes `&self` and must be
/// `Send + Sync`. The Python bindings have a `Handler` class with the same
/// three methods.
pub trait Handler: Send + Sync + 'static {
    /// Answers one request.
    ///
    /// The response's version is replaced by the request's, so it needs no
    /// setting. A `1xx` is no answer (RFC 9110 §15.2) and is replaced with
    /// `500`; [`Request::send_interim`] sends one ahead of the answer. A
    /// refused WebSocket upgrade arrives here like any other
    /// request — over HTTP/2 and HTTP/3 as a `CONNECT`. A `2xx` to any
    /// `CONNECT` would open a tunnel this loop cannot run, so it is replaced
    /// with `501 Not Implemented`.
    ///
    /// A response the connection cannot frame — a field value carrying a line
    /// break, say — is not sent at all: the connection is closed instead, so
    /// nothing a handler copies into a field can split the response.
    fn on_request(&self, request: Request) -> impl std::future::Future<Output = Response> + Send;

    /// Whether to accept this WebSocket upgrade.
    ///
    /// Asked of every request that asks for one ([`Request::is_websocket`]);
    /// an accepted one becomes a WebSocket handed to
    /// [`Handler::on_websocket`], and a refused one goes to
    /// [`Handler::on_request`]. `false` by default, so a handler that does
    /// not mean to speak WebSocket never does.
    ///
    /// `Origin` is checked after this, by [`Handler::websocket_limits`]'s
    /// [`WebSocketLimits::origins`]: by default a handshake from a page on
    /// another host is answered `403` even if this returns true. A handler
    /// reached from other origins sets that to `None` and checks the origin
    /// here instead (see [`Handshake::origin_allowed`] and
    /// [`Handshake::same_origin`]).
    ///
    /// [`Handshake::same_origin`]: crate::websocket::Handshake::same_origin
    ///
    /// It is a future so that the decision may look something up — a
    /// session, say — before it is made.
    ///
    /// [`Handshake::origin_allowed`]: crate::websocket::Handshake::origin_allowed
    fn accept_websocket(&self, request: &Request) -> impl std::future::Future<Output = bool> + Send {
        let _ = request;
        std::future::ready(false)
    }

    /// Runs one accepted WebSocket to completion.
    ///
    /// `request` is the request that asked for it, for its path, query and
    /// cookies. The socket is closed when this returns, if it is not already:
    /// a close frame of `1000` goes out (RFC 6455 §7.1.2) and the transport
    /// is shut down for writing, so a handler that returns without closing
    /// still ends the connection cleanly. Halves split off the socket stop
    /// working then too, so do not leave tasks using them behind.
    /// The default closes it with `1011`, since a handler that accepted a
    /// WebSocket without implementing this has nothing to say over it.
    fn on_websocket(&self, websocket: WebSocketConnection, request: Request) -> impl std::future::Future<Output = ()> + Send {
        async move {
            let _ = request;
            let mut websocket = websocket;
            websocket.close(CloseCode::InternalError, "WebSocket is not configured").await;
        }
    }

    /// The ceilings a WebSocket accepted by this handler holds itself to.
    ///
    /// Override this to pass on what [`ServerConfig::limits`] was configured
    /// with, which converts: `self.config.limits.message.into()`.
    fn websocket_limits(&self) -> WebSocketLimits {
        WebSocketLimits::default()
    }

    /// Whether to take on this request to proxy UDP (RFC 9298).
    ///
    /// Asked of every request that asks for one ([`Request::is_udp_proxy`]);
    /// an accepted one goes to [`Handler::on_udp_proxy`], and a refused one
    /// to [`Handler::on_request`], like any other `CONNECT`. `false` by
    /// default, so a server proxies nothing unless its handler says so.
    fn accept_udp_proxy(&self, request: &Request) -> impl std::future::Future<Output = bool> + Send {
        let _ = request;
        std::future::ready(false)
    }

    /// The URI template a request to proxy UDP is read against (RFC 9298
    /// §2); [`UDPTemplate::default`] unless overridden. A request whose path
    /// does not fit it is answered `400`.
    fn udp_proxy_template(&self) -> UDPTemplate {
        UDPTemplate::default()
    }

    /// The ceilings an accepted UDP proxying tunnel holds itself to:
    /// [`Limits::max_datagram_size`], [`Limits::max_queued_datagrams`] and
    /// [`Limits::max_capsule_size`]. Override this to pass on what
    /// [`ServerConfig::limits`] was configured with.
    fn udp_proxy_limits(&self) -> Limits {
        Limits::default()
    }

    /// Answers one request to proxy UDP that [`Handler::accept_udp_proxy`]
    /// took on, with its target already read against
    /// [`Handler::udp_proxy_template`].
    ///
    /// The handler accepts it ([`UDPProxyRequest::accept`]) and relays the
    /// session's payloads however it likes, or refuses it
    /// ([`UDPProxyRequest::refuse`]); [`crate::connectudp::UDPForwarder::serve`]
    /// does both for a relay to the target itself, within a policy. The
    /// default refuses with `501`.
    fn on_udp_proxy(&self, proxy: UDPProxyRequest) -> impl std::future::Future<Output = ()> + Send {
        async move {
            let _ = proxy.refuse(501).await;
        }
    }

    /// Runs one connection to completion.
    ///
    /// The default reads requests in a loop and hands each to
    /// [`Handler::on_request`], or to [`Handler::on_websocket`] when it is a
    /// WebSocket upgrade [`Handler::accept_websocket`] accepts.
    ///
    /// On a connection that multiplexes (HTTP/2), each request is answered on
    /// a task of its own, so a slow handler or a long streamed response holds
    /// up only its own stream, and a WebSocket tunnels only its own stream
    /// while the connection keeps serving. HTTP/1.x carries one exchange at a
    /// time, so its requests are answered in turn.
    ///
    /// No more requests are answered at once than
    /// [`Limits::max_concurrent_streams`]; the next is taken once one is
    /// done. A stream the peer resets still counts until its handler returns.
    ///
    /// A failure confined to one stream ([`Error::Stream`], such as a peer
    /// resetting it) is skipped, since the connection's other streams are
    /// unaffected; any other failure ends the connection. It stops when the
    /// peer is done or the connection is no longer reusable, lets every
    /// request still being answered finish, and closes on the way out.
    ///
    /// It also stops once the server starts closing: a connection waiting for
    /// its next request stops waiting at once, and one in the middle of an
    /// exchange answers it, over HTTP/1.x with `Connection: close`, and then
    /// closes — which for HTTP/2 sends `GOAWAY`.
    ///
    /// Override this only to drive the connection directly. An override
    /// answers each request with [`AnyConnection::respond`], which frames the
    /// response in the connection's version and sends it on the request's
    /// stream — without the stream, HTTP/2 and HTTP/3 cannot match the two
    /// up. It learns of the server closing through [`Shutdown::current`];
    /// [`Shutdown::receive`] is a receive that gives up once it has:
    ///
    /// ```no_run
    /// use std::sync::Arc;
    /// use soyokaze::{AnyConnection, Connection, Handler, PlainTextResponse, Request, Response, Shutdown};
    ///
    /// struct Raw;
    ///
    /// impl Handler for Raw {
    ///     async fn on_request(&self, _request: Request) -> Response {
    ///         PlainTextResponse::new("raw")
    ///     }
    ///
    ///     async fn on_connection(self: Arc<Self>, connection: AnyConnection) {
    ///         let mut connection = connection;
    ///         let mut shutdown = Shutdown::current();
    ///
    ///         while let Some(Ok(request)) = Shutdown::receive(&mut shutdown, &mut connection).await {
    ///             if connection.respond(&request, PlainTextResponse::new("raw")).await.is_err() || !connection.reusable() {
    ///                 break;
    ///             }
    ///         }
    ///
    ///         connection.close().await;
    ///     }
    /// }
    /// ```
    ///
    /// An override that never looks at the signal still cannot keep the
    /// server from closing: [`ServerHandle::close`] aborts whatever is still
    /// running once its timeout passes.
    fn on_connection(self: Arc<Self>, connection: AnyConnection) -> impl std::future::Future<Output = ()> + Send {
        Exchange::run(self, connection)
    }
}

/// How a response's body octets are counted for an observer.
enum Sent {
    /// Known before it is sent.
    Held(u64),
    /// Counted as it is read out.
    Counted(Arc<std::sync::atomic::AtomicU64>),
}

impl Sent {
    fn measured(&self) -> Option<u64> {
        let octets = match self {
            Self::Held(octets) => *octets,
            Self::Counted(tally) => tally.load(std::sync::atomic::Ordering::Relaxed),
        };
        (octets > 0).then_some(octets)
    }
}

/// How answering one request left its connection.
pub enum Exchange {
    /// Answered; the connection may carry another exchange if it is still
    /// reusable.
    Continue(AnyConnection),
    /// The connection is done: kept here when it still has to be closed, and
    /// gone when the exchange took it over or it failed.
    Stop(Option<AnyConnection>),
}

impl Exchange {
    /// Runs one connection the way the default [`Handler::on_connection`]
    /// does; see there. What an override that only sometimes drives the
    /// connection itself falls back on.
    pub async fn run<H: Handler + ?Sized>(handler: Arc<H>, connection: AnyConnection) {
        let mut connection = connection;
        let mut shutdown = Shutdown::current();
        let observation = Observation::current();
        let mut streams = tokio::task::JoinSet::new();
        let ceiling = connection.max_concurrent_streams().map_or(usize::MAX, |max| max.max(1) as usize);

        'serving: loop {
            while streams.try_join_next().is_some() {}

            // A stream the peer resets no longer counts against the ceiling
            // it was given, but its handler runs on. Taking the next request
            // only once there is room holds the work to that ceiling too,
            // however fast the peer resets and opens (CVE-2023-44487).
            while streams.len() >= ceiling {
                if Shutdown::unless(&mut shutdown, streams.join_next()).await.is_none() {
                    break 'serving;
                }
            }

            let message = match Shutdown::receive(&mut shutdown, &mut connection).await {
                Some(Ok(message)) => message,
                // One stream failed or was reset by the peer; the
                // connection and its other streams carry on.
                Some(Err(Error::Stream { .. })) => continue,
                Some(Err(_)) | None => break,
            };

            if let Some(shared) = connection.share() {
                // A task that ends without answering — a handler that
                // panicked — still ends its stream.
                let guard = message.stream_id.and_then(|stream_id| shared.guard(stream_id));
                let handler = handler.clone();
                let signal = shutdown.clone();
                let observation = observation.clone();
                // Boxed before anything wraps it: every future it is handed
                // to by value holds room for it, some twice over, and copies
                // it as it is moved — tokio when it is spawned, and again
                // over the task's whole stage when it finishes. An exchange
                // is several thousand octets; a box is a pointer.
                let answering = Box::pin(Exchange::answer(handler, shared, message, signal));
                let exchange = async move {
                    let mut guard = guard;
                    Observation::scope(observation, answering).await;
                    if let Some(guard) = &mut guard {
                        guard.disarm();
                    }
                };
                match shutdown.clone() {
                    Some(signal) => streams.spawn(signal.scope(exchange)),
                    None => streams.spawn(exchange),
                };
                continue;
            }

            // Boxed: a whole exchange (the handler's future, a send, a
            // WebSocket) is several times the size of a receive, and held
            // in line it would be carried by every connection for as
            // long as it sits idle between requests.
            match Box::pin(Exchange::answer(handler.clone(), connection, message, shutdown.clone())).await {
                Exchange::Continue(kept) if kept.reusable() => connection = kept,
                Exchange::Continue(kept) | Exchange::Stop(Some(kept)) => {
                    connection = kept;
                    break;
                }
                Exchange::Stop(None) => return,
            }
        }

        if !streams.is_empty() {
            // Streams still being answered: the close goes out first, so
            // HTTP/2 and HTTP/3 send GOAWAY now, the peer stops opening
            // streams that would only wait unanswered, and those it opened
            // past the last one taken are refused, safe to retry (RFC 9113
            // §6.8, RFC 9114 §5.2). Streams already taken finish as before.
            connection.close().await;
        }

        while streams.join_next().await.is_some() {}
        connection.close().await;
    }

    /// Answers one request on `connection`: runs a WebSocket the handler
    /// accepts, and otherwise sends what [`Handler::on_request`] answers.
    ///
    /// The response is given the connection's version and the request's
    /// stream. A `2xx` to a `CONNECT` would open a tunnel this has nothing to
    /// run (RFC 9110 §9.3.6), so it is replaced with `501 Not Implemented`;
    /// a handler that means to tunnel drives the connection itself in
    /// [`Handler::on_connection`].
    ///
    /// A message that is not a request — one with no method or no target —
    /// is answered with `400 Bad Request` and stops the connection.
    pub async fn answer<H: Handler + ?Sized>(handler: Arc<H>, mut connection: AnyConnection, message: Message, shutdown: Option<Shutdown>) -> Self {
        let stream_id = message.stream_id;

        // A message that is not a request — no method, or no target — is a
        // client error the server cannot process (RFC 9110 §15.5.1). It is
        // answered, and the connection closed: what came with it, and after
        // it, cannot be trusted to be framed as it seems.
        let mut request = match Request::try_from(message) {
            Ok(request) => request,
            Err(_) => {
                let mut response = Message::response(400, connection.version());
                response.stream_id = stream_id;
                // HTTP/1 tells the client the connection will not carry
                // another request (RFC 9112 §9.6); HTTP/2 and HTTP/3 forbid
                // the field, and their stream ends with the response anyway.
                if connection.version().major() == 1 {
                    response.headers.set("connection", "close");
                }
                let _ = Box::pin(connection.send(response)).await;
                return Self::Stop(Some(connection));
            }
        };

        let progress = match &mut request.body {
            Some(Body::Stream(stream)) => stream.progress(),
            _ => None,
        };

        // Only made when the server has an observer: without one, no clock
        // is read and nothing is counted.
        let observed = Observation::current().map(|observation| {
            let held = match &request.body {
                Some(Body::Data(data)) => data.len() as u64,
                Some(Body::Text(text)) => text.len() as u64,
                _ => 0,
            };
            ObservedRequest::open(observation, stream_id, request.method, request.target.clone(), held, progress.clone())
        });

        let method = request.method;
        if request.is_websocket() && handler.accept_websocket(&request).await {
            // Boxed: a WebSocket's handshake and run are the largest thing an
            // exchange can hold, and the rarest; in line, every exchange (and
            // on HTTP/2 and HTTP/3 every stream's task) would be sized for it.
            let exchange = Box::pin(Self::websocket(handler, connection, request, stream_id, shutdown)).await;
            if let Some(observed) = observed {
                observed.finish(None, None, None);
            }
            return exchange;
        }

        if request.is_udp_proxy() && handler.accept_udp_proxy(&request).await {
            let exchange = Box::pin(Self::udp_proxy(handler, connection, request, stream_id)).await;
            if let Some(observed) = observed {
                observed.finish(None, None, None);
            }
            return exchange;
        }

        let expecting = progress.as_ref().filter(|_| crate::versions::h1::Expectation::requested(Some(&request.headers), request.version));

        // RFC 9110 §15.2: no 1xx goes to an HTTP/1.0 client, which has no
        // way to tell one from the final response.
        let interims = match request.version {
            Version::V1_1 | Version::V2_0 | Version::V3_0 => {
                let (interim, receiver) = crate::types::Interim::channel();
                request.interim = Some(interim);
                Some(receiver)
            }
            Version::V1_0 => None,
        };

        // Pinned here, so that `relay` holds a reference to the handler's
        // future rather than room for it twice.
        let answer = {
            let answering = std::pin::pin!(handler.on_request(request));
            match &interims {
                Some(interims) => Self::relay(&mut connection, stream_id, answering, interims, expecting).await,
                None => answering.await,
            }
        };
        // Gone before the final response is sent, so an interim sent too
        // late fails rather than following it.
        drop(interims);

        let mut response = Message::from(answer);

        if method == crate::types::Method::CONNECT && matches!(response.status_code, Some(200..=299)) {
            response = Message::from(Response::new(501));
        }

        // An informational status is no answer: the client would go on
        // waiting for the final one (RFC 9110 §15.2). A handler sends one
        // through `Interim` instead.
        if response.is_informational() {
            response = Message::from(Response::new(500));
        }

        response.version = connection.version();
        response.stream_id = stream_id;

        let closing = Shutdown::conclude(shutdown.as_ref(), &mut response);

        let sent = match observed {
            Some(observed) => {
                // What the connection would send in its place is settled
                // first, so that is what is reported.
                response = connection.owed(response);
                response.settle_status();

                match Self::measure(&mut response, method).await {
                    Ok((status_code, bytes)) => {
                        let sent = connection.send(response).await;
                        match &sent {
                            Ok(()) => observed.finish(status_code, bytes.measured(), None),
                            Err(error) => observed.finish(None, None, Some(error.to_string())),
                        }
                        sent
                    }
                    Err(error) => {
                        observed.finish(None, None, Some(error.to_string()));
                        Err(error)
                    }
                }
            }
            None => connection.send(response).await,
        };

        match sent {
            Ok(()) => {}
            // One stream's response was cut off — the peer stopped it, or
            // its body could not be read — and the stream was reset; the
            // connection and its other streams carry on.
            Err(Error::Stream { .. }) => {}
            Err(_) => {
                // Dropped armed: a stream whose response failed any other way
                // is reset, or its peer would wait on it and it would hold
                // one of the connection's streams.
                drop(stream_id.and_then(|stream_id| connection.guard(stream_id)));
                return Self::Stop(Some(connection));
            }
        }

        if closing {
            return Self::Stop(Some(connection));
        }

        Self::Continue(connection)
    }

    /// Waits for the handler's answer, meanwhile sending on `connection` the
    /// informational responses it sends through `interims`, and
    /// `100 Continue` the first time it reads a body it was `expecting` to
    /// be asked for, unless it sent one itself.
    ///
    /// A `100 Continue` that cannot be sent is not reported: the client goes
    /// on to send the body once its own wait runs out (RFC 9110 §10.1.1), and
    /// a connection that has failed fails the read that asked for it.
    pub async fn relay<F: std::future::Future<Output = Response>>(
        connection: &mut AnyConnection,
        stream_id: Option<crate::types::StreamID>,
        answering: F,
        interims: &crate::types::InterimReceiver,
        expecting: Option<&crate::body::BodyProgress>,
    ) -> Response {
        let mut answering = std::pin::pin!(answering);
        let mut expecting = expecting;

        // The sends are boxed: few exchanges have an interim response, and
        // held in line every one would carry room for sending it.

        loop {
            tokio::select! {
                biased;

                response = &mut answering => {
                    // Posted ahead of the final response, so sent ahead of it.
                    while let Some((message, reply)) = interims.try_receive() {
                        Box::pin(Self::send_interim(connection, stream_id, interims, message, reply)).await;
                    }
                    return response;
                }

                (message, reply) = interims.receive() => Box::pin(Self::send_interim(connection, stream_id, interims, message, reply)).await,

                () = async { if let Some(progress) = expecting { progress.wait_demand().await } }, if expecting.is_some() => {
                    expecting = None;
                    if !interims.mark_continued() {
                        let mut message = Message::response(crate::versions::h1::Expectation::STATUS, connection.version());
                        message.stream_id = stream_id;
                        let _ = Box::pin(connection.send(message)).await;
                    }
                }
            }
        }
    }

    /// Sends one informational response a handler sent through an
    /// [`Interim`](crate::types::Interim) on `connection`, on `stream_id`,
    /// and tells the handler how that went. A `100 Continue` already sent is
    /// not sent again.
    pub async fn send_interim(
        connection: &mut AnyConnection,
        stream_id: Option<crate::types::StreamID>,
        interims: &crate::types::InterimReceiver,
        message: Message,
        reply: tokio::sync::oneshot::Sender<Result<(), Error>>,
    ) {
        let mut message = message;
        let continuing = message.status_code == Some(crate::versions::h1::Expectation::STATUS);
        let sent = match continuing && interims.mark_continued() {
            true => Ok(()),
            false => {
                message.version = connection.version();
                message.stream_id = stream_id;
                connection.send(message).await
            }
        };
        let _ = reply.send(sent);
    }

    /// The final status `response` carries, and how its body's octets are
    /// to be counted as it is sent; for an observer.
    ///
    /// A file is opened here, so that it can be measured; the error opening
    /// it fails the send exactly as it would have.
    async fn measure(response: &mut Message, method: crate::types::Method) -> Result<(Option<u16>, Sent), Error> {
        response.open_body().await?;

        let bodyless = method == crate::types::Method::HEAD || matches!(response.status_code, Some(204 | 304));
        let sent = match &mut response.body {
            _ if bodyless => Sent::Held(0),
            Some(Body::Data(data)) => Sent::Held(data.len() as u64),
            Some(Body::Text(text)) => Sent::Held(text.len() as u64),
            Some(Body::Stream(stream)) => Sent::Counted(stream.tally()),
            Some(Body::File(_)) | None => Sent::Held(0),
        };

        Ok((response.status_code, sent))
    }

    /// Answers a request to proxy UDP that the handler took on: reads its
    /// target against [`Handler::udp_proxy_template`], answering `400` when
    /// it does not fit, and hands it to [`Handler::on_udp_proxy`].
    pub async fn udp_proxy<H: Handler + ?Sized>(
        handler: Arc<H>,
        connection: AnyConnection,
        request: Request,
        stream_id: Option<crate::types::StreamID>,
    ) -> Self {
        let mut message = Message::from(request);
        message.stream_id = stream_id;

        match ConnectUDP::verify_request(&message, &handler.udp_proxy_template()) {
            Ok(target) => {
                handler.on_udp_proxy(UDPProxyRequest::new(connection, message, target, handler.udp_proxy_limits())).await;
                Self::Stop(None)
            }
            Err(_) => {
                let mut connection = connection;
                let mut response = Message::response(400, connection.version());
                response.stream_id = stream_id;
                // An HTTP/1.1 client may already be sending what it meant
                // for the tunnel, so the connection carries nothing more.
                let closing = connection.version().major() == 1;
                if closing {
                    response.headers.set("connection", "close");
                }
                match connection.send(response).await {
                    Ok(()) if !closing => Self::Continue(connection),
                    Ok(()) => Self::Stop(Some(connection)),
                    Err(_) => Self::Stop(None),
                }
            }
        }
    }

    /// Answers a WebSocket upgrade the handler accepted: the handshake, then
    /// [`Handler::on_websocket`] until it returns, then the closing
    /// handshake.
    ///
    /// The socket is closed with `1001 Going Away` when the server starts
    /// closing first (see [`Shutdown::run_websocket`]). A refused handshake
    /// leaves the connection to carry on; an accepted one takes it over.
    pub async fn websocket<H: Handler + ?Sized>(
        handler: Arc<H>,
        connection: AnyConnection,
        request: Request,
        stream_id: Option<crate::types::StreamID>,
        shutdown: Option<Shutdown>,
    ) -> Self {
        let mut message = Message::from(request);
        message.stream_id = stream_id;

        match Handshake::answer(connection, &mut message, handler.websocket_limits()).await {
            Answer::Accepted(socket) => {
                // Kept so the socket can still be closed once the handler
                // has let go of it: RFC 6455 §7.1.1 ends a connection with
                // the closing handshake, not by the transport just
                // vanishing. What the peer still sends, its answering close
                // included, is then read and dropped until it closes too, so
                // that no reset overtakes what the handler sent last.
                let writer = socket.writer().clone();
                // The message came from a request, and the handshake takes
                // only its body, so it is one still; were it not, the socket
                // is closed as a failure (RFC 6455 §7.4.1, 1011) rather than
                // as though the handler had finished.
                let code = match Request::try_from(message) {
                    Ok(request) => Shutdown::run_websocket(handler.on_websocket(socket, request), shutdown, &writer).await,
                    Err(_) => CloseCode::InternalError,
                };
                let _ = writer.send_close(code, "").await;
                writer.shutdown().await;
                writer.drain().await;
                Self::Stop(None)
            }
            Answer::Refused(kept) => Self::Continue(kept),
            Answer::Failed => Self::Stop(None),
        }
    }
}

impl<F, Answering, Answer> Handler for F
where
    F: Fn(Request) -> Answering + Send + Sync + 'static,
    Answering: std::future::Future<Output = Answer> + Send,
    Answer: Into<Response>,
{
    /// Calls the function. A function handler accepts no WebSocket.
    async fn on_request(&self, request: Request) -> Response {
        self(request).await.into()
    }
}

/// The signal a server gives its connections when it starts closing.
///
/// [`ServerHandle::close`] (and so [`Cluster::close`]) raises it before it
/// waits for connections to finish, and every connection task the server
/// runs can read it through [`Shutdown::current`] — a handler needs no new
/// argument for it, and one written before it existed is unchanged. The
/// default [`Handler::on_connection`] stops after the exchange in progress;
/// an override that wants the same races its receive against
/// [`Shutdown::wait`], or uses [`Shutdown::receive`], which does exactly
/// that.
///
/// A handle dropped without a close never raises it: the server keeps
/// running, as the handle promises.
///
/// [`Cluster::close`]: crate::api::cluster::Cluster::close
#[derive(Clone)]
pub struct Shutdown {
    receiver: tokio::sync::watch::Receiver<bool>,
}

impl Shutdown {
    /// The signal that `receiver` turning `true` gives.
    pub fn new(receiver: tokio::sync::watch::Receiver<bool>) -> Self {
        Self { receiver }
    }

    /// Where a connection task's signal is kept.
    ///
    /// A tokio task-local, set by the server around each connection it hands
    /// to a handler; see [`Shutdown::scope`].
    pub fn key() -> &'static tokio::task::LocalKey<Shutdown> {
        tokio::task_local! {
            static SHUTDOWN: Shutdown;
        }

        &SHUTDOWN
    }

    /// The signal of the server running this task, if a server runs it.
    ///
    /// `None` outside a connection task — in a task the handler spawned
    /// itself, for instance, which should be handed a clone of this instead.
    pub fn current() -> Option<Self> {
        Self::key().try_with(Clone::clone).ok()
    }

    /// Runs `work` with this as its [`Shutdown::current`].
    pub fn scope<F: std::future::Future>(self, work: F) -> tokio::task::futures::TaskLocalFuture<Shutdown, F> {
        Self::key().scope(self, work)
    }

    /// Whether the server has started closing.
    pub fn signalled(&self) -> bool {
        *self.receiver.borrow()
    }

    /// Waits until the server starts closing; forever, if it never does.
    pub async fn wait(&mut self) {
        loop {
            if *self.receiver.borrow_and_update() {
                return;
            }

            if self.receiver.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }

    /// Receives the next message, unless the server starts closing first.
    ///
    /// `None` when it did — at once if it already had — and the receive was
    /// abandoned: the connection may then have stopped part way through a
    /// message, so it is only fit to be closed. With no signal at all this is
    /// a plain receive.
    pub async fn receive(shutdown: &mut Option<Self>, connection: &mut AnyConnection) -> Option<Result<crate::types::Message, Error>> {
        Self::unless(shutdown, connection.receive()).await
    }

    /// Waits for `work`, unless the server starts closing first: `None` when
    /// it did, at once if it already had, and `work` was dropped. With no
    /// signal at all this is `work` alone.
    pub async fn unless<F: std::future::Future>(shutdown: &mut Option<Self>, work: F) -> Option<F::Output> {
        let Some(shutdown) = shutdown else {
            return Some(work.await);
        };

        tokio::select! {
            biased;
            _ = shutdown.wait() => None,
            done = work => Some(done),
        }
    }

    /// Runs a WebSocket handler, closing the socket with `1001 Going Away`
    /// once the server starts closing, and returns the code to close it with
    /// once the handler is done.
    ///
    /// RFC 6455 §7.4.1 names 1001 for "a server going down". The close goes
    /// out through `writer`, so the handler's next read returns the peer's
    /// answer and a handler that reads until the socket ends returns of
    /// itself; the handler is then waited for, not abandoned. One that never
    /// returns is left to [`ServerHandle::close`]'s timeout.
    pub async fn run_websocket<T, F>(running: F, shutdown: Option<Self>, writer: &crate::websocket::WebSocketWriter<T>) -> CloseCode
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        F: std::future::Future<Output = ()>,
    {
        let mut running = std::pin::pin!(running);
        let Some(mut shutdown) = shutdown else {
            running.await;
            return CloseCode::Normal;
        };

        tokio::select! {
            () = &mut running => CloseCode::Normal,
            () = shutdown.wait() => {
                // Together: the handler may be part way through a send, which
                // holds the writer until the handler is polled again.
                let _ = tokio::join!(writer.send_close(CloseCode::GoingAway, ""), running);
                CloseCode::GoingAway
            }
        }
    }

    /// Readies the last response of a connection the server is closing, and
    /// says whether it is the last.
    ///
    /// When the signal has been raised, an HTTP/1.x response is given
    /// `Connection: close` (RFC 9112 §9.6), so the client knows not to send
    /// anything more; HTTP/2 and HTTP/3 learn the same from the `GOAWAY`
    /// that closing the connection sends.
    pub fn conclude(shutdown: Option<&Self>, response: &mut crate::types::Message) -> bool {
        if !shutdown.is_some_and(Self::signalled) {
            return false;
        }

        if response.version.major() == 1 {
            response.headers.set("connection", "close");
        }

        true
    }
}

/// A running server, as [`Server::serve`] returns it.
///
/// Everything runs on the current runtime. Dropping this leaves the server
/// running; call [`ServerHandle::close`] to wind it down.
pub struct ServerHandle {
    /// Tells the accept loops to stop.
    pub shutdown: tokio::sync::watch::Sender<bool>,
    /// What [`ServerHandle::close`] given `None` waits for, from
    /// [`ServerConfig::shutdown_timeout`].
    pub shutdown_timeout: f64,
    /// The tasks running connections.
    pub tasks: Arc<tokio::sync::Mutex<tokio::task::JoinSet<()>>>,
    /// One accept loop per bound port.
    pub accept_loops: Vec<tokio::task::JoinHandle<()>>,
    /// The addresses actually bound, which is how to find a port chosen by the
    /// kernel.
    pub addresses: Vec<std::net::SocketAddr>,
}

impl ServerHandle {
    /// How long [`ServerHandle::close`] waits for the connections it aborted
    /// to stop. One that awaits stops at once; this only bounds the wait for
    /// one that does not.
    pub const ABORT_GRACE: std::time::Duration = std::time::Duration::from_secs(1);

    /// The first bound address, if any port has one.
    pub fn address(&self) -> Option<std::net::SocketAddr> {
        self.addresses.first().copied()
    }

    /// Every bound address.
    pub fn addresses(&self) -> &[std::net::SocketAddr] {
        &self.addresses
    }

    /// The signal this server gives its connections when it starts closing,
    /// for work the server does not run itself — a task a handler spawned, or
    /// a callback across the C ABI — to watch.
    pub fn signal(&self) -> Shutdown {
        Shutdown::new(self.shutdown.subscribe())
    }

    /// Stops accepting and waits for connections to finish.
    ///
    /// Every port stops accepting at once, every handshake still under way is
    /// abandoned, and every connection is given the [`Shutdown`] signal, on
    /// which the default handler finishes the exchange in progress and
    /// closes, and every WebSocket is closed with `1001 Going Away`.
    ///
    /// `timeout`, in seconds, bounds the wait for connections already handed
    /// to the handler; those still running when it passes are aborted.
    /// `None` takes [`ServerConfig::shutdown_timeout`] (30 s by default), and
    /// zero, as with every timeout in the crate, waits as long as it takes —
    /// which with a handler that ignores [`Shutdown`] lasts as long as its
    /// peers keep their connections open.
    ///
    /// An aborted connection stops where it next awaits. One that is not
    /// awaiting, because its handler or observer blocks the thread, is waited
    /// for at most [`ServerHandle::ABORT_GRACE`] longer and then left to
    /// stop by itself.
    pub async fn close(self, timeout: Option<f64>) {
        let timeout = timeout.unwrap_or(self.shutdown_timeout);
        self.shutdown.send_replace(true);
        for accept_loop in self.accept_loops {
            let _ = accept_loop.await;
        }

        let mut tasks = self.tasks.lock().await;
        let drain = async { while tasks.join_next().await.is_some() {} };

        match sync::Timeout::duration(timeout) {
            Some(wait) => {
                if tokio::time::timeout(wait, drain).await.is_err() {
                    tasks.abort_all();
                    let _ = tokio::time::timeout(Self::ABORT_GRACE, async { while tasks.join_next().await.is_some() {} }).await;
                }
            }
            None => drain.await,
        }
    }
}
