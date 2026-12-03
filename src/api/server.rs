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

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;

use crate::api::common::VERSIONS;
use crate::types::{ConnectionID, Limits, Message, Port, Request, Response, Version};
use crate::websocket::{Answer, CloseCode, Handshake, WebSocketConnection, WebSocketLimits};
use crate::versions::connection::{AnyConnection, Connection};
use crate::versions::common::Error;
use crate::api::cluster::Cluster;
use crate::api::gate::{Gate, Permit};
use crate::versions::negotiation::{Incoming, Negotiation};
use crate::versions::quic::{self, QUICIncomingStream};
use crate::tls::{Identity, TicketKeys};
use crate::helpers::sync;

/// How a [`Server`] is configured.
///
/// Every field has a working default: every supported version offered, at
/// most 4096 connections open and 256 from one address ([`ServerLimits`]),
/// every interface bound, `SO_REUSEPORT` allowed where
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

    /// The TLS details every context is built with: cipher suites, groups,
    /// signature algorithms, suite preference, session tickets, early data
    /// and certificate compression.
    pub tls: crate::tls::TLSConfig,

    /// The keys to offer Encrypted Client Hello with.
    pub ech: Option<crate::tls::ECHKeys>,

    /// The HSTS policy to attach to every secure response.
    pub hsts: Option<crate::hsts::HSTSPolicy>,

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
    /// The IPv6 unspecified address by default, which with `IPV6_V6ONLY`
    /// cleared — as it is here, explicitly, rather than left to the system's
    /// default — accepts IPv4 as well on every interface. Name an address to
    /// serve on one interface only: `127.0.0.1` or `::1` for loopback, or an
    /// IPv4 unspecified address for IPv4 alone.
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
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            versions: VERSIONS.to_vec(),
            limits: ServerLimits::default(),
            identity: None,
            tls: crate::tls::TLSConfig::default(),
            ech: None,
            hsts: None,
            reuseport: true,
            uds_mode: Self::UDS_MODE,
            address: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            ipv6_prefix: Gate::IPV6_PREFIX,
            accept_backoff: AcceptBackoff::default(),
            ticket_rotation: TicketKeys::ROTATION,
            quic_retry: true,
        }
    }
}

impl ServerConfig {
    /// The default for [`ServerConfig::uds_mode`]: read and write for the
    /// owner and the owner's group.
    pub const UDS_MODE: u32 = 0o660;

    /// The admission [`Gate`] this configuration describes.
    ///
    /// [`ServerLimits::gate`] with the per-address grouping of
    /// [`ServerConfig::ipv6_prefix`]. A fresh one each time; [`Server::serve`]
    /// and [`Server::run`] build one and share it between every port and
    /// worker.
    pub fn gate(&self) -> Arc<Gate> {
        let limits = &self.limits;
        Gate::with_prefix(limits.max_connections, limits.max_connections_per_ip, limits.max_connection_rate.clone(), limits.max_connection_history, self.ipv6_prefix)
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
}

impl Default for Server {
    fn default() -> Self {
        Self::new(ServerConfig::default())
    }
}

impl Server {
    /// A server with this configuration, and session ticket keys of its own.
    pub fn new(config: ServerConfig) -> Self {
        let tickets = TicketKeys::new(config.ticket_rotation);
        Self { config, tickets }
    }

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
            #[cfg(unix)]
            Port::UDS(path) => RawSocket::UDS(self.unix_socket(std::path::Path::new(path))?),
            #[cfg(not(unix))]
            Port::UDS(_) => return Err(Error::IO(std::io::Error::new(std::io::ErrorKind::Unsupported, "unix domain sockets need a unix platform"))),
            Port::TCP(port) => RawSocket::TCP(self.socket(*port, socket2::Type::STREAM, reuseport)?.into()),
            Port::QUIC(port) => RawSocket::QUIC(self.socket(*port, socket2::Type::DGRAM, reuseport)?.into()),
        })
    }

    #[cfg(unix)]
    /// Binds a Unix socket and gives it [`ServerConfig::uds_mode`].
    ///
    /// A socket file left behind by a server that is gone is replaced, but
    /// only one that is provably stale: the path must be a socket itself
    /// rather than a link to one, and connecting to it must be refused. A path
    /// that is anything else, or a socket something still answers on, is left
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
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse && Self::stale(path) => {
                    std::fs::remove_file(path)?;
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
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && Self::stale(path) => {
                std::fs::remove_file(path)?;
                directory.link(PrivateDirectory::ENTRY, path)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(Error::IO(std::io::Error::new(std::io::ErrorKind::AddrInUse, error)));
            }
            Err(error) => return Err(error.into()),
        }

        Self::unblock(listener)
    }

    #[cfg(unix)]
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

    #[cfg(unix)]
    /// Whether a path is a Unix socket nothing is listening on any more.
    ///
    /// True only when the path itself, not a link, is a socket, and
    /// connecting to it is refused, which is what a socket whose server has
    /// exited answers.
    pub fn stale(path: &std::path::Path) -> bool {
        use std::os::unix::fs::FileTypeExt;

        let Ok(metadata) = std::fs::symlink_metadata(path) else {
            return false;
        };

        if !metadata.file_type().is_socket() {
            return false;
        }

        matches!(std::os::unix::net::UnixStream::connect(path), Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused)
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

        // Windows has no SO_REUSEPORT; there every worker shares one socket
        // instead (see `Server::run`), so the option is simply not set.
        #[cfg(unix)]
        if reuseport {
            socket.set_reuse_port(true)?;
        }
        #[cfg(not(unix))]
        let _ = reuseport;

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
    pub fn acceptor(&self, target: &Port) -> Result<Option<Arc<boring::ssl::SslAcceptor>>, Error> {
        match (&self.config.identity, target) {
            (Some(identity), Port::TCP(_)) => {
                let versions = target.offers(&self.config.versions);
                Ok(Some(Arc::new(self.config.tls.server(identity, &versions, self.config.ech.as_ref(), Some(&self.tickets))?)))
            }
            _ => Ok(None),
        }
    }

    /// [`Server::attach`], with the TLS acceptor already built.
    ///
    /// # Errors
    ///
    /// As [`Server::attach`].
    pub async fn attach_with(&self, target: &Port, socket: RawSocket, acceptor: Option<Arc<boring::ssl::SslAcceptor>>) -> Result<Listener, Error> {
        let versions = target.offers(&self.config.versions);
        if versions.is_empty() {
            return Err(Error::Version(format!("no configured version runs over {:?}", target.transport())));
        }

        let socket = match socket {
            #[cfg(unix)]
            RawSocket::UDS(listener) => Socket::UDS(UnixListener::from_std(listener)?),

            RawSocket::TCP(listener) => Socket::TCP(TcpListener::from_std(listener)?),

            RawSocket::QUIC(udp) => {
                let identity = self
                    .config
                    .identity
                    .as_ref()
                    .ok_or_else(|| Error::TLS("a QUIC port needs a certificate and a key".into()))?;

                let config = quic::QUICConfig {
                    versions: versions.clone(),
                    idle_timeout: self.config.limits.message.read_timeout,
                    handshake_timeout: self.config.limits.message.handshake_timeout,
                    max_streams_bidi: Some(self.config.limits.message.max_concurrent_streams as u64),
                    enable_dgram: false,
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
                };

                let (incoming, address) = quic::QUICListener::bind(udp, &config, &tls)?;
                Socket::QUIC { incoming: tokio::sync::Mutex::new(incoming), address }
            }
        };

        let acceptor = match &socket {
            Socket::TCP(_) => acceptor,
            _ => None,
        };

        let response_finalizer = crate::finalizer::ResponseFinalizer::new(self.config.hsts);
        let negotiation = Negotiation { versions, limits: self.config.limits.message, acceptor, response_finalizer };
        let (negotiating, negotiated) = tokio::sync::mpsc::channel(negotiation.limits.max_pending_handshakes.max(1) as usize);

        let gate = self.config.gate();

        Ok(Listener {
            socket,
            gate,
            negotiation: Arc::new(negotiation),
            negotiating,
            negotiated,
            negotiations: tokio::task::JoinSet::new(),
            backoff: self.config.accept_backoff,
            pause: None,
            resume: None,
        })
    }
}

#[cfg(unix)]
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

#[cfg(unix)]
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
            boring::rand::rand_bytes(&mut random).map_err(Error::tls)?;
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
        let target = std::ffi::CString::new(target.as_os_str().as_bytes()).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "the path holds a NUL"))?;

        // SAFETY: `entry` and `target` are NUL-terminated strings that
        // outlive the call, and the descriptor is open for as long as `self`
        // is.
        if unsafe { libc::linkat(self.descriptor.as_raw_fd(), entry.as_ptr(), libc::AT_FDCWD, target.as_ptr(), 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }

        Ok(())
    }
}

#[cfg(unix)]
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
    #[cfg(unix)]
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
            #[cfg(unix)]
            Self::UDS(_) => Err(Error::IO(std::io::Error::other("a unix socket has no address"))),
        }
    }

    /// Duplicates the descriptor, so several workers accept from one socket.
    ///
    /// This is the fallback when `SO_REUSEPORT` is off, or for a Unix socket,
    /// which cannot be bound twice.
    ///
    /// The duplicate is made non-blocking here rather than left to follow the
    /// original: a Unix descriptor shares its flags with the one it was
    /// duplicated from, but a Windows socket duplicated with
    /// `WSADuplicateSocket` starts out blocking. A runtime that adopts a
    /// blocking listener has its thread stopped inside `accept`, where neither
    /// a timer nor a shutdown can reach it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the descriptor cannot be duplicated or made
    /// non-blocking.
    pub fn share(&self) -> Result<Self, Error> {
        Ok(match self {
            #[cfg(unix)]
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
}

/// A listening socket a runtime has adopted.
pub enum Socket {
    /// A Unix domain socket.
    #[cfg(unix)]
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
            Self::QUIC { address, .. } => Ok(*address),
            #[cfg(unix)]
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

            #[cfg(unix)]
            Self::UDS(listener) => {
                let (transport, _) = listener.accept().await?;
                let id = ConnectionID(Bytes::from_static(b"unix"));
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
    negotiating: tokio::sync::mpsc::Sender<Result<Admitted, Error>>,
    negotiated: tokio::sync::mpsc::Receiver<Result<Admitted, Error>>,
    negotiations: tokio::task::JoinSet<()>,
    backoff: AcceptBackoff,
    pause: Option<f64>,
    resume: Option<tokio::time::Instant>,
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

    /// How many handshakes are in flight.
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
    /// connection cannot crowd out one that would be admitted.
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

                Some(negotiated) = self.negotiated.recv() => {
                    if let Ok(admitted) = negotiated {
                        return Ok(admitted);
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

                    let Some(permit) = self.gate.admit(incoming.client().map(|address| address.ip()), std::time::Instant::now()) else {
                        self.negotiation.refuse(incoming);
                        continue;
                    };

                    let Ok(slot) = self.negotiating.clone().try_reserve_owned() else {
                        self.negotiation.refuse(incoming);
                        continue;
                    };

                    while self.negotiations.try_join_next().is_some() {}

                    let negotiation = Arc::clone(&self.negotiation);
                    self.negotiations.spawn(async move {
                        slot.send(negotiation.accept(incoming).await.map(|connection| Admitted { connection, permit }));
                    });
                }
            }
        }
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
}

impl ServerLimits {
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
    /// setting. A refused WebSocket upgrade arrives here like any other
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
    /// Override this only to drive the connection directly. An override must
    /// send each response with the request's [`Message::stream_id`], or
    /// HTTP/2 and HTTP/3 will not match the two up, and learns of the server
    /// closing through [`Shutdown::current`].
    fn on_connection(self: Arc<Self>, connection: AnyConnection) -> impl std::future::Future<Output = ()> + Send {
        async move {
            let mut connection = connection;
            let mut shutdown = Shutdown::current();
            let mut streams = tokio::task::JoinSet::new();

            loop {
                while streams.try_join_next().is_some() {}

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
                    let handler = self.clone();
                    let signal = shutdown.clone();
                    let exchange = async move {
                        let mut guard = guard;
                        Exchange::answer(handler, shared, message, signal).await;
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

                match Exchange::answer(self.clone(), connection, message, shutdown.clone()).await {
                    Exchange::Continue(kept) if kept.reusable() => connection = kept,
                    Exchange::Continue(kept) | Exchange::Stop(Some(kept)) => {
                        connection = kept;
                        break;
                    }
                    Exchange::Stop(None) => return,
                }
            }

            while streams.join_next().await.is_some() {}
            connection.close().await;
        }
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
    pub async fn answer<H: Handler + ?Sized>(handler: Arc<H>, connection: AnyConnection, message: Message, shutdown: Option<Shutdown>) -> Self {
        let mut connection = connection;
        let stream_id = message.stream_id;

        // A message that is not a request — no method, or no target — is a
        // client error the server cannot process (RFC 9110 §15.5.1). It is
        // answered, and the connection closed: what came with it, and after
        // it, cannot be trusted to be framed as it seems.
        let request = match Request::try_from(message) {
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
                let _ = connection.send(response).await;
                return Self::Stop(Some(connection));
            }
        };

        if request.is_websocket() && handler.accept_websocket(&request).await {
            let mut message = Message::from(request);
            message.stream_id = stream_id;

            return match Handshake::answer(connection, &mut message, handler.websocket_limits()).await {
                Answer::Accepted(socket) => {
                    // Kept so the socket can still be closed once the handler
                    // has let go of it: RFC 6455 §7.1.1 ends a connection
                    // with the closing handshake, not by the transport just
                    // vanishing. The reader went with the handler, so the
                    // peer's answering close is not waited for.
                    let writer = socket.writer().clone();
                    // The message came from a request, and the handshake
                    // takes only its body, so it is one still; were it not,
                    // the socket is closed as a failure (RFC 6455 §7.4.1,
                    // 1011) rather than as though the handler had finished.
                    let code = match Request::try_from(message) {
                        Ok(request) => {
                            handler.on_websocket(socket, request).await;
                            CloseCode::Normal
                        }
                        Err(_) => CloseCode::InternalError,
                    };
                    let _ = writer.send_close(code, "").await;
                    writer.shutdown().await;
                    Self::Stop(None)
                }
                Answer::Refused(kept) => Self::Continue(kept),
                Answer::Failed => Self::Stop(None),
            };
        }

        let connect = request.method == crate::types::Method::CONNECT;
        let mut response = Message::from(handler.on_request(request).await);

        if connect && matches!(response.status_code, Some(200..=299)) {
            response = Message::from(Response::new(501));
        }

        response.version = connection.version();
        response.stream_id = stream_id;

        let closing = Shutdown::conclude(shutdown.as_ref(), &mut response);

        match connection.send(response).await {
            Ok(()) => {}
            // One stream's response was cut off — the peer stopped it, or
            // its body could not be read — and the stream was reset; the
            // connection and its other streams carry on.
            Err(Error::Stream { .. }) => {}
            Err(_) => return Self::Stop(Some(connection)),
        }

        if closing {
            return Self::Stop(Some(connection));
        }

        Self::Continue(connection)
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
        let Some(shutdown) = shutdown else {
            return Some(connection.receive().await);
        };

        tokio::select! {
            biased;
            _ = shutdown.wait() => None,
            received = connection.receive() => Some(received),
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
    /// The tasks running connections.
    pub tasks: Arc<tokio::sync::Mutex<tokio::task::JoinSet<()>>>,
    /// One accept loop per bound port.
    pub accept_loops: Vec<tokio::task::JoinHandle<()>>,
    /// The addresses actually bound, which is how to find a port chosen by the
    /// kernel.
    pub addresses: Vec<std::net::SocketAddr>,
}

impl ServerHandle {
    /// The first bound address, if any port has one.
    pub fn address(&self) -> Option<std::net::SocketAddr> {
        self.addresses.first().copied()
    }

    /// Every bound address.
    pub fn addresses(&self) -> &[std::net::SocketAddr] {
        &self.addresses
    }

    /// Stops accepting and waits for connections to finish.
    ///
    /// Every port stops accepting at once, every handshake still under way is
    /// abandoned, and every connection is given the [`Shutdown`] signal, on
    /// which the default handler finishes the exchange in progress and
    /// closes. `timeout` bounds the wait for connections already handed to
    /// the handler; those still running when it passes are aborted. `None`
    /// waits as long as it takes — which with a handler that ignores
    /// [`Shutdown`] lasts as long as its peers keep their connections open,
    /// so pass a timeout unless every handler is known to finish.
    pub async fn close(self, timeout: Option<f64>) {
        let _ = self.shutdown.send(true);
        for accept_loop in self.accept_loops {
            let _ = accept_loop.await;
        }

        let mut tasks = self.tasks.lock().await;
        let drain = async {
            while tasks.join_next().await.is_some() {}
        };

        match timeout.and_then(sync::Timeout::duration) {
            Some(wait) => {
                if tokio::time::timeout(wait, drain).await.is_err() {
                    tasks.abort_all();
                    while tasks.join_next().await.is_some() {}
                }
            }
            None => drain.await,
        }
    }
}

impl Server {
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
                            let mut set = tasks.lock().await;

                            while set.try_join_next().is_some() {}

                            set.spawn(Shutdown::new(receiver.clone()).scope(async move {
                                handler.on_connection(connection).await;
                                drop(permit);
                            }));
                        }
                    }
                }
            }));
        }

        ServerHandle { shutdown, tasks, accept_loops, addresses }
    }


    /// Runs the server across several threads, each with its own runtime.
    ///
    /// Under `SO_REUSEPORT` each worker binds the port independently and the
    /// kernel spreads connections between them, which avoids the single accept
    /// loop that one shared listener would make. Where that is not possible —
    /// a Unix socket, or reuseport turned off — the descriptor is duplicated
    /// and the workers accept from the one socket. Windows has no
    /// `SO_REUSEPORT`, and workers sharing one socket there intermittently get
    /// stuck in `accept`, so on Windows `workers` is ignored and the cluster
    /// is one worker ([`Cluster::workers`] says how many there are).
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
        Self::require_ports(ports)?;
        let workers = workers.max(1);

        // A QUIC connection lives on the worker holding its state, so the
        // workers cannot share one UDP socket; each needs its own, which only
        // SO_REUSEPORT allows, and Windows has none.
        if workers > 1 && !(self.config.reuseport && cfg!(unix)) && ports.iter().any(|port| matches!(port, Port::QUIC(_))) {
            let reason = "a QUIC port needs reuseport, which this platform may not have, to run on more than one worker";
            return Err(Error::IO(std::io::Error::other(reason)));
        }

        // Several workers accepting from one duplicated listener stop
        // intermittently on Windows: a worker is left blocked inside `accept`
        // on a socket that is non-blocking, where neither its timers nor a
        // shutdown reach it, so `Cluster::close` never returns. The chance
        // grows with the number of workers (see .docs/architecture.md), and
        // Windows has no SO_REUSEPORT to give each worker a socket of its own,
        // so there a cluster is one worker.
        let workers = if cfg!(windows) { 1 } else { workers };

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

            // Without SO_REUSEPORT (Windows) every worker shares one socket.
            let independent = reuseport && cfg!(unix) && !matches!(target, Port::UDS(_));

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
                let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let _ = ready.send(Err(Error::IO(error)));
                        return;
                    }
                };

                runtime.block_on(async move {
                    let mut listeners = Vec::with_capacity(targets.len());

                    for ((target, socket), acceptor) in targets.iter().zip(sockets).zip(acceptors) {
                        match server.attach_with(target, socket, acceptor).await {
                            Ok(listener) => listeners.push(listener),
                            Err(error) => {
                                let _ = ready.send(Err(error));
                                return;
                            }
                        }
                    }

                    let handle = server.launch(handler, listeners, gate);
                    if ready.send(Ok(())).is_err() {
                        return;
                    }
                    drop(ready);

                    // The cluster dropped without a close leaves the worker
                    // running, as it promises; only a close winds it down.
                    if receiver.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                    let timeout = *receiver.borrow_and_update();

                    handle.close(timeout).await;
                });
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

