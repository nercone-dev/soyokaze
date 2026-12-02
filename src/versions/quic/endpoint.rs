//! QUIC endpoints: the sockets, routing and timers around `quiche`.
//!
//! `quiche` is a state machine over buffers. This module is what feeds it:
//!
//! - [`QUICListener`] owns a server's UDP socket. It reads every datagram,
//!   routes it to its connection by destination connection ID through
//!   [`QUICRoutes`], answers what belongs to no connection (Version
//!   Negotiation, Retry), and turns a validated Initial into a
//!   [`QUICIncoming`] for the caller to accept.
//! - [`QUICDriver`] runs one connection: it hands arriving datagrams to
//!   `quiche`, calls the [`QUICApplication`], sends what `quiche` has to
//!   send, fires its timers, and enforces the handshake deadline. A server's
//!   connections each get their datagrams from the listener over a channel;
//!   a client's reads its own connected socket.
//! - [`QUICDialer`] stands a client connection up and waits for its
//!   handshake.
//!
//! Each connection runs in a task of its own, so connections are spread over
//! whatever threads the runtime has, and the listener does nothing per
//! datagram but parse a header and look up a table.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc, oneshot};

use super::{AddressTokens, QUICApplication, QUICClientTLS, QUICConfig, QUICConnection, QUICError, QUICHandshake, QUICServerTLS};
use crate::versions::common::Error;
use crate::helpers::sync::{AbortOnDrop, Lock};

/// One datagram, as it arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QUICDatagram {
    /// The payload.
    pub data: Vec<u8>,
    /// The address it came from.
    pub from: SocketAddr,
    /// The address it was sent to.
    pub to: SocketAddr,
}

/// The table a listener routes datagrams by: connection ID to connection.
///
/// Shared between the listener, which reads it for every datagram, and the
/// connections, which add the IDs they issue and remove the ones they retire.
/// Clones share one table.
#[derive(Clone, Default)]
pub struct QUICRoutes {
    table: Arc<Mutex<HashMap<Vec<u8>, mpsc::Sender<QUICDatagram>>>>,
    emptied: Arc<Notify>,
}

impl QUICRoutes {
    /// In octets, the length of every connection ID this crate issues.
    ///
    /// Fixed, because a short header does not say how long its connection ID
    /// is: the listener has to know. 16 random octets leave nothing for a
    /// peer to guess.
    pub const ID_LEN: usize = 16;

    /// A fresh random connection ID.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when no random octets can be had.
    pub fn fresh_id() -> Result<[u8; Self::ID_LEN], Error> {
        let mut id = [0u8; Self::ID_LEN];
        boring::rand::rand_bytes(&mut id).map_err(Error::tls)?;
        Ok(id)
    }

    /// Routes `id` to `sender`, unless `id` is already routed somewhere.
    ///
    /// Returns whether it was added. Never replacing an entry is what keeps
    /// a client that picks another connection's ID as its own first
    /// destination from taking that connection's datagrams.
    pub fn insert(&self, id: &[u8], sender: &mpsc::Sender<QUICDatagram>) -> bool {
        let mut table = Lock::on(&self.table);
        if table.contains_key(id) {
            return false;
        }

        table.insert(id.to_vec(), sender.clone());
        true
    }

    /// Stops routing `id`.
    pub fn remove(&self, id: &[u8]) {
        let mut table = Lock::on(&self.table);
        if table.remove(id).is_some() && table.is_empty() {
            self.emptied.notify_one();
        }
    }

    /// Where datagrams for `id` go, if anywhere.
    pub fn get(&self, id: &[u8]) -> Option<mpsc::Sender<QUICDatagram>> {
        Lock::on(&self.table).get(id).cloned()
    }

    /// Whether nothing is routed.
    pub fn is_empty(&self) -> bool {
        Lock::on(&self.table).is_empty()
    }

    /// Waits until the table has become empty since the last wait.
    pub async fn emptied(&self) {
        self.emptied.notified().await;
    }
}

/// The connection IDs one connection is routed by, removed when it is dropped.
pub struct QUICRoute {
    routes: QUICRoutes,
    sender: mpsc::Sender<QUICDatagram>,
    ids: Vec<Vec<u8>>,
}

impl QUICRoute {
    /// A route with no IDs yet, delivering to `sender`.
    pub fn new(routes: QUICRoutes, sender: mpsc::Sender<QUICDatagram>) -> Self {
        Self { routes, sender, ids: Vec::new() }
    }

    /// Routes `id` here as well, unless it is already routed elsewhere;
    /// returns whether it was added.
    pub fn add(&mut self, id: &[u8]) -> bool {
        if !self.routes.insert(id, &self.sender) {
            return false;
        }

        self.ids.push(id.to_vec());
        true
    }

    /// Stops routing `id` here.
    pub fn remove(&mut self, id: &[u8]) {
        if let Some(position) = self.ids.iter().position(|routed| routed == id) {
            self.ids.swap_remove(position);
            self.routes.remove(id);
        }
    }
}

impl Drop for QUICRoute {
    fn drop(&mut self) {
        for id in self.ids.drain(..) {
            self.routes.remove(&id);
        }
    }
}

/// The queue of connections a listener yields.
pub type QUICIncomingStream = mpsc::Receiver<QUICIncoming>;

/// The server side of a QUIC endpoint: one UDP socket, and every connection
/// that arrives on it.
pub struct QUICListener {
    socket: Arc<UdpSocket>,
    local: SocketAddr,
    config: quiche::Config,
    settings: QUICConfig,
    routes: QUICRoutes,
    tokens: AddressTokens,
    accepted: mpsc::Sender<QUICIncoming>,
    reply: Vec<u8>,
}

impl QUICListener {
    /// In octets, the receive buffer: the largest UDP payload there is, so
    /// nothing is ever truncated before it can be looked at.
    pub const RECEIVE_BUFFER: usize = 65535;
    /// In octets, the largest datagram routed to a connection.
    ///
    /// Well above any path MTU a QUIC packet is sent over — a client's
    /// first datagram is 1200 octets or a little more, and after the
    /// handshake the peer keeps to [`QUICConfig::MAX_UDP_PAYLOAD`] — and far
    /// below the 64 KiB a fragmented UDP datagram can reach, so a peer
    /// cannot make each of the [`QUICConfig::datagram_backlog`] queued
    /// datagrams cost 64 KiB.
    pub const MAX_DATAGRAM: usize = 4096;

    /// Binds a QUIC endpoint over an already-bound UDP socket, and runs it
    /// in a task of its own.
    ///
    /// What comes back is the queue of connections rather than a socket to
    /// accept on, alongside the address the socket is bound to. The task
    /// stops once the queue is dropped and every connection it routed has
    /// ended.
    ///
    /// # Errors
    ///
    /// As [`QUICListener::new`].
    pub fn bind(udp: std::net::UdpSocket, config: &QUICConfig, tls: &QUICServerTLS) -> Result<(QUICIncomingStream, SocketAddr), Error> {
        let (listener, incoming) = Self::new(udp, config, tls)?;
        let address = listener.local;
        tokio::spawn(listener.run());
        Ok((incoming, address))
    }

    /// A listener over an already-bound UDP socket, and the queue its
    /// connections arrive on; nothing happens until it is
    /// [run](QUICListener::run).
    ///
    /// Must be called inside a Tokio runtime, which adopts the socket.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the socket cannot be adopted, and
    /// [`Error::TLS`] when the TLS context or the `quiche` configuration
    /// cannot be built.
    pub fn new(udp: std::net::UdpSocket, config: &QUICConfig, tls: &QUICServerTLS) -> Result<(Self, QUICIncomingStream), Error> {
        let local = udp.local_addr()?;
        udp.set_nonblocking(true)?;
        let socket = Arc::new(UdpSocket::from_std(udp)?);

        let quiche = config.quiche(tls.context()?)?;
        let lifetime = crate::helpers::sync::Timeout::duration(config.handshake_timeout).map_or(AddressTokens::LIFETIME, |timeout| timeout.min(AddressTokens::LIFETIME));
        let tokens = AddressTokens::new(lifetime)?;
        let (accepted, incoming) = mpsc::channel(config.backlog.clamp(1, tokio::sync::Semaphore::MAX_PERMITS));

        let listener = Self {
            socket,
            local,
            config: quiche,
            settings: config.clone(),
            routes: QUICRoutes::default(),
            tokens,
            accepted,
            reply: vec![0; QUICConfig::MAX_UDP_PAYLOAD],
        };

        Ok((listener, incoming))
    }

    /// Reads and routes datagrams until the queue is dropped and every
    /// connection has ended.
    ///
    /// A failed read is skipped: on UDP it belongs to one datagram, or is an
    /// ICMP error some platforms report on the next read. A failure that
    /// is not known to be one of those pauses briefly first, so a socket
    /// that fails every read does not spin a core.
    pub async fn run(mut self) {
        let mut buffer = vec![0u8; Self::RECEIVE_BUFFER];

        loop {
            let closing = self.accepted.is_closed();
            if closing && self.routes.is_empty() {
                return;
            }

            let received = tokio::select! {
                received = self.socket.recv_from(&mut buffer) => Some(received),
                () = self.accepted.closed(), if !closing => None,
                () = self.routes.emptied(), if closing => None,
            };

            match received {
                Some(Ok((len, from))) => self.route(&buffer[..len], from),
                Some(Err(error)) if !Self::transient(&error) => tokio::time::sleep(Self::PAUSE).await,
                Some(Err(_)) | None => {}
            }
        }
    }

    /// How long a read that failed for no known reason pauses the listener.
    pub const PAUSE: Duration = Duration::from_millis(10);

    /// Whether a failed read belongs to one datagram rather than the socket.
    pub fn transient(error: &std::io::Error) -> bool {
        use std::io::ErrorKind;
        matches!(error.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionRefused | ErrorKind::Interrupted | ErrorKind::WouldBlock)
    }

    /// Hands one datagram to its connection, or deals with it here.
    ///
    /// A short header carries its destination connection ID at a fixed
    /// place, so it is looked up without parsing anything; one that matches
    /// nothing is dropped, since this endpoint sends no stateless resets. A
    /// long header is parsed, and one that matches nothing may start a
    /// connection. A datagram whose connection is not keeping up is dropped.
    pub fn route(&mut self, data: &[u8], from: SocketAddr) {
        let Some(first) = data.first() else {
            return;
        };

        // Bounds what a connection's queue can hold, as datagrams are
        // copied into it; see [`QUICListener::MAX_DATAGRAM`].
        if data.len() > Self::MAX_DATAGRAM {
            return;
        }

        if first & 0x80 == 0 {
            if let Some(id) = data.get(1..1 + QUICRoutes::ID_LEN)
                && let Some(sender) = self.routes.get(id)
            {
                let _ = sender.try_send(QUICDatagram { data: data.to_vec(), from, to: self.local });
            }
            return;
        }

        if self.negotiate(data, from) {
            return;
        }

        let mut data = data.to_vec();
        let Ok(header) = quiche::Header::from_slice(&mut data, QUICRoutes::ID_LEN) else {
            return;
        };

        if let Some(sender) = self.routes.get(&header.dcid) {
            let _ = sender.try_send(QUICDatagram { data, from, to: self.local });
            return;
        }

        self.arrive(data, &header, from);
    }

    /// Deals with a long-header datagram that belongs to no connection.
    ///
    /// Only an Initial can start a connection, and only in a datagram of at
    /// least 1200 octets (RFC 9000 §14.1), which is checked before anything
    /// is sent back so that a small spoofed datagram cannot be reflected. A
    /// version this end does not speak is answered with Version
    /// Negotiation (§6.1). With [`QUICConfig::address_validation`], an
    /// Initial without a token is answered with a Retry and forgotten, and
    /// one with a token is accepted only if the token is one this listener
    /// issued to the same address (§8.1.2); anything else is dropped.
    ///
    /// A connection is accepted only while the queue has room; past
    /// [`QUICConfig::backlog`] the Initial is dropped unanswered.
    pub fn arrive(&mut self, data: Vec<u8>, header: &quiche::Header<'_>, from: SocketAddr) {
        if self.accepted.is_closed() || header.ty != quiche::Type::Initial || data.len() < quiche::MIN_CLIENT_INITIAL_LEN {
            return;
        }

        if !quiche::version_is_supported(header.version) {
            return;
        }

        let now = Instant::now();
        let mut original = None;

        if self.settings.address_validation {
            let token = header.token.as_deref().unwrap_or_default();

            if token.is_empty() {
                self.retry(header, from, now);
                return;
            }

            match self.tokens.validate(token, &header.dcid, &from, now) {
                Some(dcid) => original = Some(dcid.to_vec()),
                None => return,
            }
        }

        let Ok(permit) = self.accepted.try_reserve() else {
            return;
        };

        let Ok(scid) = QUICRoutes::fresh_id() else {
            return;
        };
        let scid = quiche::ConnectionId::from_ref(&scid);

        let accepted: Result<QUICConnection, quiche::Error> = match &original {
            Some(original) => {
                let original = quiche::ConnectionId::from_ref(original);
                let ids = quiche::RetryConnectionIds { original_destination_cid: &original, retry_source_cid: &header.dcid };
                quiche::accept_with_retry(&scid, ids, self.local, from, &mut self.config)
            }
            None => quiche::accept(&scid, None, self.local, from, &mut self.config),
        };
        let Ok(conn) = accepted else {
            return;
        };

        let (sender, inbound) = mpsc::channel(self.settings.datagram_backlog.clamp(1, tokio::sync::Semaphore::MAX_PERMITS));
        let mut route = QUICRoute::new(self.routes.clone(), sender);

        // Until the handshake completes, the client still sends to the ID it
        // chose (or, after a Retry, the one the Retry gave it).
        if !route.add(&scid) || !route.add(&header.dcid) {
            return;
        }

        let first = QUICDatagram { data, from, to: self.local };
        let driver = QUICDriver::server(conn, Arc::clone(&self.socket), inbound, route, header.dcid.to_vec(), first, now, self.settings.handshake_deadline(now));
        permit.send(QUICIncoming { driver });
    }

    /// Answers a long-header datagram of a version this end does not speak
    /// with Version Negotiation (RFC 9000 §6.1), returning whether it did.
    ///
    /// Read from the version-independent fields alone (RFC 8999 §5.1):
    /// whatever the packet type means in its own version, the version,
    /// connection ID lengths and IDs are where every version keeps them, so
    /// a client of a later version learns to fall back whatever packet it
    /// opened with (RFC 9000 §5.2.2). Only a datagram of at least 1200
    /// octets is answered, so the answer is never larger than what provoked
    /// it; version zero is itself Version Negotiation and never answered.
    pub fn negotiate(&mut self, data: &[u8], from: SocketAddr) -> bool {
        let Some(version) = data.get(1..5).map(|octets| u32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]])) else {
            return false;
        };

        if version == 0 || quiche::version_is_supported(version) {
            return false;
        }

        if data.len() < quiche::MIN_CLIENT_INITIAL_LEN {
            return true;
        }

        let Some(dcid_len) = data.get(5).map(|len| *len as usize) else {
            return true;
        };
        let Some(dcid) = data.get(6..6 + dcid_len) else {
            return true;
        };
        let Some(scid_len) = data.get(6 + dcid_len).map(|len| *len as usize) else {
            return true;
        };
        let Some(scid) = data.get(7 + dcid_len..7 + dcid_len + scid_len) else {
            return true;
        };

        let (dcid, scid) = (quiche::ConnectionId::from_ref(dcid), quiche::ConnectionId::from_ref(scid));
        if let Ok(len) = quiche::negotiate_version(&scid, &dcid, &mut self.reply) {
            let _ = self.socket.try_send_to(&self.reply[..len], from);
        }

        true
    }

    /// Answers an Initial without a token with a Retry carrying one.
    pub fn retry(&mut self, header: &quiche::Header<'_>, from: SocketAddr, now: Instant) {
        let Ok(scid) = QUICRoutes::fresh_id() else {
            return;
        };
        let Ok(token) = self.tokens.issue(&header.dcid, &scid, &from, now) else {
            return;
        };

        let scid = quiche::ConnectionId::from_ref(&scid);
        if let Ok(len) = quiche::retry(&header.scid, &header.dcid, &scid, &token, header.version, &mut self.reply) {
            let _ = self.socket.try_send_to(&self.reply[..len], from);
        }
    }
}

/// A QUIC connection that has arrived but not yet been given an application.
///
/// Its datagrams queue up, bounded by [`QUICConfig::datagram_backlog`], and
/// its handshake deadline runs from the first one, until it is started.
/// Dropping it unstarted forgets it: its connection IDs stop being routed,
/// and the client, hearing nothing, gives up.
pub struct QUICIncoming {
    driver: QUICDriver,
}

impl QUICIncoming {
    /// The address the client connected from.
    pub fn peer_addr(&self) -> SocketAddr {
        self.driver.peer
    }

    /// The address the client connected to.
    pub fn local_addr(&self) -> SocketAddr {
        self.driver.local
    }

    /// Runs the connection with `application`, in a task of its own.
    pub fn start<A: QUICApplication>(self, application: A) {
        tokio::spawn(self.driver.run(application));
    }
}

/// Where a connection's datagrams come from.
pub enum QUICInbound {
    /// Routed to it by a [`QUICListener`].
    Routed(mpsc::Receiver<QUICDatagram>),
    /// Read straight off a connected socket, into this buffer.
    Connected(Vec<u8>),
}

/// Runs one QUIC connection: datagrams in, packets out, timers, and the
/// application on top.
///
/// One pass reads every datagram that has arrived, fires the connection's
/// timer if it is due, enforces the handshake deadline, starts the
/// application once the handshake completes, lets it read and write, and
/// sends everything `quiche` has to send. It then sleeps until a datagram
/// arrives, the timer is due, or the application has something to do.
///
/// When the application fails, the connection is closed — with whatever the
/// application closed it with, or `INTERNAL_ERROR` — and the application is
/// dropped. The driver itself runs on until `quiche` says the connection is
/// closed, which after a close is once the closing period has passed (RFC
/// 9000 §10.2), so the peer is answered a CONNECTION_CLOSE for any packet it
/// sends meanwhile.
pub struct QUICDriver {
    conn: Box<QUICConnection>,
    socket: Arc<UdpSocket>,
    inbound: QUICInbound,
    connected: bool,
    held: Option<QUICDatagram>,
    route: Option<QUICRoute>,
    pending: Option<Vec<u8>>,
    started: Instant,
    deadline: Option<Instant>,
    timed_out: bool,
    local: SocketAddr,
    peer: SocketAddr,
    established: Option<oneshot::Sender<Result<(), Error>>>,
    send: Vec<u8>,
}

/// What woke a [`QUICDriver`] up.
pub enum QUICWake {
    /// The connection's timer, or the handshake deadline.
    Timer,
    /// A datagram may have arrived; false once none ever will.
    Inbound(bool),
    /// The application has something to do, or failed.
    Application(Result<(), QUICError>),
}

impl QUICDriver {
    /// The transport error code a connection that failed for want of
    /// anything better is closed with (RFC 9000 §20.1).
    pub const INTERNAL_ERROR: u64 = 0x1;
    /// The transport error code a connection is closed with when its
    /// handshake runs past its deadline: the application gave up on it,
    /// which is what `APPLICATION_ERROR` says before there is an application
    /// to name a code of its own (RFC 9000 §10.2.3).
    pub const APPLICATION_ERROR: u64 = 0xc;
    /// How many datagrams one pass takes in before it lets the connection
    /// send, so a flood of arrivals cannot keep acknowledgements in.
    pub const BATCH: usize = 64;

    /// The driver of a connection a [`QUICListener`] accepted.
    ///
    /// `pending` is the connection ID the client sent its Initial to, routed
    /// until the handshake completes; `first` is that Initial.
    #[allow(clippy::too_many_arguments)]
    pub fn server(conn: QUICConnection, socket: Arc<UdpSocket>, inbound: mpsc::Receiver<QUICDatagram>, route: QUICRoute, pending: Vec<u8>, first: QUICDatagram, started: Instant, deadline: Option<Instant>) -> Self {
        let local = first.to;
        let peer = first.from;

        Self {
            conn: Box::new(conn),
            socket,
            inbound: QUICInbound::Routed(inbound),
            connected: false,
            held: Some(first),
            route: Some(route),
            pending: Some(pending),
            started,
            deadline,
            timed_out: false,
            local,
            peer,
            established: None,
            send: vec![0; QUICConfig::MAX_UDP_PAYLOAD],
        }
    }

    /// The driver of a connection dialled over a connected socket, which
    /// reports on `established` whether its handshake completed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the socket's addresses cannot be read.
    pub fn client(conn: QUICConnection, socket: Arc<UdpSocket>, started: Instant, deadline: Option<Instant>, established: oneshot::Sender<Result<(), Error>>) -> Result<Self, Error> {
        let local = socket.local_addr()?;
        let peer = socket.peer_addr()?;

        Ok(Self {
            conn: Box::new(conn),
            socket,
            inbound: QUICInbound::Connected(vec![0; QUICListener::RECEIVE_BUFFER]),
            connected: true,
            held: None,
            route: None,
            pending: None,
            started,
            deadline,
            timed_out: false,
            local,
            peer,
            established: Some(established),
            send: vec![0; QUICConfig::MAX_UDP_PAYLOAD],
        })
    }

    /// Runs the connection until it is closed.
    pub async fn run<A: QUICApplication>(mut self, application: A) {
        let mut application = Some(application);
        let mut acting = false;
        let mut inbound_open = true;

        loop {
            let received = self.receive();

            if self.conn.timeout_instant().is_some_and(|timeout| timeout <= Instant::now()) {
                self.conn.on_timeout();
            }

            if !self.conn.is_established() && self.deadline.is_some_and(|deadline| deadline <= Instant::now()) {
                // Spent either way: a deadline left in place would wake every
                // pass through the closing period.
                self.deadline = None;
                // A connection already closing failed for a reason of its
                // own, which is the one to report.
                self.timed_out = self.conn.close(false, Self::APPLICATION_ERROR, b"handshake timeout").is_ok();
                application = None;
            }

            if !acting && let Some(app) = application.as_mut() && (self.conn.is_established() || self.conn.is_in_early_data()) {
                acting = true;
                self.on_established();

                let handshake = QUICHandshake { started: self.started, elapsed: self.started.elapsed() };
                let report = app.on_conn_established(&mut self.conn, &handshake).map_err(Self::described);
                let failed = report.is_err();

                if let Some(established) = self.established.take() {
                    let _ = established.send(report);
                }

                if failed {
                    self.fail(&mut application);
                }
            }

            if acting && let Some(app) = application.as_mut() && app.should_act() {
                let mut outcome = Ok(());
                if received {
                    outcome = app.process_reads(&mut self.conn);
                }
                if outcome.is_ok() && self.conn.is_established() {
                    outcome = app.process_writes(&mut self.conn);
                }
                if outcome.is_err() {
                    self.fail(&mut application);
                }
            }

            self.refresh_ids();
            self.flush().await;

            if self.conn.is_closed() {
                break;
            }

            // A dial that failed is told as soon as its CONNECTION_CLOSE has
            // gone out, not once the closing period is over: that is three
            // probe timeouts, seconds before a round trip is measured, which
            // no caller should wait for to learn of a refusal.
            if !acting && self.closing() && let Some(established) = self.established.take() {
                let _ = established.send(Err(self.failure()));
            }

            let wake = self.wait(application.as_mut().filter(|app| acting && app.should_act()), inbound_open).await;
            match wake {
                QUICWake::Timer | QUICWake::Inbound(true) | QUICWake::Application(Ok(())) => {}
                QUICWake::Inbound(false) => inbound_open = false,
                QUICWake::Application(Err(_)) => self.fail(&mut application),
            }
        }

        if let Some(established) = self.established.take() {
            let _ = established.send(Err(self.failure()));
        }
    }

    /// Sleeps until the next thing there is to do.
    pub async fn wait<A: QUICApplication>(&mut self, application: Option<&mut A>, inbound_open: bool) -> QUICWake {
        let deadline = match (self.conn.timeout_instant(), self.deadline.filter(|_| !self.conn.is_established())) {
            (Some(timeout), Some(deadline)) => Some(timeout.min(deadline)),
            (timeout, deadline) => timeout.or(deadline),
        };

        let Self { conn, socket, inbound, held, .. } = self;
        let arrival = Self::arrival(inbound, socket, held);
        let acting = application.is_some();
        let work = async {
            match application {
                Some(application) => application.wait_for_data(conn).await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            biased;
            () = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline.unwrap_or_else(Instant::now))), if deadline.is_some() => QUICWake::Timer,
            open = arrival, if inbound_open => QUICWake::Inbound(open),
            outcome = work, if acting => QUICWake::Application(outcome),
        }
    }

    /// Waits for a datagram, which a routed connection takes into `held`.
    ///
    /// Returns false once no datagram will ever arrive: the listener is gone,
    /// or the socket cannot be waited on.
    pub async fn arrival(inbound: &mut QUICInbound, socket: &UdpSocket, held: &mut Option<QUICDatagram>) -> bool {
        match inbound {
            QUICInbound::Routed(receiver) => match receiver.recv().await {
                Some(datagram) => {
                    *held = Some(datagram);
                    true
                }
                None => false,
            },
            QUICInbound::Connected(_) => socket.readable().await.is_ok(),
        }
    }

    /// Hands every datagram that has arrived to the connection, up to
    /// [`QUICDriver::BATCH`]; returns whether there were any.
    ///
    /// A datagram `quiche` refuses is dropped: it says so for a packet it
    /// cannot use, and closes the connection itself when one is fatal.
    pub fn receive(&mut self) -> bool {
        let mut received = 0;

        if let Some(mut datagram) = self.held.take() {
            let info = quiche::RecvInfo { from: datagram.from, to: datagram.to };
            let _ = self.conn.recv(&mut datagram.data, info);
            received += 1;
        }

        match &mut self.inbound {
            QUICInbound::Routed(receiver) => {
                while received < Self::BATCH {
                    let Ok(mut datagram) = receiver.try_recv() else {
                        break;
                    };

                    let info = quiche::RecvInfo { from: datagram.from, to: datagram.to };
                    let _ = self.conn.recv(&mut datagram.data, info);
                    received += 1;
                }
            }

            QUICInbound::Connected(buffer) => {
                while received < Self::BATCH {
                    let Ok((len, from)) = self.socket.try_recv_from(buffer) else {
                        break;
                    };

                    let info = quiche::RecvInfo { from, to: self.local };
                    let _ = self.conn.recv(&mut buffer[..len], info);
                    received += 1;
                }
            }
        }

        received > 0
    }

    /// Sends everything the connection has to send.
    ///
    /// A packet the socket fails to take is lost, and QUIC's loss recovery
    /// treats it as any other lost packet. `quiche`'s suggested send time is
    /// not waited for: pacing is off ([`QUICConfig::quiche`]).
    pub async fn flush(&mut self) {
        loop {
            let (len, info) = match self.conn.send(&mut self.send) {
                Ok(sent) => sent,
                Err(quiche::Error::Done) => return,
                // `quiche` closes the connection itself for most failures,
                // but not for every one it passes up; one left open would
                // send nothing until a timeout, which may be never.
                Err(_) => {
                    if self.conn.local_error().is_none() {
                        let _ = self.conn.close(false, Self::INTERNAL_ERROR, b"");
                    }
                    return;
                }
            };

            let packet = &self.send[..len];
            let _ = match self.connected {
                true => self.socket.send(packet).await,
                false => self.socket.send_to(packet, info.to).await,
            };
        }
    }

    /// What happens once the handshake completes: the ID the client first
    /// sent to stops being routed.
    ///
    /// A dialler waiting on the handshake is told afterwards, once the
    /// application has accepted the connection, so that a dial whose
    /// application refuses what was negotiated fails rather than succeeding
    /// into a connection that is already closing.
    pub fn on_established(&mut self) {
        if let (Some(route), Some(pending)) = (self.route.as_mut(), self.pending.take()) {
            route.remove(&pending);
        }
    }

    /// An application's failure as this crate's [`Error`]: itself, when it
    /// is one, and wrapped in an [`Error::IO`] otherwise.
    pub fn described(error: QUICError) -> Error {
        match error.downcast::<Error>() {
            Ok(error) => *error,
            Err(error) => Error::IO(std::io::Error::other(error)),
        }
    }

    /// Keeps the peer supplied with connection IDs it may switch to, and
    /// stops routing the ones it retired.
    ///
    /// Only a routed connection issues any: a client's socket takes every
    /// datagram whatever ID it carries, so it has nothing to route by.
    pub fn refresh_ids(&mut self) {
        let Some(route) = self.route.as_mut() else {
            return;
        };

        for _ in 0..self.conn.scids_left() {
            let Ok(id) = QUICRoutes::fresh_id() else {
                break;
            };

            let mut token = [0u8; 16];
            if boring::rand::rand_bytes(&mut token).is_err() || !route.add(&id) {
                break;
            }

            if self.conn.new_scid(&quiche::ConnectionId::from_ref(&id), u128::from_ne_bytes(token), false).is_err() {
                route.remove(&id);
                break;
            }
        }

        // Retired last, so the connection is never left without a route
        // while its replacements are being added.
        while let Some(retired) = self.conn.retired_scid_next() {
            route.remove(&retired);
        }
    }

    /// Drops the application after a failure, closing the connection if the
    /// application had not already.
    pub fn fail<A>(&mut self, application: &mut Option<A>) {
        *application = None;
        let _ = self.conn.close(false, Self::INTERNAL_ERROR, b"");
    }

    /// Whether the connection is on its way out: closed by either end, or
    /// abandoned at its handshake deadline.
    pub fn closing(&self) -> bool {
        self.timed_out || self.conn.local_error().is_some() || self.conn.peer_error().is_some() || self.conn.is_draining()
    }

    /// Why a connection ended before its handshake completed.
    pub fn failure(&self) -> Error {
        if self.timed_out {
            return Error::Timeout("the QUIC handshake did not complete in time".into());
        }

        if let Some(error) = self.conn.peer_error() {
            return Error::TLS(format!("the peer closed the QUIC connection during the handshake ({error:?})"));
        }

        if let Some(error) = self.conn.local_error() {
            return Error::TLS(format!("the QUIC handshake failed ({error:?})"));
        }

        if self.conn.is_timed_out() {
            return Error::Timeout("the QUIC connection went idle during the handshake".into());
        }

        Error::TLS("the QUIC connection ended during the handshake".into())
    }
}

/// The client side of a QUIC endpoint.
pub struct QUICDialer;

impl QUICDialer {
    /// Dials a QUIC connection over an already-connected UDP socket and
    /// drives `application` on it once its handshake completes.
    ///
    /// `server_name` is sent as SNI and the certificate is checked against
    /// it. Pass `None` when the host is an IP literal: RFC 6066 §3 forbids an
    /// address in SNI, and the address is then verified through
    /// [`QUICClientTLS::ip`] instead.
    ///
    /// The connection runs in a task of its own, which this waits on until
    /// the handshake completes. Dropping this before then — a dial that
    /// lost a race — stops that task as well, so a losing attempt holds
    /// nothing once it is abandoned.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the socket's addresses cannot be read,
    /// [`Error::Timeout`] when the handshake runs past
    /// [`QUICConfig::handshake_timeout`], and [`Error::TLS`] when the TLS
    /// context cannot be built or the handshake fails.
    pub async fn connect(server_name: Option<&str>, udp: UdpSocket, config: &QUICConfig, tls: &QUICClientTLS, application: impl QUICApplication) -> Result<(), Error> {
        let mut quiche = config.quiche(tls.context()?)?;

        let local = udp.local_addr()?;
        let peer = udp.peer_addr()?;
        let scid = QUICRoutes::fresh_id()?;
        let conn = quiche::connect(server_name, &quiche::ConnectionId::from_ref(&scid), local, peer, &mut quiche).map_err(Error::tls)?;

        let started = Instant::now();
        let (established, outcome) = oneshot::channel();
        let driver = QUICDriver::client(conn, Arc::new(udp), started, config.handshake_deadline(started), established)?;

        let task = AbortOnDrop::new(tokio::spawn(driver.run(application)));
        let outcome = outcome.await.unwrap_or_else(|_| Err(Error::TLS("the QUIC connection ended during the handshake".into())));

        if outcome.is_ok() {
            task.release();
        }

        outcome
    }
}
