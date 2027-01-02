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

use super::{
    AddressTokens, InitialHeader, InitialKeys, LongHeader, QUICApplication, QUICClientTLS, QUICConfig, QUICConnection, QUICError, QUICHandshake, QUICServerTLS,
    QUICTransport, StatelessResets, UDPBatching, UDPRun,
};
use crate::helpers::sync::{AbortOnDrop, Lock};
use crate::versions::common::Error;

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
///
/// The table is behind a plain mutex rather than a read-write lock: one
/// listener task is its only reader, and writers come only as connections
/// issue and retire IDs, so a reader-writer lock would add its own cost and
/// relieve no contention. A datagram is delivered while the lock is held
/// ([`QUICRoutes::deliver`]) — `try_send` never waits — so no sender is
/// cloned per datagram.
#[derive(Clone)]
pub struct QUICRoutes {
    table: Arc<Mutex<HashMap<Vec<u8>, mpsc::Sender<QUICDatagram>>>>,
    emptied: Arc<Notify>,
    retired: Arc<Mutex<Retired>>,
    retired_for: Duration,
    max_retired: usize,
}

impl Default for QUICRoutes {
    /// An empty table remembering retired IDs for
    /// [`QUICRoutes::RETIRED_FOR`], at most [`QUICRoutes::MAX_RETIRED`].
    fn default() -> Self {
        Self::new(Self::RETIRED_FOR, Self::MAX_RETIRED)
    }
}

/// Connection IDs a connection retired, and when, oldest first.
#[derive(Default)]
struct Retired {
    order: std::collections::VecDeque<(Vec<u8>, Instant)>,
    ids: std::collections::HashSet<Vec<u8>>,
}

impl QUICRoutes {
    /// In octets, the length of every connection ID this crate issues.
    ///
    /// Fixed, because a short header does not say how long its connection ID
    /// is: the listener has to know. It is [`StatelessResets::ID_LEN`]: 8
    /// random octets and a 4-octet MAC leave nothing for a peer to guess, and
    /// every octet fewer is two fewer in the transport parameters of a server
    /// that sent a Retry (its own and the Retry's source connection ID),
    /// which `quiche` encodes into a buffer of 128 octets; see
    /// [`QUICConfig::MAX_STREAMS_INITIAL`].
    pub const ID_LEN: usize = StatelessResets::ID_LEN;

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

    /// An empty table that remembers a retired ID for `retired_for`, and at
    /// most `max_retired` of them ([`QUICRoutes::retire`]).
    pub fn new(retired_for: Duration, max_retired: usize) -> Self {
        Self { table: Arc::default(), emptied: Arc::default(), retired: Arc::default(), retired_for, max_retired }
    }

    /// Hands the datagram `make` builds to the connection `id` is routed to,
    /// returning whether `id` is routed anywhere.
    ///
    /// `make` is called only for a routed ID, so a datagram for nothing is
    /// never copied. One that finds its connection's queue full is dropped,
    /// as a datagram may be: QUIC recovers it the way it recovers a lost one.
    pub fn deliver(&self, id: &[u8], make: impl FnOnce() -> QUICDatagram) -> bool {
        let table = Lock::on(&self.table);
        let Some(sender) = table.get(id) else {
            return false;
        };

        // A full queue would drop the datagram anyway: it is not copied.
        if sender.capacity() > 0 {
            let _ = sender.try_send(make());
        }
        true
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

    /// How long a retired connection ID is remembered, so that a packet the
    /// peer sent to it before it heard of the retirement is dropped rather
    /// than answered with a Stateless Reset.
    ///
    /// The peer stops using an ID once it has asked to retire it, so only
    /// packets already on their way arrive later, within a few round trips.
    /// A reset for one would close a live connection at a peer that checks
    /// the token of a retired ID — which `quiche` does, against the first ID.
    ///
    /// The default; [`QUICConfig::retired_for`] sets a listener's own.
    pub const RETIRED_FOR: Duration = Duration::from_secs(30);
    /// The most retired IDs remembered at once by default; past it the
    /// oldest is forgotten first. [`QUICConfig::max_retired`] sets a
    /// listener's own.
    pub const MAX_RETIRED: usize = 65536;

    /// Stops routing `id`, and remembers it as retired for as long as the
    /// table was made to ([`QUICRoutes::new`]).
    pub fn retire(&self, id: &[u8]) {
        self.remove(id);

        let now = Instant::now();
        let mut retired = Lock::on(&self.retired);
        self.forget_retired(&mut retired, now);
        while !retired.order.is_empty() && retired.order.len() >= self.max_retired {
            if let Some((old, _)) = retired.order.pop_front() {
                retired.ids.remove(&old);
            }
        }
        if self.max_retired > 0 && retired.ids.insert(id.to_vec()) {
            retired.order.push_back((id.to_vec(), now));
        }
    }

    /// Whether `id` was retired recently enough to be remembered.
    pub fn retired(&self, id: &[u8]) -> bool {
        let mut retired = Lock::on(&self.retired);
        self.forget_retired(&mut retired, Instant::now());
        retired.ids.contains(id)
    }

    fn forget_retired(&self, retired: &mut Retired, now: Instant) {
        while let Some((id, at)) = retired.order.front() {
            if now.saturating_duration_since(*at) < self.retired_for {
                break;
            }
            retired.ids.remove(id);
            retired.order.pop_front();
        }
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

    /// Stops routing `id` here because the peer retired it, and remembers it
    /// as retired ([`QUICRoutes::retire`]).
    pub fn retire(&mut self, id: &[u8]) {
        if let Some(position) = self.ids.iter().position(|routed| routed == id) {
            self.ids.swap_remove(position);
            self.routes.retire(id);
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
    /// Where the datagram being routed was sent, which is where whatever
    /// answers it has to come from (RFC 9000 §9).
    to: SocketAddr,
    config: quiche::Config,
    settings: QUICConfig,
    routes: QUICRoutes,
    tokens: AddressTokens,
    resets: Arc<StatelessResets>,
    batching: Arc<UDPBatching>,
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
        let batching = Arc::new(UDPBatching::enable(&socket));

        let quiche = config.quiche(tls.context()?)?;
        let lifetime =
            crate::helpers::sync::Timeout::duration(config.handshake_timeout).map_or(AddressTokens::LIFETIME, |timeout| timeout.min(AddressTokens::LIFETIME));
        let tokens = AddressTokens::new(lifetime)?;
        let resets = match &config.stateless_resets {
            Some(resets) => Arc::clone(resets),
            None => Arc::new(StatelessResets::new()?),
        };
        let (accepted, incoming) = mpsc::channel(config.backlog.clamp(1, tokio::sync::Semaphore::MAX_PERMITS));
        let retired_for = crate::helpers::sync::Timeout::duration(config.retired_for).unwrap_or(Duration::ZERO);

        let listener = Self {
            socket,
            local,
            to: local,
            config: quiche,
            settings: config.clone(),
            routes: QUICRoutes::new(retired_for, config.max_retired),
            tokens,
            resets,
            batching,
            accepted,
            reply: vec![0; config.udp_payload()],
        };

        Ok((listener, incoming))
    }

    /// Reads and routes datagrams until the queue is dropped and every
    /// connection has ended. Datagrams the kernel joined on arrival
    /// ([`UDPBatching`]) are routed one by one.
    ///
    /// A failed read is skipped: on UDP it belongs to one datagram, or is an
    /// ICMP error some platforms report on the next read. A failure that
    /// is not known to be one of those pauses briefly first, so a socket
    /// that fails every read does not spin a core.
    ///
    /// Every [`QUICListener::BATCH`] datagrams it lets other tasks run. A read
    /// that finds something waiting does not suspend, so under a flood it
    /// would otherwise hold its thread, and every connection on a server
    /// worker shares that thread.
    pub async fn run(mut self) {
        let mut buffer = vec![0u8; Self::RECEIVE_BUFFER];
        let mut routed = 0;

        loop {
            let closing = self.accepted.is_closed();
            if closing && self.routes.is_empty() {
                return;
            }

            let (socket, batching) = (Arc::clone(&self.socket), Arc::clone(&self.batching));
            let received = tokio::select! {
                received = batching.receive_to(&socket, &mut buffer) => Some(received),
                () = self.accepted.closed(), if !closing => None,
                () = self.routes.emptied(), if closing => None,
            };

            match received {
                Some(Ok(arrival)) => {
                    self.to = arrival.to.map_or(self.local, |address| SocketAddr::new(address, self.local.port()));
                    // An empty datagram is work as well.
                    routed += arrival.len.div_ceil(arrival.segment.max(1)).max(1);
                    for datagram in buffer[..arrival.len].chunks(arrival.segment.max(1)) {
                        self.route(datagram, arrival.from);
                    }

                    if routed >= Self::BATCH {
                        routed = 0;
                        tokio::task::yield_now().await;
                    }
                }
                Some(Err(error)) if !Self::transient(&error) => tokio::time::sleep(self.pause()).await,
                Some(Err(_)) | None => {}
            }
        }
    }

    /// How many datagrams are routed before other tasks get a turn, the same
    /// as one pass of a connection takes in ([`QUICDriver::BATCH`]).
    pub const BATCH: usize = QUICDriver::BATCH;

    /// How long a read that failed for no known reason pauses the listener
    /// by default; [`QUICConfig::read_error_pause`] sets a listener's own.
    pub const PAUSE: Duration = Duration::from_millis(10);

    /// How long a read that failed for no known reason pauses this listener:
    /// [`QUICConfig::read_error_pause`], or no time at all when it is zero
    /// or less.
    pub fn pause(&self) -> Duration {
        crate::helpers::sync::Timeout::duration(self.settings.read_error_pause).unwrap_or(Duration::ZERO)
    }

    /// In octets, the largest datagram this listener routes to a
    /// connection: [`QUICListener::MAX_DATAGRAM`], or the
    /// [`QUICConfig::max_udp_payload`] it accepts if that is larger.
    pub fn max_datagram(&self) -> usize {
        Self::MAX_DATAGRAM.max(self.settings.udp_payload())
    }

    /// Whether a failed read belongs to one datagram rather than the socket.
    pub fn transient(error: &std::io::Error) -> bool {
        use std::io::ErrorKind;
        matches!(error.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionRefused | ErrorKind::Interrupted | ErrorKind::WouldBlock)
    }

    /// Hands one datagram to its connection, or deals with it here.
    ///
    /// A short header carries its destination connection ID at a fixed
    /// place, so it is looked up without parsing anything; one that matches
    /// nothing is answered with a Stateless Reset ([`QUICListener::reset`]).
    /// A long header is read in place ([`LongHeader`]) and copied only once
    /// it is known to be wanted; one that matches nothing may start a
    /// connection. A datagram whose connection is not keeping up is dropped.
    ///
    /// A datagram of under 1200 octets that carries an Initial is dropped
    /// whatever it is for, a connection that exists included: RFC 9000
    /// §14.1 says a server MUST discard it. Only version 1 is read so
    /// ([`InitialHeader::carried`]); every other version this end speaks
    /// none of, and is answered by [`QUICListener::negotiate`].
    ///
    /// A datagram from port 0, which nothing can be sent back to, is dropped.
    pub fn route(&mut self, data: &[u8], from: SocketAddr) {
        let Some(first) = data.first() else {
            return;
        };

        // Bounds what a connection's queue can hold, as datagrams are
        // copied into it; see [`QUICListener::MAX_DATAGRAM`].
        if data.len() > self.max_datagram() || from.port() == 0 {
            return;
        }

        let to = self.to;
        let datagram = || QUICDatagram { data: data.to_vec(), from, to };

        if first & 0x80 == 0 {
            if let Some(id) = data.get(1..1 + QUICRoutes::ID_LEN) {
                match self.routes.deliver(id, datagram) {
                    true => {}
                    false if self.routes.retired(id) => {}
                    false => self.reset(id, data.len(), from),
                }
            }
            return;
        }

        if self.negotiate(data, from) {
            return;
        }

        // Version 1, the one version left once negotiation has answered the
        // rest; a Retry or Version Negotiation packet, which no client sends
        // a server, does not read and is dropped.
        let Some(header) = LongHeader::parse(data) else {
            return;
        };

        if data.len() < quiche::MIN_CLIENT_INITIAL_LEN && InitialHeader::carried(data) {
            return;
        }

        if self.routes.deliver(header.dcid, datagram) {
            return;
        }

        // The ID a client first sent to is retired once its handshake has
        // completed, so a late duplicate or a replay of its Initial is not
        // taken for another connection (RFC 9000 §8.1.4).
        if self.routes.retired(header.dcid) {
            return;
        }

        let mut data = data.to_vec();
        let Ok(header) = quiche::Header::from_slice(&mut data, QUICRoutes::ID_LEN) else {
            return;
        };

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
    /// issued to the same address (§8.1.2). A Retry token that does not
    /// validate is answered with `INVALID_TOKEN` ([`QUICListener::refuse`]),
    /// and a token that is no Retry token of this crate's is treated as no
    /// token at all, and answered with a Retry (§8.1.3).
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
                None if AddressTokens::is_retry_token(token) => {
                    self.refuse(&data, from, Self::INVALID_TOKEN);
                    return;
                }
                None => {
                    self.retry(header, from, now);
                    return;
                }
            }
        }

        let Ok(permit) = self.accepted.try_reserve() else {
            return;
        };

        let Ok(scid) = self.resets.issue() else {
            return;
        };
        // The token for the first ID goes out in the transport parameters;
        // the ones for later IDs with each NEW_CONNECTION_ID.
        let Ok(token) = self.resets.token(&scid) else {
            return;
        };
        self.config.set_stateless_reset_token(Some(token));
        let scid = quiche::ConnectionId::from_ref(&scid);

        let accepted: Result<QUICConnection, quiche::Error> = match &original {
            Some(original) => {
                let original = quiche::ConnectionId::from_ref(original);
                let ids = quiche::RetryConnectionIds { original_destination_cid: &original, retry_source_cid: &header.dcid };
                quiche::accept_with_retry(&scid, ids, self.to, from, &mut self.config)
            }
            None => quiche::accept(&scid, None, self.to, from, &mut self.config),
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

        let first = QUICDatagram { data, from, to: self.to };
        let mut driver =
            QUICDriver::server(conn, Arc::clone(&self.socket), inbound, route, header.dcid.to_vec(), first, now, self.settings.handshake_deadline(now));
        driver.resets = Some(Arc::clone(&self.resets));
        driver.ack_hold = self.settings.ack_hold();
        driver.batching = Arc::clone(&self.batching);
        driver.max_udp_payload = self.settings.udp_payload();
        permit.send(QUICIncoming { driver, datagrams: self.settings.enable_dgram });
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
            self.answer(&self.reply[..len], from);
        }

        true
    }

    /// Sends `packet` back to `from`, from the address the datagram being
    /// routed was sent to. A full socket buffer drops it.
    fn answer(&self, packet: &[u8], from: SocketAddr) {
        let _ = self.batching.try_send_from(&self.socket, packet, from, self.batching.source(self.to));
    }

    /// Answers a short-header packet for connection ID `id`, which no
    /// connection here is routed by, with a Stateless Reset (RFC 9000 §10.3).
    ///
    /// Only an ID this listener issued ([`StatelessResets::issued`]) and has
    /// not just seen retired is answered: its connection was here and has
    /// gone. An ID from anywhere else may name a connection alive on another
    /// worker, and a reset would close it (RFC 9000 §21.11). The reset is
    /// smaller than the packet, so nothing is amplified and two endpoints
    /// cannot keep resetting each other; one too small to answer that way is
    /// dropped. Sent with `try_send_to`, like a Retry: a full socket buffer
    /// drops it.
    pub fn reset(&mut self, id: &[u8], received: usize, from: SocketAddr) {
        if !self.resets.issued(id) {
            return;
        }

        if let Ok(Some(len)) = self.resets.packet(id, received, &mut self.reply) {
            self.answer(&self.reply[..len], from);
        }
    }

    /// The transport error code for a token that does not validate (RFC 9000
    /// §20.1).
    pub const INVALID_TOKEN: u64 = 0x0b;

    /// Answers the client Initial at the front of `data` with
    /// [`QUICListener::refusal`]. Sent without waiting, like a Retry.
    pub fn refuse(&mut self, data: &[u8], from: SocketAddr, code: u64) {
        if let Some(packet) = Self::refusal(data, code) {
            self.answer(&packet, from);
        }
    }

    /// The Initial that answers the client Initial at the front of `data` by
    /// closing the connection with transport error `code`, before any
    /// connection exists (RFC 9000 §10.2.3), or `None` when nothing is to be
    /// answered.
    ///
    /// The Initial is opened first with the client's Initial keys, and only
    /// one that authenticates is answered: §8.1.2 asks for the close only for
    /// an Initial that is "otherwise valid", and a datagram that is not one
    /// costs nothing but the attempt. The answer is a few dozen octets to a
    /// datagram of at least 1200, so nothing is amplified, and nothing is
    /// kept: the server has no state to put in a closing period.
    pub fn refusal(data: &[u8], code: u64) -> Option<Vec<u8>> {
        let header = InitialHeader::parse(data)?;
        InitialKeys::client(&header.dcid).ok()?.open(data, &header).ok()?;

        let scid = QUICRoutes::fresh_id().ok()?;
        InitialKeys::close(&header, &scid, code).ok()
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
            self.answer(&self.reply[..len], from);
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
    datagrams: bool,
}

impl QUICIncoming {
    /// Whether the listener offers QUIC datagrams ([`QUICConfig::enable_dgram`]),
    /// which an HTTP/3 session says in its SETTINGS
    /// ([`H3Session::with_datagrams`]).
    ///
    /// [`H3Session::with_datagrams`]: crate::versions::h3::H3Session::with_datagrams
    pub fn datagrams(&self) -> bool {
        self.datagrams
    }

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

    /// The transport error code of a server that will not accept a connection
    /// (RFC 9000 §20.1).
    pub const CONNECTION_REFUSED: u64 = 0x02;

    /// Turns the connection away with transport error `code`, telling the
    /// client so with an Initial that closes it (RFC 9000 §5.2.2), and forgets
    /// it.
    ///
    /// No handshake runs and nothing is kept, so a refusal costs the same few
    /// steps however many there are; see [`QUICListener::refusal`]. A full
    /// socket buffer drops the answer, and the client's next Initial earns
    /// another.
    pub fn refuse(self, code: u64) {
        let QUICDriver { held, socket, batching, .. } = &self.driver;
        if let Some(first) = held
            && let Some(packet) = QUICListener::refusal(&first.data, code)
        {
            let _ = batching.try_send_from(socket, &packet, first.from, batching.source(first.to));
        }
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
/// dropped. It is dropped as well once the peer has closed the connection, as
/// soon as it has read what came before. The driver itself runs on until
/// `quiche` says the connection is closed, which after a close is once the
/// closing period has passed (RFC 9000 §10.2), so the peer is answered a
/// CONNECTION_CLOSE for any packet it sends meanwhile.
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
    /// Where the stateless reset tokens of the IDs this connection issues
    /// come from; random tokens are issued without it.
    pub resets: Option<Arc<StatelessResets>>,
    /// Streams 0-RTT packets made readable, which the application has not
    /// been told of yet ([`QUICApplication::early_data_arrived`]).
    early: Vec<u64>,
    /// How long a pass may hold what it would send for the application's
    /// answer ([`QUICConfig::ack_hold`]); `None` sends at once.
    pub ack_hold: Option<Duration>,
    /// When the pass that started the current hold ran.
    held_since: Option<Instant>,
    /// Whether the last read of a connected socket failed for no known
    /// reason, so the next one waits a little.
    unreadable: bool,
    /// Whether the peer has appeared on another path than the one the
    /// connection began on.
    moved: bool,
    /// How much the peer had acknowledged when probe timeouts were last
    /// counted, and how many had fired before then; see
    /// [`QUICDriver::watch_path_mtu`].
    unanswered: (u64, usize),
    /// How the socket sends and receives more than one datagram per call;
    /// shared with the listener for a server's connections.
    pub batching: Arc<UDPBatching>,
    /// Where the first session the server issues goes, for a client that
    /// keeps sessions to resume with ([`QUICClientTLS::sessions`]); taken
    /// once it has been handed one.
    pub sessions: Option<Arc<dyn Fn(crate::tls::SessionTicket) + Send + Sync>>,
    /// In octets, the largest UDP payload sent: what the connection's
    /// configuration says ([`QUICConfig::udp_payload`]);
    /// [`QUICConfig::MAX_UDP_PAYLOAD`] unless set. `quiche` sends less while
    /// the path is not known to carry it ([`QUICConfig::quiche`]).
    pub max_udp_payload: usize,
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
    pub fn server(
        conn: QUICConnection,
        socket: Arc<UdpSocket>,
        inbound: mpsc::Receiver<QUICDatagram>,
        route: QUICRoute,
        pending: Vec<u8>,
        first: QUICDatagram,
        started: Instant,
        deadline: Option<Instant>,
    ) -> Self {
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
            resets: None,
            early: Vec::new(),
            ack_hold: None,
            held_since: None,
            unreadable: false,
            moved: false,
            unanswered: (0, 0),
            batching: Arc::new(UDPBatching::none()),
            sessions: None,
            max_udp_payload: QUICConfig::MAX_UDP_PAYLOAD,
        }
    }

    /// The driver of a connection dialled over a connected socket, which
    /// reports on `established` whether its handshake completed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the socket's addresses cannot be read.
    pub fn client(
        conn: QUICConnection,
        socket: Arc<UdpSocket>,
        started: Instant,
        deadline: Option<Instant>,
        established: oneshot::Sender<Result<(), Error>>,
    ) -> Result<Self, Error> {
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
            resets: None,
            early: Vec::new(),
            ack_hold: None,
            held_since: None,
            unreadable: false,
            moved: false,
            unanswered: (0, 0),
            batching: Arc::new(UDPBatching::none()),
            sessions: None,
            max_udp_payload: QUICConfig::MAX_UDP_PAYLOAD,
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
                self.watch_path_mtu();
            }

            self.watch_paths();

            if !self.conn.is_established() && self.deadline.is_some_and(|deadline| deadline <= Instant::now()) {
                // Spent either way: a deadline left in place would wake every
                // pass through the closing period.
                self.deadline = None;
                // A connection already closing failed for a reason of its
                // own, which is the one to report.
                self.timed_out = self.conn.close(false, Self::APPLICATION_ERROR, b"handshake timeout").is_ok();
                application = None;
            }

            // The client sends to the ID it chose until it hears from this
            // end (RFC 9000 §7.2) — through any 0-RTT — so that ID is routed
            // until the handshake has completed, not merely until the
            // application starts.
            if self.conn.is_established() {
                self.on_established();
            }

            // A session arrives in a NewSessionTicket after the handshake,
            // whenever the server sends one; the first is kept. One is
            // enough to resume with, and RFC 8446 §C.4 has a client use each
            // ticket once, so a newer one would only replace it.
            if self.sessions.is_some()
                && let Some(session) = self.conn.session()
            {
                let session = crate::tls::SessionTicket(session.to_vec());
                if let Some(store) = self.sessions.take() {
                    store(session);
                }
            }

            if !acting
                && let Some(app) = application.as_mut()
                && (self.conn.is_established() || self.conn.is_in_early_data())
            {
                acting = true;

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

            let mut awaiting = false;

            if acting
                && let Some(app) = application.as_mut()
                && app.should_act()
            {
                let mut outcome = Ok(());
                if !self.early.is_empty() {
                    app.early_data_arrived(&self.early);
                    self.early.clear();
                }
                if received {
                    outcome = app.process_reads(&mut self.conn);
                }
                if outcome.is_ok() && self.conn.is_established() {
                    outcome = app.process_writes(&mut self.conn);
                }
                // Asked on every pass, so a request handed over on a pass
                // with nothing received is not held for on a later one.
                let answering = app.awaiting_answer();
                awaiting = received && outcome.is_ok() && answering;
                if outcome.is_err() {
                    self.fail(&mut application);
                }
            }

            // The peer has closed the connection or reset it: nothing more
            // can be sent or will arrive (RFC 9000 §10.2.2). Once what came
            // before the close has been read the application goes, and
            // whoever waits on it learns at once rather than after the three
            // probe timeouts the draining period lasts. Until then it stays:
            // it may have left octets unread for a reader that is behind.
            if (self.conn.is_draining() || self.conn.peer_error().is_some()) && self.conn.readable().next().is_none() {
                application = None;
            }

            self.refresh_ids();

            let hold = self.hold(awaiting);
            if hold.is_none() {
                self.flush().await;
            }

            if self.conn.is_closed() {
                break;
            }

            // A dial that failed is told as soon as its CONNECTION_CLOSE has
            // gone out, not once the closing period is over: that is three
            // probe timeouts, seconds before a round trip is measured, which
            // no caller should wait for to learn of a refusal.
            if !acting
                && self.closing()
                && let Some(established) = self.established.take()
            {
                let _ = established.send(Err(self.failure()));
            }

            let wake = self.wait(application.as_mut().filter(|app| acting && app.should_act()), inbound_open, hold).await;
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

    /// How many probe timeouts in a row, with nothing acknowledged between
    /// them, make a path's MTU suspect: RFC 8899's MAX_PROBES (§5.1.2).
    pub const MTU_SUSPECT: usize = 3;

    /// Has the path's MTU found again when packets of the size it was found
    /// to carry stop arriving (black hole detection, RFC 8899 §4.3).
    ///
    /// A path can change under a connection to one that carries less, and
    /// `quiche` does not look again by itself: every full packet, and every
    /// retransmission of one, would be lost until the connection timed out.
    /// Called after the timer has fired, so an active connection never pays
    /// for it.
    pub fn watch_path_mtu(&mut self) {
        let Some(timeouts) = self.conn.path_stats().find(|path| path.active).map(|path| path.total_pto_count) else {
            return;
        };

        let acknowledged = self.conn.stats().acked_bytes;
        if acknowledged != self.unanswered.0 {
            self.unanswered = (acknowledged, timeouts.saturating_sub(1));
        }

        if timeouts.saturating_sub(self.unanswered.1) >= Self::MTU_SUSPECT && self.conn.pmtu().is_some_and(|mtu| mtu > QUICConfig::MIN_UDP_PAYLOAD) {
            self.conn.revalidate_pmtu();
        }
    }

    /// Takes what `quiche` reports about paths, which it queues without bound
    /// until it is taken, and a peer that keeps changing its address makes
    /// grow.
    ///
    /// `quiche` looks for the MTU of the path a connection began on only, so
    /// once the peer has appeared on another, packets on a path whose MTU was
    /// not found keep to what every path carries (RFC 9000 §14.2);
    /// [`QUICDriver::flush`] sees to that. A queued datagram that no longer
    /// fits a packet is dropped, since it would hold up those behind it.
    pub fn watch_paths(&mut self) {
        let mut changed = false;
        while let Some(event) = self.conn.path_event_next() {
            changed = true;
            self.moved |= matches!(event, quiche::PathEvent::New(..));
        }

        if changed && let Some(room) = QUICTransport::datagram_room(&*self.conn) {
            self.conn.dgram_purge_outgoing(|datagram| datagram.len() > room);
        }
    }

    /// Until when this pass holds what it would send, or `None` to send now.
    ///
    /// A pass holds when it handed the application something to answer
    /// (`awaiting`), the connection is established and not closing, and a
    /// hold is configured ([`QUICDriver::ack_hold`]). The hold runs from the
    /// first pass that held, so requests arriving one after another cannot
    /// keep the acknowledgement in past it; the first pass that does not
    /// hold sends everything, and ends the hold.
    pub fn hold(&mut self, awaiting: bool) -> Option<Instant> {
        let holding = awaiting && self.conn.is_established() && !self.closing() && !self.conn.is_closed();

        let until = match (holding, self.ack_hold) {
            (true, Some(hold)) => {
                let since = *self.held_since.get_or_insert_with(Instant::now);
                since.checked_add(hold).filter(|until| *until > Instant::now())
            }
            _ => None,
        };

        if until.is_none() {
            self.held_since = None;
        }
        until
    }

    /// Sleeps until the next thing there is to do: a datagram, the
    /// connection's timer, the handshake deadline, the end of a `hold`, or
    /// the application.
    pub async fn wait<A: QUICApplication>(&mut self, application: Option<&mut A>, inbound_open: bool, hold: Option<Instant>) -> QUICWake {
        let deadline = [self.conn.timeout_instant(), self.deadline.filter(|_| !self.conn.is_established()), hold].into_iter().flatten().min();

        let Self { conn, socket, inbound, held, unreadable, .. } = self;
        let pause = *unreadable;
        // A socket that fails every read is always ready to be read, and
        // would spin; the listener pauses for the same reason.
        let arrival = async {
            if pause {
                tokio::time::sleep(QUICListener::PAUSE).await;
            }
            Self::arrival(inbound, socket, held).await
        };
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
    ///
    /// On a server, a datagram that opens with a long header is handed over a
    /// packet at a time, so the streams 0-RTT made readable can be told
    /// apart ([`QUICDriver::take_in`]).
    pub fn receive(&mut self) -> bool {
        let mut received = 0;
        self.unreadable = false;

        if let Some(mut datagram) = self.held.take() {
            let info = quiche::RecvInfo { from: datagram.from, to: datagram.to };
            Self::take_in(&mut self.conn, &mut self.early, &mut datagram.data, info);
            received += 1;
        }

        match &mut self.inbound {
            QUICInbound::Routed(receiver) => {
                while received < Self::BATCH {
                    let Ok(mut datagram) = receiver.try_recv() else {
                        break;
                    };

                    let info = quiche::RecvInfo { from: datagram.from, to: datagram.to };
                    Self::take_in(&mut self.conn, &mut self.early, &mut datagram.data, info);
                    received += 1;
                }
            }

            QUICInbound::Connected(buffer) => {
                while received < Self::BATCH {
                    let (len, from, segment) = match self.batching.try_receive(&self.socket, buffer) {
                        Ok(arrival) => arrival,
                        Err(error) => {
                            self.unreadable = !QUICListener::transient(&error);
                            break;
                        }
                    };

                    // Nothing to hand over, but a read all the same: a flood
                    // of empty datagrams must not hold the pass.
                    if len == 0 {
                        received += 1;
                    }

                    let info = quiche::RecvInfo { from, to: self.local };
                    for datagram in buffer[..len].chunks_mut(segment.max(1)) {
                        Self::take_in(&mut self.conn, &mut self.early, datagram, info);
                        received += 1;
                    }
                }
            }
        }

        received > 0
    }

    /// Hands one datagram to the connection, adding to `early` every stream
    /// 0-RTT made readable.
    ///
    /// Only a server receives 0-RTT, and only in long-header packets, so
    /// anything else goes over whole. The rest is split at its packets'
    /// Length fields ([`InitialHeader::packets`]) and each handed over alone,
    /// what `quiche` does with the coalesced packets itself.
    ///
    /// A 0-RTT packet may become readable with another packet than itself:
    /// one that overtakes the end of the ClientHello is held by `quiche`
    /// until the keys are there. But a server reads no 1-RTT packet before
    /// its handshake completes (RFC 9001 §5.7), so whatever a packet taken in
    /// before then leaves readable came in 0-RTT. After it, only a 0-RTT
    /// packet can add any, and the readable streams are compared around it: a
    /// stream that was readable before keeps whatever it was, as its first
    /// octets, which a request needs, came earlier.
    pub fn take_in(conn: &mut QUICConnection, early: &mut Vec<u64>, data: &mut [u8], info: quiche::RecvInfo) {
        if !conn.is_server() || data.first().is_none_or(|first| first & 0x80 == 0) {
            let _ = conn.recv(data, info);
            return;
        }

        for (range, zero_rtt) in InitialHeader::packets(data) {
            let handshaking = !conn.is_established();
            let before: Vec<u64> = if zero_rtt && !handshaking { conn.readable().collect() } else { Vec::new() };
            let _ = conn.recv(&mut data[range], info);

            if zero_rtt || handshaking {
                for stream in conn.readable() {
                    if !before.contains(&stream) && !early.contains(&stream) {
                        early.push(stream);
                    }
                }
            }
        }
    }

    /// Sends everything the connection has to send.
    ///
    /// Where the socket segments ([`UDPBatching::segmentation`]), packets are
    /// gathered into runs to one address of equal length — the last may be
    /// shorter — of up to [`UDPBatching::MAX_SEGMENTS`], and each run goes
    /// out in one system call; elsewhere each packet goes on its own.
    ///
    /// A packet the socket fails to take is lost, and QUIC's loss recovery
    /// treats it as any other lost packet. `quiche`'s suggested send time is
    /// not waited for: pacing is off ([`QUICConfig::quiche`]).
    pub async fn flush(&mut self) {
        let limit = if self.batching.segmentation() { UDPBatching::MAX_SEGMENTS } else { 1 };
        let payload = match self.moved && self.conn.pmtu().is_none() {
            true => self.max_udp_payload.min(QUICConfig::MIN_UDP_PAYLOAD),
            false => self.max_udp_payload,
        }
        .max(1);
        let room = limit * payload;
        if self.send.len() < room {
            self.send.resize(room, 0);
        }

        // Each packet is written just after the run being gathered. A run
        // that is not full holds fewer than `limit` packets, so there is
        // always room for one more.
        let mut run = UDPRun::new(limit);
        let mut source = None;

        loop {
            let start = run.len;
            let (len, info) = match self.conn.send(&mut self.send[start..start + payload]) {
                Ok(sent) => sent,
                Err(quiche::Error::Done) => break,
                // `quiche` closes the connection itself for most failures,
                // but not for every one it passes up; one left open would
                // send nothing until a timeout, which may be never.
                Err(_) => {
                    if self.conn.local_error().is_none() {
                        let _ = self.conn.close(false, Self::INTERNAL_ERROR, b"");
                    }
                    break;
                }
            };

            // A packet that cannot join goes out after the run, as the start
            // of the next. A run leaves from one address too: a client that
            // reached another of this host's is on a path of its own.
            let from = self.batching.source(info.from);
            if (!run.is_empty() && from != source) || !run.try_push(len, info.to) {
                self.send_run(&run, source).await;
                self.send.copy_within(start..start + len, 0);
                run.clear();
                run.try_push(len, info.to);
            }
            source = from;

            if run.full() {
                self.send_run(&run, source).await;
                run.clear();
            }
        }

        if !run.is_empty() {
            self.send_run(&run, source).await;
        }
    }

    /// Sends `run` from the front of the send buffer and the address `source`
    /// of this host, to where it goes — or to the peer of a connected socket.
    async fn send_run(&self, run: &UDPRun, source: Option<std::net::IpAddr>) {
        let to = if self.connected { None } else { run.to };
        let _ = self.batching.send_from(&self.socket, &self.send[..run.len], run.segment, to, source).await;
    }

    /// What happens once the handshake completes: the ID the client first
    /// sent to stops being routed, and is remembered as retired, so that a
    /// copy of its Initial starts no other connection. Harmless to call
    /// again.
    ///
    /// A dialler waiting on the handshake is told afterwards, once the
    /// application has accepted the connection, so that a dial whose
    /// application refuses what was negotiated fails rather than succeeding
    /// into a connection that is already closing.
    pub fn on_established(&mut self) {
        if let (Some(route), Some(pending)) = (self.route.as_mut(), self.pending.take()) {
            route.retire(&pending);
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
            let id = match &self.resets {
                Some(resets) => resets.issue(),
                None => QUICRoutes::fresh_id(),
            };
            let Ok(id) = id else {
                break;
            };

            let token = match &self.resets {
                Some(resets) => resets.token(&id),
                None => {
                    let mut token = [0u8; StatelessResets::TOKEN_LEN];
                    boring::rand::rand_bytes(&mut token).map(|()| u128::from_be_bytes(token)).map_err(Error::tls)
                }
            };
            let Ok(token) = token else {
                break;
            };

            if !route.add(&id) {
                break;
            }

            if self.conn.new_scid(&quiche::ConnectionId::from_ref(&id), token, false).is_err() {
                route.remove(&id);
                break;
            }
        }

        // Retired last, so the connection is never left without a route
        // while its replacements are being added.
        while let Some(retired) = self.conn.retired_scid_next() {
            route.retire(&retired);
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
    pub async fn connect(
        server_name: Option<&str>,
        udp: UdpSocket,
        config: &QUICConfig,
        tls: &QUICClientTLS,
        application: impl QUICApplication,
    ) -> Result<(), Error> {
        let mut quiche = config.quiche(tls.context()?)?;

        let local = udp.local_addr()?;
        let peer = udp.peer_addr()?;
        let scid = QUICRoutes::fresh_id()?;
        let mut conn = quiche::connect(server_name, &quiche::ConnectionId::from_ref(&scid), local, peer, &mut quiche).map_err(Error::tls)?;

        // A session that will not load (from another server, or expired in
        // a way the stack can tell) costs nothing but the resumption: the
        // handshake goes ahead in full.
        if let Some(session) = &tls.session {
            let _ = conn.set_session(&session.0);
        }

        let started = Instant::now();
        let (established, outcome) = oneshot::channel();
        let batching = Arc::new(UDPBatching::enable(&udp));
        let mut driver = QUICDriver::client(conn, Arc::new(udp), started, config.handshake_deadline(started), established)?;
        driver.batching = batching;
        driver.sessions = tls.sessions.clone();
        driver.max_udp_payload = config.udp_payload();

        let task = AbortOnDrop::new(tokio::spawn(driver.run(application)));
        let outcome = outcome.await.unwrap_or_else(|_| Err(Error::TLS("the QUIC connection ended during the handshake".into())));

        if outcome.is_ok() {
            task.release();
        }

        outcome
    }
}
