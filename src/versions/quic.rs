//! The QUIC transport seam every application over QUIC shares.
//!
//! QUIC itself is provided by `quiche`, which is a state machine and nothing
//! more: it reads and writes packets in buffers it is handed and says when it
//! next needs a timer to fire. Everything around it — the UDP sockets,
//! routing each datagram to its connection, the timers, the handshake
//! deadline, address validation — is this crate's, in [`endpoint`]. What is
//! here is the boundary an application consumes it through, the way HTTP/1
//! and HTTP/2 consume a stream transport through [`Transport`].
//!
//! Nothing in this module knows which application protocol runs on top:
//! [`QUICTransport`] is the stream surface an established connection offers,
//! [`Varint`] and [`QUICStreamID`] are RFC 9000 vocabulary,
//! [`QUICNegotiated`] reads back what the handshake settled — including the
//! ALPN that decides the application — and [`QUICListener`] and
//! [`QUICDialer`] stand up an endpoint on either side.
//!
//! An application over QUIC is written against [`QUICApplication`], and
//! reaches the connection only through [`QUICTransport`]. The connection type
//! underneath, [`QUICConnection`], is `quiche`'s own, named here so nothing
//! above this module has to name the crate.
//!
//! [`Transport`]: crate::versions::connection::Transport

use std::sync::Arc;

use boring::ssl::SslContextBuilder;

use crate::helpers::sync;
use crate::tls::{ECHKeys, Identity, Security, TLSConfig, TicketKeys};
use crate::types::{ALPN, Limits, Role, TransportKind, Version};
use crate::versions::common::Error;
use boring::x509::store::X509Store;

pub mod endpoint;
pub mod initial;
pub mod reset;
pub mod token;
pub mod udp;

pub use endpoint::{QUICDatagram, QUICDialer, QUICDriver, QUICInbound, QUICIncoming, QUICIncomingStream, QUICListener, QUICRoute, QUICRoutes, QUICWake};
pub use initial::{InitialHeader, InitialKeys, LongHeader};
pub use reset::StatelessResets;
pub use token::AddressTokens;
pub use udp::{UDPArrival, UDPBatching, UDPRun};

/// A live QUIC connection, as the driver hands it to an application.
pub type QUICConnection = quiche::Connection;

/// The error an application hands back to the QUIC driver.
///
/// The driver does nothing with it but end the connection, so it is kept as
/// open as [`std::error::Error`] itself rather than narrowed to [`Error`]: an
/// application is free to fail with whatever it has.
pub type QUICError = Box<dyn std::error::Error + Send + Sync>;

/// What an application returns to the QUIC driver.
pub type QUICOutcome<T> = Result<T, QUICError>;

/// What the QUIC handshake reports when it completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QUICHandshake {
    /// When the connection's first packet arrived (a server) or was sent (a
    /// client).
    pub started: std::time::Instant,
    /// How long the handshake took, from [`QUICHandshake::started`].
    pub elapsed: std::time::Duration,
}

/// What an application driven on a QUIC connection has to implement.
///
/// The connection is owned by its [`QUICDriver`], which hands it to the
/// application only for the length of each call, so an application never
/// holds the connection itself and never touches a socket. One pass of the
/// driver reads whatever datagrams have arrived, calls
/// [`QUICApplication::process_reads`] if any did and then
/// [`QUICApplication::process_writes`], sends whatever the connection has to
/// send, and then waits for the first of a datagram, the connection's timer,
/// or [`QUICApplication::wait_for_data`].
///
/// Nothing is called before the handshake completes:
/// [`QUICApplication::on_conn_established`] comes first, once, and only then
/// the rest.
pub trait QUICApplication: Send + 'static {
    /// Called once, when the handshake completes — or, were early data ever
    /// accepted, once 0-RTT data could be read.
    ///
    /// # Errors
    ///
    /// Any failure ends the connection.
    fn on_conn_established(&mut self, qconn: &mut QUICConnection, handshake: &QUICHandshake) -> QUICOutcome<()>;

    /// Whether the application has anything to do at all.
    ///
    /// While this is false the driver neither calls the application nor
    /// waits on it, and runs the connection on its own.
    fn should_act(&self) -> bool;

    /// Waits until the application has something to do.
    ///
    /// Dropped whenever a datagram or the connection's timer comes first, so
    /// it has to be cancel-safe: nothing it takes may be lost by being
    /// dropped mid-wait.
    ///
    /// # Errors
    ///
    /// Any failure ends the connection.
    fn wait_for_data(&mut self, qconn: &mut QUICConnection) -> impl Future<Output = QUICOutcome<()>> + Send;

    /// Called on every pass in which datagrams arrived.
    ///
    /// # Errors
    ///
    /// Any failure ends the connection.
    fn process_reads(&mut self, qconn: &mut QUICConnection) -> QUICOutcome<()>;

    /// Called before [`QUICApplication::process_reads`] with the streams
    /// that became readable through 0-RTT packets, whose octets anyone who
    /// captured them could replay (RFC 9001 §9.2).
    ///
    /// The driver hands each 0-RTT packet to the connection on its own and
    /// notes the streams readable after it that were not before, so a
    /// stream filled only by 1-RTT packets in the same datagram is not
    /// among them. Whether the connection is still in early data at the time
    /// of the call says nothing. Called on a later pass if the application
    /// was not acting when they arrived. Does nothing unless the application
    /// cares.
    fn early_data_arrived(&mut self, streams: &[u64]) {
        let _ = streams;
    }

    /// Whether this pass handed the application something it is expected
    /// to answer shortly — a request, for a server — so that what the pass
    /// would send can wait a little for the answer ([`QUICConfig::ack_hold`]).
    ///
    /// Asked once per pass the application acts on, after
    /// [`QUICApplication::process_writes`]; asking clears it, and only a pass
    /// in which datagrams arrived holds. Answers no unless the application
    /// says otherwise.
    fn awaiting_answer(&mut self) -> bool {
        false
    }

    /// Called on every pass once the handshake has completed, after
    /// [`QUICApplication::process_reads`] and before anything is sent.
    ///
    /// # Errors
    ///
    /// Any failure ends the connection.
    fn process_writes(&mut self, qconn: &mut QUICConnection) -> QUICOutcome<()>;
}

pub use crate::codecs::varint::Varint;

/// The stream identifier arithmetic of RFC 9000 §2.1.
///
/// The two low bits carry who opened the stream and in how many directions,
/// so successive streams of one kind step by [`QUICStreamID::STEP`].
pub struct QUICStreamID;

impl QUICStreamID {
    /// How far apart successive streams of one kind are numbered.
    pub const STEP: u64 = 4;

    /// Whether the identifier names a bidirectional stream.
    pub fn is_bidi(id: u64) -> bool {
        id & 0x2 == 0
    }

    /// Whether the identifier names a unidirectional stream.
    pub fn is_uni(id: u64) -> bool {
        id & 0x2 != 0
    }

    /// Whether the client opened the stream.
    pub fn client_initiated(id: u64) -> bool {
        id & 0x1 == 0
    }

    /// The first bidirectional stream a role may open: 0 for a client, 1 for
    /// a server.
    pub fn first_bidi(role: Role) -> u64 {
        if role.is_client() { 0 } else { 1 }
    }

    /// The first unidirectional stream a role may open: 2 for a client, 3 for
    /// a server.
    pub fn first_uni(role: Role) -> u64 {
        if role.is_client() { 2 } else { 3 }
    }
}

/// What one read from a stream produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamRead {
    /// Octets arrived, and whether the stream ended with them.
    Data {
        /// How many octets were read.
        len: usize,
        /// Whether the peer finished sending on this stream.
        fin: bool,
    },
    /// Nothing more is readable right now.
    Done,
    /// The peer reset the stream with this error code.
    Reset(u64),
}

impl StreamRead {
    /// What a read of `stream_id` that `quiche` answered with `outcome`
    /// produced, on a connection that is a server when `server` is set.
    ///
    /// `quiche` answers `InvalidStreamState` for a stream it no longer
    /// holds, which after a read to the end or a local shutdown is a stream
    /// with nothing more to read rather than a failure; see
    /// [`QUICTransport::receive`]. Only a unidirectional stream this end
    /// opened, which has no receiving side at all, is the caller's mistake.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] for any other failure, and for a read of a
    /// unidirectional stream this end opened.
    pub fn from_quiche(stream_id: u64, server: bool, outcome: Result<(usize, bool), quiche::Error>) -> Result<Self, Error> {
        match outcome {
            Ok((len, fin)) => Ok(Self::Data { len, fin }),
            Err(quiche::Error::Done) => Ok(Self::Done),
            Err(quiche::Error::StreamReset(code)) => Ok(Self::Reset(code)),
            Err(quiche::Error::InvalidStreamState(_)) if !(QUICStreamID::is_uni(stream_id) && QUICStreamID::client_initiated(stream_id) != server) => {
                Ok(Self::Done)
            }
            Err(err) => Err(Error::quic(err)),
        }
    }
}

/// What one write to a stream produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamWrite {
    /// This many octets were taken; the rest stays with the caller.
    Sent(usize),
    /// The stream cannot take anything right now; try again later.
    Blocked,
    /// The peer stopped the stream with this error code, which is zero when
    /// the stream is gone and the code with it.
    Stopped(u64),
}

/// The stream surface an established QUIC connection offers an application.
///
/// This is the QUIC counterpart of [`Transport`]: whatever runs over QUIC —
/// HTTP/3 today, anything later — drives the connection through this and
/// nothing else, so no application code depends on the QUIC implementation
/// underneath. Stream-level outcomes come back as [`StreamRead`] and
/// [`StreamWrite`] values rather than errors, since a reset or stopped stream
/// leaves the connection running.
///
/// [`Transport`]: crate::versions::connection::Transport
pub trait QUICTransport {
    /// Writes octets to a stream, ending it when `fin` is set.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the connection has failed; a stream the
    /// peer stopped is a [`StreamWrite::Stopped`], not an error, and so is
    /// one the transport no longer holds, since both of its sides have ended.
    fn send(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<StreamWrite, Error>;

    /// Whether a stream whose last [`QUICTransport::send`] did not take
    /// everything would still take nothing.
    ///
    /// Trying again has a cost: each try the connection's flow control stops
    /// has another `DATA_BLOCKED` sent (RFC 9000 §4.1), whose acknowledgement
    /// is one more occasion to try. `false`, the default, when it cannot be
    /// told, or when a send would report something else.
    fn starved(&mut self, stream_id: u64) -> bool {
        let _ = stream_id;
        false
    }

    /// Reads octets from a stream into `out`.
    ///
    /// A stream that is gone — read to its end, or abandoned by this end
    /// with [`QUICTransport::shutdown_read`] or
    /// [`QUICTransport::shutdown_write`] — has nothing more to read, which is
    /// a [`StreamRead::Done`]: once this end has stopped reading a stream,
    /// QUIC discards whatever else arrives on it (RFC 9000 §3.5).
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the connection has failed, or when
    /// `stream_id` is a unidirectional stream this end opened, which has no
    /// receiving side; a stream the peer reset is a [`StreamRead::Reset`],
    /// not an error.
    fn receive(&mut self, stream_id: u64, out: &mut [u8]) -> Result<StreamRead, Error>;

    /// Reads at most `max` octets from a stream onto the end of `out`, as
    /// [`QUICTransport::receive`] does, for a caller that keeps what it reads
    /// and would otherwise copy it out of a scratch buffer.
    ///
    /// By default this reads through [`QUICTransport::receive`] into room
    /// made at the end of `out`, which costs the zeroing of that room; a
    /// transport that can write into `out` directly says so by overriding it.
    ///
    /// # Errors
    ///
    /// As [`QUICTransport::receive`].
    fn receive_into(&mut self, stream_id: u64, out: &mut bytes::BytesMut, max: usize) -> Result<StreamRead, Error> {
        let start = out.len();
        out.resize(start + max, 0);
        let outcome = self.receive(stream_id, &mut out[start..]);
        let len = match outcome {
            Ok(StreamRead::Data { len, .. }) => len,
            _ => 0,
        };
        out.truncate(start + len);
        outcome
    }

    /// Abandons reading a stream, telling the peer to stop sending on it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the connection has failed; a stream already
    /// finished is not an error.
    fn shutdown_read(&mut self, stream_id: u64, code: u64) -> Result<(), Error>;

    /// Abandons writing a stream, resetting it towards the peer.
    ///
    /// # Errors
    ///
    /// As [`QUICTransport::shutdown_read`].
    fn shutdown_write(&mut self, stream_id: u64, code: u64) -> Result<(), Error>;

    /// The streams with octets waiting to be read.
    fn readable(&self) -> impl Iterator<Item = u64>;

    /// The code of the peer's STOP_SENDING on a stream (RFC 9000 §19.5), or
    /// `None` while it has sent none. This learns of it without a write,
    /// which [`QUICTransport::send`] needs. A stream that is gone, and by
    /// default every stream, for a transport that cannot tell, is `None`:
    /// its stop is then learnt when a write meets it.
    fn stopped(&mut self, stream_id: u64) -> Option<u64> {
        let _ = stream_id;
        None
    }

    /// Takes the next stream whose peer has asked this end to stop sending
    /// on it, with the code, or `None` when there is none new. Unlike
    /// [`QUICTransport::stopped`] this needs no stream to ask about, so it
    /// also finds the ones nothing is being sent on. A stream may be returned
    /// more than once. By default there is none, for a transport that cannot
    /// tell.
    fn next_stopped(&mut self) -> Option<(u64, u64)> {
        None
    }

    /// Whether everything written to a stream this end has ended — or its
    /// reset — has been acknowledged by the peer, and closing the connection
    /// can no longer lose any of it. By default it always has, for a
    /// transport that cannot tell.
    fn delivered(&mut self, stream_id: u64) -> bool {
        let _ = stream_id;
        true
    }

    /// Closes the whole connection with an application error code.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the connection has failed; a connection
    /// already closing is not an error.
    fn close(&mut self, code: u64, reason: &[u8]) -> Result<(), Error>;

    /// The ALPN protocol the handshake settled on; empty when none was.
    fn application_protocol(&self) -> &[u8];

    /// The QUIC wire version the connection speaks.
    fn version(&self) -> u32;

    /// The certificate the peer presented in the handshake, DER, leaf only;
    /// `None` when it presented none, and by default for a transport that
    /// has no handshake to report.
    fn peer_certificate(&self) -> Option<&[u8]> {
        None
    }

    /// Sets the order a stream's octets are sent in against other streams:
    /// `urgency` lower first, `incremental` streams of one urgency taking
    /// turns, the rest one after another (RFC 9218 §4, as QUIC stacks
    /// schedule it). A stream that has closed is not an error. By default
    /// nothing is reordered, for a transport that schedules nothing.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the connection has failed.
    fn prioritize(&mut self, stream_id: u64, urgency: u8, incremental: bool) -> Result<(), Error> {
        let _ = (stream_id, urgency, incremental);
        Ok(())
    }

    /// Queues one QUIC DATAGRAM frame (RFC 9221). Returns whether it was
    /// queued: a datagram the peer does not take, that is too large for a
    /// packet or that finds the queue full is dropped, as datagrams may be.
    /// By default every datagram is dropped, for a transport without them.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the connection has failed.
    fn send_datagram(&mut self, data: &[u8]) -> Result<bool, Error> {
        let _ = data;
        Ok(false)
    }

    /// Takes the oldest QUIC DATAGRAM frame received into `out`, returning
    /// its length, or `None` when there is none. A datagram longer than
    /// `out` is dropped and the next one tried. By default there is none.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the connection has failed.
    fn receive_datagram(&mut self, out: &mut [u8]) -> Result<Option<usize>, Error> {
        let _ = out;
        Ok(None)
    }

    /// The largest DATAGRAM payload that fits a packet now, or `None` when
    /// the peer did not advertise `max_datagram_frame_size` (RFC 9221 §3),
    /// and by default.
    fn datagram_room(&self) -> Option<usize> {
        None
    }
}

impl QUICTransport for QUICConnection {
    fn send(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<StreamWrite, Error> {
        match self.stream_send(stream_id, data, fin) {
            Ok(sent) => Ok(StreamWrite::Sent(sent)),
            // `quiche` answers the same for a stream out of credit and for one
            // it has let go of, which will never take anything: waiting for
            // that one would hold its octets for good.
            Err(quiche::Error::Done) if matches!(self.stream_capacity(stream_id), Err(quiche::Error::InvalidStreamState(_))) => Ok(StreamWrite::Stopped(0)),
            // A stream this end opens past the peer's MAX_STREAMS waits for
            // the peer to grant more (RFC 9000 §4.6), as a stream out of
            // flow control credit does: neither is a failure of the
            // connection.
            Err(quiche::Error::Done | quiche::Error::StreamLimit) => Ok(StreamWrite::Blocked),
            Err(quiche::Error::StreamStopped(code)) => Ok(StreamWrite::Stopped(code)),
            Err(err) => Err(Error::quic(err)),
        }
    }

    fn starved(&mut self, stream_id: u64) -> bool {
        matches!(self.stream_capacity(stream_id), Ok(0))
    }

    fn receive(&mut self, stream_id: u64, out: &mut [u8]) -> Result<StreamRead, Error> {
        let outcome = self.stream_recv(stream_id, out);
        StreamRead::from_quiche(stream_id, self.is_server(), outcome)
    }

    fn receive_into(&mut self, stream_id: u64, out: &mut bytes::BytesMut, max: usize) -> Result<StreamRead, Error> {
        use bytes::BufMut;

        let outcome = self.stream_recv_buf(stream_id, out.limit(max));
        StreamRead::from_quiche(stream_id, self.is_server(), outcome)
    }

    fn shutdown_read(&mut self, stream_id: u64, code: u64) -> Result<(), Error> {
        match self.stream_shutdown(stream_id, quiche::Shutdown::Read, code) {
            Ok(()) | Err(quiche::Error::Done) => Ok(()),
            Err(err) => Err(Error::quic(err)),
        }
    }

    fn shutdown_write(&mut self, stream_id: u64, code: u64) -> Result<(), Error> {
        match self.stream_shutdown(stream_id, quiche::Shutdown::Write, code) {
            Ok(()) | Err(quiche::Error::Done) => Ok(()),
            Err(err) => Err(Error::quic(err)),
        }
    }

    fn readable(&self) -> impl Iterator<Item = u64> {
        quiche::Connection::readable(self)
    }

    fn stopped(&mut self, stream_id: u64) -> Option<u64> {
        match self.stream_capacity(stream_id) {
            Err(quiche::Error::StreamStopped(code)) => Some(code),
            _ => None,
        }
    }

    /// `quiche` keeps a stream its peer stopped until the application has
    /// learnt of it, and grants the peer no stream in its place before that.
    /// A stream is taken off its list of writable ones here as it is looked
    /// at, and goes back on when it can take more or is stopped, so every
    /// call looks only at what has changed.
    fn next_stopped(&mut self) -> Option<(u64, u64)> {
        while let Some(stream_id) = self.stream_writable_next() {
            if let Some(code) = self.stopped(stream_id) {
                return Some((stream_id, code));
            }
        }
        None
    }

    /// `quiche` lets go of a stream once both of its sides are complete: the
    /// sending one when the peer has acknowledged its data and end, or its
    /// reset.
    fn delivered(&mut self, stream_id: u64) -> bool {
        matches!(self.stream_capacity(stream_id), Err(quiche::Error::InvalidStreamState(_) | quiche::Error::StreamStopped(_)))
    }

    fn close(&mut self, code: u64, reason: &[u8]) -> Result<(), Error> {
        match quiche::Connection::close(self, true, code, reason) {
            Ok(()) | Err(quiche::Error::Done) => Ok(()),
            Err(err) => Err(Error::quic(err)),
        }
    }

    fn application_protocol(&self) -> &[u8] {
        self.application_proto()
    }

    fn peer_certificate(&self) -> Option<&[u8]> {
        self.peer_cert()
    }

    fn prioritize(&mut self, stream_id: u64, urgency: u8, incremental: bool) -> Result<(), Error> {
        match self.stream_priority(stream_id, urgency, incremental) {
            Ok(()) | Err(quiche::Error::Done | quiche::Error::InvalidStreamState(_)) => Ok(()),
            Err(err) => Err(Error::quic(err)),
        }
    }

    fn send_datagram(&mut self, data: &[u8]) -> Result<bool, Error> {
        match self.dgram_send(data) {
            Ok(()) => Ok(true),
            Err(quiche::Error::Done | quiche::Error::InvalidState | quiche::Error::BufferTooShort) => Ok(false),
            Err(err) => Err(Error::quic(err)),
        }
    }

    fn receive_datagram(&mut self, out: &mut [u8]) -> Result<Option<usize>, Error> {
        loop {
            match self.dgram_recv(out) {
                Ok(len) => return Ok(Some(len)),
                Err(quiche::Error::Done) => return Ok(None),
                // Popped already: the oversized datagram is gone.
                Err(quiche::Error::BufferTooShort) => continue,
                Err(err) => return Err(Error::quic(err)),
            }
        }
    }

    /// `quiche` answers for the packet size it is probing the path for, which
    /// packets do not reach unless the probe is acknowledged. A datagram
    /// between the two sizes would never fit, and would hold up every one
    /// queued behind it.
    fn datagram_room(&self) -> Option<usize> {
        let unproven = self.max_send_udp_payload_size().saturating_sub(self.pmtu().unwrap_or(QUICConfig::MIN_UDP_PAYLOAD));
        self.dgram_max_writable_len()?.checked_sub(unproven)
    }

    /// `quiche` exposes no accessor for the negotiated wire version, and the
    /// version it links speaks QUIC version 1 only, so for an established
    /// connection the compile-time [`quiche::PROTOCOL_VERSION`] is exact.
    fn version(&self) -> u32 {
        quiche::PROTOCOL_VERSION
    }
}

/// What a completed QUIC handshake settled on.
///
/// The counterpart of reading ALPN and [`Security`] off a TLS stream: read
/// once, when the connection is established, and never assumed beforehand.
pub struct QUICNegotiated {
    /// The ALPN protocol the handshake settled on; empty when none was.
    pub alpn: Vec<u8>,
    /// The QUIC wire version the connection speaks.
    pub version: u32,
    /// The certificate the peer presented, DER, leaf only.
    pub peer_certificate: Option<Arc<[u8]>>,
}

impl QUICNegotiated {
    /// Reads the handshake facts off an established connection.
    pub fn of(transport: &impl QUICTransport) -> Self {
        Self { alpn: transport.application_protocol().to_vec(), version: transport.version(), peer_certificate: transport.peer_certificate().map(Arc::from) }
    }

    /// The HTTP version the handshake settled on.
    ///
    /// Only by ALPN, and only a version that runs over QUIC. Unlike TLS over
    /// TCP, where a peer that selects nothing falls back to HTTP/1.x
    /// ([`ALPN::negotiated`]), QUIC has no protocol to fall back to: RFC 9001
    /// §8.1 requires the handshake to settle on an application protocol, so
    /// a handshake that settled on none, or on a version that does not run
    /// over QUIC, is refused rather than taken for one.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Version`] when the handshake settled on no protocol,
    /// on one outside `versions`, or on one whose transport is not QUIC.
    pub fn negotiated(&self, versions: &[Version]) -> Result<Version, Error> {
        if self.alpn.is_empty() {
            return Err(Error::Version("the QUIC handshake settled on no application protocol (RFC 9001 §8.1)".into()));
        }

        let version = ALPN::negotiated(Some(&self.alpn), versions)?;
        if version.transport() != TransportKind::QUIC {
            return Err(Error::Version(format!("the peer selected {version}, which does not run over QUIC")));
        }
        Ok(version)
    }

    /// The [`Security`] this connection stands for.
    pub fn security(&self) -> Security {
        Security { peer_certificate: self.peer_certificate.clone(), ..Security::quic(Some(self.version)) }
    }
}

/// How a QUIC endpoint is tuned, on either side.
///
/// The counterpart of what a TLS acceptor or connector is built from: the
/// versions to offer by ALPN and the transport knobs both ends share, and
/// the queues a listening endpoint keeps. The transport parameters not named
/// here keep the values of the associated constants, which are the values
/// this crate ran with before it drove `quiche` itself; see
/// [`QUICConfig::quiche`].
#[derive(Debug, Clone, PartialEq)]
pub struct QUICConfig {
    /// The versions offered by ALPN.
    pub versions: Vec<Version>,
    /// In seconds, how long the connection may sit idle (0 waits forever).
    ///
    /// [`Limits::read_timeout`] (30 seconds) by default, the value a
    /// [`Server`] or [`Client`] passes in from its own limits, so a peer that
    /// goes quiet does not hold a connection forever.
    ///
    /// [`Limits::read_timeout`]: crate::types::Limits::read_timeout
    /// [`Server`]: crate::api::server::Server
    /// [`Client`]: crate::api::client::Client
    pub idle_timeout: f64,
    /// In seconds, how long the handshake may take before the connection is
    /// abandoned (0 waits forever). [`Limits::handshake_timeout`] (10
    /// seconds) by default.
    ///
    /// The QUIC counterpart of [`Limits::handshake_timeout`]: without it, a
    /// peer that sends an Initial and then goes quiet holds its connection
    /// until the idle timeout, which is meant for connections that did speak.
    /// A listener also honours its address validation tokens for this
    /// long, or [`AddressTokens::LIFETIME`] if that is shorter or this is
    /// zero.
    ///
    /// [`Limits::handshake_timeout`]: crate::types::Limits::handshake_timeout
    pub handshake_timeout: f64,
    /// How many bidirectional streams the peer may open, when bounded;
    /// [`QUICConfig::MAX_STREAMS`] otherwise.
    pub max_streams_bidi: Option<u64>,
    /// Whether QUIC datagrams are offered (RFC 9221), which HTTP Datagrams
    /// travel in over HTTP/3 (RFC 9297 §2.1).
    pub enable_dgram: bool,
    /// How many QUIC datagrams are queued each way, when datagrams are
    /// offered; one past that is dropped, as datagrams may be.
    pub dgram_queue: usize,
    /// How many connections a listener holds that have arrived but not yet
    /// been accepted. One arriving past that is dropped unanswered, as a TCP
    /// connection past a full listen backlog is.
    pub backlog: usize,
    /// How many datagrams may wait for one connection before more are
    /// dropped. QUIC recovers a dropped datagram the way it recovers a lost
    /// one, so this bounds memory, not correctness.
    pub datagram_backlog: usize,
    /// Whether a listener validates a client's address with a Retry (RFC 9000
    /// §8.1.2) before it keeps any state for the connection.
    ///
    /// On by default. It costs every new connection one round trip, and in
    /// exchange a spoofed source address — a flood, or a reflection aimed at
    /// someone else — makes the listener send one small packet and hold
    /// nothing, rather than start a handshake.
    pub address_validation: bool,
    /// The key a listener issues connection IDs and derives their stateless
    /// reset tokens under (RFC 9000 §10.3).
    ///
    /// `None`, the default, gives each listener a key of its own: it resets
    /// only connections it issued IDs for, and only until it is restarted.
    /// Give listeners one key only where a packet for an ID always reaches
    /// the listener holding its connection — never between `SO_REUSEPORT`
    /// workers, whose packets the kernel spreads by address and port (RFC
    /// 9000 §21.11; see [`StatelessResets`]).
    pub stateless_resets: Option<Arc<StatelessResets>>,
    /// In seconds, how long a pass that handed the application a request may
    /// hold back what it would send — the acknowledgement of that request,
    /// above all — for the application's answer, so the two leave in one
    /// packet instead of two. Zero sends at once.
    ///
    /// `quiche` acknowledges every packet that asks for it in the next
    /// packet it sends, and a response is written on another task, so
    /// without this an acknowledgement-only packet goes out before every
    /// response. The hold is counted from the first pass that held, so
    /// requests arriving back to back cannot keep an acknowledgement in for
    /// longer; it is capped at [`QUICConfig::MAX_ACK_HOLD`], well within the
    /// 25 ms `max_ack_delay` this end advertises (RFC 9000 §13.2.1).
    /// [`Limits::quic_ack_hold`] by default.
    ///
    /// [`Limits::quic_ack_hold`]: crate::types::Limits::quic_ack_hold
    pub ack_hold: f64,
    /// In octets, the connection-level flow control credit granted at the
    /// start (`initial_max_data`, RFC 9000 §18.2). [`QUICConfig::MAX_DATA`]
    /// by default; held to [`QUICConfig::MAX_PARAMETER`].
    pub max_data: u64,
    /// In octets, the per-stream flow control credit granted at the start,
    /// for every kind of stream (`initial_max_stream_data_*`, RFC 9000
    /// §18.2). [`QUICConfig::MAX_STREAM_DATA`] by default; held to
    /// [`QUICConfig::MAX_PARAMETER`].
    pub max_stream_data: u64,
    /// In octets, how far connection-level flow control credit may grow as
    /// the peer's sending rate shows it is needed.
    /// [`QUICConfig::MAX_CONNECTION_WINDOW`] by default.
    pub max_connection_window: u64,
    /// In octets, how far per-stream flow control credit may grow.
    /// [`QUICConfig::MAX_STREAM_WINDOW`] by default.
    pub max_stream_window: u64,
    /// In octets, the largest UDP payload sent or accepted
    /// (`max_udp_payload_size`, RFC 9000 §18.2). Packets are sent at 1200
    /// until the path is known to carry more ([`QUICConfig::quiche`]).
    /// [`QUICConfig::MAX_UDP_PAYLOAD`] by default; held between the 1200
    /// octets every QUIC path carries (RFC 9000 §14) and
    /// [`QUICConfig::MAX_UDP_PAYLOAD_CEILING`].
    pub max_udp_payload: usize,
    /// How many connection IDs this end keeps active towards the peer
    /// (`active_connection_id_limit`, RFC 9000 §18.2).
    /// [`QUICConfig::ACTIVE_CONNECTION_ID_LIMIT`] by default; held between 2,
    /// the least RFC 9000 §18.2 allows, and
    /// [`QUICConfig::MAX_ACTIVE_CONNECTION_IDS`].
    pub active_connection_id_limit: u64,
    /// In seconds, how long a listener remembers a connection ID its
    /// connection retired, so that a packet the peer sent to it before it
    /// heard of the retirement is dropped rather than answered with a
    /// Stateless Reset. [`QUICRoutes::RETIRED_FOR`] by default; zero
    /// remembers none.
    pub retired_for: f64,
    /// The most retired connection IDs a listener remembers at once; past it
    /// the oldest is forgotten first. [`QUICRoutes::MAX_RETIRED`] by default;
    /// zero remembers none.
    pub max_retired: usize,
    /// In seconds, how long a listener pauses after a read from its socket
    /// fails for no known reason, so a socket that fails every read does not
    /// spin a core. [`QUICListener::PAUSE`] by default; zero does not pause.
    pub read_error_pause: f64,
}

impl Default for QUICConfig {
    fn default() -> Self {
        Self {
            versions: vec![Version::V3_0],
            idle_timeout: Limits::default().read_timeout,
            handshake_timeout: Limits::default().handshake_timeout,
            max_streams_bidi: None,
            // On by default: HTTP/3 advertises SETTINGS_H3_DATAGRAM, and
            // HTTP/3 Datagrams travel only in QUIC DATAGRAM frames (RFC 9297
            // §2.1).
            enable_dgram: true,
            dgram_queue: Self::DGRAM_QUEUE,
            backlog: Self::BACKLOG,
            datagram_backlog: Self::DATAGRAM_BACKLOG,
            address_validation: true,
            stateless_resets: None,
            ack_hold: Limits::default().quic_ack_hold,
            max_data: Self::MAX_DATA,
            max_stream_data: Self::MAX_STREAM_DATA,
            max_connection_window: Self::MAX_CONNECTION_WINDOW,
            max_stream_window: Self::MAX_STREAM_WINDOW,
            max_udp_payload: Self::MAX_UDP_PAYLOAD,
            active_connection_id_limit: Self::ACTIVE_CONNECTION_ID_LIMIT,
            retired_for: QUICRoutes::RETIRED_FOR.as_secs_f64(),
            max_retired: QUICRoutes::MAX_RETIRED,
            read_error_pause: QUICListener::PAUSE.as_secs_f64(),
        }
    }
}

impl QUICConfig {
    /// The default for [`QUICConfig::max_data`].
    pub const MAX_DATA: u64 = 10_000_000;
    /// The default for [`QUICConfig::max_stream_data`].
    pub const MAX_STREAM_DATA: u64 = 1_000_000;
    /// The largest [`QUICConfig::max_data`] and
    /// [`QUICConfig::max_stream_data`] honoured: what a four-octet integer
    /// carries (RFC 9000 §16), the size the defaults already take. `quiche`
    /// encodes this end's transport parameters into 128 octets (see
    /// [`QUICConfig::MAX_STREAMS_INITIAL`]), so a larger number would spend
    /// octets the budget does not have.
    pub const MAX_PARAMETER: u64 = (1 << 30) - 1;
    /// How many streams of each kind the peer may open, unless
    /// [`QUICConfig::max_streams_bidi`] says otherwise for bidirectional ones.
    pub const MAX_STREAMS: u64 = 100;
    /// The most bidirectional streams [`QUICConfig::max_streams_bidi`] grants
    /// at the start; more is granted as streams close.
    ///
    /// `quiche` encodes this end's transport parameters into 128 octets, and
    /// a server that sent a Retry also states two connection IDs and the
    /// client's first destination ID, up to 20 octets, there. Held to what a
    /// two-octet integer carries, the parameters fit for every client; a larger
    /// number would spend octets the budget does not have.
    pub const MAX_STREAMS_INITIAL: u64 = 16383;
    /// The default for [`QUICConfig::max_udp_payload`]: what an Ethernet path
    /// carries, with room left for a tunnel's headers. A path that carries
    /// less, as many VPNs do, is found out ([`QUICConfig::quiche`]).
    pub const MAX_UDP_PAYLOAD: usize = 1350;
    /// The least [`QUICConfig::max_udp_payload`] honoured: every QUIC path
    /// carries 1200 octets (RFC 9000 §14), and a smaller
    /// `max_udp_payload_size` is invalid (§18.2).
    pub const MIN_UDP_PAYLOAD: usize = 1200;
    /// The largest [`QUICConfig::max_udp_payload`] honoured: what a
    /// two-octet integer carries, the size the default takes, for the reason
    /// [`QUICConfig::MAX_PARAMETER`] gives. Above any Ethernet jumbo frame.
    pub const MAX_UDP_PAYLOAD_CEILING: usize = (1 << 14) - 1;
    /// The default for [`QUICConfig::max_connection_window`].
    pub const MAX_CONNECTION_WINDOW: u64 = 24 * 1024 * 1024;
    /// The default for [`QUICConfig::max_stream_window`].
    pub const MAX_STREAM_WINDOW: u64 = 16 * 1024 * 1024;
    /// The default for [`QUICConfig::active_connection_id_limit`]: the least
    /// RFC 9000 §18.2 allows. Nothing here follows a peer to a new address
    /// ([`QUICConfig::quiche`]), so spare IDs would go unused.
    pub const ACTIVE_CONNECTION_ID_LIMIT: u64 = 2;
    /// The largest [`QUICConfig::active_connection_id_limit`] honoured: what
    /// a one-octet integer carries, for the reason
    /// [`QUICConfig::MAX_PARAMETER`] gives.
    pub const MAX_ACTIVE_CONNECTION_IDS: u64 = 63;
    /// The default for [`QUICConfig::dgram_queue`]: as many as
    /// [`Limits::max_queued_datagrams`] holds for one stream, since the queue
    /// is emptied on every pass that reads the connection.
    pub const DGRAM_QUEUE: usize = 32;
    /// The longest [`QUICConfig::ack_hold`] is honoured for: a fifth of the
    /// 25 ms `max_ack_delay` `quiche` advertises, so a held acknowledgement
    /// is never what makes the peer think a packet was lost.
    pub const MAX_ACK_HOLD: std::time::Duration = std::time::Duration::from_millis(5);
    /// The default for [`QUICConfig::backlog`].
    pub const BACKLOG: usize = 1024;
    /// The default for [`QUICConfig::datagram_backlog`].
    pub const DATAGRAM_BACKLOG: usize = 2048;

    /// The `quiche` configuration this stands for, over the TLS context
    /// `tls`.
    ///
    /// Packets are at most 1200 octets, what every QUIC path carries, until a
    /// probe of a larger size, up to [`QUICConfig::max_udp_payload`], has been
    /// acknowledged (RFC 9000 §14.2, §14.3). The handshake says nothing of
    /// larger packets, and a path that drops them would drop every full one
    /// that followed it.
    ///
    /// Early data is whatever `tls` was built with — accepted by a server
    /// whose [`TLSConfig::early_data`] is on, never offered by a client: see
    /// [`TLSConfig::quic_server`] and [`TLSConfig::quic_client`]. Peer
    /// verification is likewise `tls`'s; `quiche` leaves both alone for a
    /// context it is handed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when `quiche` refuses the context or the ALPN
    /// list.
    pub fn quiche(&self, tls: SslContextBuilder) -> Result<quiche::Config, Error> {
        let mut config = quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, tls).map_err(Error::tls)?;

        let alpn = ALPN::list(&self.versions);
        let alpn: Vec<&[u8]> = alpn.iter().map(Vec::as_slice).collect();
        config.set_application_protos(&alpn).map_err(Error::tls)?;

        if let Some(idle) = sync::Timeout::duration(self.idle_timeout) {
            config.set_max_idle_timeout(u64::try_from(idle.as_millis()).unwrap_or(u64::MAX));
        }

        let stream_data = self.max_stream_data.min(Self::MAX_PARAMETER);
        config.set_max_recv_udp_payload_size(self.udp_payload());
        config.set_max_send_udp_payload_size(self.udp_payload());
        config.discover_pmtu(true);
        config.set_initial_max_data(self.max_data.min(Self::MAX_PARAMETER));
        config.set_initial_max_stream_data_bidi_local(stream_data);
        config.set_initial_max_stream_data_bidi_remote(stream_data);
        config.set_initial_max_stream_data_uni(stream_data);
        config.set_initial_max_streams_bidi(self.max_streams_bidi.unwrap_or(Self::MAX_STREAMS).min(Self::MAX_STREAMS_INITIAL));
        config.set_initial_max_streams_uni(Self::MAX_STREAMS);
        config.set_max_connection_window(self.max_connection_window);
        config.set_max_stream_window(self.max_stream_window);
        config.set_active_connection_id_limit(self.active_connection_id_limit.clamp(Self::ACTIVE_CONNECTION_ID_LIMIT, Self::MAX_ACTIVE_CONNECTION_IDS));
        // Nothing here follows a peer to a new address on purpose, so none
        // is invited to move.
        config.set_disable_active_migration(true);
        // Pacing only shapes the send time `quiche` suggests, which the
        // driver does not honour: it sends as soon as a packet is ready.
        config.enable_pacing(false);
        config.enable_dgram(self.enable_dgram, self.dgram_queue.max(1), self.dgram_queue.max(1));

        Ok(config)
    }

    /// [`QUICConfig::max_udp_payload`], held between
    /// [`QUICConfig::MIN_UDP_PAYLOAD`] and
    /// [`QUICConfig::MAX_UDP_PAYLOAD_CEILING`]: what is sent and accepted.
    pub fn udp_payload(&self) -> usize {
        self.max_udp_payload.clamp(Self::MIN_UDP_PAYLOAD, Self::MAX_UDP_PAYLOAD_CEILING)
    }

    /// How long a pass may hold what it would send for the application's
    /// answer: [`QUICConfig::ack_hold`], capped at
    /// [`QUICConfig::MAX_ACK_HOLD`], or `None` when it is zero.
    pub fn ack_hold(&self) -> Option<std::time::Duration> {
        sync::Timeout::duration(self.ack_hold).map(|hold| hold.min(Self::MAX_ACK_HOLD))
    }

    /// When a handshake that started at `started` has to have completed, or
    /// `None` when [`QUICConfig::handshake_timeout`] asks for no deadline.
    pub fn handshake_deadline(&self, started: std::time::Instant) -> Option<std::time::Instant> {
        sync::Timeout::duration(self.handshake_timeout).and_then(|timeout| started.checked_add(timeout))
    }
}

/// Gives a QUIC server its TLS context.
pub struct QUICServerTLS {
    /// The certificate chain and key to serve.
    pub identity: Identity,
    /// The ECH keys, if the server offers ECH.
    pub ech: Option<ECHKeys>,
    /// The TLS details the context is built with.
    pub tls: TLSConfig,
    /// The session ticket keys every context this builds shares.
    ///
    /// A context is built once per listener, so a server with one listener
    /// per worker builds one context per worker; handing each the same keys
    /// is what lets a ticket one worker issued resume on another.
    pub tickets: Option<Arc<TicketKeys>>,
    /// Whether clients are asked for a certificate, as over TCP; see
    /// [`ClientAuth`](crate::tls::ClientAuth).
    pub client_auth: Option<crate::tls::ClientAuth>,
    /// Identities chosen per handshake by server name, served instead of
    /// [`QUICServerTLS::identity`] when given; see
    /// [`IdentityStore`](crate::tls::IdentityStore). A server shares one
    /// with its TCP ports, which is what lets one reload reach both.
    pub identities: Option<Arc<crate::tls::IdentityStore>>,
}

impl QUICServerTLS {
    /// Builds the context.
    ///
    /// # Errors
    ///
    /// As [`TLSConfig::quic_server`].
    pub fn context(&self) -> Result<SslContextBuilder, Error> {
        match &self.identities {
            Some(identities) => self.tls.quic_server_selecting(identities, self.ech.as_ref(), self.tickets.as_ref(), self.client_auth.as_ref()),
            None => self.tls.quic_server(&self.identity, self.ech.as_ref(), self.tickets.as_ref(), self.client_auth.as_ref()),
        }
    }
}

/// Gives a QUIC client its TLS context.
pub struct QUICClientTLS {
    /// The certificates to verify the server against, from
    /// [`TLSConfig::trust_store`].
    ///
    /// Shared rather than copied into each context, so a client loads its
    /// roots — the platform store above all — once rather than on every dial.
    pub store: Arc<X509Store>,
    /// The TLS details the context is built with.
    pub tls: TLSConfig,
    /// The address the certificate must be issued to, when the host dialled
    /// is an IP literal rather than a name.
    ///
    /// A name is checked by `quiche` from the SNI it sends; an address is not
    /// sent as SNI, so it is checked here instead, against the certificate's
    /// IP subject alternative names.
    pub ip: Option<std::net::IpAddr>,
    /// The certificate and key to present when the server asks for one
    /// (mutual TLS); see [`TLSConfig::client`].
    pub identity: Option<Identity>,
    /// A session kept from an earlier connection to the same server, in
    /// the serialized form [`QUICClientTLS::sessions`] was handed, to
    /// resume with; `None` makes a full handshake.
    pub session: Option<crate::tls::SessionTicket>,
    /// Where the session the server issues on this connection goes, to
    /// resume a later one with; `None` keeps nothing. Called at most once,
    /// with the first session ticket the server sends.
    pub sessions: Option<Arc<dyn Fn(crate::tls::SessionTicket) + Send + Sync>>,
}

impl QUICClientTLS {
    /// Builds the context.
    ///
    /// # Errors
    ///
    /// As [`TLSConfig::quic_client`], and [`Error::TLS`] when the expected
    /// address cannot be set.
    pub fn context(&self) -> Result<SslContextBuilder, Error> {
        let builder = self.tls.quic_client(&self.store, self.identity.as_ref())?;

        if let Some(ip) = self.ip {
            use foreign_types::ForeignTypeRef;

            // Every connection made from this context inherits its verify
            // parameters, the expected address among them. `boring` has no
            // safe way to reach a context's parameters, and the certificate
            // store's own are no substitute: the store is shared with other
            // contexts, which would then all expect this address.
            //
            // SAFETY: `SSL_CTX_get0_param` returns the context's own
            // parameters, never null, owned by `builder` and borrowed here
            // only while `builder` is.
            let param = unsafe { boring::x509::verify::X509VerifyParamRef::from_ptr_mut(boring_sys::SSL_CTX_get0_param(builder.as_ptr())) };
            param.set_ip(ip).map_err(Error::tls)?;
        }

        Ok(builder)
    }
}
