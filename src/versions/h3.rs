//! HTTP/3 over QUIC.
//!
//! QUIC provides the streams, so HTTP/3 keeps no framing layer of its own for
//! multiplexing or flow control. What remains is a frame format inside each
//! stream, a control stream carrying settings, and [`qpack`] for field
//! compression — split across its own pair of unidirectional streams, since
//! QUIC may deliver streams out of order.
//!
//! That reordering is what shapes this module. A field block can arrive before
//! the QPACK insertions it depends on, so a stream can sit *blocked* until the
//! encoder stream catches up, bounded by [`Limits::qpack_block_timeout`].
//!
//! The design differs from HTTP/1 and HTTP/2 in one respect: the QUIC
//! connection belongs to its [`QUICDriver`], which owns the read loop and
//! calls into HTTP/3 through [`QUICApplication`] callbacks, rather than
//! HTTP/3 reading a transport of its own. So the work is split in two —
//! [`H3Worker`] runs inside those callbacks, and [`H3Connection`] is the
//! handle a caller holds, talking to the worker over channels. Everything that
//! does not need the QUIC connection lives in [`H3Session`], which both share
//! and which is where the protocol itself is implemented.
//!
//! [`qpack`]: crate::codecs::qpack
//! [`QUICDriver`]: crate::versions::quic::QUICDriver

use std::collections::VecDeque;

use bytes::{Bytes, BytesMut};

/// The ceilings an [`H3Connection`] holds itself to.
///
/// RFC 9114 framing and RFC 9204 QPACK, and nothing else. No HPACK table size
/// and no HTTP/1.x line ceiling appears here.
///
/// [`Limits`] converts into one, so a caller configuring everything at once
/// still passes the one struct and each connection takes its own share.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct H3Limits {
    /// In bytes, the total size of a message allowed for reception.
    pub max_message_size: u64,
    /// In bytes, the message body size allowed for reception.
    pub max_message_body_size: u64,
    /// In bytes, the size a received body may reach once its content coding is undone.
    pub max_decompressed_body_size: u64,
    /// In bytes, the whole header (or trailer) block.
    pub max_headers_size: u64,
    /// The number of header fields allowed in one block.
    pub max_header_count: u16,
    /// The number of streams a peer may have open at once.
    pub max_concurrent_streams: u32,
    /// In bytes, the unread data one connection may hold across its streams.
    pub max_connection_buffer_size: u64,
    /// The number of streams a peer may reset before a response was sent.
    pub max_premature_resets: u32,
    /// The number of requests one connection may serve over its lifetime (0 serves forever).
    pub max_requests_per_connection: u64,
    /// In bytes, the largest QPACK encoder table this end will keep.
    pub max_encoder_table_size: u64,
    /// In seconds, how long to wait for a blocking QPACK reference to resolve.
    pub qpack_block_timeout: f64,
    /// In seconds, how long QPACK decoder feedback waits to be batched.
    pub qpack_feedback_delay: f64,
    /// In seconds, the longest QPACK decoder feedback is held without stream data to carry it.
    pub qpack_feedback_timeout: f64,
    /// The number of unidirectional streams a peer may open at once.
    pub max_peer_uni_streams: u32,
    /// The unacknowledged QPACK field sections the encoder may track.
    pub max_outstanding_sections: u32,
    /// The number of streams that may wait QPACK-blocked at once.
    pub max_blocked_streams: u32,
    /// The reads or writes a tunnel holds before it applies back pressure.
    pub tunnel_backlog: u32,
    /// The commands or events queued between a handle and its worker.
    pub command_backlog: u32,
    /// In bytes, the largest piece a streamed body is read and sent in.
    pub stream_chunk_size: u64,
    /// In bytes, the buffer size above which an idle connection gives memory back.
    pub idle_capacity: u64,
    /// In seconds, how long one whole message may take to arrive (0 waits forever).
    pub receive_timeout: f64,
    /// In seconds, how long one whole message may take to send (0 waits forever).
    pub send_timeout: f64,
    /// Octets per second a body being received must keep up while its reader waits (0 sets no floor).
    pub min_body_rate: u64,
    /// In seconds, how long a body's reader may wait before [`H3Limits::min_body_rate`] applies.
    pub body_rate_grace: f64,
    /// How a body this connection codes is encoded; see [`Limits::encoder`].
    pub encoder: EncoderSettings,
    /// In seconds, how long the connection may go without a datagram from the peer before it sends a QUIC PING frame (0 sends none).
    pub keepalive_interval: f64,
    /// In seconds, how long a keepalive PING waits for any datagram from the peer before the connection is closed (0 waits forever).
    pub keepalive_timeout: f64,
    /// In bytes, the largest HTTP Datagram payload sent or accepted; see [`Limits::max_datagram_size`].
    pub max_datagram_size: u64,
    /// The number of received HTTP Datagrams one stream may hold unread; see [`Limits::max_queued_datagrams`].
    pub max_queued_datagrams: u32,
    /// Whether this end's SETTINGS carry a reserved setting of no meaning (RFC 9114 §7.2.4.1); see [`Limits::grease`].
    pub grease: bool,
    /// Whether a client connection adds `Accept-Encoding` and decodes what comes back; see [`Limits::content_codings`].
    pub content_codings: bool,
    /// The number of field sections a peer may send without advancing a stream: interim responses; see [`H3Session::idle`].
    pub max_idle_frames: u32,
    /// In bytes, how much received payload buys back one of [`H3Limits::max_idle_frames`]; see [`Limits::h2_progress_octets`]. Zero is read as one octet.
    pub progress_octets: u64,
    /// In seconds, how long a connection that is closing waits for the peer to take, or acknowledge, more of what it is still owed (0 waits forever).
    pub write_timeout: f64,
}

impl Default for H3Limits {
    fn default() -> Self {
        Limits::default().into()
    }
}

impl From<Limits> for H3Limits {
    fn from(limits: Limits) -> Self {
        Self {
            max_message_size: limits.max_message_size,
            max_message_body_size: limits.max_message_body_size,
            max_decompressed_body_size: limits.max_decompressed_body_size,
            max_headers_size: limits.max_headers_size,
            max_header_count: limits.max_header_count,
            max_concurrent_streams: limits.max_concurrent_streams,
            max_connection_buffer_size: limits.max_connection_buffer_size,
            max_premature_resets: limits.max_premature_resets,
            max_requests_per_connection: limits.max_requests_per_connection,
            max_encoder_table_size: limits.max_encoder_table_size,
            qpack_block_timeout: limits.qpack_block_timeout,
            qpack_feedback_delay: limits.qpack_feedback_delay,
            qpack_feedback_timeout: limits.qpack_feedback_timeout,
            max_peer_uni_streams: limits.max_peer_uni_streams,
            max_outstanding_sections: limits.max_outstanding_sections,
            max_blocked_streams: limits.max_blocked_streams,
            tunnel_backlog: limits.tunnel_backlog,
            command_backlog: limits.command_backlog,
            stream_chunk_size: limits.stream_chunk_size,
            idle_capacity: limits.idle_capacity,
            receive_timeout: limits.receive_timeout,
            send_timeout: limits.send_timeout,
            min_body_rate: limits.min_body_rate,
            body_rate_grace: limits.body_rate_grace,
            encoder: limits.encoder(),
            keepalive_interval: limits.keepalive_interval,
            keepalive_timeout: limits.keepalive_timeout,
            max_datagram_size: limits.max_datagram_size,
            max_queued_datagrams: limits.max_queued_datagrams,
            grease: limits.grease,
            content_codings: limits.content_codings,
            max_idle_frames: limits.max_idle_frames,
            progress_octets: limits.h2_progress_octets,
            write_timeout: limits.write_timeout,
        }
    }
}

pub mod frames;

pub use frames::{Code, Frame, FrameError, FrameHeader, FramePiece, FrameReader, FrameType, Settings, StreamKind};

use crate::body::{BodyFeed, BodySignal, Gathered};
use crate::codecs::compression::{Compression, EncoderSettings};
use crate::codecs::fields::HeaderField;
use crate::codecs::qpack::{self, Decoder, DecoderInstruction, Encoder, EncoderInstruction};
use crate::helpers::sync::{Counter, Lock, Pace, SendOnDrop, Timeout};
use crate::priority::Priority;
use crate::tls::Security;
use crate::types::{Body, ConnectionID, Limits, Message, Method, Piece, Role, StreamID, Version};
use crate::versions::common::{self, Error};
use crate::versions::connection::{Connection, Stream};
use crate::versions::quic::{
    QUICApplication, QUICConnection, QUICError, QUICHandshake, QUICNegotiated, QUICOutcome, QUICStreamID, QUICTransport, StreamRead, StreamWrite, Varint,
};

/// How far the peer's side of a request stream has got.
///
/// A message is assembled on the stream, handed over whole or with its body
/// still to come, and its stream read to the end; or the stream becomes a
/// tunnel. A trailer section arriving (`trailed`) and the peer
/// ending the stream ([`StreamState::eof`]) can happen at more than one of
/// these points, so they are kept beside it rather than in it.
///
/// [`Receiving::Body`] holds a [`Message`] in line, which makes it much the
/// largest variant. Boxing it would cost an allocation for every message
/// received, which is the wrong trade on the path every request takes.
#[derive(Default)]
#[allow(clippy::large_enum_variant)]
pub enum Receiving {
    /// Waiting for the final field section. An interim (1xx) response is
    /// handed over as it arrives and leaves the stream here.
    #[default]
    Head,
    /// The final field section has arrived, and the message waits here while
    /// its body gathers in the stream, to be handed over whole once the
    /// stream ends or with its body to follow ([`H3Session::deliver`]).
    Body(Message),
    /// The message was handed over before its body ended.
    Handed {
        /// Where the rest of the body goes; taken once the body has failed.
        feed: Option<BodyFeed>,
        /// A trailer section that arrived after the handover, kept until the
        /// stream ends.
        trailers: Option<crate::types::Headers>,
    },
    /// The stream has become a tunnel and carries nothing but DATA from here
    /// on (RFC 9114 §4.4).
    Tunnel,
    /// The whole message has been handed over and the stream read to its end.
    Delivered,
}

impl Receiving {
    /// Whether every field section the stream will carry has been decoded:
    /// its message is delivered whole, or it is a tunnel, which carries no
    /// section after its first.
    pub fn read(&self) -> bool {
        matches!(self, Self::Delivered | Self::Tunnel)
    }

    /// Where the body of a message handed over before its end goes.
    pub fn feed(&self) -> Option<&BodyFeed> {
        match self {
            Self::Handed { feed, .. } => feed.as_ref(),
            _ => None,
        }
    }

    /// Takes [`Receiving::feed`], leaving none.
    pub fn take_feed(&mut self) -> Option<BodyFeed> {
        match self {
            Self::Handed { feed, .. } => feed.take(),
            _ => None,
        }
    }
}

/// How far this end's side of a request stream has got.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Sending {
    /// Nothing has been sent.
    #[default]
    Idle,
    /// A field section has gone out and the stream stays open after it: an
    /// interim (1xx) response, which the final one follows, or a message
    /// that opened a tunnel.
    Open,
    /// The field section has gone out and the body follows a piece at a
    /// time ([`H3Command::Data`], [`H3Command::Finish`]).
    Streaming,
    /// This end has finished sending.
    Finished,
    /// The peer asked this end to stop sending (STOP_SENDING), and nothing
    /// more is written to the stream.
    Stopped,
}

impl Sending {
    /// Whether this end will send nothing more on the stream.
    pub fn done(&self) -> bool {
        matches!(self, Self::Finished | Self::Stopped)
    }
}

/// What is known about one request stream.
pub struct StreamState {
    /// The frames arriving on the stream, as far as they have been read.
    frames: FrameReader,
    /// DATA waiting for delivery. Keep one payload without copying,
    /// joining subsequent fragments as they arrive.
    body: Gathered,
    /// Compressed field sections including interim responses and trailers.
    head: u64,
    /// How many DATA octets have arrived over the stream's life, which is
    /// what `Content-Length` is checked against.
    received: u64,
    /// The length `Content-Length` declared, when the message declared one
    /// and is one that must carry it out (RFC 9114 §4.1.2).
    expected: Option<u64>,
    /// The request method, kept so a tunnel can be recognised.
    method: Option<Method>,
    /// Whether the request is an extended CONNECT — one naming a protocol
    /// in `:protocol` — once its field section is known: the only kind of
    /// request an HTTP Datagram may be associated with (RFC 9297 §2, §3.2).
    extended: Option<bool>,
    /// The best coding the request said it would take, kept so the response
    /// can be coded in something the peer reads.
    accepted: Option<Compression>,
    /// A field block waiting on QPACK insertions that have not arrived.
    pending: Option<Bytes>,
    /// How far the peer's side has got.
    receiving: Receiving,
    /// How far this end's side has got.
    sending: Sending,
    /// Whether the peer has finished sending on this stream.
    eof: bool,
    /// Whether the trailer section has arrived, after which the stream may
    /// carry no further HEADERS or DATA (RFC 9114 §4.1).
    trailed: bool,
    /// Whether any of the stream arrived in TLS early data, and so may be a
    /// replay.
    early: bool,
    /// Where the response on this stream stands in line (RFC 9218).
    priority: Priority,
    /// Whether a PRIORITY_UPDATE has set `priority`, which then outranks
    /// the request's `Priority` field (RFC 9218 §7).
    reprioritized: bool,
    /// Whether this end's final response, or a tunnel's, has been sent.
    answered: bool,
    /// See [`H3Command::Request`]'s ticket. Zero for none.
    ticket: u64,
    /// The peer is to be asked to stop sending once this end's side is done:
    /// the reader let go of a request body the response did not need (RFC
    /// 9114 §4.1).
    stop_after_response: bool,
    /// Whether a tunnel's reader takes what arrives, so the stream is kept
    /// until it has been given the end of it.
    relayed: bool,
}

impl StreamState {
    /// A stream with nothing received or sent, holding a frame that must be
    /// read whole — a field section — to at most `max_frame_size` octets.
    pub fn new(max_frame_size: u64) -> Self {
        Self {
            frames: FrameReader::new(max_frame_size),
            body: Gathered::default(),
            head: 0,
            received: 0,
            expected: None,
            method: None,
            extended: None,
            accepted: None,
            pending: None,
            receiving: Receiving::Head,
            sending: Sending::Idle,
            eof: false,
            trailed: false,
            early: false,
            priority: Priority::DEFAULT,
            reprioritized: false,
            answered: false,
            ticket: 0,
            stop_after_response: false,
            relayed: false,
        }
    }

    /// Where the response on this stream stands in line (RFC 9218).
    pub fn priority(&self) -> Priority {
        self.priority
    }

    /// Where the stream is scheduled: [`StreamState::priority`], made
    /// incremental for a `CONNECT`, whose tunnel carries traffic of its own
    /// whose needs this end cannot see (RFC 9218 §11), so it shares
    /// bandwidth with the rest of its urgency rather than waiting for them.
    /// HTTP/2 schedules a tunnel the same way.
    pub fn scheduled(&self) -> Priority {
        let tunnel = self.method == Some(Method::CONNECT);
        Priority { incremental: self.priority.incremental || tunnel, ..self.priority }
    }

    /// Whether HTTP Datagrams may be associated with the stream: `None`
    /// until its request's field section is known, then whether it is an
    /// extended CONNECT (RFC 9297 §2).
    pub fn datagrams(&self) -> Option<bool> {
        self.extended
    }

    /// How far the peer's side of the stream has got.
    pub fn receiving(&self) -> &Receiving {
        &self.receiving
    }

    /// How far this end's side of the stream has got.
    pub fn sending(&self) -> Sending {
        self.sending
    }

    /// Whether the peer has finished sending on the stream.
    pub fn eof(&self) -> bool {
        self.eof
    }

    /// Whether the stream is finished with and its state can be dropped.
    ///
    /// A tunnel somebody reads never finishes this way: what arrived last,
    /// and the end of it, are still to be handed over
    /// ([`H3Worker::feed_tunnel`]). One whose `CONNECT` was refused does.
    pub fn spent(&self) -> bool {
        self.sending.done() && self.eof && self.receiving.read() && !self.relayed
    }

    /// Octets awaiting framing or a QPACK insertion needed to decode them.
    pub fn unparsed(&self) -> u64 {
        self.frames.buffered() as u64 + self.pending.as_ref().map_or(0, |block| block.len() as u64)
    }

    /// Body octets received and not yet taken by whoever reads them.
    pub fn unread(&self) -> u64 {
        self.body.len() as u64 + self.receiving.feed().map_or(0, BodyFeed::queued)
    }

    /// Takes the DATA payloads gathered so far as one run of octets.
    pub fn take_body(&mut self) -> Bytes {
        std::mem::take(&mut self.body).finish()
    }
}

/// The HTTP/3 protocol state, apart from the QUIC connection.
///
/// This is where the protocol itself lives: framing, QPACK, settings, and the
/// per-stream state. It holds no QUIC handle, so it can be driven from inside
/// the [`QUICApplication`] callbacks where the connection is only borrowed.
/// Octets go in through the `on_*_bytes` methods and come back out through the
/// `take_*` ones, leaving the caller to do the actual sending.
pub struct H3Session {
    /// Which end of the connection this is.
    role: Role,
    /// The connection's identifier.
    id: ConnectionID,
    /// The address the peer connected from, stamped on every request received.
    client: Option<std::net::SocketAddr>,
    /// The limits this connection holds itself to.
    limits: H3Limits,

    /// The settings this end advertised.
    settings_local: Settings,
    /// The reserved setting, identifier and value, sent with
    /// [`H3Session::settings_local`] when [`H3Limits::grease`] asks for one
    /// (RFC 9114 §7.2.4.1); see [`H3Session::grease`].
    grease: Option<(u64, u64)>,
    /// The settings the peer advertised, once its SETTINGS has arrived.
    settings_remote: Option<Settings>,
    /// [`H3Session::settings_remote`] as the paired [`H3Connection`] sees it.
    ///
    /// The session lives in the worker, so a handle that has to wait for the
    /// peer's SETTINGS — a client about to send an extended CONNECT, which
    /// RFC 9220 §3 forbids until the server has allowed it — learns them
    /// through this rather than by asking the worker over and over.
    settings_announced: tokio::sync::watch::Sender<Option<Settings>>,

    /// The QPACK encoder for outgoing field sections.
    encoder: Encoder,
    /// The QPACK decoder for incoming ones.
    decoder: Decoder,

    /// State for each request stream.
    streams: common::StreamMap<StreamID, StreamState>,
    /// When each blocked stream became blocked, for the timeout.
    ///
    /// Which streams are blocked, and on what, is the decoder's own
    /// bookkeeping; the wall clock is a connection concern, so it is kept
    /// here.
    blocked_since: common::StreamMap<StreamID, std::time::Instant>,
    /// Messages that are ready to be handed over: complete, or with their
    /// field section in and their body to follow.
    ready: VecDeque<Message>,
    /// Streams whose final field section has arrived and whose message has
    /// not been handed over yet; see [`H3Session::deliver`].
    undelivered: VecDeque<StreamID>,
    /// How the readers of bodies still arriving wake the worker.
    signal: std::sync::Arc<BodySignal>,

    /// An upper bound on [`H3Session::buffered`]; see [`H3Session::overbuffered`].
    buffered_bound: u64,
    /// The body octets held in memory by messages handed to the paired
    /// [`H3Connection`] and not yet taken from it; see
    /// [`H3Session::handed`].
    handed: std::sync::Arc<crate::helpers::sync::Counter>,

    /// The frames arriving on the peer's control stream.
    control: FrameReader,

    /// The next bidirectional stream this end will open.
    next_stream_id: u64,
    /// The highest request stream the peer has opened so far.
    highest_peer_stream_id: u64,
    /// How many request streams the peer has opened over the connection's
    /// lifetime, checked against [`Limits::max_requests_per_connection`].
    total_streams: u64,
    /// How many streams ended early: reset by the peer before a response was
    /// sent, or reset by this end over something the peer sent on them.
    ///
    /// See [`H3Session::spend_reset`].
    premature_resets: u32,

    /// The identifier from the GOAWAY the peer sent, once one has arrived.
    ///
    /// The peer will take no request above it, so once the streams drain the
    /// connection is done; the worker closes it and the handle reports
    /// [`Error::Closed`], exactly as HTTP/2 does when its GOAWAY drains.
    goaway: Option<u64>,
    /// The push identifier from a client's GOAWAY, at a server, once one has
    /// arrived; kept only to hold later ones to it.
    goaway_received: Option<u64>,
    /// The largest push identifier a client's MAX_PUSH_ID has allowed, at a
    /// server, once one has arrived; kept only to hold later ones to it
    /// (RFC 9114 §7.2.7), since push is never used.
    max_push_id: Option<u64>,
    /// The identifier from the GOAWAY this end sent, once one has.
    ///
    /// Requests at or above it are refused with `REQUEST_REJECTED`, which
    /// tells the peer they were not processed and may be retried elsewhere.
    goaway_sent: Option<u64>,

    /// The HTTP/3 or QPACK error code the connection is to be closed with,
    /// once a violation has decided one.
    ///
    /// [`Error`] has no room for a connection-wide code, and RFC 9114 and RFC
    /// 9204 name a specific one for nearly every violation, so the session
    /// records it here as it reports the violation, through
    /// [`H3Session::violation`], and the worker closes with it. The first
    /// violation is the one that counts.
    closing: Option<u64>,

    /// The streams that held octets when datagrams taken in during early
    /// data had been processed ([`H3Session::arrived_early`]). Whatever they
    /// carry is stamped as early data whenever it is read, so octets that
    /// arrived in 0-RTT are marked even if they are read after the handshake.
    /// Filled only while early data lasts, so bounded by the streams a
    /// client may open in it.
    early_streams: std::collections::HashSet<StreamID>,

    /// The field list an outgoing message is framed from, kept between
    /// messages so that framing one costs no list of its own.
    fields: Vec<HeaderField>,
    /// The field block an outgoing section is encoded into, kept for the same
    /// reason and given back through [`common::Buffer::reclaim_octets`].
    block: Vec<u8>,
    /// The streams an insertion has just unblocked, kept for the same reason.
    unblocked: Vec<u64>,

    /// What the transport underneath turned out to be, stamped on every
    /// message this session hands over.
    ///
    /// Shared with the [`H3Connection`] this session was paired with: QUIC only
    /// reports what it settled once the handshake completes, which happens in
    /// the worker, long after the handle has been handed to the caller. One
    /// cell means [`Connection::security`] and [`Message::security`] cannot
    /// disagree.
    security: std::sync::Arc<std::sync::Mutex<Security>>,
    /// Set once the peer's GOAWAY has stopped new requests, shared with the
    /// paired [`H3Connection`] so that [`Connection::reusable`] answers no as
    /// soon as it arrives rather than once the connection has drained.
    going_away: std::sync::Arc<std::sync::atomic::AtomicBool>,

    /// The latest PRIORITY_UPDATE for each request stream the peer has yet
    /// to open (RFC 9218 §7), at most [`H3Session::stream_ceiling`].
    early_priorities: Vec<(StreamID, Priority)>,
    /// Streams whose priority changed since the worker last applied it to
    /// the transport; see [`H3Session::take_reprioritized`].
    reprioritized: Vec<(StreamID, Priority)>,

    /// How much of [`H3Limits::max_idle_frames`] is spent; see
    /// [`H3Session::idle`].
    idle_frames: u32,
    /// Payload received and not yet turned into a refund.
    progress: u64,
    /// Until when time has been turned into refunds.
    idle_checked: std::time::Instant,
}

impl H3Session {
    /// How many of [`H3Limits::max_idle_frames`] each second of wall time
    /// buys back, as [`H2Session::IDLE_REFUNDS_PER_SECOND`] does and for the
    /// same reason: a long exchange kept alive by a `102 Processing` now and
    /// then must not add up to a flood over hours.
    ///
    /// [`H2Session::IDLE_REFUNDS_PER_SECOND`]: crate::versions::h2::H2Session::IDLE_REFUNDS_PER_SECOND
    pub const IDLE_REFUNDS_PER_SECOND: u64 = 10;

    /// A session with nothing exchanged yet.
    pub fn new(role: Role, id: ConnectionID, limits: impl Into<H3Limits>) -> Self {
        let limits: H3Limits = limits.into();
        // SETTINGS_MAX_FIELD_SECTION_SIZE tells the peer the decoder's own
        // bound (RFC 9114 §4.2.2), so it need not spend a section this end
        // will refuse.
        let settings_local =
            Settings { qpack_blocked_streams: limits.max_blocked_streams as u64, max_field_section_size: Some(limits.max_headers_size), ..Settings::default() };

        let mut decoder = Decoder::new();
        decoder.set_max_capacity(settings_local.qpack_max_table_capacity as usize);
        decoder.set_max_decoded_size(limits.max_headers_size as usize);
        decoder.set_max_instruction_size(limits.max_headers_size as usize);
        decoder.set_max_blocked_streams(limits.max_blocked_streams as usize);
        decoder.set_idle_capacity(limits.idle_capacity as usize);

        let mut encoder = Encoder::new();
        encoder.set_max_outstanding_sections(limits.max_outstanding_sections as usize);
        encoder.set_max_instruction_size(limits.max_headers_size as usize);
        encoder.set_idle_capacity(limits.idle_capacity as usize);

        if let Some(instruction) = encoder.set_capacity_limit(limits.max_encoder_table_size as usize) {
            encoder.queue(&[instruction]);
        }

        let next_stream_id = QUICStreamID::first_bidi(role);

        Self {
            role,
            id,
            client: None,
            limits,
            settings_local,
            grease: Self::grease(limits.grease),
            settings_remote: None,
            settings_announced: tokio::sync::watch::Sender::new(None),
            encoder,
            decoder,
            streams: common::StreamMap::default(),
            blocked_since: common::StreamMap::default(),
            ready: VecDeque::new(),
            undelivered: VecDeque::new(),
            signal: BodySignal::counted(),
            buffered_bound: 0,
            handed: std::sync::Arc::new(crate::helpers::sync::Counter::new(0)),
            control: FrameReader::new(limits.max_headers_size),
            next_stream_id,
            highest_peer_stream_id: 0,
            total_streams: 0,
            premature_resets: 0,
            goaway: None,
            goaway_received: None,
            max_push_id: None,
            goaway_sent: None,
            closing: None,
            early_streams: std::collections::HashSet::new(),
            fields: Vec::new(),
            block: Vec::new(),
            unblocked: Vec::new(),
            security: std::sync::Arc::new(std::sync::Mutex::new(Security::quic(None))),
            going_away: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            early_priorities: Vec::new(),
            reprioritized: Vec::new(),
            idle_frames: 0,
            progress: 0,
            idle_checked: std::time::Instant::now(),
        }
    }

    /// Attaches the address the peer connected from.
    ///
    /// QUIC knows it before the handshake runs, unlike `security`,
    /// so it needs no shared cell: the paired [`H3Connection`] takes a copy.
    pub fn with_client(mut self, client: Option<std::net::SocketAddr>) -> Self {
        self.client = client;
        self
    }

    /// Sets whether this end's SETTINGS say it takes HTTP/3 Datagrams
    /// (`SETTINGS_H3_DATAGRAM`, RFC 9297 §2.1.1), which should follow whether
    /// its QUIC transport offers datagrams at all
    /// ([`QUICConfig::enable_dgram`]): HTTP/3 Datagrams travel only in QUIC
    /// DATAGRAM frames, and drafts of RFC 9297 had a peer that receives 1
    /// without the `max_datagram_frame_size` transport parameter close the
    /// connection, which some implementations still do. On unless set, as
    /// that is.
    ///
    /// Takes effect before the session is paired with
    /// [`H3Connection::pair`].
    ///
    /// [`QUICConfig::enable_dgram`]: crate::versions::quic::QUICConfig::enable_dgram
    pub fn with_datagrams(mut self, enabled: bool) -> Self {
        self.settings_local.h3_datagram = enabled;
        self
    }

    /// Which end of the connection this is.
    pub fn role(&self) -> Role {
        self.role
    }

    /// The limits this connection holds itself to.
    pub fn limits(&self) -> &H3Limits {
        &self.limits
    }

    /// The settings this end advertised.
    pub fn settings_local(&self) -> &Settings {
        &self.settings_local
    }

    /// The settings the peer advertised, once its SETTINGS has arrived.
    pub fn settings_remote(&self) -> Option<&Settings> {
        self.settings_remote.as_ref()
    }

    /// A receiver that sees [`H3Session::settings_remote`] as soon as the
    /// peer's SETTINGS arrives, even once the session has moved into a worker.
    pub fn announced_settings(&self) -> tokio::sync::watch::Receiver<Option<Settings>> {
        self.settings_announced.subscribe()
    }

    /// The QPACK encoder for outgoing field sections.
    pub fn encoder(&self) -> &Encoder {
        &self.encoder
    }

    /// The QPACK decoder for incoming field sections.
    pub fn decoder(&self) -> &Decoder {
        &self.decoder
    }

    /// The QPACK decoder, to queue instructions for the decoder stream
    /// ([`Decoder::queue`]) beyond those the session queues itself.
    pub fn decoder_mut(&mut self) -> &mut Decoder {
        &mut self.decoder
    }

    /// What is known about a request stream, while it is held.
    pub fn stream(&self, stream_id: StreamID) -> Option<&StreamState> {
        self.streams.get(&stream_id)
    }

    /// [`H3Session::stream`], to take what has gathered on it
    /// ([`StreamState::take_body`]).
    pub fn stream_mut(&mut self, stream_id: StreamID) -> Option<&mut StreamState> {
        self.streams.get_mut(&stream_id)
    }

    /// How many request streams are held.
    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }

    /// How many request streams wait on QPACK insertions that have not
    /// arrived.
    pub fn blocked_count(&self) -> usize {
        self.blocked_since.len()
    }

    /// The identifier from the peer's GOAWAY, at a client, once one has
    /// arrived; see [`H3Session::on_goaway`].
    pub fn goaway(&self) -> Option<u64> {
        self.goaway
    }

    /// The push identifier from a client's GOAWAY, at a server, once one has
    /// arrived.
    pub fn goaway_received(&self) -> Option<u64> {
        self.goaway_received
    }

    /// The identifier from the GOAWAY this end sent, once one has.
    pub fn goaway_sent(&self) -> Option<u64> {
        self.goaway_sent
    }

    /// The code the connection is to be closed with, once a violation has
    /// decided one; see [`H3Session::violation`].
    pub fn closing(&self) -> Option<u64> {
        self.closing
    }

    /// How many request streams the peer has opened over the connection's
    /// lifetime.
    pub fn total_streams(&self) -> u64 {
        self.total_streams
    }

    /// How many streams have ended early so far; see
    /// [`H3Session::spend_reset`].
    pub fn premature_resets(&self) -> u32 {
        self.premature_resets
    }

    /// Counts one stream that ended early against
    /// [`Limits::max_premature_resets`].
    ///
    /// A stream the peer resets before a response was sent costs this end the
    /// work of starting it for nothing (rapid reset, CVE-2023-44487). A stream
    /// this end resets over something the peer sent on it costs the same, and
    /// a peer that can provoke such resets on demand imposes it just as
    /// cheaply (MadeYouReset, CVE-2025-8671): the request may already be in a
    /// handler's hands, which carries on after the stream has gone and QUIC
    /// has granted the peer a new one in its place. So both draw on this one
    /// budget, exactly as [`crate::versions::h2::H2Session::spend_reset`]
    /// does for HTTP/2, and as there it is a balance rather than a lifetime
    /// total: every stream that finishes as it should gives one back
    /// ([`H3Session::retire`]).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] once the budget is spent.
    pub fn spend_reset(&mut self) -> Result<(), Error> {
        self.premature_resets = self.premature_resets.saturating_add(1);

        if self.premature_resets > self.limits.max_premature_resets {
            let reason = format!("more than {} streams were reset before they finished", self.limits.max_premature_resets);
            return Err(Error::Limit(reason));
        }

        Ok(())
    }

    /// Counts one field section that did not advance any stream: an interim
    /// response, which a server may send any number of and each of which
    /// costs decoding and handing over.
    ///
    /// The counterpart of [`H2Session::idle`], bought back the same ways:
    /// by time ([`H3Session::decay`]) and by what does advance a stream
    /// ([`H3Session::progress`]).
    ///
    /// [`H2Session::idle`]: crate::versions::h2::H2Session::idle
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] past [`H3Limits::max_idle_frames`].
    pub fn idle(&mut self) -> Result<(), Error> {
        self.decay(std::time::Instant::now());
        self.idle_frames = self.idle_frames.saturating_add(1);

        if self.idle_frames > self.limits.max_idle_frames {
            let reason = format!("more than {} field sections arrived without advancing a stream", self.limits.max_idle_frames);
            return Err(Error::Limit(reason));
        }

        Ok(())
    }

    /// Refunds the idle budget for the time that has passed by `now`. Only
    /// whole refunds are taken, and the clock is moved on by exactly the
    /// time they account for.
    pub fn decay(&mut self, now: std::time::Instant) {
        let elapsed = now.saturating_duration_since(self.idle_checked);
        let refund = (elapsed.as_secs_f64() * Self::IDLE_REFUNDS_PER_SECOND as f64) as u64;

        if refund == 0 {
            return;
        }

        self.idle_frames = self.idle_frames.saturating_sub(u32::try_from(refund).unwrap_or(u32::MAX));
        self.idle_checked += std::time::Duration::from_secs_f64(refund as f64 / Self::IDLE_REFUNDS_PER_SECOND as f64);
    }

    /// Credits payload that arrived against the idle budget: every
    /// [`H3Limits::progress_octets`] of it buys back one, and what is left
    /// over carries on to the next call.
    pub fn progress(&mut self, octets: u64) {
        self.progress = self.progress.saturating_add(octets);

        let per_refund = self.limits.progress_octets.max(1);
        let refund = self.progress / per_refund;
        self.progress %= per_refund;
        self.idle_frames = self.idle_frames.saturating_sub(u32::try_from(refund).unwrap_or(u32::MAX));
    }

    /// The highest request stream the peer has opened so far.
    pub fn highest_peer_stream_id(&self) -> u64 {
        self.highest_peer_stream_id
    }

    /// Whether octets on `stream_id` arrived in early data; see
    /// [`H3Session::arrived_early`].
    pub fn arrived_early_on(&self, stream_id: StreamID) -> bool {
        self.early_streams.contains(&stream_id)
    }

    /// The fewest octets a field block is given room for.
    ///
    /// What [`H3Session::message_room`] falls back to before any section has
    /// been encoded and the block has a size of its own to go on.
    pub const BLOCK_FLOOR: usize = 256;

    /// How many frames one message is written as at most: a field section, a
    /// body, and a trailer section.
    pub const FRAMES_PER_MESSAGE: usize = 3;

    /// Records a connection error and the code the connection closes with.
    ///
    /// Returns the [`Error`] to report; see [`H3Session::closing`].
    pub fn violation(&mut self, code: u64, reason: impl Into<String>) -> Error {
        self.closing_with(code, Error::Protocol(reason.into()))
    }

    /// Records `code` as the one the connection closes with over `error`,
    /// and returns `error`; see [`H3Session::closing`].
    ///
    /// For a connection error that is not a protocol violation, but still
    /// has a code of its own that [`Code::of`] would not give it.
    pub fn closing_with(&mut self, code: u64, error: Error) -> Error {
        self.closing.get_or_insert(code);
        error
    }

    /// [`H3Session::violation`] for a frame the frame layer refused.
    pub fn refused(&mut self, error: FrameError) -> Error {
        self.violation(error.code, error.reason)
    }

    /// The SETTINGS frame that must lead this end's control stream: the
    /// settings this end advertised, and the reserved setting
    /// [`H3Session::grease`] chose, if any.
    pub fn control_frame(&self) -> Bytes {
        let mut parameters = self.settings_local.parameters();
        parameters.extend(self.grease);

        let mut out = BytesMut::new();
        Frame::Settings(parameters).encode_into(&mut out);
        out.freeze()
    }

    /// A reserved setting to send with this end's own (RFC 9114 §7.2.4.1),
    /// when `enabled`: an identifier [`Settings::grease`] names and a value,
    /// both chosen at random, so that a peer that gives an unknown setting
    /// meaning is found out rather than relied upon. `None` when not
    /// enabled, and when no random octets can be had, since the setting is
    /// a SHOULD and the connection is no less correct without it.
    pub fn grease(enabled: bool) -> Option<(u64, u64)> {
        if !enabled {
            return None;
        }

        let mut random = [0u8; 8];
        crate::helpers::random::Random::fill(&mut random).ok()?;
        let n = u32::from_be_bytes([random[0], random[1], random[2], random[3]]);
        let value = u32::from_be_bytes([random[4], random[5], random[6], random[7]]);
        Some((Settings::grease(n), u64::from(value)))
    }

    /// Allocates the next bidirectional stream this end may open.
    ///
    /// Clients get 0, 4, 8, ... and servers 1, 5, 9, ..., which is how QUIC
    /// keeps the two ends from colliding.
    pub fn open(&mut self) -> StreamID {
        let stream_id = StreamID(self.next_stream_id);
        self.next_stream_id += QUICStreamID::STEP;
        self.stream_entry(stream_id);
        stream_id
    }

    /// Allocates the next request stream, as [`H3Session::open`] does, once
    /// the protocol still allows one.
    ///
    /// # Errors
    ///
    /// Returns [`H3Session::unsent`] once the peer's GOAWAY has arrived: a
    /// client MUST NOT send new requests on the connection then (RFC 9114
    /// §5.2), and nothing is allocated. [`Error::Invalid`] on a server, which never
    /// opens a request stream (§6.1).
    pub fn open_request(&mut self) -> Result<StreamID, Error> {
        if self.role.is_server() {
            return Err(Error::Invalid("a server only sends on a stream the peer opened".into()));
        }
        if self.goaway.is_some() {
            return Err(Self::unsent());
        }

        Ok(self.open())
    }

    /// The error a request gets that the connection never sent, because the
    /// peer or the connection had gone by then. `H3_REQUEST_REJECTED`, as for
    /// one the peer's GOAWAY left out: it was not processed and may safely be
    /// sent again, whatever its method (RFC 9114 §4.1.1). No stream was opened
    /// for it, so the identifier it carries, zero, is none of its own.
    pub fn unsent() -> Error {
        Error::stream(StreamID(0), Code::REQUEST_REJECTED, "the connection went away before the request was sent")
    }

    /// Takes back the stream [`H3Session::open`] allocated last, which
    /// nobody learnt of. An identifier skipped would count against the
    /// peer's MAX_STREAMS for good, since opening the next one opens it too
    /// (RFC 9000 §2.1) and nothing would ever close it.
    fn unopen(&mut self, stream_id: StreamID) {
        if stream_id.0 + QUICStreamID::STEP == self.next_stream_id {
            self.next_stream_id = stream_id.0;
            self.forget(stream_id);
        }
    }

    /// The state of `stream_id`, made fresh when the stream is new.
    fn stream_entry(&mut self, stream_id: StreamID) -> &mut StreamState {
        let max_frame_size = self.limits.max_headers_size;
        self.streams.entry(stream_id).or_insert_with(|| StreamState::new(max_frame_size))
    }

    /// How many request streams may be held at once.
    ///
    /// Twice [`Limits::max_concurrent_streams`], because a stream lingers
    /// after it completes until both directions have finished, so the two
    /// generations overlap.
    pub fn stream_ceiling(&self) -> usize {
        (self.limits.max_concurrent_streams as usize).saturating_mul(2).max(2)
    }

    /// Drops all state for a stream.
    ///
    /// The encoder's sections on the stream stay outstanding: they are in the
    /// peer's hands, and the entries they name may not be evicted until the
    /// peer acknowledges or cancels them (RFC 9204 §2.1.1). Finishing with a
    /// stream on this end says nothing about that.
    pub fn forget(&mut self, stream_id: StreamID) -> Option<StreamState> {
        self.blocked_since.remove(&stream_id);
        self.decoder.cancel(stream_id.0);
        self.streams.remove(&stream_id)
    }

    /// Drops all state for a request stream that is being reset or abandoned
    /// before it was read to its end.
    ///
    /// [`H3Session::forget`], and a Stream Cancellation for the peer's
    /// encoder, which would otherwise wait forever on an acknowledgement for
    /// sections this end will never read (RFC 9204 §4.4.2). A decoder that
    /// advertised no table capacity may leave it out, since the peer can then
    /// have referenced nothing.
    pub fn abandon(&mut self, stream_id: StreamID) -> Option<StreamState> {
        let state = self.forget(stream_id);

        // Every field section the stream will carry has been decoded and
        // acknowledged; see [`Receiving::read`].
        let read = state.as_ref().is_some_and(|state| state.receiving.read());

        if !read && self.settings_local.qpack_max_table_capacity > 0 {
            self.decoder.queue(&[DecoderInstruction::StreamCancellation { stream_id: stream_id.0 }]);
        }

        state
    }

    /// Drops a stream's state if it is spent; see [`StreamState::spent`].
    ///
    /// A stream this end finished, rather than the peer stopped, ended as it
    /// should and gives one back to the budget [`H3Session::spend_reset`]
    /// draws on.
    pub fn retire(&mut self, stream_id: StreamID) {
        if self.streams.get(&stream_id).is_some_and(StreamState::spent)
            && let Some(state) = self.forget(stream_id)
            && state.sending == Sending::Finished
        {
            self.premature_resets = self.premature_resets.saturating_sub(1);
        }
    }

    /// Frames a message, returning the octets and whether the stream ends with them.
    ///
    /// # Errors
    ///
    /// As [`H3Session::frame_message`].
    pub fn encode_message(&mut self, stream_id: StreamID, message: &mut Message) -> Result<(Bytes, bool), Error> {
        let mut out = BytesMut::with_capacity(self.message_room(message));
        let fin = self.encode_message_into(stream_id, message, &mut out)?;
        Ok((out.freeze(), fin))
    }

    /// How much room a message is likely to need on the wire.
    ///
    /// The field section is the part that cannot be counted in advance, so the
    /// block the last one was encoded into stands in for it — sections on one
    /// connection are near enough alike, which is the same reason the block is
    /// kept at all — while the body is counted exactly. A buffer grown from
    /// empty reallocates on its way to an ordinary response; one that starts
    /// here does not.
    pub fn message_room(&self, message: &Message) -> usize {
        self.framing_room().saturating_add(message.body.as_ref().and_then(Body::len).unwrap_or(0))
    }

    /// [`H3Session::message_room`] without the body.
    fn framing_room(&self) -> usize {
        self.block.capacity().max(Self::BLOCK_FLOOR) + Self::FRAMES_PER_MESSAGE * 2 * Varint::len(Varint::MAXIMUM)
    }

    /// [`H3Session::encode_message`], appending to a buffer the caller owns.
    ///
    /// The buffer is rolled back to where it started if framing fails, so a
    /// failed message never leaves half a frame on the stream.
    ///
    /// # Errors
    ///
    /// As [`H3Session::frame_message`].
    pub fn encode_message_into(&mut self, stream_id: StreamID, message: &mut Message, out: &mut BytesMut) -> Result<bool, Error> {
        let start = out.len();

        match self.frame_message(stream_id, message, out) {
            Ok(fin) => Ok(fin),
            Err(error) => {
                out.truncate(start);
                Err(error)
            }
        }
    }

    /// Encodes a field section and appends it as a frame of `kind`.
    ///
    /// The list and the block are the session's own and are refilled rather
    /// than made afresh, so `gather` says what goes in them and nothing else
    /// has to know they are reused. The block shrinks again once an outsized
    /// section has gone out.
    ///
    /// # Errors
    ///
    /// Whatever `gather` returns, and [`Error::Limit`] for a section larger
    /// than the peer's `SETTINGS_MAX_FIELD_SECTION_SIZE`.
    pub fn write_block(
        &mut self,
        stream_id: StreamID,
        kind: FrameType,
        out: &mut BytesMut,
        gather: impl FnOnce(&mut Vec<HeaderField>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.fields.clear();
        gather(&mut self.fields)?;

        // Checked before it is encoded, so the QPACK state is left as it was.
        self.check_section(&self.fields)?;

        self.block.clear();
        self.encoder.encode_into(&mut self.block, stream_id.0, &self.fields);
        Frame::write(kind, &self.block, out);

        let idle = self.limits.idle_capacity as usize;
        common::Buffer::reclaim_octets(&mut self.block, idle);

        Ok(())
    }

    /// Checks that the peer accepts a field section of this size: one past
    /// its `SETTINGS_MAX_FIELD_SECTION_SIZE` should not be sent (RFC 9114
    /// §4.2.2).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] when it does not.
    pub fn check_section(&self, fields: &[HeaderField]) -> Result<(), Error> {
        let Some(max) = self.settings_remote.as_ref().and_then(|settings| settings.max_field_section_size) else {
            return Ok(());
        };

        let size = HeaderField::section_size(fields);
        if size > max {
            return Err(Error::Limit(format!("a field section of {size} octets exceeds the {max} the peer accepts")));
        }

        Ok(())
    }

    /// Frames a message into HEADERS, DATA and trailing HEADERS.
    ///
    /// Any QPACK instructions the field sections need are queued for the
    /// encoder stream. Returns whether the stream ends here, which it does
    /// unless the message opens a tunnel or is an interim (1xx) response, which
    /// the final response follows on the same stream (RFC 9114 §4.1).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the body is a [`Body::File`], which
    /// must be read before it reaches here, and otherwise as
    /// [`Message::compress`] and [`common::Fields::of`].
    pub fn frame_message(&mut self, stream_id: StreamID, message: &mut Message, out: &mut BytesMut) -> Result<bool, Error> {
        self.frame_message_with(stream_id, message, out, |out, body| Frame::write(FrameType::Data, &body, out))
    }

    /// [`H3Session::frame_message`], leaving it to `place` to put a body held
    /// in memory after the field section as a DATA frame, so that a large one
    /// need not be copied.
    ///
    /// Whatever can fail does so before anything is encoded: after an error
    /// neither `out` nor the QPACK state holds any of the message.
    ///
    /// # Errors
    ///
    /// As [`H3Session::frame_message`].
    pub fn frame_message_with(
        &mut self,
        stream_id: StreamID,
        message: &mut Message,
        out: &mut BytesMut,
        place: impl FnOnce(&mut BytesMut, Bytes),
    ) -> Result<bool, Error> {
        // RFC 9218 §8: a server's own `Priority` field overrides the
        // parameters it names, and keeps the client's for the rest.
        if self.role.is_server()
            && message.is_response()
            && !message.is_informational()
            && let Some(state) = self.streams.get_mut(&stream_id)
            && let Some(merged) = state.priority.merged_from(&message.headers)
        {
            state.priority = merged;
            Self::note(&mut self.reprioritized, stream_id, state.scheduled());
        }

        // RFC 9110 §6.5.1: checked before anything is encoded, so a refused
        // trailer section leaves the QPACK state and the stream untouched,
        // exactly as HTTP/2 refuses it before opening a stream.
        if let Some(trailers) = &message.trailers {
            common::Fields::check_trailers(trailers)?;
        }

        let accepted = message.is_response().then(|| self.streams.get(&stream_id)?.accepted).flatten();
        message.compress_with(accepted, &self.limits.encoder)?;

        // A message that ends at its field section carries neither DATA nor a
        // trailer section, whatever the caller attached: RFC 9112 §6.3 for the
        // `HEAD` case, and the status itself for the rest.
        let framed = !message.is_bodyless(self.streams.get(&stream_id).and_then(|state| state.method));

        // A body read as it is sent is left on the message for the caller to
        // take, and follows as DATA a piece at a time; only its length is
        // settled here, where the field section is.
        let streaming = framed && matches!(message.body, Some(Body::Stream(_)));

        message.measure_stream()?;
        message.check_length(framed)?;

        let message = &*message;
        let body = match message.body.as_ref().filter(|_| framed && !streaming) {
            Some(body) => body.inline().ok_or_else(|| Error::Protocol("a file body must be opened before HTTP/3 encoding".into()))?,
            None => Bytes::new(),
        };
        let trailers = message.trailers.as_ref().filter(|trailers| framed && !streaming && !trailers.is_empty());
        if let Some(trailers) = trailers {
            self.check_section(trailers.fields())?;
        }

        self.write_block(stream_id, FrameType::Headers, out, |fields| common::Fields::write(message, fields))?;

        if !body.is_empty() {
            place(out, body);
        }

        if let Some(trailers) = trailers {
            self.write_block(stream_id, FrameType::Headers, out, |fields| {
                fields.extend_from_slice(trailers.fields());
                Ok(())
            })?;
        }

        let state = self.stream_entry(stream_id);
        if message.is_request() {
            state.method = message.method;
            state.extended = Some(crate::tunnel::Tunnel::requested_by(Version::V3_0, message.method, &message.headers).is_some());
        }

        state.answered |= message.is_response() && !message.is_informational();

        let open = message.opens_tunnel(state.method) || message.is_informational() || streaming;

        if !state.sending.done() {
            state.sending = match (streaming, open) {
                (true, _) => Sending::Streaming,
                (false, true) => Sending::Open,
                (false, false) => Sending::Finished,
            };
        }

        Ok(!open)
    }

    /// Takes in octets from the peer's QPACK encoder stream, and returns the
    /// failures of the request streams they unblocked.
    ///
    /// The decoder buffers and applies the instructions itself; what is done
    /// here is the connection's part — advancing every stream that was
    /// blocked on the insertions that just arrived. A stream that fails as it
    /// advances fails alone: its [`Error::Stream`] is handed back for the
    /// caller to reset that stream with, and the rest are still advanced. The
    /// encoder stream itself is critical (RFC 9204 §4.2) and is never the one
    /// to reset.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] when a single instruction grows past
    /// [`Limits::max_headers_size`], a `QPACK_ENCODER_STREAM_ERROR`
    /// violation when an instruction will not decode or apply (RFC 9204
    /// §4.3), and otherwise what [`H3Session::advance`] returns that
    /// concerns the whole connection.
    pub fn on_encoder_bytes(&mut self, bytes: &[u8]) -> Result<Vec<Error>, Error> {
        if let Err(err) = self.decoder.on_encoder_stream(bytes) {
            return Err(match err {
                qpack::Error::InstructionTooLarge => Error::Limit(format!("an encoder instruction exceeds {} octets", self.limits.max_headers_size)),
                err => self.violation(Code::QPACK_ENCODER_STREAM_ERROR, format!("qpack: {err}")),
            });
        }

        let mut failed = Vec::new();
        if self.blocked_since.is_empty() {
            return Ok(failed);
        }

        let mut unblocked = std::mem::take(&mut self.unblocked);
        unblocked.clear();
        self.decoder.unblocked_into(&mut unblocked);

        let mut advanced = Ok(());
        for stream_id in &unblocked {
            match self.advance(StreamID(*stream_id)) {
                Ok(()) => {}
                Err(error @ Error::Stream { .. }) => failed.push(error),
                Err(error) => {
                    advanced = Err(error);
                    break;
                }
            }
        }

        self.unblocked = unblocked;
        advanced.map(|()| failed)
    }

    /// Takes in octets from the peer's QPACK decoder stream.
    ///
    /// Acknowledgements here are what free the encoder to reference more of
    /// its table.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] when a single instruction grows past
    /// [`Limits::max_headers_size`], and a `QPACK_DECODER_STREAM_ERROR`
    /// violation when one will not decode or is not one a working decoder
    /// could send (RFC 9204 §4.4).
    pub fn on_decoder_bytes(&mut self, bytes: &[u8]) -> Result<(), Error> {
        match self.encoder.on_decoder_stream(bytes) {
            Ok(()) => Ok(()),
            Err(qpack::Error::InstructionTooLarge) => Err(Error::Limit(format!("a decoder instruction exceeds {} octets", self.limits.max_headers_size))),
            Err(err) => Err(self.violation(Code::QPACK_DECODER_STREAM_ERROR, format!("qpack: {err}"))),
        }
    }

    /// Takes in octets from the peer's control stream.
    ///
    /// GOAWAY is recorded on [`H3Session::goaway`], so the worker can close
    /// the connection once the remaining streams drain. A server ignores
    /// MAX_PUSH_ID, since it never pushes. A frame of unknown type is
    /// skipped as it arrives, however long it is (RFC 9114 §9), unless it
    /// leads the stream.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] for a known frame longer than
    /// [`Limits::max_headers_size`], refused from its header, and a violation
    /// (RFC 9114 §6.2.1 and §7.2) when the stream does not open with SETTINGS
    /// (`MISSING_SETTINGS`), when a second SETTINGS arrives or a frame
    /// appears that does not belong on the control stream
    /// (`FRAME_UNEXPECTED`), when CANCEL_PUSH names a push that cannot exist
    /// (`ID_ERROR`), and otherwise as [`FrameReader::next_piece`],
    /// [`Settings::set`] and [`H3Session::on_goaway`].
    pub fn on_control_bytes(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.control.feed(bytes);

        loop {
            let piece = match self.control.next_piece() {
                Ok(Some(piece)) => piece,
                Ok(None) => return Ok(()),
                Err(error) if error.code == Code::EXCESSIVE_LOAD => return Err(Error::Limit(error.reason)),
                Err(error) => return Err(self.refused(error)),
            };

            // Judged from the frame's header, so a frame of unknown type
            // leading the stream is as much a missing SETTINGS as any other.
            if self.settings_remote.is_none() && !matches!(piece, FramePiece::Frame(Frame::Settings(_))) {
                return Err(self.violation(Code::MISSING_SETTINGS, "the control stream did not open with SETTINGS"));
            }

            let frame = match piece {
                FramePiece::Frame(frame) => frame,
                FramePiece::Unknown(_) => continue,
                FramePiece::Data(_) => return Err(self.violation(Code::FRAME_UNEXPECTED, "DATA arrived on the control stream")),
            };

            match frame {
                Frame::Settings(parameters) => {
                    if self.settings_remote.is_some() {
                        return Err(self.violation(Code::FRAME_UNEXPECTED, "a second SETTINGS frame arrived on the control stream"));
                    }
                    let mut settings = Settings::peer();
                    for (id, value) in parameters {
                        if let Err(error) = settings.set(id, value) {
                            return Err(self.refused(error));
                        }
                    }
                    self.apply_peer_settings(settings);
                }
                Frame::GoAway { id } => self.on_goaway(id)?,
                Frame::PriorityUpdate { push, id, value } => self.on_priority_update(push, id, &value)?,
                Frame::MaxPushID { push_id } if self.role.is_server() => self.on_max_push_id(push_id)?,
                Frame::MaxPushID { .. } => {
                    return Err(self.violation(Code::FRAME_UNEXPECTED, "a server sent MAX_PUSH_ID"));
                }
                // Push is never used: a client never advertises a push
                // identifier and a server never promises one, so whichever
                // end this is, the push being cancelled cannot exist.
                Frame::CancelPush { .. } => {
                    return Err(self.violation(Code::ID_ERROR, "CANCEL_PUSH names a push that was never allowed or promised"));
                }
                _ => return Err(self.violation(Code::FRAME_UNEXPECTED, "an unexpected frame arrived on the control stream")),
            }
        }
    }

    /// Takes in a client's MAX_PUSH_ID, at a server.
    ///
    /// Push is never used, so the frame allows nothing here; it is only held
    /// to never shrinking.
    ///
    /// # Errors
    ///
    /// Returns an `ID_ERROR` violation when `push_id` is smaller than one
    /// received before (RFC 9114 §7.2.7).
    pub fn on_max_push_id(&mut self, push_id: u64) -> Result<(), Error> {
        if self.max_push_id.is_some_and(|earlier| push_id < earlier) {
            return Err(self.violation(Code::ID_ERROR, format!("MAX_PUSH_ID shrank to {push_id}")));
        }

        self.max_push_id = Some(push_id);
        Ok(())
    }

    /// Takes in a PRIORITY_UPDATE from the peer's control stream (RFC 9218
    /// §7.2).
    ///
    /// The update applies at once to a stream that is open, waits for one
    /// the peer has yet to open (§7: the latest one only, and no more than
    /// [`H3Session::stream_ceiling`] streams' worth, past which an update is
    /// dropped as the hint it is), and is discarded for one that has closed.
    /// A value that does not parse leaves the defaults.
    ///
    /// # Errors
    ///
    /// Returns a `FRAME_UNEXPECTED` violation at a client, which a server
    /// never sends one to, and an `ID_ERROR` one for a push (none is ever
    /// promised) or for an identifier that is not a client-initiated
    /// bidirectional stream (§7.2).
    pub fn on_priority_update(&mut self, push: bool, id: u64, value: &[u8]) -> Result<(), Error> {
        if self.role.is_client() {
            return Err(self.violation(Code::FRAME_UNEXPECTED, "a server sent PRIORITY_UPDATE"));
        }

        if push {
            return Err(self.violation(Code::ID_ERROR, "PRIORITY_UPDATE names a push that was never promised"));
        }

        if !(QUICStreamID::is_bidi(id) && QUICStreamID::client_initiated(id)) {
            return Err(self.violation(Code::ID_ERROR, format!("PRIORITY_UPDATE names {id}, which is not a request stream")));
        }

        let stream_id = StreamID(id);
        let priority = Priority::parse(value);

        if let Some(state) = self.streams.get_mut(&stream_id) {
            state.priority = priority;
            state.reprioritized = true;
            Self::note(&mut self.reprioritized, stream_id, state.scheduled());
            return Ok(());
        }

        let unopened = id > self.highest_peer_stream_id || self.total_streams == 0;
        if !unopened {
            return Ok(());
        }

        let ceiling = self.stream_ceiling();
        match self.early_priorities.iter().position(|(waiting, _)| *waiting == stream_id) {
            Some(index) => self.early_priorities[index].1 = priority,
            None if self.early_priorities.len() < ceiling => self.early_priorities.push((stream_id, priority)),
            None => {}
        }
        Ok(())
    }

    /// Changes where the response on a stream stands in line, as a server
    /// overriding the client's signal does (RFC 9218 §8). Returns whether the
    /// stream was there to change.
    pub fn prioritize(&mut self, stream_id: StreamID, priority: Priority) -> bool {
        let priority = Priority::new(priority.urgency, priority.incremental);
        match self.streams.get_mut(&stream_id) {
            Some(state) => {
                state.priority = priority;
                Self::note(&mut self.reprioritized, stream_id, state.scheduled());
                true
            }
            None => false,
        }
    }

    /// The streams whose priority changed since this was last asked, for the
    /// worker to hand on to the transport, which does the scheduling.
    pub fn take_reprioritized(&mut self) -> Vec<(StreamID, Priority)> {
        std::mem::take(&mut self.reprioritized)
    }

    /// Records that `stream_id` is now at `priority`, once however often it
    /// changes before the worker applies it.
    fn note(changed: &mut Vec<(StreamID, Priority)>, stream_id: StreamID, priority: Priority) {
        match changed.iter_mut().find(|(held, _)| *held == stream_id) {
            Some(entry) => entry.1 = priority,
            None => changed.push((stream_id, priority)),
        }
    }

    /// Marks `streams` as holding octets that arrived in early data, so a
    /// message on any of them reports [`Security::early_data`] however late
    /// it is read.
    ///
    /// Only request streams are kept: a control or QPACK stream carries no
    /// message to stamp.
    pub fn arrived_early(&mut self, streams: impl Iterator<Item = u64>) {
        self.early_streams.extend(streams.filter(|id| crate::versions::quic::QUICStreamID::is_bidi(*id)).map(StreamID));
    }

    /// Records a GOAWAY from the peer.
    ///
    /// # Errors
    ///
    /// Returns an `ID_ERROR` violation when a server's GOAWAY names anything
    /// but a client-initiated bidirectional stream (RFC 9114 §7.2.6), or when
    /// the identifier is larger than one received before (§5.2).
    pub fn on_goaway(&mut self, id: u64) -> Result<(), Error> {
        if self.role.is_client() && !(QUICStreamID::is_bidi(id) && QUICStreamID::client_initiated(id)) {
            return Err(self.violation(Code::ID_ERROR, format!("GOAWAY names {id}, which is not a request stream")));
        }

        if self.goaway.or(self.goaway_received).is_some_and(|earlier| id > earlier) {
            return Err(self.violation(Code::ID_ERROR, format!("GOAWAY grew to {id}")));
        }

        // RFC 9114 §5.2: a client's GOAWAY names a push identifier. Push is
        // never enabled here, so it says nothing about the requests this
        // server is answering, and nothing is wound down for it; it is only
        // held to never growing.
        if self.role.is_server() {
            self.goaway_received = Some(id);
            return Ok(());
        }

        self.goaway = Some(id);
        self.going_away.store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    /// Adopts the peer's settings, and sizes the QPACK encoder table to match.
    ///
    /// Until this happens the encoder has no dynamic table at all, so every
    /// field goes out as a literal or a static reference. What the peer permits
    /// is a ceiling and not an instruction: the table settles at the smaller of
    /// it and [`Limits::max_encoder_table_size`], which is this end's own.
    pub fn apply_peer_settings(&mut self, settings: Settings) {
        let permitted = usize::try_from(settings.qpack_max_table_capacity).unwrap_or(usize::MAX);
        if let Some(instruction) = self.encoder.set_max_capacity(permitted) {
            self.encoder.queue(&[instruction]);
        }

        self.settings_remote = Some(settings);
        self.settings_announced.send_replace(Some(settings));
    }

    /// Takes in octets from a request stream.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Stream`] when the connection is holding more than
    /// [`H3Session::stream_ceiling`] streams or one stream's unparsed data
    /// goes past [`Limits::max_message_size`] — either resets that stream and
    /// leaves the connection running — and [`Error::Limit`] when the
    /// connection as a whole goes past
    /// [`Limits::max_connection_buffer_size`]. Otherwise as
    /// [`H3Session::advance`].
    pub fn on_stream_bytes(&mut self, stream_id: StreamID, bytes: &[u8], fin: bool) -> Result<(), Error> {
        self.admit(stream_id)?;
        self.stream_entry(stream_id).frames.feed(bytes);
        self.on_stream_received(stream_id, bytes.len(), fin)
    }

    /// Takes in a stream the peer has opened, the first time octets arrive
    /// on it; does nothing for one already held.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Stream`] when the connection is already holding
    /// [`H3Session::stream_ceiling`] streams, which resets that stream and
    /// leaves the connection running.
    pub fn admit(&mut self, stream_id: StreamID) -> Result<(), Error> {
        if self.streams.contains_key(&stream_id) {
            return Ok(());
        }

        if self.streams.len() >= self.stream_ceiling() {
            let reason = format!("more than {} streams are held open at once", self.stream_ceiling());
            return Err(Error::stream(stream_id, Code::EXCESSIVE_LOAD, reason));
        }

        self.total_streams += 1;
        self.highest_peer_stream_id = self.highest_peer_stream_id.max(stream_id.0);

        // An update that came first stands (RFC 9218 §7); those for
        // streams below the highest opened will never apply.
        let waiting = self.early_priorities.iter().position(|(waiting, _)| *waiting == stream_id).map(|index| self.early_priorities.swap_remove(index).1);
        let highest = self.highest_peer_stream_id;
        self.early_priorities.retain(|(held, _)| held.0 > highest);

        let state = self.stream_entry(stream_id);
        if let Some(priority) = waiting {
            state.priority = priority;
            state.reprioritized = true;
            let scheduled = state.scheduled();
            Self::note(&mut self.reprioritized, stream_id, scheduled);
        }
        Ok(())
    }

    /// Accounts for `received` octets already placed in a held stream's frame
    /// reader — by [`H3Session::on_stream_bytes`], or read into it straight
    /// off the transport ([`FrameReader::feed_with`]) — and parses what they
    /// complete.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Stream`] when the stream's unparsed data goes past
    /// [`Limits::max_message_size`], which resets that stream, and
    /// [`Error::Limit`] when the connection as a whole goes past
    /// [`Limits::max_connection_buffer_size`]. Otherwise as
    /// [`H3Session::advance`]. A stream that is not held is not an error.
    pub fn on_stream_received(&mut self, stream_id: StreamID, received: usize, fin: bool) -> Result<(), Error> {
        let early = self.early_streams.contains(&stream_id);
        let Some(state) = self.streams.get_mut(&stream_id) else {
            return Ok(());
        };

        state.early |= early && received > 0;
        if fin {
            state.eof = true;
        }
        self.buffered_bound = self.buffered_bound.saturating_add(received as u64);

        if self.overbuffered() {
            let limit = self.limits.max_connection_buffer_size;
            return Err(Error::Limit(format!("buffered messages exceed {limit} octets")));
        }

        self.advance(stream_id)?;

        // Only bytes still waiting to be parsed count here. Counting the
        // entire read would charge frame headers only on coalesced reads.
        let limit = self.limits.max_message_size;
        if self.streams.get(&stream_id).is_some_and(|state| state.unparsed() > limit) {
            let reason = format!("unparsed stream data exceeds {limit} octets");
            return Err(Error::stream(stream_id, Code::EXCESSIVE_LOAD, reason));
        }
        Ok(())
    }

    /// How much unparsed and unread data the connection is holding.
    ///
    /// Counts every stream's unparsed octets and gathered body, and the
    /// bodies held in memory by messages that have completed but not yet been
    /// taken by the caller, whether still here or already handed to the
    /// paired [`H3Connection`] ([`H3Session::handed`]): a caller that stops
    /// receiving must not let the connection go on taking in octets that are
    /// only moved out of a stream, never let go of. The shared queue count
    /// includes unread pieces even after the stream ends or is reset.
    pub fn buffered(&self) -> u64 {
        let streams: u64 = self.streams.values().map(|state| state.unparsed() + state.body.len() as u64).sum();
        let ready: u64 = self.ready.iter().map(Self::held_octets).sum();

        streams + ready + self.handed.load() + self.signal.queued()
    }

    /// The body octets `message` holds in memory: a body of
    /// [`Body::Data`] or [`Body::Text`], and nothing for one read as it
    /// arrives, which its stream counts.
    pub fn held_octets(message: &Message) -> u64 {
        match &message.body {
            Some(Body::Data(data)) => data.len() as u64,
            Some(Body::Text(text)) => text.len() as u64,
            _ => 0,
        }
    }

    /// The count of body octets held by messages handed to the paired
    /// [`H3Connection`] and not yet taken from it, shared with it: the
    /// worker adds as it hands a message over
    /// ([`H3Worker::deliver_ready`]), the handle takes off as it is
    /// received.
    pub fn handed(&self) -> &std::sync::Arc<crate::helpers::sync::Counter> {
        &self.handed
    }

    /// Whether the connection is holding more than
    /// [`Limits::max_connection_buffer_size`] across all of its streams.
    ///
    /// [`H3Session::buffered`] walks every stream, and this is asked on every
    /// read, which would make one pass over the connection's streams cost a
    /// walk per stream. So `buffered_bound` is kept instead: it
    /// grows with every octet taken in and is never reduced as octets are
    /// parsed away, so it can read high but never low. The exact sum is taken
    /// only once the bound reaches the ceiling, which is at most once per
    /// ceiling's worth of octets rather than once per read.
    pub fn overbuffered(&mut self) -> bool {
        let limit = self.limits.max_connection_buffer_size;

        if self.buffered_bound <= limit {
            return false;
        }

        self.buffered_bound = self.buffered();
        self.buffered_bound > limit
    }

    /// The error a field block that will not decode on `stream_id` stands for.
    ///
    /// A section too large to decode costs only its stream; anything else
    /// means the peer's encoder is broken, which RFC 9204 §2.2 makes a
    /// `QPACK_DECOMPRESSION_FAILED` connection error.
    pub fn undecodable(&mut self, stream_id: StreamID, err: qpack::Error) -> Error {
        match err {
            qpack::Error::DecodedSizeExceeded => {
                let reason = format!("field section decodes past {} octets", self.limits.max_headers_size);
                Error::stream(stream_id, Code::EXCESSIVE_LOAD, reason)
            }
            err => self.violation(Code::QPACK_DECOMPRESSION_FAILED, format!("qpack: {err}")),
        }
    }

    /// Parses as far as it can on one stream, and delivers the message if it
    /// completes.
    ///
    /// Stops without error when the stream is QPACK-blocked, leaving the block
    /// held in `pending` to be retried once the encoder stream
    /// catches up. A body is taken in as its octets arrive, without waiting
    /// for the DATA frame carrying it to end. A tunnel goes on being parsed:
    /// its octets arrive in DATA frames like any body (RFC 9114 §4.4), and
    /// gather in `body` for the worker to relay. A frame of
    /// unknown type is skipped as it arrives (§9).
    ///
    /// # Errors
    ///
    /// Returns a `FRAME_UNEXPECTED` violation for a frame out of sequence —
    /// DATA before HEADERS, HEADERS or DATA after the trailers, HEADERS on a
    /// tunnel, a control frame on a request stream (RFC 9114 §4.1, §4.4,
    /// §7.2) — and for PUSH_PROMISE at a server (§7.2.5), an `ID_ERROR`
    /// violation for PUSH_PROMISE at a client that never allowed a push
    /// (§4.6), and a `FRAME_ERROR` violation for a stream that ends inside a
    /// frame (§7.1). Returns [`Error::Stream`] when a field section is longer
    /// than [`Limits::max_headers_size`], when the body or the message
    /// (compressed field sections and DATA) goes past its limit,
    /// when the body disagrees with `Content-Length` (§4.1.2), or the stream
    /// ends with no field section at all, and otherwise as
    /// [`H3Session::undecodable`], [`H3Session::absorb_headers`] and
    /// [`FrameReader::next_piece`].
    pub fn advance(&mut self, stream_id: StreamID) -> Result<(), Error> {
        loop {
            if let Some(block) = self.streams.get_mut(&stream_id).and_then(|state| state.pending.take()) {
                match self.decode_block(stream_id, block)? {
                    true => continue,
                    false => return Ok(()),
                }
            }

            let Some(state) = self.streams.get_mut(&stream_id) else {
                return Ok(());
            };

            let piece = match state.frames.next_piece() {
                Ok(Some(piece)) => piece,
                Ok(None) if state.eof && !state.frames.at_boundary() => {
                    return Err(self.violation(Code::FRAME_ERROR, "the stream ended inside a frame"));
                }
                Ok(None) if state.eof => break,
                Ok(None) => return Ok(()),
                Err(error) if error.code == Code::EXCESSIVE_LOAD => {
                    return Err(Error::stream(stream_id, Code::EXCESSIVE_LOAD, error.reason));
                }
                Err(error) => return Err(self.refused(error)),
            };

            match piece {
                FramePiece::Unknown(_) => {}

                FramePiece::Frame(Frame::Headers(block)) => {
                    if matches!(state.receiving, Receiving::Tunnel) || state.trailed {
                        return Err(self.violation(Code::FRAME_UNEXPECTED, "HEADERS arrived after the stream's last field section"));
                    }

                    // Charge each block once, even if QPACK must retry it.
                    let limit = self.limits.max_message_size;
                    let size = block.len() as u64;
                    if size > limit.saturating_sub(state.head).saturating_sub(state.received) {
                        return Err(Error::stream(stream_id, Code::EXCESSIVE_LOAD, format!("message exceeds {limit} octets")));
                    }
                    state.head += size;
                    if !self.decode_block(stream_id, block)? {
                        return Ok(());
                    }
                }

                // A reader never hands on a whole DATA frame; the pattern is
                // only here so that every frame is accounted for.
                FramePiece::Data(data) | FramePiece::Frame(Frame::Data(data)) => {
                    if state.trailed || matches!(state.receiving, Receiving::Head | Receiving::Delivered) {
                        return Err(self.violation(Code::FRAME_UNEXPECTED, "DATA arrived outside a message body"));
                    }

                    // A feed wakes its reader immediately. Check the whole
                    // piece before making any of it visible to that reader.
                    let size = data.len() as u64;
                    let tunnel = matches!(state.receiving, Receiving::Tunnel);
                    let prior = if tunnel { state.body.len() as u64 } else { state.received };
                    let limit = self.limits.max_message_body_size;
                    if size > limit.saturating_sub(prior) {
                        return Err(Error::stream(stream_id, Code::EXCESSIVE_LOAD, format!("body exceeds {limit} octets")));
                    }
                    if !tunnel {
                        let received = state.received + size;
                        if let Some(expected) = state.expected.filter(|expected| received > *expected) {
                            let reason = format!("DATA runs past the {expected} octets Content-Length declared");
                            return Err(Error::stream(stream_id, Code::MESSAGE_ERROR, reason));
                        }
                        let limit = self.limits.max_message_size;
                        if received > limit.saturating_sub(state.head) {
                            return Err(Error::stream(stream_id, Code::EXCESSIVE_LOAD, format!("message exceeds {limit} octets")));
                        }
                        state.received = received;
                    }

                    match state.receiving.feed() {
                        Some(feed) => {
                            feed.push(data);
                        }
                        None => state.body.push(data),
                    }
                    self.progress(size);
                }

                // RFC 9218 §7.2: PRIORITY_UPDATE belongs on the control
                // stream alone, and anywhere else is H3_FRAME_UNEXPECTED.
                FramePiece::Frame(
                    Frame::Settings(_) | Frame::GoAway { .. } | Frame::MaxPushID { .. } | Frame::CancelPush { .. } | Frame::PriorityUpdate { .. },
                ) => {
                    return Err(self.violation(Code::FRAME_UNEXPECTED, "a control frame arrived on a request stream"));
                }

                FramePiece::Frame(Frame::PushPromise { .. }) if self.role.is_server() => {
                    return Err(self.violation(Code::FRAME_UNEXPECTED, "a client sent PUSH_PROMISE"));
                }

                FramePiece::Frame(Frame::PushPromise { .. }) => {
                    return Err(self.violation(Code::ID_ERROR, "PUSH_PROMISE arrived with no push identifier allowed"));
                }
            }
        }

        let state = self.streams.get_mut(&stream_id).ok_or(Error::Closed)?;
        if state.receiving.read() {
            self.retire(stream_id);
            return Ok(());
        }

        // The body ends here, whole only if it adds up to what
        // Content-Length declared (RFC 9114 §4.1.2).
        if let Some(expected) = state.expected.filter(|expected| state.received != *expected) {
            let reason = format!("the body carried {} octets where Content-Length declared {expected}", state.received);
            return Err(Error::stream(stream_id, Code::MESSAGE_ERROR, reason));
        }

        match std::mem::replace(&mut state.receiving, Receiving::Delivered) {
            // A message handed over already: its reader is told the body ended.
            Receiving::Handed { feed, trailers } => {
                if let Some(feed) = feed {
                    feed.finish(trailers);
                }
            }

            Receiving::Body(mut message) => {
                if !state.body.is_empty() {
                    message.body = Some(Body::Data(state.take_body()));
                }
                self.ready.push_back(message);
            }

            receiving @ (Receiving::Head | Receiving::Tunnel | Receiving::Delivered) => {
                state.receiving = receiving;
                return Err(Error::stream(stream_id, Code::REQUEST_INCOMPLETE, "the stream carried no complete message"));
            }
        }

        self.retire(stream_id);
        Ok(())
    }

    /// Decodes a field section that arrived on `stream_id` and folds it into
    /// the stream, as [`H3Session::absorb_headers`] does.
    ///
    /// Returns `false` when the section waits on encoder instructions that
    /// have not arrived (RFC 9204 §2.1.2): it is held in
    /// `pending` to be tried again, and the stream counts as
    /// blocked from the first time it was.
    ///
    /// # Errors
    ///
    /// As [`H3Session::undecodable`] and [`H3Session::absorb_headers`].
    pub fn decode_block(&mut self, stream_id: StreamID, block: Bytes) -> Result<bool, Error> {
        match self.decoder.decode(stream_id.0, &block) {
            Ok((fields, acknowledgment)) => {
                if let Some(acknowledgment) = acknowledgment {
                    self.decoder.queue(&[acknowledgment]);
                }
                self.blocked_since.remove(&stream_id);
                self.absorb_headers(stream_id, fields)?;
                Ok(true)
            }
            Err(qpack::Error::Blocked) => {
                let state = self.streams.get_mut(&stream_id).ok_or(Error::Closed)?;
                state.pending = Some(block);
                self.blocked_since.entry(stream_id).or_insert_with(std::time::Instant::now);
                Ok(false)
            }
            Err(err) => Err(self.undecodable(stream_id, err)),
        }
    }

    /// Folds a decoded field section into the stream's message.
    ///
    /// The first final section becomes the message; a second becomes its
    /// trailers. An interim (1xx) response is delivered at once and leaves
    /// the stream waiting for the final one, as HTTP/2 does. A section that
    /// opens a tunnel is delivered at once, and the stream turns to relaying
    /// DATA.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Stream`] when the section carries more than
    /// [`Limits::max_header_count`] fields, when a trailer section carries a
    /// pseudo-header, when a request reaches a client or a response a server,
    /// when `Content-Length` is malformed, and when
    /// [`common::Fields::into_message`] rejects the message; and
    /// [`Error::Limit`] as [`H3Session::idle`] for an interim response too
    /// many.
    pub fn absorb_headers(&mut self, stream_id: StreamID, fields: Vec<HeaderField>) -> Result<(), Error> {
        if fields.len() > self.limits.max_header_count as usize {
            let reason = format!("more than {} header fields", self.limits.max_header_count);
            return Err(Error::stream(stream_id, Code::EXCESSIVE_LOAD, reason));
        }

        let id = self.id.clone();
        let client = self.client;
        let role = self.role;
        let state = self.streams.get_mut(&stream_id).ok_or(Error::Closed)?;

        if matches!(state.receiving, Receiving::Body(_) | Receiving::Handed { .. }) {
            let trailers = common::Fields::into_trailers(fields).map_err(|err| err.on_stream(stream_id, Code::MESSAGE_ERROR))?;
            match &mut state.receiving {
                Receiving::Body(message) => message.trailers = Some(trailers),
                Receiving::Handed { trailers: held, .. } => *held = Some(trailers),
                _ => {}
            }
            state.trailed = true;
            return Ok(());
        }

        let mut message = common::Fields::into_message(fields, Version::V3_0).map_err(|err| err.on_stream(stream_id, Code::MESSAGE_ERROR))?;

        if message.is_request() != role.is_server() {
            return Err(Error::stream(stream_id, Code::MESSAGE_ERROR, "the field section is neither a request to a server nor a response to a client"));
        }

        message.stream_id = Some(stream_id);
        message.stamp(id, client, Lock::on(&self.security).clone());
        message.security.early_data |= state.early;

        if message.is_request() {
            state.method = message.method;
            state.extended = Some(crate::tunnel::Tunnel::requested_by(Version::V3_0, message.method, &message.headers).is_some());
            state.accepted = message.accepted();

            if !state.reprioritized {
                state.priority = Priority::of(&message.headers);
            }
            Self::note(&mut self.reprioritized, stream_id, state.scheduled());
        }

        if message.is_informational() {
            self.ready.push_back(message);
            return self.idle();
        }

        if message.opens_tunnel(state.method) {
            state.receiving = Receiving::Tunnel;
            self.ready.push_back(message);
            self.progress(self.limits.progress_octets);
            return Ok(());
        }

        // RFC 9114 §4.1.2: a message that never has content may carry a
        // Content-Length it does not carry out — a response to HEAD, a 204,
        // a 304 — but must carry no content in DATA.
        state.expected = if message.is_bodyless(state.method) {
            Some(0)
        } else {
            common::Fields::content_length(&message.headers).map_err(|err| err.on_stream(stream_id, Code::MESSAGE_ERROR))?
        };

        state.receiving = Receiving::Body(message);
        self.undelivered.push_back(stream_id);
        // A final field section is a stream advanced, so it buys back one.
        self.progress(self.limits.progress_octets);
        Ok(())
    }

    /// Hands over every message whose final field section has arrived and
    /// whose body is still arriving, with an [`IncomingBody`] to read the
    /// body through.
    ///
    /// Called once the octets in hand have been processed, so that a message
    /// that arrived whole in one pass — most small ones — is handed over with
    /// its body in memory, by [`H3Session::advance`], and only a body still
    /// arriving is read as it comes.
    ///
    /// [`IncomingBody`]: crate::body::IncomingBody
    pub fn deliver(&mut self) {
        while let Some(stream_id) = self.undelivered.pop_front() {
            let signal = self.signal.clone();
            let Some(state) = self.streams.get_mut(&stream_id) else {
                continue;
            };

            // Handed over whole by [`H3Session::advance`] already, or reset.
            if !matches!(state.receiving, Receiving::Body(_)) {
                continue;
            }

            let Receiving::Body(mut message) = std::mem::take(&mut state.receiving) else {
                continue;
            };

            let (feed, mut body) = BodyFeed::channel(stream_id, signal, state.expected);
            body.pace(Pace::new(self.limits.min_body_rate, self.limits.body_rate_grace));
            if !state.body.is_empty() {
                feed.push(state.take_body());
            }

            message.body = Some(Body::Stream(crate::types::BodyStream::incoming(body)));
            state.receiving = Receiving::Handed { feed: Some(feed), trailers: None };
            self.ready.push_back(message);
        }
    }

    /// Ends a body being read short, with the reason its stream failed.
    pub fn fail_body(&mut self, stream_id: StreamID, error: &Error) {
        if let Some(feed) = self.streams.get_mut(&stream_id).and_then(|state| state.receiving.take_feed()) {
            let code = match error {
                Error::Stream { code, .. } => *code,
                _ => Code::INTERNAL_ERROR,
            };
            feed.fail(Error::stream(stream_id, code, error.to_string()));
        }
    }

    /// Whether a stream's reader has fallen far enough behind that reading
    /// more from QUIC should wait: QUIC's own flow control then slows the
    /// peer, rather than the connection holding what nobody reads.
    pub fn backed_up(&self, stream_id: StreamID) -> bool {
        let ceiling = self.limits.stream_chunk_size.max(1).saturating_mul(2);
        self.streams.get(&stream_id).and_then(|state| state.receiving.feed()).is_some_and(|feed| !feed.abandoned() && feed.queued() >= ceiling)
    }

    /// Takes the next completed message, if there is one.
    pub fn take_ready(&mut self) -> Option<Message> {
        self.ready.pop_front()
    }

    /// Takes the QPACK encoder instructions queued for the encoder stream.
    pub fn take_encoder_out(&mut self) -> Bytes {
        Bytes::from(self.encoder.take_encoder_stream())
    }

    /// Takes the QPACK decoder instructions queued for the decoder stream.
    pub fn take_decoder_out(&mut self) -> Bytes {
        Bytes::from(self.decoder.take_decoder_stream())
    }
}

/// What an [`H3Connection`] asks its [`H3Worker`] to do.
///
/// The worker owns the QUIC connection, so everything that needs it goes
/// through here.
///
/// A [`Message`] is much the largest of these. Boxing it would shrink the
/// channel's slots at the cost of an allocation on every message sent, which
/// is the wrong trade on the hottest path the connection has.
#[allow(clippy::large_enum_variant)]
pub enum H3Command {
    /// Frame and send a message.
    Send(Message),
    /// Frame and send the field section of a message whose body is a
    /// [`Body::Stream`], replying with the stream to read it from — or `None`
    /// when the message carries no body after all — and leaving the request
    /// stream open for [`H3Command::Data`] and [`H3Command::Finish`].
    SendHead(Message, tokio::sync::oneshot::Sender<Result<Option<H3Body>, Error>>),
    /// Send one piece of a streamed body as DATA, replying whether the stream
    /// is still being sent on.
    Data(StreamID, Bytes, tokio::sync::oneshot::Sender<bool>),
    /// End a streamed body, with a trailer section if one is given, replying
    /// whether the stream was still being sent on.
    Finish(StreamID, Option<crate::types::Headers>, tokio::sync::oneshot::Sender<bool>),
    /// Allocate a request stream, replying with its identifier, or why none
    /// may be opened ([`H3Session::open_request`]).
    Open(tokio::sync::oneshot::Sender<Result<StreamID, Error>>),
    /// Open a unidirectional stream of a given kind, replying with its identifier.
    OpenUni(StreamKind, tokio::sync::oneshot::Sender<StreamID>),
    /// Turn a stream into a tunnel, delivering its octets to this sink.
    Tunnel(StreamID, tokio::sync::mpsc::Sender<(Bytes, bool)>),
    /// Write raw octets to the QPACK encoder stream.
    WriteEncoder(Bytes),
    /// Abandon a stream, resetting it towards the peer with an error code.
    Reset(StreamID, u64),
    /// Hand the final response on a stream this client opened to the given
    /// responder, rather than in line with everything else, and the interim
    /// (1xx) responses before it to the [`Interim`](crate::types::Interim),
    /// if any, as they arrive (see [`Message::interim`]).
    Expect(StreamID, tokio::sync::oneshot::Sender<Result<Message, Error>>, Option<crate::types::Interim>),
    /// Tell the sender why once the stream can no longer be sent on, or drop
    /// it when the stream is gone; a stream already gone drops it at once.
    /// This is how a sender waiting on its body's source learns there is
    /// nothing left to send on, rather than waiting for the source.
    Watch(StreamID, tokio::sync::oneshot::Sender<Error>),
    /// Change where a stream stands in line, replying whether anything
    /// changed or was sent; see [`H3Connection::prioritize`].
    Prioritize(StreamID, Priority, tokio::sync::oneshot::Sender<bool>),
    /// Deliver the HTTP Datagrams that arrive for a request stream here
    /// (RFC 9297 §2.1), dropping any that find it full.
    Datagrams(StreamID, tokio::sync::mpsc::Sender<Bytes>),
    /// Send one HTTP Datagram for a request stream, replying whether it was
    /// queued; see [`H3Connection::send_datagram`].
    Datagram(StreamID, Bytes, tokio::sync::oneshot::Sender<Result<bool, Error>>),
    /// Send GOAWAY, and close the QUIC connection once every stream is done.
    Close,
    /// [`H3Command::Close`], answered once the connection has closed, or as
    /// soon as the GOAWAY has gone out when streams are still being used;
    /// see [`Connection::close`].
    Shut(tokio::sync::oneshot::Sender<()>),
    /// Frame and send a message as [`H3Command::Send`] does — or its field
    /// section, as [`H3Command::SendHead`] does, when `reply` asks for the
    /// body — on a stream [`H3Command::Withdraw`] can give up.
    Request {
        /// The message to send.
        message: Message,
        /// What the stream is known by until its sender learns its
        /// identifier. Zero for none.
        ticket: u64,
        /// Where a client wants the final response, as
        /// [`H3Command::Expect`] says. A failure goes here when it is given,
        /// and to `reply` otherwise.
        responder: Option<Responder>,
        /// Where the interim responses go as they arrive.
        interim: Option<crate::types::Interim>,
        /// Answered as [`H3Command::SendHead`] is, for a body that is a
        /// [`Body::Stream`].
        reply: Option<tokio::sync::oneshot::Sender<Result<Option<H3Body>, Error>>>,
    },
    /// Give up what [`H3Command::Request`] sent under this ticket: whoever
    /// asked for it has stopped waiting, so its stream, if it still has one,
    /// is reset with `H3_REQUEST_CANCELLED`.
    Withdraw(u64),
    /// Turn a stream into a tunnel, as [`H3Command::Tunnel`] does, for a
    /// reader that shares the given queue's accounts and is to be told once
    /// the stream fails or can no longer be sent on.
    Relay(StreamID, tokio::sync::mpsc::Sender<(Bytes, bool)>, std::sync::Arc<TunnelQueue>, tokio::sync::oneshot::Sender<Error>),
}

impl H3Command {
    /// Whether carrying this command out adds to what is waiting to be sent.
    ///
    /// QUIC takes octets only as the peer grants credit, so what the worker
    /// frames has to wait in `outbound` until the peer grants
    /// some — where HTTP/2 frames DATA only as credit allows
    /// ([`H2Session::send_queued`]) and keeps the rest unframed on its stream. That is
    /// what [`H3Worker::accepting_writes`] bounds — and it can only bound it by
    /// holding these back, since running them is what makes the buffer grow.
    ///
    /// Everything else is run whatever the buffer holds: a reset and a close
    /// are how a connection whose peer has stopped reading is wound down, and
    /// holding those back would leave it with no way out.
    ///
    /// [`H2Session::send_queued`]: crate::versions::h2::H2Session::send_queued
    pub fn buffers(&self) -> bool {
        matches!(self, Self::Send(_) | Self::SendHead(..) | Self::Request { .. } | Self::Data(..) | Self::Finish(..) | Self::WriteEncoder(_))
    }
}

/// A body the worker handed back to be sent a piece at a time, after the
/// field section of its message went out; see [`H3Command::SendHead`].
#[derive(Debug)]
pub struct H3Body {
    /// The request stream the body goes out on.
    pub stream_id: StreamID,
    /// Where the octets come from, coded on the way if the stream says so.
    pub stream: crate::types::BodyStream,
}

/// What a tunnel's reader and the worker filling its queue both keep account
/// of: how many octets wait to be read.
///
/// The octets have left QUIC, which has given the peer credit for more, so
/// they count against [`H3Limits::max_connection_buffer_size`] like any other
/// unread data, and a queue holding [`TunnelQueue::ceiling`] of them is not
/// read into. The reader wakes the worker once it has made room again: a peer
/// waiting for an answer sends nothing that would.
#[derive(Debug)]
pub struct TunnelQueue {
    /// Octets waiting in this queue.
    octets: Counter,
    /// How many may wait before the stream is read no further.
    ceiling: u64,
    /// The connection's count of octets handed over and not taken; see
    /// [`H3Session::handed`].
    handed: std::sync::Arc<Counter>,
    /// How the worker is woken.
    signal: std::sync::Arc<BodySignal>,
}

impl TunnelQueue {
    /// An empty queue that takes no more once it holds `ceiling` octets,
    /// counted in `handed` as well.
    pub fn new(ceiling: u64, handed: std::sync::Arc<Counter>, signal: std::sync::Arc<BodySignal>) -> Self {
        Self { octets: Counter::new(0), ceiling: ceiling.max(1), handed, signal }
    }

    /// How many octets may wait before the stream is read no further.
    pub fn ceiling(&self) -> u64 {
        self.ceiling
    }

    /// Whether the stream is to be read no further for now.
    pub fn full(&self) -> bool {
        self.octets.load() >= self.ceiling
    }

    /// Notes that `count` octets have been queued.
    pub fn put(&self, count: u64) {
        self.octets.add(count);
        self.handed.add(count);
    }

    /// Notes that `count` octets have been taken out, and returns whether
    /// that is what made the queue one to read into again.
    pub fn take(&self, count: u64) -> bool {
        let before = self.octets.sub(count);
        self.handed.sub(count);
        before >= self.ceiling && before - count.min(before) < self.ceiling
    }

    /// Wakes the worker to look at `stream_id` again.
    pub fn wake(&self, stream_id: StreamID) {
        self.signal.mark(stream_id);
    }
}

/// What an [`H3Worker`] reports back to its [`H3Connection`].
///
/// A [`Message`] dwarfs an [`Error`] here, and is boxed: the channel these
/// go through sets aside room for 32 of them as soon as it is made (one block
/// of tokio's channel), which with the message in line is ten kilobytes on
/// every connection, idle or not. An allocation per message received is the
/// smaller cost; [`H2Connection`](crate::versions::h2::H2Connection) makes
/// the same choice for the same reason.
pub enum H3Event {
    /// A message has completed.
    Message(Box<Message>),
    /// Something failed, on one stream or on the connection.
    Failed(Error),
}

/// An HTTP/3 connection, as the caller holds it.
///
/// The protocol itself runs in an [`H3Worker`] inside the QUIC driver's
/// callbacks, because that is where the QUIC connection is reachable. This is
/// the handle on the other side of the channels, and it implements
/// [`Connection`] like the other two versions, so the split does not show from
/// outside.
///
/// Cloning it is cheap, and every clone sends and receives on the same
/// connection, so its streams can be answered from as many tasks at once.
#[derive(Clone)]
pub struct H3Connection {
    /// Commands to the worker.
    commands: tokio::sync::mpsc::Sender<H3Command>,
    /// Events from the worker, shared by every clone of the handle.
    events: std::sync::Arc<tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<H3Event>>>,
    /// Raw stream writes, which bypass framing; used by tunnels.
    raw: tokio::sync::mpsc::Sender<(StreamID, Bytes, bool)>,
    /// The connection's identifier.
    id: ConnectionID,
    /// Which end of the connection this is.
    role: Role,
    /// The address the peer connected from, as the paired [`H3Session`] holds it.
    ///
    /// A copy rather than a shared cell, for the reason
    /// [`H3Connection::settings_local`] gives: QUIC settles it before the
    /// worker starts.
    client: Option<std::net::SocketAddr>,
    /// The limits this connection holds itself to.
    limits: H3Limits,
    /// The first request stream after every one a handle has taken; see
    /// [`H3Worker::taken`].
    taken: std::sync::Arc<crate::helpers::sync::Counter>,
    /// The settings this end advertised, as the paired [`H3Session`] holds them.
    ///
    /// A copy rather than a borrow: the session itself lives in the worker,
    /// where the QUIC connection is reachable, so the handle keeps the part of
    /// it that is settled before the worker starts. What the peer advertised
    /// is not settled then, and stays on [`H3Session::settings_remote`]; see
    /// [`H3Connection::settings_announced`].
    settings_local: Settings,
    /// The settings the peer advertised, once its SETTINGS has arrived, as
    /// the paired [`H3Session::settings_announced`] publishes them; see
    /// [`H3Connection::settings_remote`].
    settings_announced: tokio::sync::watch::Receiver<Option<Settings>>,
    /// The finalisation applied to requests on the way out.
    request_finalizer: crate::finalizer::RequestFinalizer,
    /// The finalisation applied to responses on the way out.
    response_finalizer: crate::finalizer::ResponseFinalizer,
    /// What the transport underneath turned out to be, as the session sees it.
    ///
    /// The same cell the paired [`H3Session`] holds, so what the handshake
    /// settled shows here as soon as the worker has read it.
    security: std::sync::Arc<std::sync::Mutex<Security>>,
    /// The paired [`H3Session::going_away`].
    going_away: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The paired [`H3Session::handed`].
    handed: std::sync::Arc<crate::helpers::sync::Counter>,
    /// How the readers of tunnels wake the worker, as those of bodies do.
    signal: std::sync::Arc<BodySignal>,
    /// The last [`H3Command::Request`]'s ticket given out.
    tickets: std::sync::Arc<Counter>,
}

impl H3Connection {
    /// Builds a connection handle and the worker that backs it.
    ///
    /// The worker has to be handed to the QUIC driver to be driven; until it
    /// is, nothing the handle asks for happens.
    pub fn pair(session: H3Session) -> (Self, H3Worker) {
        let backlog = (session.limits.command_backlog as usize).max(1);
        let (commands, commands_receiver) = tokio::sync::mpsc::channel(backlog);
        // Unbounded so that no failure is ever dropped for want of room;
        // how many messages it holds is bounded by the streams the
        // connection allows, and the bodies they hold are counted against
        // [`H3Limits::max_connection_buffer_size`] until taken
        // ([`H3Session::handed`]).
        let (events_sender, events) = tokio::sync::mpsc::unbounded_channel();
        let (raw, raw_receiver) = tokio::sync::mpsc::channel(session.limits.tunnel_backlog.max(1) as usize);

        let connection = Self {
            commands,
            events: std::sync::Arc::new(tokio::sync::Mutex::new(events)),
            raw,
            id: session.id.clone(),
            role: session.role,
            client: session.client,
            limits: session.limits,
            taken: std::sync::Arc::new(crate::helpers::sync::Counter::new(0)),
            settings_local: session.settings_local,
            settings_announced: session.settings_announced.subscribe(),
            request_finalizer: crate::finalizer::RequestFinalizer::default(),
            response_finalizer: crate::finalizer::ResponseFinalizer::new(None),
            security: std::sync::Arc::clone(&session.security),
            going_away: std::sync::Arc::clone(&session.going_away),
            handed: std::sync::Arc::clone(&session.handed),
            signal: std::sync::Arc::clone(&session.signal),
            tickets: std::sync::Arc::new(Counter::new(0)),
        };

        let worker = H3Worker::new(session, commands_receiver, events_sender, raw_receiver);
        let connection = Self { taken: worker.taken.clone(), ..connection };
        (connection, worker)
    }

    /// The ceilings this connection holds itself to.
    pub fn limits(&self) -> H3Limits {
        self.limits
    }

    /// The settings this end advertised.
    pub fn settings_local(&self) -> &Settings {
        &self.settings_local
    }

    /// The settings the peer advertised, waiting for its SETTINGS frame when
    /// it has not arrived yet.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] when the worker is gone before the peer's
    /// SETTINGS arrived.
    pub async fn settings_remote(&self) -> Result<Settings, Error> {
        let mut announced = self.settings_announced.clone();
        let settings = announced.wait_for(Option::is_some).await.map_err(|_| Error::Closed)?;
        (*settings).ok_or(Error::Closed)
    }

    /// Attaches the finalisation applied to requests on the way out.
    ///
    /// What finalising a request means is the finalizer's business, not this
    /// connection's: a connection frames messages and knows nothing of what an
    /// endpoint owes them.
    pub fn with_request_finalizer(mut self, finalizer: crate::finalizer::RequestFinalizer) -> Self {
        self.request_finalizer = finalizer;
        self
    }

    /// Attaches the finalisation applied to responses on the way out.
    ///
    /// The counterpart of [`H3Connection::with_request_finalizer`], and for the
    /// same reason.
    pub fn with_response_finalizer(mut self, finalizer: crate::finalizer::ResponseFinalizer) -> Self {
        self.response_finalizer = finalizer;
        self
    }

    /// Attaches what the handshake settled.
    ///
    /// QUIC carries its own TLS and reports what it settled through the worker,
    /// so this is only for a caller building a session by hand; a connection
    /// paired with a worker fills it in for itself.
    pub fn with_security(self, security: Security) -> Self {
        *Lock::on(&self.security) = security;
        self
    }

    /// Sends one whole message on a stream.
    ///
    /// A message whose body is in memory is handed to the worker whole. A
    /// [`Body::File`] is opened here, and it and a [`Body::Stream`] are read
    /// here a piece at a time, since the worker runs inside callbacks that
    /// cannot await; see [`H3Connection::send_stream`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when this end is a server and the message
    /// names no stream (see [`H3Connection::answerable`]), [`Error::IO`] when
    /// a [`Body::File`] cannot be opened, and
    /// [`Error::Closed`] when the worker is gone. Failures in framing a
    /// message held in memory surface later, through
    /// [`H3Connection::receive_message`]; otherwise as
    /// [`H3Connection::send_stream`].
    pub async fn send_message(&self, message: Message) -> Result<(), Error> {
        let message = self.finalize(message).await?;

        if matches!(message.body, Some(Body::Stream(_))) {
            return self.send_stream(message).await;
        }

        self.commands.send(H3Command::Send(message)).await.map_err(|_| Error::Closed)
    }

    /// Takes the steps every message goes through before it is handed to the
    /// worker: finalisation, and opening a [`Body::File`].
    async fn finalize(&self, message: Message) -> Result<Message, Error> {
        self.answerable(&message)?;
        let mut message = message;
        self.request_finalizer.finalize_with(self.role, self.limits.content_codings, &mut message);
        self.response_finalizer.finalize(self.role, Lock::on(&self.security).secure, &mut message);

        message.open_body().await?;
        Ok(message)
    }

    /// A ticket for an [`H3Command::Request`], and a guard that gives it up
    /// when it is dropped, unless it was disarmed; see
    /// [`H3Command::Withdraw`].
    fn ticket(&self) -> (u64, SendOnDrop<H3Command, u64>) {
        let ticket = self.tickets.add(1).wrapping_add(1);
        (ticket, SendOnDrop::new(self.commands.clone(), ticket, H3Command::Withdraw))
    }

    /// A guard that resets `stream_id` with `H3_REQUEST_CANCELLED` when it is
    /// dropped, unless it was disarmed.
    ///
    /// A body sent a piece at a time ([`H3Connection::send_stream`]) leaves
    /// its stream open between pieces. If the send ends any way other than
    /// finishing the body — an error, or the future being dropped at the send
    /// deadline — the stream must still be reset, or the peer waits on it and
    /// the worker keeps its state for the life of the connection.
    ///
    /// What it holds is the stream and the code it is reset with; a failure
    /// that knows better replaces the code ([`SendOnDrop::replace`]).
    pub fn abandon(&self, stream_id: StreamID) -> SendOnDrop<H3Command, (StreamID, u64)> {
        SendOnDrop::new(self.commands.clone(), (stream_id, Code::REQUEST_CANCELLED), |(stream_id, code)| H3Command::Reset(stream_id, code))
    }

    /// Abandons one request stream with an HTTP/3 error code (RFC 9114
    /// §8.1, RFC 9297 §5.2), resetting both directions.
    ///
    /// Whatever is waiting on the stream is told it failed.
    pub async fn reset(&self, stream_id: StreamID, code: u64) {
        let _ = self.commands.send(H3Command::Reset(stream_id, code)).await;
    }

    /// Sends a message whose body is a [`Body::Stream`], a piece at a time.
    ///
    /// The field section goes out first, through the worker, which settles
    /// the content coding and hands the stream back. Each piece is then read
    /// here and passed to the worker as DATA. A piece is not passed on until
    /// the worker has taken the one before, which it does only while it is
    /// [`H3Worker::accepting_writes`], so the peer's flow control paces the
    /// source and about two pieces are held at once. The trailer section, if
    /// any, ends the stream. Once the stream is gone — reset, stopped by the
    /// peer, or the connection closed — the source is not read again; the
    /// worker learns of a STOP_SENDING as packets are read
    /// ([`H3Worker::notice_stops`]), so a source with nothing to give does not
    /// hold the send. A server's STOP_SENDING with `H3_NO_ERROR` to a client
    /// ends the body and returns `Ok`, leaving the response to be read
    /// (RFC 9114 §4.1).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] as [`H3Connection::send_message`] does,
    /// [`Error::Protocol`] for a trailer section
    /// [`common::Fields::check_trailer`] refuses, and [`Error::Closed`] when
    /// the worker is gone. When the field section cannot be framed, or the
    /// peer stops the stream, or the source fails or ends short of its
    /// length — in which case the stream is reset with `H3_INTERNAL_ERROR`,
    /// so the peer sees an incomplete message rather than a short one — it is
    /// [`Error::Stream`], and the connection carries on.
    pub async fn send_stream(&self, message: Message) -> Result<(), Error> {
        self.answerable(&message)?;
        let mut message = message;

        // Sent apart, after the body; checked before anything is, so a
        // refused section leaves nothing half sent.
        let trailers = Self::later_trailers(&mut message)?;

        let (ticket, mut withdraw) = self.ticket();
        let (reply, replied) = tokio::sync::oneshot::channel();
        self.commands.send(H3Command::Request { message, ticket, responder: None, interim: None, reply: Some(reply) }).await.map_err(|_| Error::Closed)?;

        let body = replied.await.map_err(|_| Error::Closed)??;
        withdraw.disarm();

        match body {
            Some(body) => self.send_body(body, trailers).await,
            None => Ok(()),
        }
    }

    /// Takes the trailer section off a message whose body is sent a piece at
    /// a time, to be sent after it, and checks it.
    fn later_trailers(message: &mut Message) -> Result<Option<crate::types::Headers>, Error> {
        let trailers = message.trailers.take().filter(|trailers| !trailers.is_empty());
        if let Some(trailers) = &trailers {
            common::Fields::check_trailers(trailers)?;
        }
        Ok(trailers)
    }

    /// Sends the body of a message whose field section has gone out, and
    /// then `trailers`; see [`H3Connection::send_stream`].
    async fn send_body(&self, body: H3Body, trailers: Option<crate::types::Headers>) -> Result<(), Error> {
        let stream_id = body.stream_id;
        let cancelled = || Error::stream(stream_id, Code::REQUEST_CANCELLED, "the stream is no longer being sent on");

        // Whatever ends this other than the body's own end — a failure, the
        // peer stopping the stream, or this future being dropped by the send
        // deadline — resets the stream, so it is neither left open nor left
        // looking complete, and the worker lets go of its state.
        let mut abandon = self.abandon(stream_id);

        let chunk_size = usize::try_from(self.limits.stream_chunk_size).unwrap_or(usize::MAX);
        let mut reader = crate::types::BodyReader::new(body.stream, chunk_size)?;
        let mut taken: Option<tokio::sync::oneshot::Receiver<bool>> = None;

        // A stream gone while the source has nothing to give is not left
        // waiting on the source, which may never give anything again.
        let (watcher, mut stopped) = tokio::sync::oneshot::channel();
        self.commands.send(H3Command::Watch(stream_id, watcher)).await.map_err(|_| Error::Closed)?;

        // A piece the worker would not take was refused because the stream
        // is no longer being sent on; why is in the watcher, which the worker
        // told before it answered.
        let refused = |stopped: &mut tokio::sync::oneshot::Receiver<Error>| stopped.try_recv().unwrap_or_else(|_| cancelled());

        let sent = async {
            loop {
                // A source with nothing ready has the encoder's octets
                // flushed out first (`Piece::Pending` comes after them), so a
                // coded body produced over time is not held in the encoder;
                // the worker sends whatever it is given at once, so there is
                // nothing else to flush.
                let reading = async {
                    match reader.next(false).await {
                        Ok(Piece::Pending) => reader.next(true).await,
                        piece => piece,
                    }
                };

                let piece = tokio::select! {
                    biased;
                    failure = &mut stopped => return Err(failure.unwrap_or_else(|_| cancelled())),
                    piece = reading => piece,
                };

                let piece = match piece {
                    Ok(piece) => piece,
                    Err(error) => {
                        abandon.replace((stream_id, Code::INTERNAL_ERROR));
                        return Err(Error::stream(stream_id, Code::INTERNAL_ERROR, format!("the body could not be read: {error}")));
                    }
                };

                // The piece before this one is waited on only now, so the
                // worker sends it while this one is being read.
                if let Some(taken) = taken.take()
                    && !taken.await.unwrap_or(false)
                {
                    return Err(refused(&mut stopped));
                }

                let Piece::Data(data) = piece else {
                    break;
                };

                let (reply, replied) = tokio::sync::oneshot::channel();
                self.commands.send(H3Command::Data(stream_id, data, reply)).await.map_err(|_| Error::Closed)?;
                taken = Some(replied);
            }

            // The message's own section, then the one the source ended with.
            let trailers = reader.end_trailers(trailers);
            let (reply, replied) = tokio::sync::oneshot::channel();
            self.commands.send(H3Command::Finish(stream_id, trailers, reply)).await.map_err(|_| Error::Closed)?;

            match replied.await {
                Ok(true) => Ok(()),
                Ok(false) => Err(refused(&mut stopped)),
                Err(_) => Err(Error::Closed),
            }
        }
        .await;

        // RFC 9114 §4.1: a server that needs no more of the request stops it
        // with H3_NO_ERROR. That ends the body, not the exchange: the stream
        // is not reset, so the response is still read
        // ([`H3Worker::stop_is_clean`]).
        match sent {
            Ok(()) => {
                abandon.disarm();
                Ok(())
            }
            Err(Error::Stream { code, .. }) if self.role.is_client() && code == Code::NO_ERROR => {
                abandon.disarm();
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Waits for the next message, or the next failure.
    ///
    /// A returned [`Error::Stream`] concerns one stream only and leaves the
    /// connection usable, so it is worth calling again after one.
    ///
    /// A client has the content coding taken off the responses it receives. A
    /// server leaves request bodies as they arrived: decoding them would let
    /// any client make the server inflate a small body into a large one on
    /// every request, and whether to decode is the application's call.
    ///
    /// # Errors
    ///
    /// Returns whatever the worker reported, and [`Error::Closed`] once the
    /// worker is gone.
    pub async fn receive_message(&self) -> Result<Message, Error> {
        let event = self.events.lock().await.recv().await;

        match event {
            Some(H3Event::Message(message)) => {
                let mut message = *message;
                self.handed.sub(H3Session::held_octets(&message));
                if let Some(stream_id) = message.stream_id.filter(|_| message.is_request()) {
                    self.taken.raise(stream_id.0 + QUICStreamID::STEP);
                }

                self.decode(&mut message)?;
                Ok(message)
            }
            Some(H3Event::Failed(error)) => Err(error),
            None => Err(Error::Closed),
        }
    }

    /// Sends a request on a stream of its own and waits for its final
    /// response, which no other receiver sees.
    ///
    /// This is how several requests are in flight on one connection at once:
    /// each waits on its own stream.
    ///
    /// The response is returned as soon as it arrives, even when a streamed
    /// request body has not all been sent: RFC 9114 §4.1 lets a server answer
    /// before the request ends, and a request stream carries both ways at
    /// once. The rest of the body then goes on being sent on a task of its
    /// own until it ends, the stream is reset or stopped, the connection
    /// closes, or [`H3Limits::send_timeout`] passes from when the response
    /// was handed over. A body that fails, ends short of its length or runs
    /// out of time resets the stream. Until that task has finished, it keeps
    /// the connection open as a handle would.
    ///
    /// # Errors
    ///
    /// As [`H3Connection::send_message`], and [`Error::Stream`] when the
    /// response failed or the peer refused the stream. A request the peer's
    /// GOAWAY left unprocessed fails with `H3_REQUEST_REJECTED`, and is safe
    /// to send again on another connection (RFC 9114 §5.2).
    ///
    /// # Cancellation
    ///
    /// Dropped before the response, it resets the stream with
    /// `H3_REQUEST_CANCELLED`, so the peer stops working on it and the stream
    /// is free for another.
    pub async fn request(&self, message: Message) -> Result<Message, Error> {
        let mut message = self.finalize(message).await?;

        // A body held in memory goes out whole; only one read as it is sent
        // can still be going when the response arrives.
        let streamed = matches!(message.body, Some(Body::Stream(_)));
        let trailers = match streamed {
            true => Self::later_trailers(&mut message)?,
            false => None,
        };
        let (reply, head) = match streamed {
            true => {
                let (reply, head) = tokio::sync::oneshot::channel();
                (Some(reply), Some(head))
            }
            false => (None, None),
        };

        let (responder, mut response) = tokio::sync::oneshot::channel();
        let interim = message.interim.take().filter(|_| message.is_request());
        let (ticket, mut withdraw) = self.ticket();
        self.commands.send(H3Command::Request { message, ticket, responder: Some(responder), interim, reply }).await.map_err(|_| Error::Closed)?;

        let Some(head) = head else {
            let mut response = response.await.map_err(|_| Error::Closed)??;
            withdraw.disarm();
            self.decode(&mut response)?;
            return Ok(response);
        };

        let connection = self.clone();
        let mut sending = Box::pin(async move {
            match head.await.map_err(|_| Error::Closed)?? {
                Some(body) => connection.send_body(body, trailers).await,
                None => Ok(()),
            }
        });

        let response = tokio::select! {
            // A response and a failed send that are both in hand: the
            // response stands (RFC 9114 §4.1), and the send has nothing left
            // to do.
            biased;
            response = &mut response => {
                // The rest of the send is held to a send deadline of its own,
                // as `Connection::send` is: a peer that stops granting credit
                // would otherwise keep the stream, and the connection, open
                // for as long as the task waited.
                if matches!(response, Ok(Ok(_))) {
                    tokio::spawn(Timeout::within(self.limits.send_timeout, sending));
                }
                response
            }
            sent = &mut sending => {
                sent?;
                response.await
            }
        };

        // From here on the response's body answers for the stream.
        withdraw.disarm();
        let mut response = response.map_err(|_| Error::Closed)??;
        self.decode(&mut response)?;
        Ok(response)
    }

    /// [`Message::decode_received`] under this connection's limits.
    fn decode(&self, message: &mut Message) -> Result<(), Error> {
        if !self.limits.content_codings {
            return Ok(());
        }

        message.decode_received(self.role, self.limits.max_decompressed_body_size, self.limits.stream_chunk_size)
    }

    /// Whether this end may send `message` on the stream it names.
    ///
    /// A server answers on the stream a request arrived on and never opens a
    /// bidirectional stream of its own: RFC 9114 §6.1 has a client treat
    /// one as a connection error of type `H3_STREAM_CREATION_ERROR`. So a
    /// server's message that names no stream is the caller's mistake, refused
    /// here before anything reaches the wire.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a server's message without a stream.
    pub fn answerable(&self, message: &Message) -> Result<(), Error> {
        if self.role.is_server() && message.stream_id.is_none() {
            return Err(Error::Invalid("a server only sends on a stream the peer opened".into()));
        }

        Ok(())
    }

    /// Allocates a bidirectional stream to send a request on.
    ///
    /// Nothing is sent: the stream exists for the peer once the request
    /// goes out on it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] on a server, which never opens one (RFC 9114
    /// §6.1), and [`H3Session::unsent`] once the peer's GOAWAY has arrived,
    /// after which no new request may be sent (§5.2), or when the worker is
    /// gone.
    pub async fn open(&self) -> Result<StreamID, Error> {
        if self.role.is_server() {
            return Err(Error::Invalid("a server only sends on a stream the peer opened".into()));
        }
        if self.going_away.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(H3Session::unsent());
        }

        let (reply, opened) = tokio::sync::oneshot::channel();
        self.commands.send(H3Command::Open(reply)).await.map_err(|_| H3Session::unsent())?;
        opened.await.map_err(|_| H3Session::unsent())?
    }

    /// Changes where a stream stands in line (RFC 9218).
    ///
    /// A client sends a PRIORITY_UPDATE for one of its requests on its
    /// control stream (§7.2); a server reorders its response on the stream
    /// (§8). Returns whether anything changed or was sent: `false` for a
    /// stream that has finished.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] when the worker is gone.
    pub async fn prioritize(&self, stream_id: StreamID, priority: Priority) -> Result<bool, Error> {
        let (reply, done) = tokio::sync::oneshot::channel();
        self.commands.send(H3Command::Prioritize(stream_id, priority, reply)).await.map_err(|_| Error::Closed)?;
        done.await.map_err(|_| Error::Closed)
    }

    /// Starts taking the HTTP Datagrams that arrive for a request stream
    /// (RFC 9297 §2.1), up to [`H3Limits::max_queued_datagrams`] unread;
    /// past those, newer ones are dropped.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] when the worker is gone.
    pub async fn datagrams(&self, stream_id: StreamID) -> Result<tokio::sync::mpsc::Receiver<Bytes>, Error> {
        let (sink, source) = tokio::sync::mpsc::channel(self.limits.max_queued_datagrams.max(1) as usize);
        self.commands.send(H3Command::Datagrams(stream_id, sink)).await.map_err(|_| Error::Closed)?;
        Ok(source)
    }

    /// Sends one HTTP Datagram for a request stream in a QUIC DATAGRAM frame
    /// (RFC 9297 §2.1), returning whether it was queued; see
    /// [`H3Worker::send_datagram`] for when it is dropped instead.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] when the worker is gone, and otherwise as
    /// [`H3Worker::send_datagram`].
    pub async fn send_datagram(&self, stream_id: StreamID, payload: Bytes) -> Result<bool, Error> {
        let (reply, sent) = tokio::sync::oneshot::channel();
        self.commands.send(H3Command::Datagram(stream_id, payload, reply)).await.map_err(|_| Error::Closed)?;
        sent.await.map_err(|_| Error::Closed)?
    }

    /// Opens a unidirectional stream of the given kind.
    ///
    /// The returned stream is write-only, and reads as ended.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for [`StreamKind::Request`], which is
    /// bidirectional, and [`Error::Closed`] when the worker is gone.
    pub async fn open_uni(&self, kind: StreamKind) -> Result<H3Stream, Error> {
        if kind.code().is_none() {
            return Err(Error::Protocol(format!("{kind:?} is not a unidirectional stream type")));
        }

        let (reply, opened) = tokio::sync::oneshot::channel();
        self.commands.send(H3Command::OpenUni(kind, reply)).await.map_err(|_| Error::Closed)?;
        let stream_id = opened.await.map_err(|_| Error::Closed)?;

        let (watcher, gone) = tokio::sync::oneshot::channel();
        self.commands.send(H3Command::Watch(stream_id, watcher)).await.map_err(|_| Error::Closed)?;

        let (_, silent) = tokio::sync::mpsc::channel(1);
        let mut stream = H3Stream::new(stream_id, self.raw.clone(), silent);
        stream.eof = true;
        stream.gone = Some(gone);
        Ok(stream)
    }

    /// Turns one stream into a plain byte stream.
    ///
    /// The stream still carries DATA frames on the wire, as RFC 9114 §4.4
    /// requires; the worker takes them off on the way in and puts them on on
    /// the way out. Octets already received on the stream are handed over
    /// rather than lost.
    /// The connection and its other streams carry on. A tunnel dropped before
    /// it was shut down resets the stream with `H3_REQUEST_CANCELLED`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] when the worker is gone, and
    /// [`Error::Limit`] when its command queue is full.
    pub fn tunnel(&self, stream_id: StreamID) -> Result<H3Stream, Error> {
        let (sink, reads) = tokio::sync::mpsc::channel(self.limits.tunnel_backlog.max(1) as usize);
        let (watcher, gone) = tokio::sync::oneshot::channel();
        let ceiling = self.limits.stream_chunk_size.saturating_mul(2);
        let queue = std::sync::Arc::new(TunnelQueue::new(ceiling, self.handed.clone(), self.signal.clone()));

        self.commands.try_send(H3Command::Relay(stream_id, sink, queue.clone(), watcher)).map_err(|error| match error {
            tokio::sync::mpsc::error::TrySendError::Full(_) => Error::Limit("the connection's command queue is full".into()),
            tokio::sync::mpsc::error::TrySendError::Closed(_) => Error::Closed,
        })?;

        let mut stream = H3Stream::new(stream_id, self.raw.clone(), reads).with_commands(self.commands.clone());
        stream.queue = Some(queue);
        stream.gone = Some(gone);
        stream.abandon = Some(self.abandon(stream_id));
        Ok(stream)
    }

    /// Writes QPACK encoder instructions straight onto the encoder stream.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] when the worker is gone.
    pub async fn write_encoder(&self, instructions: &[EncoderInstruction]) -> Result<(), Error> {
        let mut bytes = BytesMut::new();
        for instruction in instructions {
            bytes.extend_from_slice(&instruction.encode());
        }

        self.commands.send(H3Command::WriteEncoder(bytes.freeze())).await.map_err(|_| Error::Closed)
    }
}

/// A raw write to one stream: where, what, and whether it ends the stream.
pub type RawWrite = (StreamID, Bytes, bool);

/// A reserved slot in the raw write queue.
pub type RawPermit = tokio::sync::mpsc::OwnedPermit<RawWrite>;
/// A reservation still in progress, held across polls of a write.
pub type Reserving = std::pin::Pin<Box<dyn std::future::Future<Output = Result<RawPermit, tokio::sync::mpsc::error::SendError<()>>> + Send>>;

/// One HTTP/3 stream as a plain byte stream.
///
/// Reads and writes as any transport does, so a protocol that expects one —
/// WebSocket, say — can run over it unchanged. Writes go through a bounded
/// queue, so a peer that will not read eventually applies back pressure rather
/// than growing a buffer without bound.
pub struct H3Stream {
    /// The stream this carries.
    id: StreamID,
    /// Where writes are queued for the worker.
    writes: tokio::sync::mpsc::Sender<RawWrite>,
    /// Where reads arrive from the worker.
    reads: tokio::sync::mpsc::Receiver<(Bytes, bool)>,
    /// A queue reservation in progress, kept so a pending write can resume.
    reserving: Option<Reserving>,
    /// Octets received but not yet handed to the reader.
    ///
    /// What the worker sent, kept as it came rather than copied into a buffer
    /// of the stream's own.
    buffer: Bytes,
    /// Whether the peer has finished sending.
    eof: bool,
    /// Where a reset is sent, when the worker is still reachable.
    commands: Option<tokio::sync::mpsc::Sender<H3Command>>,
    /// The accounts shared with the worker, for a tunnel it relays.
    queue: Option<std::sync::Arc<TunnelQueue>>,
    /// Told why once the stream fails or can no longer be sent on.
    gone: Option<tokio::sync::oneshot::Receiver<Error>>,
    /// What `gone` said, once it has.
    lost: Option<String>,
    /// Whether this end's side has been ended.
    finished: bool,
    /// Resets the stream unless this end's side of it was ended.
    abandon: Option<SendOnDrop<H3Command, (StreamID, u64)>>,
}

impl Drop for H3Stream {
    /// Lets the worker know that nothing will be read any more, so that it
    /// stops the peer rather than holding what still arrives.
    fn drop(&mut self) {
        let Some(queue) = &self.queue else {
            return;
        };

        // Closed first, so nothing is queued after the octets are counted off.
        self.reads.close();
        while let Ok((bytes, _)) = self.reads.try_recv() {
            queue.take(bytes.len() as u64);
        }
        // An unfinished stream is reset instead, by `abandon`.
        if self.finished {
            queue.wake(self.id);
        }
    }
}

impl H3Stream {
    /// A stream over the given write and read channels.
    pub fn new(id: StreamID, writes: tokio::sync::mpsc::Sender<RawWrite>, reads: tokio::sync::mpsc::Receiver<(Bytes, bool)>) -> Self {
        Self {
            id,
            writes,
            reads,
            reserving: None,
            buffer: Bytes::new(),
            eof: false,
            commands: None,
            queue: None,
            gone: None,
            lost: None,
            finished: false,
            abandon: None,
        }
    }

    /// Attaches the channel a reset travels down.
    pub fn with_commands(mut self, commands: tokio::sync::mpsc::Sender<H3Command>) -> Self {
        self.commands = Some(commands);
        self
    }

    /// The error a write fails with once the stream can no longer be sent
    /// on, if it no longer can.
    fn poll_lost(&mut self, context: &mut std::task::Context<'_>) -> Option<std::io::Error> {
        if let Some(gone) = &mut self.gone
            && let std::task::Poll::Ready(told) = std::future::Future::poll(std::pin::Pin::new(gone), context)
        {
            self.gone = None;
            self.lost = Some(told.unwrap_or(Error::Closed).to_string());
        }

        let reason = self.lost.clone()?;
        Some(std::io::Error::new(std::io::ErrorKind::BrokenPipe, reason))
    }

    /// Why a queue of reads that ended without the peer's FIN did, for a
    /// stream that would have been told; `None` for one read as ended.
    fn cut_off(&mut self) -> Option<std::io::Error> {
        if let Some(mut gone) = self.gone.take() {
            self.lost = Some(gone.try_recv().unwrap_or(Error::Closed).to_string());
        }

        let reason = self.lost.clone()?;
        Some(std::io::Error::new(std::io::ErrorKind::ConnectionReset, reason))
    }

    /// Reserves a slot in the write queue.
    ///
    /// `Ready(None)` means the worker is gone and the stream is dead. A
    /// reservation that has to wait is stored, so the next poll resumes it
    /// rather than starting over.
    pub fn reserve(&mut self, context: &mut std::task::Context<'_>) -> std::task::Poll<Option<RawPermit>> {
        use std::task::Poll;

        loop {
            if let Some(reserving) = &mut self.reserving {
                let reserved = std::future::Future::poll(reserving.as_mut(), context);

                return match reserved {
                    Poll::Ready(permit) => {
                        self.reserving = None;
                        Poll::Ready(permit.ok())
                    }
                    Poll::Pending => Poll::Pending,
                };
            }

            match self.writes.clone().try_reserve_owned() {
                Ok(permit) => return Poll::Ready(Some(permit)),
                Err(tokio::sync::mpsc::error::TrySendError::Full(sender)) => {
                    self.reserving = Some(Box::pin(sender.reserve_owned()));
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return Poll::Ready(None),
            }
        }
    }
}

impl Stream for H3Stream {
    fn id(&self) -> StreamID {
        self.id
    }

    /// Dropped before the worker has been told, this leaves the stream as it
    /// was, to be reset with `code` once it is dropped in turn.
    async fn reset(&mut self, code: u64) {
        if let Some(abandon) = &mut self.abandon {
            abandon.replace((self.id, code));
        }

        if let Some(commands) = &self.commands {
            let _ = commands.send(H3Command::Reset(self.id, code)).await;
        }

        self.eof = true;
        self.finished = true;
        if let Some(abandon) = &mut self.abandon {
            abandon.disarm();
        }
    }
}

impl tokio::io::AsyncRead for H3Stream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        out: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        loop {
            if !self.buffer.is_empty() {
                let count = self.buffer.len().min(out.remaining());
                out.put_slice(&self.buffer.split_to(count));
                return std::task::Poll::Ready(Ok(()));
            }

            if self.eof {
                return std::task::Poll::Ready(Ok(()));
            }

            match self.reads.poll_recv(context) {
                std::task::Poll::Ready(Some((bytes, fin))) => {
                    // The worker stops reading the stream once either the
                    // octets or the slots run out, and only a reader that
                    // makes room can set it going again. With the queue full
                    // nothing is added, so its free slots pass every number
                    // on the way back.
                    if let Some(queue) = &self.queue {
                        let slots = self.reads.max_capacity().div_ceil(2);
                        if queue.take(bytes.len() as u64) || self.reads.capacity() == slots {
                            queue.wake(self.id);
                        }
                    }

                    self.buffer = bytes;
                    self.eof |= fin;
                }
                // Ended by the peer's FIN, `eof` is set already; ended any
                // other way, what was read is not all there was.
                std::task::Poll::Ready(None) => match self.cut_off() {
                    Some(error) => return std::task::Poll::Ready(Err(error)),
                    None => self.eof = true,
                },
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
    }
}

impl tokio::io::AsyncWrite for H3Stream {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>, data: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        let id = self.id;

        if self.finished {
            return std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        if let Some(error) = self.poll_lost(context) {
            return std::task::Poll::Ready(Err(error));
        }

        match std::task::ready!(self.reserve(context)) {
            Some(permit) => {
                permit.send((id, Bytes::copy_from_slice(data), false));
                std::task::Poll::Ready(Ok(data.len()))
            }
            None => std::task::Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))),
        }
    }

    fn poll_flush(self: std::pin::Pin<&mut Self>, _context: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        let id = self.id;

        if self.finished {
            return std::task::Poll::Ready(Ok(()));
        }

        if let Some(permit) = std::task::ready!(self.reserve(context)) {
            permit.send((id, Bytes::new(), true));
        }

        self.finished = true;
        if let Some(abandon) = &mut self.abandon {
            abandon.disarm();
        }

        std::task::Poll::Ready(Ok(()))
    }
}

impl Connection for H3Connection {
    fn version(&self) -> Version {
        Version::V3_0
    }

    fn role(&self) -> Role {
        self.role
    }

    fn id(&self) -> ConnectionID {
        self.id.clone()
    }

    /// Whether a new request can be sent: not once the peer's GOAWAY has
    /// arrived (RFC 9114 §5.2), nor once the worker has gone with the QUIC
    /// connection.
    fn reusable(&self) -> bool {
        !self.going_away.load(std::sync::atomic::Ordering::Relaxed) && !self.commands.is_closed()
    }

    fn security(&self) -> Security {
        Lock::on(&self.security).clone()
    }

    fn client(&self) -> Option<std::net::SocketAddr> {
        self.client
    }

    async fn send(&mut self, message: Message) -> Result<(), Error> {
        let timeout = self.limits.send_timeout;
        let sending = std::pin::pin!(self.send_message(message));
        Timeout::within(timeout, sending).await?
    }

    async fn receive(&mut self) -> Result<Message, Error> {
        let timeout = self.limits.receive_timeout;
        let receiving = std::pin::pin!(self.receive_message());
        Timeout::within(timeout, receiving).await?
    }

    /// Sends GOAWAY (on a server, RFC 9114 §5.2) and closes the connection
    /// once its streams are done.
    ///
    /// While streams are still being used — a response not sent yet, a body
    /// being read, a tunnel — this returns once the GOAWAY has gone out, and
    /// the connection carries on until they are done, so what is still being
    /// read or answered is not cut off. Otherwise it returns once the
    /// connection has closed, which it does when the peer has acknowledged
    /// everything it was sent: QUIC sends nothing more after a close, and
    /// whoever stops the runtime once this returns loses none of it. A peer
    /// that goes on taking nothing is given up on after
    /// [`H3Limits::write_timeout`].
    async fn close(&mut self) {
        let (reply, closed) = tokio::sync::oneshot::channel();
        if self.commands.send(H3Command::Shut(reply)).await.is_ok() {
            let _ = closed.await;
        }
    }
}

/// A unidirectional stream the peer opened, before and after its kind is known.
///
/// The kind arrives as a variable-length integer at the front, which may span
/// several reads, so the prefix is gathered until it can be decoded.
#[derive(Default)]
pub struct PeerUni {
    /// The stream's kind, once the prefix has been read.
    kind: Option<StreamKind>,
    /// Octets gathered while the kind is still unknown.
    prefix: Vec<u8>,
}

impl PeerUni {
    /// The stream's kind, once the prefix has been read.
    pub fn kind(&self) -> Option<StreamKind> {
        self.kind
    }

    /// How many octets are held while the kind is still unknown.
    pub fn held(&self) -> usize {
        self.prefix.len()
    }
}

/// Which QPACK side channel a drain concerns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The encoder stream, carrying table insertions.
    Encoder,
    /// The decoder stream, carrying acknowledgements.
    Decoder,
}

/// Where a client wants the final response on a stream it opened.
pub type Responder = tokio::sync::oneshot::Sender<Result<Message, Error>>;

/// What waits to be sent on one stream.
///
/// QUIC copies what it takes, so a large payload is kept as it was handed
/// over rather than copied here as well.
#[derive(Default)]
struct Outbound {
    /// What goes out first, each piece as it stands.
    pieces: VecDeque<Bytes>,
    /// What follows, framed one after another.
    buffer: BytesMut,
    /// Whether the stream ends with them.
    fin: bool,
    /// When the peer must have taken a message that was handed over whole,
    /// and how much of it is left to take; see [`H3Limits::send_timeout`].
    /// What follows the message on the stream, a tunnel's octets, say, is
    /// not held to it.
    deadline: Option<(std::time::Instant, u64)>,
    /// Whether QUIC did not take all it was last given.
    blocked: bool,
    /// Whether QUIC has taken any of it, which opens the stream.
    started: bool,
}

impl Outbound {
    /// How much is waiting.
    fn len(&self) -> u64 {
        self.pieces.iter().map(|piece| piece.len() as u64).sum::<u64>() + self.buffer.len() as u64
    }

    /// Puts one DATA frame after `buffer`, without copying a payload worth
    /// keeping as it is.
    fn place(pieces: &mut VecDeque<Bytes>, buffer: &mut BytesMut, payload: Bytes) {
        if payload.len() < BodyFeed::COPY_BELOW {
            Frame::write(FrameType::Data, &payload, buffer);
            return;
        }

        Frame::write_header(FrameType::Data, payload.len(), buffer);
        pieces.push_back(buffer.split().freeze());
        pieces.push_back(payload);
    }
}

/// Where a tunnel's octets go; see [`H3Command::Tunnel`] and
/// [`H3Command::Relay`].
struct TunnelSink {
    sink: tokio::sync::mpsc::Sender<(Bytes, bool)>,
    queue: Option<std::sync::Arc<TunnelQueue>>,
}

impl TunnelSink {
    /// Whether there is no room for more, so the stream is not to be read.
    fn full(&self) -> bool {
        self.sink.capacity() == 0 || self.queue.as_ref().is_some_and(|queue| queue.full())
    }
}

/// The half of an HTTP/3 connection that runs inside the QUIC driver.
///
/// Implements [`QUICApplication`], so the QUIC driver calls into it as the
/// QUIC connection makes progress. It owns the [`H3Session`] and does the
/// actual reading and writing; the caller's [`H3Connection`] talks to it over
/// channels.
///
/// Writes are buffered per stream rather than sent straight out, since QUIC
/// may only take part of a write. [`H3Worker::outbound_bytes`] tracks what is
/// held across all of them, and raw writes stop being accepted once it passes
/// [`Limits::max_connection_buffer_size`].
pub struct H3Worker {
    /// The protocol state.
    session: H3Session,
    /// Commands from the connection handle.
    commands: tokio::sync::mpsc::Receiver<H3Command>,
    /// Events back to the connection handle.
    events: tokio::sync::mpsc::UnboundedSender<H3Event>,
    /// Where a client wants the final response on a stream it opened, with
    /// the interim responses that arrived there so far, handed over with
    /// the final one as [`Message::informational`], and where the request
    /// wants them as they arrive.
    responders: common::StreamMap<StreamID, (Responder, Vec<Message>, Option<crate::types::Interim>)>,
    /// Who waits to learn that a stream can no longer be sent on; see
    /// [`H3Command::Watch`].
    watchers: common::StreamMap<StreamID, tokio::sync::oneshot::Sender<Error>>,
    /// Whether a close was asked for: the connection closes once every stream is done.
    closing: bool,
    /// Reusable storage for the streams whose readers took octets.
    marked: Vec<StreamID>,
    /// Raw stream writes from tunnels.
    raw_writes: tokio::sync::mpsc::Receiver<(StreamID, Bytes, bool)>,
    /// A command taken while waiting, to be run on the next write pass.
    arrived: Option<H3Command>,
    /// Commands that frame octets, held in order until there is room for
    /// them; see [`H3Command::buffers`].
    pending: VecDeque<H3Command>,
    /// A raw write taken while waiting, to be run on the next write pass.
    pending_raw: Option<(StreamID, Bytes, bool)>,
    /// Whether the connection handle has been dropped.
    orphaned: bool,
    /// Whether every sender of raw writes has been dropped.
    raw_closed: bool,
    /// Whether a stream was left unread because its reader had fallen behind.
    held_back: bool,
    /// Whether the next write pass reads again, a reader having caught up.
    resume_reads: bool,
    /// The first request stream no handle has taken, for the GOAWAY a close
    /// sends; shared with the handles.
    taken: std::sync::Arc<crate::helpers::sync::Counter>,

    /// Whether the QUIC handshake has completed.
    established: bool,
    /// The next unidirectional stream this end will open.
    next_uni: u64,
    /// This end's control stream.
    local_control: u64,
    /// This end's QPACK encoder stream.
    local_encoder: u64,
    /// This end's QPACK decoder stream.
    local_decoder: u64,

    /// The peer's unidirectional streams, by identifier.
    peer_uni: common::StreamMap<u64, PeerUni>,
    /// Where to deliver octets for each stream that has become a tunnel.
    tunnels: common::StreamMap<u64, TunnelSink>,
    /// What waits to be sent on each stream.
    outbound: common::StreamMap<u64, Outbound>,
    /// The buffer of the last stream sent in full, for the next.
    spare: BytesMut,
    /// How much is waiting to be sent across every stream.
    outbound_bytes: u64,

    /// How many streams arrived at or above the GOAWAY this end sent.
    ///
    /// Each is refused with `REQUEST_REJECTED`; a peer that keeps opening
    /// them regardless is cut off once a whole generation's worth has been
    /// turned away.
    rejected: u32,
    /// The first stream a rejection has not been counted for yet.
    ///
    /// A refused stream can surface several reads before the peer acts on
    /// `STOP_SENDING`, and each would otherwise count again; this keeps
    /// [`H3Worker::rejected`] a count of streams rather than of reads.
    rejected_floor: u64,
    /// Whether the connection has been closed after its GOAWAY drained.
    drained: bool,
    /// Whoever waits for the connection to close; see [`H3Command::Shut`].
    closers: Vec<tokio::sync::oneshot::Sender<()>>,
    /// Streams this end has ended or reset, whose octets the peer may not
    /// have acknowledged yet; see [`H3Worker::ended`].
    ended: Vec<u64>,
    /// Streams given up before they were opened, with the code to reset
    /// them with; see [`H3Worker::close_unopened`].
    unopened: std::collections::BTreeMap<u64, u64>,
    /// Since when a closing connection has waited, with nothing moving, for
    /// the peer to take what it is owed; see [`H3Worker::wind_down`].
    waiting_since: Option<std::time::Instant>,

    /// The buffer stream octets are read into.
    read: Vec<u8>,

    /// Reusable storage for the readable stream list.
    readable: Vec<u64>,
    /// Reusable storage for the flushing stream list.
    flushing: Vec<u64>,

    /// When QPACK decoder feedback started waiting to be sent, if any is.
    ///
    /// See [`H3Worker::feedback_due`].
    feedback_since: Option<std::time::Instant>,
    /// Whether the current pass read stream data from the peer.
    ///
    /// Stream data is ack-eliciting, so the QUIC driver is about to send an
    /// acknowledgement whatever this end writes; held feedback rides on it.
    received_data: bool,
    /// A request has gone to the handle since the driver last asked, so an
    /// answer is on its way ([`QUICApplication::awaiting_answer`]).
    answer_due: bool,
    /// When a datagram last arrived from the peer; see
    /// [`H3Worker::keepalive_deadline`].
    heard: std::time::Instant,
    /// When a keepalive PING went out that nothing has answered yet.
    pinged: Option<std::time::Instant>,

    /// Where the HTTP Datagrams for each request stream go; see
    /// [`H3Command::Datagrams`].
    datagrams: common::StreamMap<u64, tokio::sync::mpsc::Sender<Bytes>>,
    /// Tunnels whose send side is still open, kept past the stream's
    /// session state, which goes once the peer has finished: HTTP Datagrams
    /// may be sent only while it is (RFC 9297 §2.1); see
    /// [`H3Worker::send_side_open`].
    writable: std::collections::HashSet<u64, std::hash::BuildHasherDefault<common::StreamHasher>>,
}

impl Drop for H3Worker {
    /// Lets go of every command that came too late to be acted on, so that
    /// whoever waits on one sees its answer dropped.
    ///
    /// Dropping the receiver alone would not do: a command whose sender had
    /// its permit before the receiver went is left in the channel, which lasts
    /// as long as any handle does, and the handle waiting on that very command
    /// is one of them, so it would wait for ever. `recv` on a closed channel
    /// returns `None` only once no permit is outstanding, which takes a task
    /// of its own to wait for.
    fn drop(&mut self) {
        let mut commands = std::mem::replace(&mut self.commands, tokio::sync::mpsc::channel(1).1);
        commands.close();

        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move { while commands.recv().await.is_some() {} });
        }
    }
}

impl H3Worker {
    /// Boxes an [`Error`] as the error type the QUIC driver expects.
    pub fn boxed(error: Error) -> QUICError {
        Box::new(error)
    }

    /// A worker over `session`, wired to a connection handle's channels.
    pub fn new(
        session: H3Session,
        commands: tokio::sync::mpsc::Receiver<H3Command>,
        events: tokio::sync::mpsc::UnboundedSender<H3Event>,
        raw_writes: tokio::sync::mpsc::Receiver<(StreamID, Bytes, bool)>,
    ) -> Self {
        let next_uni = QUICStreamID::first_uni(session.role);

        Self {
            session,
            commands,
            events,
            responders: common::StreamMap::default(),
            watchers: common::StreamMap::default(),
            closing: false,
            marked: Vec::new(),
            raw_writes,
            arrived: None,
            pending: VecDeque::new(),
            pending_raw: None,
            orphaned: false,
            raw_closed: false,
            held_back: false,
            resume_reads: false,
            taken: std::sync::Arc::new(crate::helpers::sync::Counter::new(0)),
            established: false,
            next_uni,
            local_control: 0,
            local_encoder: 0,
            local_decoder: 0,
            peer_uni: common::StreamMap::default(),
            tunnels: common::StreamMap::default(),
            outbound: common::StreamMap::default(),
            outbound_bytes: 0,
            spare: BytesMut::new(),
            rejected: 0,
            rejected_floor: 0,
            drained: false,
            closers: Vec::new(),
            ended: Vec::new(),
            unopened: std::collections::BTreeMap::new(),
            waiting_since: None,
            read: vec![0u8; 64 * 1024],
            readable: Vec::new(),
            flushing: Vec::new(),
            feedback_since: None,
            received_data: false,
            answer_due: false,
            heard: std::time::Instant::now(),
            pinged: None,
            datagrams: common::StreamMap::default(),
            writable: std::collections::HashSet::default(),
        }
    }

    /// When the keepalive acts next: past [`H3Limits::keepalive_interval`]
    /// without a datagram from the peer it sends a QUIC PING frame
    /// (RFC 9000 §19.2), which the peer has to acknowledge, and past
    /// [`H3Limits::keepalive_timeout`] after that it closes the connection.
    /// `None` when keepalives are off, or when a PING waits as long as it
    /// takes.
    pub fn keepalive_deadline(&self) -> Option<std::time::Instant> {
        let interval = Timeout::duration(self.session.limits.keepalive_interval)?;
        match self.pinged {
            None => self.heard.checked_add(interval),
            Some(at) => at.checked_add(Timeout::duration(self.session.limits.keepalive_timeout)?),
        }
    }

    /// The protocol state.
    pub fn session(&self) -> &H3Session {
        &self.session
    }

    /// The protocol state, to drive it directly.
    pub fn session_mut(&mut self) -> &mut H3Session {
        &mut self.session
    }

    /// A unidirectional stream the peer opened, while it is held.
    pub fn peer_uni(&self, stream_id: u64) -> Option<&PeerUni> {
        self.peer_uni.get(&stream_id)
    }

    /// How many unidirectional streams the peer has open.
    pub fn peer_uni_count(&self) -> usize {
        self.peer_uni.len()
    }

    /// How many octets wait to be sent across every stream.
    pub fn outbound_bytes(&self) -> u64 {
        self.outbound_bytes
    }

    /// Whether any stream has octets, or its end, waiting to be sent.
    pub fn has_outbound(&self) -> bool {
        !self.outbound.is_empty()
    }

    /// Opens this end's control and QPACK streams and sends the opening
    /// SETTINGS, which is the first thing HTTP/3 does once QUIC lets it.
    ///
    /// # Errors
    ///
    /// As [`H3Worker::open_uni`] and [`H3Worker::write`].
    pub fn open_streams(&mut self, transport: &mut impl QUICTransport) -> Result<(), Error> {
        self.local_control = self.alloc_uni();
        self.local_encoder = self.alloc_uni();
        self.local_decoder = self.alloc_uni();

        self.open_uni(transport, self.local_control, StreamKind::Control)?;
        let settings = self.session.control_frame();
        self.write(transport, self.local_control, &settings, false)?;

        self.open_uni(transport, self.local_encoder, StreamKind::QPACKEncoder)?;
        self.open_uni(transport, self.local_decoder, StreamKind::QPACKDecoder)?;

        // Ahead of every response, which goes at one more than its RFC 9218
        // urgency (see [`H3Worker::apply_priorities`]): a SETTINGS, GOAWAY or
        // QPACK instruction held behind a body would hold up every stream.
        for stream_id in [self.local_control, self.local_encoder, self.local_decoder] {
            transport.prioritize(stream_id, 0, false)?;
        }
        Ok(())
    }

    /// Drops every trace of a stream: session state, tunnel, pending writes.
    pub fn forget_stream(&mut self, stream_id: u64) {
        self.session.forget(StreamID(stream_id));
        self.peer_uni.remove(&stream_id);
        self.tunnels.remove(&stream_id);
        self.datagrams.remove(&stream_id);
        self.writable.remove(&stream_id);
        self.watchers.remove(&StreamID(stream_id));
        self.responders.remove(&StreamID(stream_id));
        self.discard(stream_id);
    }

    /// Drops whatever waits to be sent on a stream.
    fn discard(&mut self, stream_id: u64) {
        if let Some(outbound) = self.outbound.remove(&stream_id) {
            self.outbound_bytes = self.outbound_bytes.saturating_sub(outbound.len());
        }
    }

    /// [`H3Worker::forget_stream`] for a stream being reset or abandoned
    /// before it was read to its end, returning what was known of it.
    ///
    /// A request stream also tells the peer's QPACK encoder to stop waiting
    /// on it; see [`H3Session::abandon`].
    pub fn abandon_stream(&mut self, stream_id: u64) -> Option<StreamState> {
        let state = match QUICStreamID::is_bidi(stream_id) {
            true => self.session.abandon(StreamID(stream_id)),
            false => None,
        };

        self.forget_stream(stream_id);
        state
    }

    /// How much may wait to be sent before writes are refused.
    pub fn outbound_limit(&self) -> u64 {
        self.session.limits.max_connection_buffer_size
    }

    /// Whether more raw writes may be taken on.
    ///
    /// This is the back pressure a tunnel feels when the peer stops reading.
    pub fn accepting_writes(&self) -> bool {
        self.outbound_bytes < self.outbound_limit()
    }

    /// Closes the connection over a failure, reports the failure, and
    /// converts it for the QUIC driver.
    ///
    /// This is the one way a connection error ends the connection: whatever
    /// detected it only returns it, and the error travels up to the one
    /// place that calls this, so the connection is closed once, with one
    /// code, and the failure is reported once.
    ///
    /// The code is the one the session recorded for the error where there is
    /// one (see [`H3Session::closing`]), and [`Code::of`] the error
    /// otherwise, so the peer learns why rather than seeing the connection
    /// simply go quiet. Every client waiting on a response is told the
    /// connection closed, and the handle is given the error itself, which is
    /// described first so the description survives even if the handle is
    /// gone and the event is dropped.
    pub fn abort(&mut self, transport: &mut impl QUICTransport, error: Error) -> QUICError {
        let code = self.session.closing.unwrap_or_else(|| Code::of(&error));
        let _ = transport.close(code, b"");

        let description = error.to_string();
        for (_, (responder, _, _)) in self.responders.drain() {
            let _ = responder.send(Err(Error::Closed));
        }
        self.report(error);
        Box::new(std::io::Error::other(description))
    }

    /// When the longest-blocked stream runs out of patience.
    ///
    /// `None` when nothing is blocked, or when
    /// [`Limits::qpack_block_timeout`] disables the timeout.
    pub fn block_deadline(&self) -> Option<std::time::Instant> {
        if self.session.blocked_since.is_empty() {
            return None;
        }

        let wait = Timeout::duration(self.session.limits.qpack_block_timeout)?;
        let earliest = self.session.blocked_since.values().min()?;
        earliest.checked_add(wait)
    }

    /// When held QPACK decoder feedback goes out on its own, if any is held.
    ///
    /// The later of [`Limits::qpack_feedback_timeout`] and
    /// [`Limits::qpack_feedback_delay`] after it started waiting; `None` when
    /// nothing is held or neither asks for a wait.
    pub fn feedback_deadline(&self) -> Option<std::time::Instant> {
        let since = self.feedback_since?;
        let delay = Timeout::duration(self.session.limits.qpack_feedback_delay);
        let timeout = Timeout::duration(self.session.limits.qpack_feedback_timeout);
        let hold = delay.max(timeout)?;
        since.checked_add(hold)
    }

    /// Whether held QPACK decoder feedback should be written now.
    ///
    /// RFC 9204 §2.2.2 leaves the decoder to choose when to send its
    /// instructions. `quiche` puts one stream's data in each packet, so
    /// feedback written as soon as it is produced costs a packet of its own,
    /// or turns the acknowledgement it rides on into an ack-eliciting packet
    /// the peer has to answer — once per request on a connection whose peer
    /// references its dynamic table. Instead it waits for
    /// [`Limits::qpack_feedback_delay`], collecting what later requests add,
    /// and then goes out on a pass that read stream data, whose
    /// acknowledgement is sent anyway. Only when no such pass comes before
    /// [`H3Worker::feedback_deadline`] is it sent on its own.
    ///
    /// Feedback that has grown past [`H3Worker::outbound_limit`] is due at
    /// once, so holding it never stands in the way of the bound
    /// [`H3Worker::drain_side_channel`] keeps on an unread side channel.
    pub fn feedback_due(&self, now: std::time::Instant) -> bool {
        let Some(since) = self.feedback_since else {
            return true;
        };

        if self.session.decoder.decoder_stream().len() as u64 > self.outbound_limit() {
            return true;
        }

        let Some(delay) = Timeout::duration(self.session.limits.qpack_feedback_delay) else {
            return true;
        };

        let waited = now.saturating_duration_since(since);
        (self.received_data && waited >= delay) || self.feedback_deadline().is_some_and(|deadline| now >= deadline)
    }

    /// The error for a QPACK block that has waited too long, if one has.
    ///
    /// A peer that references insertions it never sends would otherwise hold
    /// the stream open indefinitely.
    pub fn expired_block(&self) -> Option<Error> {
        let deadline = self.block_deadline()?;
        (std::time::Instant::now() >= deadline)
            .then(|| Error::Timeout(format!("a QPACK block stayed blocked beyond {}s", self.session.limits.qpack_block_timeout)))
    }

    /// Allocates the next unidirectional stream this end may open.
    ///
    /// Clients get 2, 6, 10, ... and servers 3, 7, 11, ....
    pub fn alloc_uni(&mut self) -> u64 {
        let id = self.next_uni;
        self.next_uni += QUICStreamID::STEP;
        id
    }

    /// Opens a unidirectional stream by writing the code that announces its kind.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for [`StreamKind::Request`], which is
    /// bidirectional, and otherwise as [`H3Worker::write`].
    pub fn open_uni(&mut self, transport: &mut impl QUICTransport, stream_id: u64, kind: StreamKind) -> Result<(), Error> {
        let code = kind.code().ok_or_else(|| Error::Protocol(format!("{kind:?} is not a unidirectional stream type")))?;

        let mut prefix = BytesMut::new();
        Varint::encode(&mut prefix, code);
        self.write(transport, stream_id, &prefix, false)
    }

    /// Buffers octets for a stream and tries to send at once.
    ///
    /// # Errors
    ///
    /// As [`H3Worker::flush_stream`].
    pub fn write(&mut self, transport: &mut impl QUICTransport, stream_id: u64, data: &[u8], fin: bool) -> Result<(), Error> {
        self.append(stream_id, |_, out| {
            out.extend_from_slice(data);
            Ok(fin)
        })?;
        self.flush_stream(transport, stream_id)
    }

    /// Lets `frame` append to a stream's outbound buffer, and counts what it
    /// wrote against [`H3Worker::outbound_limit`].
    ///
    /// `frame` is given the session, for a field section to be encoded, and
    /// returns whether the stream ends with what it wrote. Every way of
    /// putting octets on a stream goes through here, so the count cannot
    /// drift from what the buffers hold. Nothing is flushed: the caller does
    /// that once it knows the octets are wanted.
    ///
    /// # Errors
    ///
    /// Whatever `frame` returns; what it wrote is counted all the same, and
    /// the stream's end is left as it was.
    pub fn append(&mut self, stream_id: u64, frame: impl FnOnce(&mut H3Session, &mut BytesMut) -> Result<bool, Error>) -> Result<(), Error> {
        let outbound = Self::outbound_entry(&mut self.outbound, &mut self.spare, stream_id);
        let before = outbound.buffer.len();

        let framed = frame(&mut self.session, &mut outbound.buffer);

        let written = outbound.buffer.len().saturating_sub(before) as u64;
        self.outbound_bytes = self.outbound_bytes.saturating_add(written);

        outbound.fin |= framed?;
        Ok(())
    }

    /// What waits to be sent on a stream, made in the spare buffer when
    /// nothing does.
    fn outbound_entry<'a>(outbound: &'a mut common::StreamMap<u64, Outbound>, spare: &mut BytesMut, stream_id: u64) -> &'a mut Outbound {
        outbound.entry(stream_id).or_insert_with(|| Outbound { buffer: std::mem::take(spare), ..Outbound::default() })
    }

    /// [`H3Worker::append`] for a whole message, or its field section when
    /// its body follows a piece at a time.
    fn append_message(&mut self, stream_id: StreamID, message: &mut Message) -> Result<(), Error> {
        let outbound = Self::outbound_entry(&mut self.outbound, &mut self.spare, stream_id.0);
        let Outbound { pieces, buffer, fin, .. } = outbound;

        // A body too large to be copied takes no room here.
        let copied = message.body.as_ref().and_then(Body::len).filter(|len| *len < BodyFeed::COPY_BELOW).unwrap_or(0);
        buffer.reserve(self.session.framing_room() + copied);

        let before = buffer.len() as u64;
        let placed = pieces.len();
        let framed = self.session.frame_message_with(stream_id, message, buffer, |buffer, body| Outbound::place(pieces, buffer, body));

        // A piece split off the buffer took what it already held with it.
        let written = pieces.iter().skip(placed).map(|piece| piece.len() as u64).sum::<u64>() + buffer.len() as u64;
        self.outbound_bytes = self.outbound_bytes.saturating_add(written.saturating_sub(before));

        *fin |= framed?;
        Ok(())
    }

    /// [`H3Worker::write_data`] for a payload that can be kept rather than
    /// copied.
    fn write_piece(&mut self, transport: &mut impl QUICTransport, stream_id: u64, payload: Bytes, fin: bool) -> Result<(), Error> {
        let outbound = Self::outbound_entry(&mut self.outbound, &mut self.spare, stream_id);

        if !payload.is_empty() {
            let header = Varint::len(FrameType::Data.code()) + Varint::len(payload.len() as u64);
            self.outbound_bytes = self.outbound_bytes.saturating_add((header + payload.len()) as u64);
            Outbound::place(&mut outbound.pieces, &mut outbound.buffer, payload);
        }
        outbound.fin |= fin;

        if fin {
            self.finish_sending(stream_id);
        }
        self.flush_stream(transport, stream_id)
    }

    /// Buffers octets for a request stream as one DATA frame, and tries to
    /// send at once.
    ///
    /// Everything on a request stream is framed, a tunnel's octets included
    /// (RFC 9114 §4.4), so this is how a tunnel writes. The frame is built
    /// straight into the stream's outbound buffer, which is the one copy the
    /// octets cost here. An empty write frames nothing, and only ends the
    /// stream if asked to.
    ///
    /// # Errors
    ///
    /// As [`H3Worker::flush_stream`].
    pub fn write_data(&mut self, transport: &mut impl QUICTransport, stream_id: u64, payload: &[u8], fin: bool) -> Result<(), Error> {
        self.append(stream_id, |_, out| {
            if !payload.is_empty() {
                Frame::write(FrameType::Data, payload, out);
            }
            Ok(fin)
        })?;
        if fin {
            self.finish_sending(stream_id);
        }
        self.flush_stream(transport, stream_id)
    }

    /// Notes that this end will send nothing more on a stream, so no HTTP
    /// Datagram may be sent for it either (RFC 9297 §2.1).
    pub fn finish_sending(&mut self, stream_id: u64) {
        self.writable.remove(&stream_id);
        match self.session.streams.get_mut(&StreamID(stream_id)) {
            Some(state) if !state.sending.done() => state.sending = Sending::Finished,
            Some(_) => {}
            // Both sides have ended, so there is nothing left to be told of.
            None => {
                self.watchers.remove(&StreamID(stream_id));
            }
        }
    }

    /// Whether this end may still send on a request stream: HTTP Datagrams
    /// MUST NOT be sent for one whose send side is not open (RFC 9297 §2.1).
    ///
    /// The stream's state says so while it has one. A tunnel whose peer has
    /// finished loses its state while this end may still send, and is then
    /// open until this end finishes it, resets it, or the peer stops it. So
    /// is a unidirectional stream opened for a handle.
    pub fn send_side_open(&self, stream_id: StreamID) -> bool {
        match self.session.streams.get(&stream_id) {
            Some(state) => !state.sending.done(),
            None => self.writable.contains(&stream_id.0),
        }
    }

    /// Sends as much of a stream's buffered output as QUIC will take.
    ///
    /// A partial send leaves the rest buffered for the next pass. A stream the
    /// peer has stopped is dropped and reported, without failing the
    /// connection — unless it is this end's control stream or one of its
    /// QPACK streams, which the peer must never ask to stop.
    ///
    /// # Errors
    ///
    /// Returns a `CLOSED_CRITICAL_STREAM` violation when the peer stopped one
    /// of this end's critical streams ([`H3Worker::stopped_critical`]), and
    /// [`Error::IO`] when QUIC fails for any reason other than the stream
    /// being blocked or stopped.
    pub fn flush_stream(&mut self, transport: &mut impl QUICTransport, stream_id: u64) -> Result<(), Error> {
        let Some(outbound) = self.outbound.get_mut(&stream_id) else {
            return Ok(());
        };

        if outbound.blocked && transport.starved(stream_id) {
            return Ok(());
        }

        loop {
            let last = outbound.pieces.is_empty() || (outbound.pieces.len() == 1 && outbound.buffer.is_empty());
            let front: &[u8] = outbound.pieces.front().map_or(&outbound.buffer, |piece| piece);
            let len = front.len();

            if len > 0 || outbound.fin {
                match transport.send(stream_id, front, outbound.fin && last)? {
                    StreamWrite::Sent(sent) => {
                        outbound.started = true;
                        outbound.blocked = sent < len;
                        outbound.deadline =
                            outbound.deadline.map(|(deadline, left)| (deadline, left.saturating_sub(sent as u64))).filter(|(_, left)| *left > 0);
                        if sent > 0 {
                            self.outbound_bytes = self.outbound_bytes.saturating_sub(sent as u64);
                            self.waiting_since = None;
                        }

                        match outbound.pieces.front_mut() {
                            Some(_) if sent == len => drop(outbound.pieces.pop_front()),
                            Some(piece) => bytes::Buf::advance(piece, sent),
                            None => bytes::Buf::advance(&mut outbound.buffer, sent),
                        }

                        if sent < len {
                            return Ok(());
                        }
                    }
                    StreamWrite::Blocked => {
                        outbound.blocked = true;
                        return Ok(());
                    }
                    StreamWrite::Stopped(_) if self.local_critical(stream_id) => return Err(self.stopped_critical()),
                    StreamWrite::Stopped(code) => {
                        self.stop_stream(stream_id, code);
                        return Ok(());
                    }
                }
            }

            if last {
                break;
            }
        }

        if let Some(Outbound { mut buffer, fin, .. }) = self.outbound.remove(&stream_id) {
            if fin {
                self.ended(transport, stream_id);
            }

            buffer.clear();
            if buffer.capacity() <= self.session.limits.idle_capacity as usize {
                self.spare = buffer;
            }
        }
        Ok(())
    }

    /// Notes a stream this end has ended or reset, whose octets the peer may
    /// not have acknowledged yet: a connection that closes before it has
    /// would lose them, since QUIC sends nothing more after a close.
    ///
    /// Those the peer has acknowledged since are let go whenever the list
    /// would have to grow, and it grows only while most are not, so it stays
    /// in proportion to them and costs a constant amount per stream.
    fn ended(&mut self, transport: &mut impl QUICTransport, stream_id: u64) {
        if self.ended.len() == self.ended.capacity() {
            self.ended.retain(|stream_id| !transport.delivered(*stream_id));
            if self.ended.len() > self.ended.capacity() / 2 {
                self.ended.reserve(self.ended.capacity());
            }
        }
        self.ended.push(stream_id);
    }

    /// Abandons both directions of a stream at the QUIC layer.
    fn shut(&mut self, transport: &mut impl QUICTransport, stream_id: u64, code: u64) {
        let _ = transport.shutdown_write(stream_id, code);
        let _ = transport.shutdown_read(stream_id, code);
        self.ended(transport, stream_id);
    }

    /// Whether `stream_id` is this end's control stream or one of its QPACK
    /// streams, once [`H3Worker::open_streams`] has opened them: until then
    /// they are all 0, which is no unidirectional stream.
    pub fn local_critical(&self, stream_id: u64) -> bool {
        QUICStreamID::is_uni(stream_id) && [self.local_control, self.local_encoder, self.local_decoder].contains(&stream_id)
    }

    /// The violation the peer's STOP_SENDING on one of this end's critical
    /// streams stands for: the control stream MUST NOT be closed (RFC 9114
    /// §6.2.1), nor a QPACK stream (RFC 9204 §4.2), and asking this end to
    /// stop sending on one closes it as surely as closing it would, which
    /// both make an `H3_CLOSED_CRITICAL_STREAM` connection error.
    pub fn stopped_critical(&mut self) -> Error {
        self.session.violation(Code::CLOSED_CRITICAL_STREAM, "the peer stopped a critical stream")
    }

    /// Whether a peer's STOP_SENDING with `code` only ends the body this end
    /// is sending, leaving the exchange whole.
    ///
    /// RFC 9114 §4.1: a server that has sent a complete response without
    /// needing the rest of the request asks for no more with `H3_NO_ERROR`,
    /// and "Clients MUST NOT discard complete responses as a result of having
    /// their request terminated abruptly". Only a server may say so: a client
    /// that stops a response midway has cut it short. A tunnel has no
    /// complete response to keep (RFC 9114 §4.4), so a stop there is always
    /// reported.
    pub fn stop_is_clean(&self, stream_id: u64, code: u64) -> bool {
        self.session.role.is_client() && code == Code::NO_ERROR && !self.tunnels.contains_key(&stream_id)
    }

    /// Stops sending on a stream the peer sent STOP_SENDING for.
    ///
    /// Whatever waits to be written is dropped, and a body being sent is told
    /// through its watcher. A clean stop ([`H3Worker::stop_is_clean`]) ends
    /// there: the response, read or still arriving, is left alone, and the
    /// stream is retired once that is done. Any other stop is reported, which
    /// fails whatever waits on the stream.
    ///
    /// QUIC resets the sending side itself in answer to STOP_SENDING
    /// (RFC 9000 §3.5), so nothing more is written here.
    pub fn stop_stream(&mut self, stream_id: u64, code: u64) {
        self.discard(stream_id);

        if let Some(state) = self.session.streams.get_mut(&StreamID(stream_id)) {
            state.sending = Sending::Stopped;
        }

        let stopped = Error::stream(StreamID(stream_id), code, "the peer stopped the stream");
        if !self.stop_is_clean(stream_id, code) {
            self.report(stopped);
        } else if let Some(watcher) = self.watchers.remove(&StreamID(stream_id)) {
            let _ = watcher.send(stopped);
        }
        self.writable.remove(&stream_id);
        self.session.retire(StreamID(stream_id));
    }

    /// Stops every watched stream the peer has sent STOP_SENDING for.
    ///
    /// A write learns of a stop when it meets one, but a body whose source has
    /// nothing to give writes nothing, and its send would wait on the source
    /// until the send deadline. Asking the transport whenever packets have
    /// been read lets it go as soon as the stop arrives. Only watched streams
    /// are asked: they are the bodies being sent a piece at a time, and any
    /// other stream with octets to send meets its stop on the next write.
    ///
    /// This end's critical streams are asked as well, since they may go long
    /// without a write that would meet a stop.
    ///
    /// A transport that can say which streams were stopped
    /// ([`QUICTransport::next_stopped`]) is asked that first. It finds the
    /// ones nothing is being sent on: a request the peer cancelled before it
    /// was answered, which is let go at once and counted as
    /// [`H3Session::spend_reset`] says, and a stream this end holds nothing
    /// of, which QUIC lets go of, and gives the peer another for, only once
    /// this end has learnt of the stop. One that came after this end had
    /// sent everything changes nothing, and one for a request that has yet to
    /// be read is acted on when it is ([`H3Worker::refuse_stopped`]).
    ///
    /// # Errors
    ///
    /// As [`H3Worker::stopped_critical`], when the peer stopped one of this
    /// end's critical streams, and as [`H3Session::spend_reset`].
    pub fn notice_stops(&mut self, transport: &mut impl QUICTransport) -> Result<(), Error> {
        let critical = [self.local_control, self.local_encoder, self.local_decoder];
        if critical.into_iter().any(|stream_id| self.local_critical(stream_id) && transport.stopped(stream_id).is_some()) {
            return Err(self.stopped_critical());
        }

        while let Some((stream_id, code)) = transport.next_stopped() {
            if self.local_critical(stream_id) {
                return Err(self.stopped_critical());
            }

            if !self.send_side_open(StreamID(stream_id)) && !self.outbound.contains_key(&stream_id) {
                continue;
            }

            let premature = self.session.role.is_server() && self.session.streams.get(&StreamID(stream_id)).is_some_and(|state| state.sending == Sending::Idle);
            self.stop_stream(stream_id, code);
            if premature {
                self.session.spend_reset()?;
            }
        }

        let mut stopped = Vec::new();
        for stream_id in self.watchers.keys() {
            if let Some(code) = transport.stopped(stream_id.0) {
                stopped.push((stream_id.0, code));
            }
        }

        for (stream_id, code) in stopped {
            self.stop_stream(stream_id, code);
        }
        Ok(())
    }

    /// The stream `message` goes out on: the one it names, or a new one
    /// when it names none.
    ///
    /// # Errors
    ///
    /// Returns a stream error when it names a stream that is no longer known,
    /// which was reset or finished with; framing onto it would only rebuild
    /// state for a stream nothing will ever read or retire again. So does one
    /// on a stream that takes no more messages: RFC 9114 §4.1 gives each side
    /// one, after any interim responses. One that
    /// names none fails as [`H3Session::open_request`] does: after the
    /// peer's GOAWAY no request stream is opened.
    pub fn stream_for(&mut self, message: &Message) -> Result<StreamID, Error> {
        match message.stream_id {
            Some(stream_id) if self.session.streams.get(&stream_id).is_some_and(|state| !state.answered && !state.sending.done()) => Ok(stream_id),
            Some(stream_id) => Err(Error::stream(stream_id, Code::REQUEST_CANCELLED, "the stream is no longer open")),
            None => self.session.open_request(),
        }
    }

    /// Frames `message` onto `stream_id` and flushes what it can.
    ///
    /// A message that will not frame concerns its own stream alone: nothing
    /// of it was written and the QPACK state is untouched, so that stream is
    /// reset and the inner `Err` says why, while the connection carries on.
    ///
    /// # Errors
    ///
    /// The outer `Err` is a connection error, as [`H3Worker::flush_stream`].
    pub fn send_head(&mut self, transport: &mut impl QUICTransport, stream_id: StreamID, message: &mut Message) -> Result<Result<(), Error>, Error> {
        let framed = self.try_head(transport, stream_id, message)?;
        if let Err(error) = &framed {
            self.reset_stream(transport, stream_id.0, error);
        }
        Ok(framed)
    }

    /// [`H3Worker::send_head`], leaving the stream to be reset by the caller
    /// once it has said why.
    fn try_head(&mut self, transport: &mut impl QUICTransport, stream_id: StreamID, message: &mut Message) -> Result<Result<(), Error>, Error> {
        if let Err(error) = self.append_message(stream_id, message) {
            return Ok(Err(Error::stream(stream_id, Code::INTERNAL_ERROR, error.to_string())));
        }

        self.flush_stream(transport, stream_id.0)?;
        Ok(Ok(()))
    }

    /// Carries out an [`H3Command::Send`], or the like of one.
    ///
    /// What the peer does not take at once it is given
    /// [`H3Limits::send_timeout`] to take, as a body sent a piece at a time
    /// is given by [`Connection::send`]: a peer that grants no credit would
    /// otherwise have the message held for as long as it kept the connection
    /// open.
    fn send_whole(&mut self, transport: &mut impl QUICTransport, stream_id: StreamID, message: &mut Message) -> Result<(), Error> {
        if let Err(error) = self.try_head(transport, stream_id, message)? {
            self.report(error);
            self.reset(transport, stream_id.0, Code::INTERNAL_ERROR);
            return Ok(());
        }

        let deadline = Timeout::duration(self.session.limits.send_timeout).and_then(|wait| std::time::Instant::now().checked_add(wait));
        if let Some(outbound) = self.outbound.get_mut(&stream_id.0) {
            outbound.deadline = deadline.zip(Some(outbound.len()));
        }

        self.settle_response(transport, stream_id);
        Ok(())
    }

    /// The body to send a piece at a time after the field section of
    /// `message` went out on `stream_id`, or `None` when there is none.
    fn body_to_send(&mut self, transport: &mut impl QUICTransport, stream_id: StreamID, message: &mut Message) -> Option<H3Body> {
        let streaming = self.session.streams.get(&stream_id).is_some_and(|state| state.sending == Sending::Streaming);
        let body = match message.body.take() {
            Some(Body::Stream(stream)) if streaming => Some(H3Body { stream_id, stream }),
            _ => None,
        };

        if body.is_none() {
            self.settle_response(transport, stream_id);
        }
        body
    }

    /// Finishes with a stream this end has said everything on, as far as it
    /// can be: its state goes once the peer's side has ended too. A request
    /// body nobody reads is not waited for: the peer is asked to stop
    /// sending it, with `H3_NO_ERROR`, as RFC 9114 §4.1 lets a server.
    fn settle_response(&mut self, transport: &mut impl QUICTransport, stream_id: StreamID) {
        let unread = self.session.streams.get(&stream_id).is_some_and(|state| state.stop_after_response && state.sending.done() && !state.eof);
        if unread {
            self.stop_reading(transport, stream_id);
        }
        self.session.retire(stream_id);
    }

    /// Asks the peer to stop sending on a stream nobody reads any more, and
    /// drops what was known of it.
    fn stop_reading(&mut self, transport: &mut impl QUICTransport, stream_id: StreamID) {
        let _ = transport.shutdown_read(stream_id.0, Code::NO_ERROR);
        self.session.abandon(stream_id);
    }

    /// Acts on what the readers of bodies and tunnels have done since the
    /// last call: one that let go has its stream stopped, and one that took
    /// octets may have made room to read on.
    ///
    /// A client that lets go of a response has no use for the exchange, so
    /// its stream is reset; a server still has its response to finish, and
    /// asks the peer to stop only then.
    pub fn take_marked(&mut self, transport: &mut impl QUICTransport) {
        let mut marked = std::mem::take(&mut self.marked);
        self.session.signal.take(&mut marked);
        self.resume_reads |= self.held_back && !marked.is_empty();

        for stream_id in marked.drain(..) {
            if self.tunnels.get(&stream_id.0).is_some_and(|tunnel| tunnel.sink.is_closed()) {
                self.leave_tunnel(transport, stream_id);
                continue;
            }

            let role = self.session.role;
            let Some(state) = self.session.streams.get_mut(&stream_id) else {
                continue;
            };
            let Some(feed) = state.receiving.feed() else {
                continue;
            };

            feed.take_consumed();
            if !feed.abandoned() || state.eof {
                continue;
            }

            if role.is_client() {
                self.cancel(transport, stream_id, Code::REQUEST_CANCELLED);
            } else {
                state.stop_after_response = true;
                self.settle_response(transport, stream_id);
            }
        }

        self.marked = marked;
    }

    /// Lets go of a tunnel whose reader has gone: the peer is asked to stop
    /// sending, and what this end still sends on it goes on.
    fn leave_tunnel(&mut self, transport: &mut impl QUICTransport, stream_id: StreamID) {
        let code = match self.session.role.is_client() {
            true => Code::REQUEST_CANCELLED,
            false => Code::NO_ERROR,
        };

        self.tunnels.remove(&stream_id.0);
        self.session.forget(stream_id);
        if !self.writable.contains(&stream_id.0) {
            self.watchers.remove(&stream_id);
        }
        let _ = transport.shutdown_read(stream_id.0, code);
    }

    /// Gives up one stream of this end's own accord, telling whoever waits
    /// on it that it failed.
    fn cancel(&mut self, transport: &mut impl QUICTransport, stream_id: StreamID, code: u64) {
        self.tell(&Error::stream(stream_id, code, "the stream was reset by this end"));
        self.reset(transport, stream_id.0, code);
    }

    /// Drops a stream and abandons both directions of it with `code`.
    fn reset(&mut self, transport: &mut impl QUICTransport, stream_id: u64, code: u64) {
        let idle = self.session.streams.get(&StreamID(stream_id)).is_some_and(|state| state.sending == Sending::Idle);
        let unsent = self.outbound.get(&stream_id).is_some_and(|outbound| !outbound.started);
        self.abandon_stream(stream_id);

        if self.session.role.is_client() && (idle || unsent) {
            self.unopened.insert(stream_id, code);
            self.close_unopened(transport);
        } else {
            self.shut(transport, stream_id, code);
        }
    }

    /// Resets the streams this client gave up before anything went out on
    /// them, as far as the peer's MAX_STREAMS reaches them.
    ///
    /// Opening a stream opens every lower one of its kind too (RFC 9000
    /// §2.1), so one skipped would count against that limit for good, with
    /// nothing ever to close it. It is opened for the reset to close.
    fn close_unopened(&mut self, transport: &mut impl QUICTransport) {
        while let Some((&stream_id, &code)) = self.unopened.first_key_value() {
            if matches!(transport.send(stream_id, b"", false), Ok(StreamWrite::Blocked)) {
                return;
            }

            self.unopened.remove(&stream_id);
            self.shut(transport, stream_id, code);
        }
    }

    /// Carries out one command from the connection handle.
    ///
    /// # Errors
    ///
    /// As [`H3Session::encode_message_into`] and [`H3Worker::write`].
    pub fn execute(&mut self, transport: &mut impl QUICTransport, command: H3Command) -> Result<(), Error> {
        match command {
            H3Command::Send(mut message) => match self.stream_for(&message) {
                Ok(stream_id) => self.send_whole(transport, stream_id, &mut message),
                Err(error) => {
                    self.report(error);
                    Ok(())
                }
            },
            H3Command::SendHead(mut message, reply) => {
                let stream_id = match self.stream_for(&message) {
                    Ok(stream_id) => stream_id,
                    Err(error) => {
                        let _ = reply.send(Err(error));
                        return Ok(());
                    }
                };

                if let Err(error) = self.send_head(transport, stream_id, &mut message)? {
                    let _ = reply.send(Err(error));
                    return Ok(());
                }

                let body = self.body_to_send(transport, stream_id, &mut message);
                let _ = reply.send(Ok(body));
                Ok(())
            }
            H3Command::Request { message, ticket, responder, interim, reply } => {
                let mut message = message;

                // Nobody waits any more, and the Withdraw that says so found
                // no stream to give up.
                let withdrawn = match &responder {
                    Some(responder) => responder.is_closed(),
                    None => reply.as_ref().is_some_and(tokio::sync::oneshot::Sender::is_closed),
                };
                if withdrawn {
                    if let Some(stream_id) = message.stream_id {
                        self.cancel(transport, stream_id, Code::REQUEST_CANCELLED);
                    }
                    return Ok(());
                }

                let refuse = |error, responder: Option<Responder>, reply: Option<tokio::sync::oneshot::Sender<Result<Option<H3Body>, Error>>>| {
                    if let Some(responder) = responder {
                        let _ = responder.send(Err(error));
                    } else if let Some(reply) = reply {
                        let _ = reply.send(Err(error));
                    }
                };

                let stream_id = match self.stream_for(&message) {
                    Ok(stream_id) => stream_id,
                    Err(error) => {
                        refuse(error, responder, reply);
                        return Ok(());
                    }
                };
                if let Some(state) = self.session.streams.get_mut(&stream_id) {
                    state.ticket = ticket;
                }

                let Some(reply) = reply else {
                    if let Some(responder) = responder {
                        self.responders.insert(stream_id, (responder, Vec::new(), interim));
                    }
                    return self.send_whole(transport, stream_id, &mut message);
                };

                if let Err(error) = self.try_head(transport, stream_id, &mut message)? {
                    refuse(error, responder, Some(reply));
                    self.reset(transport, stream_id.0, Code::INTERNAL_ERROR);
                    return Ok(());
                }

                if let Some(responder) = responder {
                    self.responders.insert(stream_id, (responder, Vec::new(), interim));
                }
                let body = self.body_to_send(transport, stream_id, &mut message);
                let _ = reply.send(Ok(body));
                Ok(())
            }
            H3Command::Withdraw(ticket) => {
                let withdrawn = self.session.streams.iter().find(|(_, state)| ticket != 0 && state.ticket == ticket).map(|(stream_id, _)| *stream_id);
                if let Some(stream_id) = withdrawn {
                    self.cancel(transport, stream_id, Code::REQUEST_CANCELLED);
                }
                Ok(())
            }
            H3Command::Data(stream_id, data, reply) => {
                let sending = self.session.streams.get(&stream_id).is_some_and(|state| state.sending == Sending::Streaming);

                if sending {
                    self.write_piece(transport, stream_id.0, data, false)?;
                }

                let _ = reply.send(sending);
                Ok(())
            }
            H3Command::Finish(stream_id, trailers, reply) => {
                let sending = self.session.streams.get(&stream_id).is_some_and(|state| state.sending == Sending::Streaming);

                if sending {
                    // Trailers that will not frame (the peer's
                    // SETTINGS_MAX_FIELD_SECTION_SIZE, say) concern this
                    // stream alone, as in `send_head`: nothing of them was
                    // written, so the stream is reset and the connection
                    // carries on.
                    let appended = self.append(stream_id.0, |session, out| {
                        if let Some(trailers) = &trailers {
                            session.write_block(stream_id, FrameType::Headers, out, |fields| {
                                fields.extend_from_slice(trailers.fields());
                                Ok(())
                            })?;
                        }
                        Ok(true)
                    });

                    if let Err(error) = appended {
                        let error = Error::stream(stream_id, Code::INTERNAL_ERROR, error.to_string());
                        self.reset_stream(transport, stream_id.0, &error);
                        let _ = reply.send(false);
                        return Ok(());
                    }

                    self.flush_stream(transport, stream_id.0)?;

                    // A flush that met the peer's STOP_SENDING has stopped
                    // the stream rather than finished it; the watcher says why.
                    let finished = match self.session.streams.get_mut(&stream_id) {
                        Some(state) if state.sending == Sending::Streaming => {
                            state.sending = Sending::Finished;
                            true
                        }
                        _ => false,
                    };
                    self.watchers.remove(&stream_id);
                    self.settle_response(transport, stream_id);

                    let _ = reply.send(finished);
                    return Ok(());
                }

                let _ = reply.send(sending);
                Ok(())
            }
            H3Command::Open(reply) => {
                if let Err(Ok(stream_id)) = reply.send(self.session.open_request()) {
                    self.session.unopen(stream_id);
                }
                Ok(())
            }
            H3Command::OpenUni(kind, reply) => {
                let stream_id = self.alloc_uni();
                self.writable.insert(stream_id);
                self.open_uni(transport, stream_id, kind)?;
                let _ = reply.send(StreamID(stream_id));
                Ok(())
            }
            H3Command::Tunnel(stream_id, sink) => self.relay(transport, stream_id, TunnelSink { sink, queue: None }),
            H3Command::Relay(stream_id, sink, queue, gone) => {
                match self.session.streams.get(&stream_id).map(|state| state.sending.done()) {
                    Some(false) => {
                        self.watchers.insert(stream_id, gone);
                    }
                    Some(true) => {
                        let _ = gone.send(Error::stream(stream_id, Code::REQUEST_CANCELLED, "the stream is no longer being sent on"));
                    }
                    None => {}
                }
                self.relay(transport, stream_id, TunnelSink { sink, queue: Some(queue) })
            }
            H3Command::WriteEncoder(bytes) => self.write(transport, self.local_encoder, &bytes, false),
            H3Command::Reset(stream_id, code) => {
                self.cancel(transport, stream_id, code);
                Ok(())
            }
            H3Command::Watch(stream_id, watcher) => {
                // A stop that came in before the watch is not brought up again
                // by a later read: one nothing has met yet is handled here, and
                // one a write already met is passed on, so the send learns
                // why it ended rather than taking it for a cancellation.
                match (self.send_side_open(stream_id), transport.stopped(stream_id.0)) {
                    (true, Some(code)) => {
                        self.watchers.insert(stream_id, watcher);
                        self.stop_stream(stream_id.0, code);
                    }
                    (true, None) => {
                        self.watchers.insert(stream_id, watcher);
                    }
                    (false, Some(code)) => {
                        let _ = watcher.send(Error::stream(stream_id, code, "the peer stopped the stream"));
                    }
                    (false, None) => {}
                }
                Ok(())
            }
            H3Command::Expect(stream_id, responder, interim) => {
                match self.session.streams.contains_key(&stream_id) {
                    true => {
                        self.responders.insert(stream_id, (responder, Vec::new(), interim));
                    }
                    false => {
                        let _ = responder.send(Err(Error::stream(stream_id, Code::REQUEST_CANCELLED, "the stream is no longer open")));
                    }
                }
                Ok(())
            }
            H3Command::Prioritize(stream_id, priority, reply) => {
                let done = match self.session.role.is_server() {
                    true => self.session.prioritize(stream_id, priority),
                    false => self.send_priority_update(transport, stream_id, priority)?,
                };
                let _ = reply.send(done);
                Ok(())
            }
            H3Command::Datagrams(stream_id, sink) => {
                self.datagrams.insert(stream_id.0, sink);
                Ok(())
            }
            H3Command::Datagram(stream_id, payload, reply) => {
                let _ = reply.send(self.send_datagram(transport, stream_id, &payload));
                Ok(())
            }
            H3Command::Close => self.close(transport),
            H3Command::Shut(reply) => {
                self.closers.push(reply);
                self.close(transport)
            }
        }
    }

    /// Carries out an [`H3Command::Close`].
    ///
    /// RFC 9114 §5.2: a server sends GOAWAY first, naming the first request
    /// it will not take, so the peer knows what it may retry elsewhere;
    /// either end closes once its streams are done.
    fn close(&mut self, transport: &mut impl QUICTransport) -> Result<(), Error> {
        self.closing = true;

        // A client's GOAWAY would only speak of pushes, which are never
        // enabled, so only a server sends one.
        //
        // Only what a handle took may have been processed; a request handed
        // over and never taken was not, and is refused, so the peer retries
        // it rather than waiting. A GOAWAY sent at the request ceiling
        // ([`H3Worker::goaway`]) named those as well, and a later one may
        // name fewer, never more (§5.2).
        let id = self.taken.load();
        if self.session.role.is_server() && self.session.goaway_sent.is_none_or(|sent| id < sent) && self.established {
            let mut frame = BytesMut::new();
            Frame::GoAway { id }.encode_into(&mut frame);
            self.write(transport, self.local_control, &frame, false)?;
            self.session.goaway_sent = Some(id);

            for stream_id in self.requests_from(id) {
                self.reject(transport, stream_id)?;
            }
        }

        self.wind_down(transport);
        Ok(())
    }

    /// The request streams held at or above `id`, in order: the ones a
    /// GOAWAY naming it leaves unprocessed.
    fn requests_from(&self, id: u64) -> Vec<u64> {
        let mut requests: Vec<u64> = self
            .session
            .streams
            .keys()
            .map(|stream_id| stream_id.0)
            .filter(|stream_id| *stream_id >= id && QUICStreamID::client_initiated(*stream_id))
            .collect();
        requests.sort_unstable();
        requests
    }

    /// Fails this client's requests the peer's GOAWAY left unprocessed:
    /// they will not be answered, and may be sent again elsewhere (RFC 9114
    /// §5.2), which `H3_REQUEST_REJECTED` tells whoever waits on them.
    fn fail_unprocessed(&mut self, transport: &mut impl QUICTransport, id: u64) {
        for stream_id in self.requests_from(id) {
            self.report(Error::stream(StreamID(stream_id), Code::REQUEST_REJECTED, "the peer went away before processing the request"));
            self.reset(transport, stream_id, Code::REQUEST_CANCELLED);
        }
    }

    /// Carries out an [`H3Command::Tunnel`] or an [`H3Command::Relay`].
    fn relay(&mut self, transport: &mut impl QUICTransport, stream_id: StreamID, tunnel: TunnelSink) -> Result<(), Error> {
        // A stream already gone takes the sink with it, so the reader sees
        // the end of the stream rather than waiting forever.
        let Some(state) = self.session.streams.get_mut(&stream_id) else {
            return Ok(());
        };

        state.relayed = true;
        self.tunnels.insert(stream_id.0, tunnel);
        if self.send_side_open(stream_id) {
            self.writable.insert(stream_id.0);
        }
        self.settle(transport, stream_id.0, |worker| worker.feed_tunnel(stream_id.0))
    }

    /// Sends a PRIORITY_UPDATE for one of this client's requests on its
    /// control stream (RFC 9218 §7.2), returning whether it went out: not
    /// for a request that has finished.
    ///
    /// # Errors
    ///
    /// As [`H3Worker::write`].
    pub fn send_priority_update(&mut self, transport: &mut impl QUICTransport, stream_id: StreamID, priority: Priority) -> Result<bool, Error> {
        let ours = QUICStreamID::is_bidi(stream_id.0) && QUICStreamID::client_initiated(stream_id.0);
        let unopened = stream_id.0 >= self.session.next_stream_id;
        if !ours || !(unopened || self.session.streams.contains_key(&stream_id)) || !self.established {
            return Ok(false);
        }

        let priority = Priority::new(priority.urgency, priority.incremental);
        let mut frame = BytesMut::new();
        Frame::PriorityUpdate { push: false, id: stream_id.0, value: Bytes::from(priority.to_field()) }.encode_into(&mut frame);
        self.write(transport, self.local_control, &frame, false)?;
        Ok(true)
    }

    /// Hands every changed stream priority on to the transport. The
    /// transport's urgency is one more than RFC 9218's, so this end's own
    /// control and QPACK streams, at zero, are never held behind a response.
    ///
    /// # Errors
    ///
    /// As [`QUICTransport::prioritize`].
    pub fn apply_priorities(&mut self, transport: &mut impl QUICTransport) -> Result<(), Error> {
        for (stream_id, priority) in self.session.take_reprioritized() {
            transport.prioritize(stream_id.0, priority.urgency + 1, priority.incremental)?;
        }
        Ok(())
    }

    /// Sends one HTTP Datagram for `stream_id` as a QUIC DATAGRAM frame
    /// (RFC 9297 §2.1).
    ///
    /// Returns `false` when it cannot go that way at all — either end has
    /// not allowed HTTP Datagrams (RFC 9297 §2.1.1 needs both), or it is
    /// longer than
    /// [`H3Limits::max_datagram_size`] or than fits a packet — so that the
    /// caller may send it in a DATAGRAM capsule instead (§3.5). Once it can,
    /// `true`, even when the transport's queue is full and it is dropped,
    /// which §5 allows for any datagram.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a stream that is not a request stream,
    /// [`Error::Closed`] once this end's side of the stream is no longer
    /// open — finished, reset, stopped by the peer, or never known — since
    /// an HTTP Datagram MUST NOT be sent then (RFC 9297 §2.1), and otherwise
    /// as [`QUICTransport::send_datagram`].
    pub fn send_datagram(&mut self, transport: &mut impl QUICTransport, stream_id: StreamID, payload: &[u8]) -> Result<bool, Error> {
        if !(QUICStreamID::is_bidi(stream_id.0) && QUICStreamID::client_initiated(stream_id.0)) {
            return Err(Error::Invalid(format!("stream {} is not a request stream", stream_id.0)));
        }
        if !self.send_side_open(stream_id) {
            return Err(Error::Closed);
        }

        let allowed = self.session.settings_local.h3_datagram && self.session.settings_remote().is_some_and(|settings| settings.h3_datagram);
        if !allowed || payload.len() as u64 > self.session.limits.max_datagram_size {
            return Ok(false);
        }

        let quarter = stream_id.0 / 4;
        let length = Varint::len(quarter) + payload.len();
        if transport.datagram_room().is_none_or(|room| length > room) {
            return Ok(false);
        }

        let mut datagram = BytesMut::with_capacity(length);
        Varint::encode(&mut datagram, quarter);
        datagram.extend_from_slice(payload);
        transport.send_datagram(&datagram)?;
        Ok(true)
    }

    /// Takes every QUIC DATAGRAM frame received and hands each HTTP
    /// Datagram to the stream it names (RFC 9297 §2.1).
    ///
    /// One for a stream not yet open, or whose request is not yet read, and
    /// one for a stream that is gone or whose receiving side has closed, are
    /// dropped, as §2.1 allows and requires; so are one for a stream no one
    /// listens on, one too long for [`H3Limits::max_datagram_size`], and one
    /// that finds its stream's queue full, as §5 allows. One for a request
    /// that is not an extended CONNECT, which has no semantics for HTTP
    /// Datagrams, aborts that stream with `H3_DATAGRAM_ERROR` (§2).
    ///
    /// Sinks whose stream is gone, or whose receiver was dropped, are let
    /// go on the way, so a long-lived connection does not collect them.
    ///
    /// # Errors
    ///
    /// Returns an `H3_DATAGRAM_ERROR` violation for a datagram that does not
    /// begin with a Quarter Stream ID, or names one above 2^60 - 1, and
    /// otherwise as [`H3Worker::reject_stream`].
    ///
    /// A peer that sent `SETTINGS_H3_DATAGRAM` of 1 without the QUIC
    /// `max_datagram_frame_size` transport parameter is not refused: RFC
    /// 9297 §2.1.1 asks nothing of it (only drafts of it did), and HTTP/3
    /// Datagrams are then simply unavailable, which
    /// [`H3Worker::send_datagram`] answers by sending none.
    pub fn drain_datagrams(&mut self, transport: &mut impl QUICTransport, read: &mut [u8]) -> Result<(), Error> {
        if !self.datagrams.is_empty() {
            let streams = &self.session.streams;
            self.datagrams.retain(|stream_id, sink| !sink.is_closed() && streams.contains_key(&StreamID(*stream_id)));
        }

        while let Some(len) = transport.receive_datagram(read)? {
            let datagram = &read[..len];
            let (consumed, quarter) = Varint::decode(datagram);
            if consumed == 0 {
                return Err(self.session.violation(Code::DATAGRAM_ERROR, "an HTTP Datagram has no Quarter Stream ID"));
            }
            // RFC 9297 §2.1: the largest client-initiated bidirectional
            // stream identifier QUIC allows is 2^62 - 4.
            if quarter > (1 << 60) - 1 {
                return Err(self.session.violation(Code::DATAGRAM_ERROR, format!("an HTTP Datagram names Quarter Stream ID {quarter}")));
            }

            let stream_id = quarter * 4;
            let Some(state) = self.session.streams.get(&StreamID(stream_id)) else {
                continue;
            };
            match state.datagrams() {
                None => continue,
                Some(false) => {
                    let error = Error::stream(StreamID(stream_id), Code::DATAGRAM_ERROR, "an HTTP Datagram names a request that has no semantics for one");
                    self.reject_stream(transport, stream_id, error)?;
                    continue;
                }
                Some(true) if state.eof() => continue,
                Some(true) => {}
            }

            let payload = &datagram[consumed..];
            if payload.len() as u64 > self.session.limits.max_datagram_size {
                continue;
            }

            let Some(sink) = self.datagrams.get(&stream_id) else {
                continue;
            };
            if let Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) = sink.try_send(Bytes::copy_from_slice(payload)) {
                self.datagrams.remove(&stream_id);
            }
        }
        Ok(())
    }

    /// Runs `step`, absorbing an [`Error::Stream`] by resetting that stream.
    ///
    /// One bad stream does not take the connection with it: the stream is
    /// reset through [`H3Worker::reject_stream`], the failure is reported to
    /// the handle, and `Ok` is returned.
    ///
    /// # Errors
    ///
    /// Whatever `step` returns that concerns more than one stream, and
    /// [`Error::Limit`] as [`H3Session::spend_reset`].
    pub fn settle(&mut self, transport: &mut impl QUICTransport, stream_id: u64, step: impl FnOnce(&mut Self) -> Result<(), Error>) -> Result<(), Error> {
        match step(self) {
            Err(error @ Error::Stream { .. }) => self.reject_stream(transport, stream_id, error),
            outcome => outcome,
        }
    }

    /// Hands a tunnel the octets its stream's DATA frames have carried.
    ///
    /// Does nothing for a stream that is not a tunnel, or whose tunnel has
    /// not been claimed yet: what arrives meanwhile waits in
    /// `body`, bounded as a body is. At the end of the stream
    /// the tunnel is told so and the stream is forgotten.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Stream`] when the tunnel cannot take the octets.
    pub fn feed_tunnel(&mut self, stream_id: u64) -> Result<(), Error> {
        let Some(tunnel) = self.tunnels.get(&stream_id) else {
            return Ok(());
        };

        let Some(state) = self.session.streams.get_mut(&StreamID(stream_id)).filter(|state| matches!(state.receiving, Receiving::Tunnel)) else {
            return Ok(());
        };

        if state.body.is_empty() && !state.eof {
            return Ok(());
        }

        let eof = state.eof;
        let octets = state.take_body();
        let count = octets.len() as u64;

        // Counted before they are queued, so a reader that takes them at
        // once never takes off what was not yet added.
        if let Some(queue) = &tunnel.queue {
            queue.put(count);
        }

        if let Err(refused) = tunnel.sink.try_send((octets, eof)) {
            if let Some(queue) = &tunnel.queue {
                queue.take(count);
            }

            match refused {
                tokio::sync::mpsc::error::TrySendError::Full(_) => {
                    return Err(Error::stream(StreamID(stream_id), Code::EXCESSIVE_LOAD, "the tunnel could not take the octets"));
                }
                // Its reader has let go, which is no fault of the peer's: it
                // is asked to stop on the next pass
                // ([`H3Worker::leave_tunnel`]).
                tokio::sync::mpsc::error::TrySendError::Closed(_) => self.session.signal.mark(StreamID(stream_id)),
            }
        }

        if eof {
            self.tunnels.remove(&stream_id);
            // This end may still send, and its writer be told it no longer
            // can.
            if !self.writable.contains(&stream_id) {
                self.watchers.remove(&StreamID(stream_id));
            }
            self.session.forget(StreamID(stream_id));
        }

        Ok(())
    }

    /// Routes incoming octets to wherever the stream belongs.
    ///
    /// Bidirectional streams go to the session, a tunnel's included, since
    /// its octets arrive framed like any other; unidirectional ones go to
    /// [`H3Worker::feed_uni`].
    ///
    /// # Errors
    ///
    /// Returns a `STREAM_CREATION_ERROR` violation when a server opens a
    /// bidirectional stream towards a client (RFC 9114 §6.1), and otherwise
    /// as [`H3Worker::reject`], [`H3Session::on_stream_bytes`],
    /// [`H3Worker::feed_tunnel`], [`H3Worker::goaway`] and
    /// [`H3Worker::feed_uni`].
    pub fn dispatch(&mut self, transport: &mut impl QUICTransport, stream_id: u64, data: &[u8], fin: bool) -> Result<(), Error> {
        if !QUICStreamID::is_bidi(stream_id) {
            return self.feed_uni(transport, stream_id, data, fin);
        }

        let known = self.session.streams.contains_key(&StreamID(stream_id));

        if self.session.role.is_client() {
            if !QUICStreamID::client_initiated(stream_id) {
                return Err(self.session.violation(Code::STREAM_CREATION_ERROR, "a server opened a bidirectional stream"));
            }

            // A request this end has already given up on; nothing is left to
            // take its octets.
            if !known {
                return Ok(());
            }
        }

        if self.session.goaway_sent.is_some_and(|id| stream_id >= id) && !known {
            return self.reject(transport, stream_id);
        }

        self.session.on_stream_bytes(StreamID(stream_id), data, fin)?;
        self.feed_tunnel(stream_id)?;
        self.goaway(transport)
    }

    /// Reads at most `max` octets of a request stream the session holds
    /// straight into the stream's frame reader ([`FrameReader::feed_with`]),
    /// saving the copy out of a scratch buffer that
    /// [`H3Worker::dispatch`] costs. What was read is accounted for by
    /// [`H3Worker::dispatch_held`].
    ///
    /// # Errors
    ///
    /// As [`QUICTransport::receive_into`].
    pub fn receive_held(&mut self, transport: &mut impl QUICTransport, stream_id: u64, max: usize) -> Result<StreamRead, Error> {
        match self.session.streams.get_mut(&StreamID(stream_id)) {
            Some(state) => state.frames.feed_with(|buffer| transport.receive_into(stream_id, buffer, max)),
            None => Ok(StreamRead::Done),
        }
    }

    /// [`H3Worker::dispatch`] for `len` octets [`H3Worker::receive_held`]
    /// already placed on a request stream the session holds: the checks
    /// that only a stream not yet held needs are passed already.
    ///
    /// # Errors
    ///
    /// As [`H3Session::on_stream_received`], [`H3Worker::feed_tunnel`] and
    /// [`H3Worker::goaway`].
    pub fn dispatch_held(&mut self, transport: &mut impl QUICTransport, stream_id: u64, len: usize, fin: bool) -> Result<(), Error> {
        self.session.on_stream_received(StreamID(stream_id), len, fin)?;
        self.feed_tunnel(stream_id)?;
        self.goaway(transport)
    }

    /// Sends GOAWAY once [`Limits::max_requests_per_connection`] is reached.
    ///
    /// Only an origin winds a connection down this way: a client's GOAWAY
    /// speaks of pushes, which are disabled. The identifier is the first
    /// stream after everything accepted so far, so nothing already taken in
    /// is abandoned, and everything after it is refused by
    /// [`H3Worker::reject`]. The connection closes when the peer, told that
    /// nothing more will be served, closes it or drains and goes idle.
    ///
    /// # Errors
    ///
    /// As [`H3Worker::write`].
    pub fn goaway(&mut self, transport: &mut impl QUICTransport) -> Result<(), Error> {
        let limit = self.session.limits.max_requests_per_connection;

        if self.session.role.is_client() || self.session.goaway_sent.is_some() || limit == 0 || self.session.total_streams < limit {
            return Ok(());
        }

        let id = self.session.highest_peer_stream_id + QUICStreamID::STEP;
        let mut frame = BytesMut::new();
        Frame::GoAway { id }.encode_into(&mut frame);

        self.write(transport, self.local_control, &frame, false)?;
        self.session.goaway_sent = Some(id);
        Ok(())
    }

    /// Refuses a stream the peer opened past the GOAWAY this end sent.
    ///
    /// `REQUEST_REJECTED` tells the peer the request was not processed and is
    /// safe to retry on another connection. Streams are counted as they rise;
    /// one is let go of whether or not it was counted, since they may arrive
    /// in any order.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] when the peer keeps opening streams past the
    /// GOAWAY instead of winding down.
    pub fn reject(&mut self, transport: &mut impl QUICTransport, stream_id: u64) -> Result<(), Error> {
        if stream_id >= self.rejected_floor {
            self.rejected_floor = stream_id + QUICStreamID::STEP;
            self.rejected = self.rejected.saturating_add(1);
        }
        self.abandon_stream(stream_id);

        if self.rejected as usize > self.session.stream_ceiling() {
            let reason = format!("more than {} streams arrived after GOAWAY", self.session.stream_ceiling());
            return Err(Error::Limit(reason));
        }

        self.shut(transport, stream_id, Code::REQUEST_REJECTED);
        Ok(())
    }

    /// Refuses a request stream whose peer asked this end to stop sending
    /// before anything of it was read, returning whether it did.
    ///
    /// A client cancels a request it has sent whole this way (RFC 9114
    /// §4.1.1), and the two can arrive together or the stop first. Nothing
    /// was processed, so nothing is: the request is not read, and counts as
    /// one that ended early ([`H3Session::spend_reset`]). It has to be asked
    /// before the stream is read, since QUIC may let go of it once it has
    /// been.
    ///
    /// # Errors
    ///
    /// As [`H3Session::spend_reset`].
    pub fn refuse_stopped(&mut self, transport: &mut impl QUICTransport, stream_id: u64) -> Result<bool, Error> {
        let unread = self.session.role.is_server() && QUICStreamID::is_bidi(stream_id) && !self.session.streams.contains_key(&StreamID(stream_id));
        if !unread || transport.stopped(stream_id).is_none() {
            return Ok(false);
        }

        // QUIC has reset the sending side itself in answer to the stop (RFC
        // 9000 §3.5), and what a RESET_STREAM says MUST NOT change (§13.3).
        self.abandon_stream(stream_id);
        let _ = transport.shutdown_read(stream_id, Code::REQUEST_REJECTED);
        self.session.spend_reset()?;
        Ok(true)
    }

    /// Closes the connection once it is ending and has drained.
    ///
    /// A connection is ending once the peer's GOAWAY has arrived, once a
    /// close was asked for, or once every handle on it has gone. Nothing more
    /// will then be sent, so once every stream has finished and the peer has
    /// acknowledged everything it was owed the connection is done: it is
    /// closed cleanly and the handle is told [`Error::Closed`], exactly as an
    /// HTTP/2 connection reports itself once its GOAWAY drains. Handing the
    /// octets to QUIC is not enough: it sends no stream data once the
    /// connection is closed, neither what it still holds nor what was lost.
    ///
    /// Streams somebody still uses ([`H3Worker::in_use`]) are waited for as
    /// long as they are used. Past that only the peer is waited for, and no
    /// longer than [`H3Limits::write_timeout`] with nothing moving.
    ///
    /// Once every handle has gone nobody can finish what this end had yet to
    /// send, so a stream still open for sending is reset rather than waited
    /// for: a request taken and never answered may have been processed, and is
    /// cancelled (RFC 9114 §4.1.1). One whose body somebody still reads is
    /// left until they are done. The requests nobody took were refused when
    /// the last handle went, as by an [`H3Command::Close`].
    pub fn wind_down(&mut self, transport: &mut impl QUICTransport) {
        // Asked to close, told to by the peer, or left with no handle: in
        // each case nothing more will be sent, so the connection goes once
        // what it still carries is done.
        let ending = self.closing || self.session.goaway.is_some() || (self.orphaned && self.raw_closed);
        if self.drained || !ending {
            return;
        }

        if self.forsaken() {
            let unfinished: Vec<u64> = self
                .session
                .streams
                .iter()
                .filter(|(_, state)| !state.sending.done() && state.receiving.feed().is_none_or(BodyFeed::abandoned))
                .map(|(stream_id, _)| stream_id.0)
                .collect();
            for stream_id in unfinished {
                self.reset(transport, stream_id, Code::REQUEST_CANCELLED);
            }
        }

        if self.in_use() {
            self.waiting_since = None;
            return;
        }

        let before = self.ended.len();
        self.ended.retain(|stream_id| !transport.delivered(*stream_id));
        if self.ended.len() < before {
            self.waiting_since = None;
        }

        let owed = !self.session.streams.is_empty() || !self.outbound.is_empty() || !self.pending.is_empty() || !self.ended.is_empty();
        if owed {
            self.waiting_since.get_or_insert_with(std::time::Instant::now);
            if self.waiting_deadline().is_none_or(|deadline| std::time::Instant::now() < deadline) {
                return;
            }
        }

        self.drained = true;
        let _ = transport.close(Code::NO_ERROR, b"");
        self.report(Error::Closed);
    }

    /// Whether every handle and tunnel has gone and all they asked for has
    /// been carried out, so nobody can send anything more.
    pub fn forsaken(&self) -> bool {
        self.orphaned && self.raw_closed && self.arrived.is_none() && self.pending.is_empty() && self.pending_raw.is_none()
    }

    /// When a closing connection stops waiting for its peer; see
    /// [`H3Worker::wind_down`].
    fn waiting_deadline(&self) -> Option<std::time::Instant> {
        self.waiting_since?.checked_add(Timeout::duration(self.session.limits.write_timeout)?)
    }

    /// Whether anybody at this end still uses a stream: has yet to finish
    /// sending on it, waits for a response, or reads what arrives.
    pub fn in_use(&self) -> bool {
        let client = self.session.role.is_client();

        !self.tunnels.is_empty()
            || !self.session.ready.is_empty()
            || self.writable.iter().any(|stream_id| QUICStreamID::is_bidi(*stream_id))
            || self
                .session
                .streams
                .values()
                .any(|state| !state.sending.done() || (client && !state.receiving.read()) || state.receiving.feed().is_some_and(|feed| !feed.abandoned()))
    }

    /// When a message handed over whole must have been taken by the peer,
    /// the soonest of those still waiting; see [`H3Worker::send_whole`].
    fn send_deadline(&self) -> Option<std::time::Instant> {
        self.outbound.values().filter_map(|outbound| outbound.deadline.map(|(deadline, _)| deadline)).min()
    }

    /// Resets the streams whose peer has not taken a message within
    /// [`H3Limits::send_timeout`].
    fn expire_sends(&mut self, transport: &mut impl QUICTransport) {
        if self.outbound.is_empty() {
            return;
        }

        let now = std::time::Instant::now();
        let late: Vec<u64> = self
            .outbound
            .iter()
            .filter(|(_, outbound)| outbound.deadline.is_some_and(|(deadline, _)| deadline <= now))
            .map(|(stream_id, _)| *stream_id)
            .collect();
        for stream_id in late {
            let reason = format!("the peer did not take the message within {} seconds", self.session.limits.send_timeout);
            self.report(Error::stream(StreamID(stream_id), Code::REQUEST_CANCELLED, reason));
            self.reset(transport, stream_id, Code::REQUEST_CANCELLED);
        }
    }

    /// Whether `stream_id` is a unidirectional stream of the peer's that this
    /// end is no longer reading: one ended, or one of a kind this end does
    /// not speak, abandoned by [`H3Worker::feed_uni_bytes`].
    pub fn abandoned_uni(&self, stream_id: u64) -> bool {
        QUICStreamID::is_uni(stream_id) && !self.peer_uni.contains_key(&stream_id)
    }

    /// Whether `stream_id` is one of the peer's control or QPACK streams,
    /// which must stay open for the life of the connection.
    pub fn critical(&self, stream_id: u64) -> bool {
        self.peer_uni.get(&stream_id).and_then(|uni| uni.kind).is_some_and(|kind| kind.critical())
    }

    /// Feeds octets to a peer's unidirectional stream, forgetting it at end of
    /// stream.
    ///
    /// # Errors
    ///
    /// Returns a `CLOSED_CRITICAL_STREAM` violation when the peer ends its
    /// control stream or a QPACK stream (RFC 9114 §6.2.1, RFC 9204 §4.2), and
    /// otherwise as [`H3Worker::feed_uni_bytes`].
    pub fn feed_uni(&mut self, transport: &mut impl QUICTransport, stream_id: u64, data: &[u8], fin: bool) -> Result<(), Error> {
        let outcome = self.feed_uni_bytes(transport, stream_id, data);

        if fin {
            let critical = self.critical(stream_id);
            self.peer_uni.remove(&stream_id);

            if outcome.is_ok() && critical {
                return Err(self.session.violation(Code::CLOSED_CRITICAL_STREAM, "the peer closed a critical stream"));
            }
        }

        outcome
    }

    /// Reads a unidirectional stream's kind prefix, then feeds it onward.
    ///
    /// The prefix may span several reads, so it is gathered until it decodes.
    /// A stream announcing a kind this end does not speak is abandoned, as
    /// RFC 9114 §6.2 allows: reading stops, the peer is told to stop as well,
    /// and the stream is forgotten at once, since QUIC discards whatever else
    /// arrives on it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] past [`Limits::max_peer_uni_streams`],
    /// [`Error::Protocol`] when the prefix grows past [`Varint::MAX_SIZE`]
    /// without decoding, a `STREAM_CREATION_ERROR` violation for a second
    /// control or QPACK stream or a push stream at a server, an `ID_ERROR`
    /// violation for a push stream at a client, which never allows one (RFC
    /// 9114 §4.6, §6.2.1, §6.2.2, RFC 9204 §4.2), and otherwise as
    /// [`H3Worker::feed_uni_kind`].
    pub fn feed_uni_bytes(&mut self, transport: &mut impl QUICTransport, stream_id: u64, data: &[u8]) -> Result<(), Error> {
        if let Some(kind) = self.peer_uni.get(&stream_id).and_then(|uni| uni.kind) {
            return self.feed_uni_kind(transport, kind, data);
        }

        let ceiling = self.session.limits.max_peer_uni_streams as usize;

        if !self.peer_uni.contains_key(&stream_id) && self.peer_uni.len() >= ceiling {
            let reason = format!("more than {ceiling} unidirectional streams are open at once");
            return Err(Error::Limit(reason));
        }

        let uni = self.peer_uni.entry(stream_id).or_default();
        uni.prefix.extend_from_slice(data);

        let (consumed, code) = Varint::decode(&uni.prefix);
        if consumed == 0 {
            if uni.prefix.len() > Varint::MAX_SIZE {
                return Err(Error::Protocol("a unidirectional stream carries no readable type".into()));
            }
            return Ok(());
        }

        let Some(kind) = StreamKind::from_code(code) else {
            self.peer_uni.remove(&stream_id);
            let _ = transport.shutdown_read(stream_id, Code::STREAM_CREATION_ERROR);
            return Ok(());
        };

        if kind == StreamKind::Push {
            return Err(match self.session.role.is_server() {
                true => self.session.violation(Code::STREAM_CREATION_ERROR, "a client opened a push stream"),
                false => self.session.violation(Code::ID_ERROR, "a push stream arrived with no push identifier allowed"),
            });
        }

        if kind.critical() && self.peer_uni.values().any(|other| other.kind == Some(kind)) {
            return Err(self.session.violation(Code::STREAM_CREATION_ERROR, format!("the peer opened a second {kind:?} stream")));
        }

        let uni = self.peer_uni.entry(stream_id).or_default();
        uni.kind = Some(kind);

        let payload = uni.prefix.split_off(consumed);
        uni.prefix = Vec::new();

        self.feed_uni_kind(transport, kind, &payload)
    }

    /// Hands a unidirectional stream's octets to whichever handler its kind
    /// calls for.
    ///
    /// Push and request kinds never get here: a push stream is refused when
    /// its kind is read, and a request cannot arrive unidirectionally.
    ///
    /// Request streams the encoder stream's insertions unblocked, and that
    /// then failed, are reset one by one ([`H3Worker::reject_stream`]), and
    /// so are the requests a server's GOAWAY left unprocessed.
    ///
    /// # Errors
    ///
    /// As [`H3Session::on_control_bytes`], [`H3Session::on_encoder_bytes`],
    /// [`H3Session::on_decoder_bytes`] and [`H3Worker::reject_stream`].
    pub fn feed_uni_kind(&mut self, transport: &mut impl QUICTransport, kind: StreamKind, payload: &[u8]) -> Result<(), Error> {
        match kind {
            StreamKind::Control => {
                let before = self.session.goaway;
                self.session.on_control_bytes(payload)?;

                if let Some(id) = self.session.goaway.filter(|id| before != Some(*id)) {
                    self.fail_unprocessed(transport, id);
                }
                Ok(())
            }
            StreamKind::QPACKEncoder => {
                for error in self.session.on_encoder_bytes(payload)? {
                    let Error::Stream { id, .. } = error else { continue };
                    self.reject_stream(transport, id.0, error)?;
                }
                Ok(())
            }
            StreamKind::QPACKDecoder => self.session.on_decoder_bytes(payload),
            _ => Ok(()),
        }
    }

    /// Abandons one stream in both directions, leaving the connection running.
    ///
    /// The code comes from the error where it carries one, and falls back to
    /// `Code::MESSAGE_ERROR`.
    ///
    /// This does not count against [`Limits::max_premature_resets`]; a reset
    /// the peer provoked goes through [`H3Worker::reject_stream`], which does.
    pub fn reset_stream(&mut self, transport: &mut impl QUICTransport, stream_id: u64, error: &Error) {
        let code = match error {
            Error::Stream { code, .. } => *code,
            _ => Code::MESSAGE_ERROR,
        };

        self.reset(transport, stream_id, code);
    }

    /// Resets one stream because of something the peer sent on it, and
    /// reports `error` to the connection handle.
    ///
    /// The reset draws on [`Limits::max_premature_resets`], as
    /// [`H3Session::spend_reset`] explains: a peer that sends malformed
    /// messages on purpose spends its reset budget doing it.
    ///
    /// # Errors
    ///
    /// As [`H3Session::spend_reset`].
    pub fn reject_stream(&mut self, transport: &mut impl QUICTransport, stream_id: u64, error: Error) -> Result<(), Error> {
        // Before the reset, which drops whoever is still to be told.
        let told = self.tell(&error);
        self.reset_stream(transport, stream_id, &error);
        if !told {
            let _ = self.events.send(H3Event::Failed(error));
        }
        self.session.spend_reset()
    }

    /// Sends whatever QPACK has queued on both side channels.
    ///
    /// # Errors
    ///
    /// As [`H3Worker::drain_side_channel`].
    pub fn drain_side_channels(&mut self, transport: &mut impl QUICTransport) -> Result<(), Error> {
        self.drain_side_channel(transport, Side::Encoder)?;
        self.drain_feedback(transport)
    }

    /// Sends the QPACK decoder feedback once [`H3Worker::feedback_due`] says so.
    ///
    /// The encoder stream is never held: the field sections that reference
    /// its insertions are going out in the same pass.
    ///
    /// # Errors
    ///
    /// As [`H3Worker::drain_side_channel`].
    pub fn drain_feedback(&mut self, transport: &mut impl QUICTransport) -> Result<(), Error> {
        if self.session.decoder.decoder_stream().is_empty() {
            self.feedback_since = None;
            return Ok(());
        }

        let now = std::time::Instant::now();
        self.feedback_since.get_or_insert(now);

        if !self.feedback_due(now) {
            return Ok(());
        }

        self.feedback_since = None;
        self.drain_side_channel(transport, Side::Decoder)
    }

    /// Sends whatever QPACK has queued on one side channel.
    ///
    /// The buffer is kept and reused, and given back through
    /// [`qpack::Encoder::reclaim_encoder_stream`] and
    /// [`qpack::Decoder::reclaim_decoder_stream`], which shrink it once it has
    /// grown past what an idle codec should hold.
    ///
    /// The side channels cannot be held back the way responses are, since a
    /// peer waiting on them would wait forever; but a peer that never reads
    /// them while making this end write to them — every section it sends is
    /// acknowledged here — would grow them without bound. So once one holds
    /// more than [`H3Worker::outbound_limit`] unsent, that is reported as
    /// excessive load, which closes the connection.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] when the side channel's backlog passes
    /// [`H3Worker::outbound_limit`], and otherwise as [`H3Worker::write`].
    pub fn drain_side_channel(&mut self, transport: &mut impl QUICTransport, side: Side) -> Result<(), Error> {
        let (pending, stream_id) = match side {
            Side::Encoder => (!self.session.encoder.encoder_stream().is_empty(), self.local_encoder),
            Side::Decoder => (!self.session.decoder.decoder_stream().is_empty(), self.local_decoder),
        };

        if !pending {
            return Ok(());
        }

        let queued = match side {
            Side::Encoder => self.session.encoder.take_encoder_stream(),
            Side::Decoder => self.session.decoder.take_decoder_stream(),
        };

        let outcome = self.write(transport, stream_id, &queued, false);

        match side {
            Side::Encoder => self.session.encoder.reclaim_encoder_stream(queued),
            Side::Decoder => self.session.decoder.reclaim_decoder_stream(queued),
        }

        outcome?;

        let backlog = self.outbound.get(&stream_id).map_or(0, Outbound::len);
        if backlog > self.outbound_limit() {
            let reason = format!("the peer left more than {} octets unread on a QPACK stream", self.outbound_limit());
            return Err(Error::Limit(reason));
        }

        Ok(())
    }
}

impl QUICApplication for H3Worker {
    /// Opens the three streams HTTP/3 needs and sends the opening SETTINGS.
    ///
    /// Called once the QUIC handshake completes — or, with early data, once
    /// it can be read — which is the first moment a stream can be opened, and
    /// the first moment the transport facts exist to be read, which is when
    /// `security` is stamped.
    fn on_conn_established(&mut self, qconn: &mut QUICConnection, _handshake: &QUICHandshake) -> QUICOutcome<()> {
        self.established = true;

        // Early data is reported per stream, from the 0-RTT packets that
        // filled it ([`QUICApplication::early_data_arrived`]), never for the
        // whole connection.
        *Lock::on(&self.session.security) = QUICNegotiated::of(qconn).security();

        self.open_streams(qconn).map_err(|error| self.abort(qconn, error))
    }

    /// Always true: the worker has streams to run from the moment it exists.
    fn should_act(&self) -> bool {
        true
    }

    /// Waits until there is something to do.
    ///
    /// Wakes for a command, a raw write, the QPACK block deadline, or the
    /// deadline of held QPACK decoder feedback
    /// ([`H3Worker::feedback_deadline`]). Raw
    /// writes are only taken while [`H3Worker::accepting_writes`], which is
    /// how back pressure reaches a tunnel. Once the connection handle is gone
    /// the command arm is dropped, so a closed channel does not spin.
    async fn wait_for_data(&mut self, _qconn: &mut QUICConnection) -> QUICOutcome<()> {
        // The driver sends what a pass wrote before it waits again, so the
        // GOAWAY or the close has gone out by now.
        if !self.closers.is_empty() && (self.drained || (self.pending.is_empty() && self.in_use())) {
            for closer in self.closers.drain(..) {
                let _ = closer.send(());
            }
        }

        let deadlines = [
            self.block_deadline(),
            self.feedback_deadline(),
            self.keepalive_deadline(),
            self.send_deadline(),
            self.waiting_deadline().filter(|_| !self.drained),
        ];
        let deadline = deadlines.into_iter().flatten().min();

        tokio::select! {
            command = self.commands.recv(), if !self.orphaned && self.arrived.is_none() && self.pending.len() < self.command_room() => match command {
                Some(command) => {
                    self.arrived = Some(command);
                    Ok(())
                }
                None => {
                    self.orphaned = true;
                    Ok(())
                }
            },

            raw = self.raw_writes.recv(), if !self.raw_closed && self.pending_raw.is_none() && self.accepting_writes() => match raw {
                Some(raw) => {
                    self.pending_raw = Some(raw);
                    Ok(())
                }
                // Every handle and tunnel has gone. A body still being read
                // keeps the connection alive, so this is not the end of it;
                // the arm is only dropped, so a closed channel does not spin.
                None => {
                    self.raw_closed = true;
                    Ok(())
                }
            },

            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline.unwrap_or_else(std::time::Instant::now))), if deadline.is_some() => Ok(()),

            // A reader took octets: a stream held back for it can be read again.
            // Acted on in the write pass that follows.
            () = self.session.signal.marked() => Ok(()),

            else => {
                std::future::pending::<()>().await;
                Ok(())
            }
        }
    }

    /// Whether a request went to the handle since the last time the driver
    /// asked: a server answers it on the handler's task, and the driver can
    /// hold the acknowledgement of the request for the answer.
    fn awaiting_answer(&mut self) -> bool {
        std::mem::take(&mut self.answer_due)
    }

    /// Marks the streams 0-RTT packets made readable as possibly replayed,
    /// whenever their octets are read ([`H3Session::arrived_early`]).
    fn early_data_arrived(&mut self, streams: &[u64]) {
        self.session.arrived_early(streams.iter().copied());
    }

    /// Reads every readable stream and delivers whatever messages complete.
    fn process_reads(&mut self, qconn: &mut QUICConnection) -> QUICOutcome<()> {
        self.heard = std::time::Instant::now();
        self.pinged = None;
        self.read_all(qconn)
    }

    /// Runs pending commands and flushes everything waiting to be sent.
    ///
    /// A stream held back because its reader had fallen behind is read again
    /// first, once its reader has caught up: QUIC calls back for reads only
    /// when packets arrive, and a peer out of credit sends none.
    fn process_writes(&mut self, qconn: &mut QUICConnection) -> QUICOutcome<()> {
        self.take_marked(qconn);
        if std::mem::take(&mut self.resume_reads) {
            self.read_all(qconn)?;
        }

        self.write_all(qconn)
    }
}

impl H3Worker {
    /// Reads every readable stream and delivers whatever is ready.
    fn read_all(&mut self, qconn: &mut QUICConnection) -> QUICOutcome<()> {
        self.held_back = false;

        let mut read = std::mem::take(&mut self.read);
        let mut readable = std::mem::take(&mut self.readable);

        readable.clear();
        readable.extend(QUICTransport::readable(qconn));

        let outcome = match self.notice_stops(qconn) {
            Ok(()) => self.drain_reads(qconn, &readable, &mut read),
            Err(error) => Err(self.abort(qconn, error)),
        };
        let outcome = match outcome {
            Ok(()) => self.drain_datagrams(qconn, &mut read).and_then(|()| self.apply_priorities(qconn)).map_err(|error| self.abort(qconn, error)),
            failed => failed,
        };

        self.read = read;
        self.readable = readable;

        outcome?;

        self.deliver_ready();
        self.wind_down(qconn);
        Ok(())
    }

    /// Runs pending commands and flushes everything waiting to be sent.
    ///
    /// Checks the QPACK block deadline first: a stream that has waited too
    /// long takes the connection down with `Code::QPACK_DECOMPRESSION_FAILED`, since
    /// the peer has left the decoder unable to make progress.
    fn write_all(&mut self, qconn: &mut QUICConnection) -> QUICOutcome<()> {
        if let Some(error) = self.expired_block() {
            let error = self.session.closing_with(Code::QPACK_DECOMPRESSION_FAILED, error);
            return Err(self.abort(qconn, error));
        }

        if let Some(deadline) = self.keepalive_deadline()
            && std::time::Instant::now() >= deadline
        {
            if self.pinged.is_some() {
                let error = Error::Timeout(format!("the peer did not answer a keepalive PING within {} seconds", self.session.limits.keepalive_timeout));
                return Err(self.abort(qconn, error));
            }
            // A PING that cannot be queued — the connection is closing — is
            // simply not sent; the timeout still runs.
            let _ = qconn.send_ack_eliciting();
            self.pinged = Some(std::time::Instant::now());
        }

        self.expire_sends(qconn);
        self.close_unopened(qconn);

        if let Err(error) = self.run_commands(qconn) {
            return Err(self.abort(qconn, error));
        }

        // The last handle has gone, which asks for a close as surely as
        // calling for one: a server takes no more requests, and says so.
        if !self.closing
            && self.forsaken()
            && let Err(error) = self.close(qconn)
        {
            return Err(self.abort(qconn, error));
        }

        // A bidirectional stream only ever carries frames, so a tunnel's
        // octets go out as DATA; a unidirectional stream opened through
        // [`H3Connection::open_uni`] is written as it is. None goes ahead of a
        // held command, which may be the field section of the same stream
        // (RFC 9114 §4.1).
        while self.pending.is_empty() && self.accepting_writes() {
            let Some((stream_id, bytes, fin)) = self.pending_raw.take().or_else(|| self.raw_writes.try_recv().ok()) else {
                break;
            };

            // Queued before its writer learnt that the stream was reset,
            // stopped or ended: QUIC takes nothing more on it, and what it
            // will not take would be held for the life of the connection.
            if !self.send_side_open(stream_id) {
                continue;
            }

            let written = match QUICStreamID::is_bidi(stream_id.0) {
                true => self.write_piece(qconn, stream_id.0, bytes, fin),
                false => {
                    if fin {
                        self.finish_sending(stream_id.0);
                    }
                    self.write(qconn, stream_id.0, &bytes, fin)
                }
            };

            if let Err(error) = written {
                return Err(self.abort(qconn, error));
            }
        }

        if let Err(error) = self.apply_priorities(qconn) {
            return Err(self.abort(qconn, error));
        }

        let drained = self.drain_side_channels(qconn);
        self.received_data = false;
        if let Err(error) = drained {
            return Err(self.abort(qconn, error));
        }

        let mut flushing = std::mem::take(&mut self.flushing);
        flushing.clear();
        flushing.extend(self.outbound.keys().copied());

        let mut outcome = Ok(());
        for stream_id in &flushing {
            if let Err(error) = self.flush_stream(qconn, *stream_id) {
                outcome = Err(error);
                break;
            }
        }

        self.flushing = flushing;

        if let Err(error) = outcome {
            return Err(self.abort(qconn, error));
        }

        self.deliver_ready();
        self.wind_down(qconn);
        Ok(())
    }
}

impl H3Worker {
    /// How many commands may be held for want of room before no more are
    /// taken from the handles.
    fn command_room(&self) -> usize {
        (self.session.limits.command_backlog as usize).max(1)
    }

    /// Runs what the handles have asked for.
    ///
    /// A command that frames octets is held until there is room for them, so
    /// that a peer granting no flow control credit cannot have every response
    /// it asked for buffered here. Those held run in order as room is made.
    /// One that frees room, or only says something, is run whatever is held;
    /// see [`H3Command::buffers`].
    ///
    /// # Errors
    ///
    /// As [`H3Worker::execute`].
    pub fn run_commands(&mut self, transport: &mut impl QUICTransport) -> Result<(), Error> {
        loop {
            // Looked at again after every command, since one that ran past
            // those held may have made room for them.
            while self.accepting_writes()
                && let Some(command) = self.pending.pop_front()
            {
                self.execute(transport, command)?;
            }

            if self.pending.len() >= self.command_room() {
                break;
            }
            let Some(command) = self.arrived.take().or_else(|| self.commands.try_recv().ok()) else {
                break;
            };

            match command.buffers() && (!self.pending.is_empty() || !self.accepting_writes()) {
                true => self.pending.push_back(command),
                false => self.execute(transport, command)?,
            }
        }

        Ok(())
    }

    /// Hands completed messages to the connection handle.
    ///
    /// The bodies they hold in memory stay counted against
    /// [`H3Limits::max_connection_buffer_size`] until the handle takes them
    /// ([`H3Session::handed`]), which is the back pressure a caller that
    /// stops receiving applies to the connection: once it is reached, the
    /// connection fails rather than go on taking in what nobody reads.
    pub fn deliver_ready(&mut self) {
        self.session.deliver();

        while let Some(message) = self.session.take_ready() {
            // A client waiting on its own stream takes the final response
            // there, with the interim ones that came before it.
            let waiting = message.stream_id.filter(|stream_id| self.responders.contains_key(stream_id));

            match waiting {
                Some(stream_id) if message.is_informational() => {
                    if let Some((_, informational, interim)) = self.responders.get_mut(&stream_id)
                        && informational.len() < Message::MAX_INFORMATIONAL
                    {
                        // Posted, not sent: the worker must go on reading.
                        // Only those kept are posted, so what waits to be
                        // sent on is bounded however many the peer sends.
                        if let Some(interim) = interim {
                            interim.post_message(&message);
                        }

                        informational.push(message);
                    }
                }
                Some(stream_id) => {
                    if let Some((responder, informational, _)) = self.responders.remove(&stream_id) {
                        let mut message = message;
                        message.informational = informational;
                        let _ = responder.send(Ok(message));
                    }
                }
                None => {
                    self.answer_due |= message.is_request();
                    // Counted before it is sent, so a handle that takes it
                    // at once never takes off what was not yet added.
                    let held = H3Session::held_octets(&message);
                    self.session.handed.add(held);
                    if self.events.send(H3Event::Message(Box::new(message))).is_err() {
                        self.session.handed.sub(held);
                    }
                }
            }
        }
    }

    /// Reports a failure to whoever waits on it: the responder of the stream
    /// it concerns, if a client is waiting there, and the handle otherwise.
    ///
    /// A body still being read on that stream is ended short with it, and so
    /// is one being sent. A client that has its response already hears of a
    /// failure through the body, and the handle is not told as well: a client
    /// that only makes requests never receives on it, and what it was told
    /// would pile up.
    pub fn report(&mut self, error: Error) {
        if !self.tell(&error) {
            let _ = self.events.send(H3Event::Failed(error));
        }
    }

    /// Tells everybody who uses the stream `error` concerns that it failed:
    /// the reader and the sender of a body or a tunnel, and a client waiting
    /// for the response. Returns whether that was whom it concerned, so the
    /// handle need not be told.
    fn tell(&mut self, error: &Error) -> bool {
        let Error::Stream { id, code, reason } = error else {
            return false;
        };

        let mut answered = self.session.role.is_client()
            && self.session.streams.get(id).is_some_and(|state| matches!(state.receiving, Receiving::Handed { .. } | Receiving::Delivered));
        self.session.fail_body(*id, error);

        let copy = || Error::stream(*id, *code, reason.clone());
        if let Some(watcher) = self.watchers.remove(id) {
            // A tunnel's reader and writer are all there is to tell.
            answered |= self.session.role.is_client() && self.writable.contains(&id.0);
            let _ = watcher.send(copy());
        }

        if let Some((responder, _, _)) = self.responders.remove(id) {
            let _ = responder.send(Err(copy()));
            return true;
        }

        answered
    }

    /// Reads every readable stream until it is drained or blocked.
    ///
    /// An [`Error::Stream`] resets that stream and moves on, so one bad
    /// request does not take the connection with it; anything else fails the
    /// connection. A stream whose tunnel has no room is left for the next
    /// pass rather than read into a growing buffer.
    ///
    /// # Errors
    ///
    /// Any connection-fatal failure, already reported to the connection
    /// handle by [`H3Worker::abort`].
    pub fn drain_reads(&mut self, transport: &mut impl QUICTransport, readable: &[u64], read: &mut [u8]) -> Result<(), QUICError> {
        for stream_id in readable.iter().copied() {
            match self.refuse_stopped(transport, stream_id) {
                Ok(false) => {}
                Ok(true) => continue,
                Err(error) => return Err(self.abort(transport, error)),
            }

            loop {
                let choked = self.tunnels.get(&stream_id).is_some_and(TunnelSink::full);
                if choked || self.session.backed_up(StreamID(stream_id)) {
                    self.held_back = true;
                    break;
                }

                // A request stream already held is read straight into its
                // frame reader; anything else through `read`, since where
                // its octets go is decided by what they are.
                let direct = QUICStreamID::is_bidi(stream_id) && self.session.streams.contains_key(&StreamID(stream_id));
                let outcome = match direct {
                    true => self.receive_held(transport, stream_id, read.len()),
                    false => transport.receive(stream_id, read),
                };
                let outcome = match outcome {
                    Ok(outcome) => outcome,
                    Err(error) => return Err(self.abort(transport, error)),
                };

                match outcome {
                    StreamRead::Data { len, fin } => {
                        self.received_data |= len > 0 || fin;

                        let dispatched = match direct {
                            true => self.dispatch_held(transport, stream_id, len, fin),
                            false => self.dispatch(transport, stream_id, &read[..len], fin),
                        };

                        match dispatched {
                            Ok(()) => {}
                            // The stream the error names, which need not be
                            // the one being read; a critical stream is never
                            // reset, its failure is the connection's.
                            Err(Error::Stream { id, code, reason }) if !self.critical(id.0) => {
                                let failed = id.0;
                                if let Err(error) = self.reject_stream(transport, failed, Error::Stream { id, code, reason }) {
                                    return Err(self.abort(transport, error));
                                }
                                if failed == stream_id {
                                    break;
                                }
                            }
                            Err(error @ Error::Stream { .. }) => {
                                let error = self.session.violation(Code::CLOSED_CRITICAL_STREAM, format!("a critical stream failed: {error}"));
                                return Err(self.abort(transport, error));
                            }
                            Err(error) => return Err(self.abort(transport, error)),
                        }
                        // A unidirectional stream of a kind this end does not
                        // speak was abandoned while its type was read
                        // (RFC 9114 §6.2): nothing more is read from it.
                        if fin || len == 0 || self.abandoned_uni(stream_id) {
                            break;
                        }
                    }
                    StreamRead::Done => break,
                    StreamRead::Reset(code) => {
                        if self.critical(stream_id) {
                            let error = self.session.violation(Code::CLOSED_CRITICAL_STREAM, "the peer reset a critical stream");
                            return Err(self.abort(transport, error));
                        }

                        if QUICStreamID::is_uni(stream_id) {
                            self.forget_stream(stream_id);
                            break;
                        }

                        // Whoever uses the stream learns why it ended before
                        // its state, and the body with it, is dropped.
                        self.report(Error::stream(StreamID(stream_id), code, "the peer reset the stream"));

                        // What this end has finished sending still goes out:
                        // the peer gave up its own side only.
                        let sending = self.session.streams.get(&StreamID(stream_id)).map(|state| state.sending);
                        if sending == Some(Sending::Finished) {
                            self.session.abandon(StreamID(stream_id));
                            self.tunnels.remove(&stream_id);
                            self.datagrams.remove(&stream_id);
                            break;
                        }

                        // Nothing more is sent on it either. QUIC lets go of a
                        // stream, and gives the peer another in its place,
                        // only once both sides have ended (RFC 9000 §4.6).
                        self.abandon_stream(stream_id);
                        self.shut(transport, stream_id, Code::REQUEST_CANCELLED);

                        let premature = sending == Some(Sending::Idle);
                        if premature && let Err(error) = self.session.spend_reset() {
                            return Err(self.abort(transport, error));
                        }
                        break;
                    }
                }
            }
        }

        Ok(())
    }
}
