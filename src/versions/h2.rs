//! HTTP/2.
//!
//! Many concurrent streams over one transport, framed as fixed nine-octet
//! headers followed by payloads. Field sections are compressed with
//! [`hpack`], which is what makes a field block that will not decode fatal to
//! the whole connection rather than to one stream.
//!
//! Flow control is credit-based and applies at two levels at once, the
//! connection and each stream, so a send is bounded by whichever of the two
//! windows is smaller. Both are tracked as `i64` rather than `u32` because a
//! `SETTINGS_INITIAL_WINDOW_SIZE` that shrinks mid-connection can leave a
//! window legitimately negative.
//!
//! The connection is split in three:
//!
//! - [`H2Session`] is the protocol itself and nothing else: it takes in the
//!   octets the peer sent, queues the octets owed back, and holds every
//!   stream's state. It never waits on anything, so nothing it does can be
//!   cut off half way.
//! - [`H2Driver`] owns the transport and runs the session on a task of its
//!   own, reading, writing and taking commands as each becomes possible. PING
//!   and SETTINGS are answered as they arrive, whatever any stream is doing.
//! - [`H2Connection`] is the handle the rest of the crate holds. It is cheap
//!   to clone, and every clone sends and receives on the one connection, so
//!   the streams of one connection can be answered at once from as many tasks.
//!
//! A message is handed over as soon as its field section has arrived; its body
//! follows through an [`IncomingBody`], and a stream's flow control credit is
//! given back only as that body is read, so a reader that stops stops the peer.
//!
//! Several counters exist only to blunt floods that cost this end far more
//! than the peer: [`Limits::max_premature_resets`] against rapid reset, and
//! [`Limits::max_idle_frames`] against frames that never advance a stream.
//!
//! [`hpack`]: crate::codecs::hpack

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

/// The ceilings an [`H2Connection`] holds itself to.
///
/// RFC 9113 framing, flow control and HPACK, and nothing else. No QPACK
/// setting and no HTTP/1.x line ceiling appears here.
///
/// [`Limits`] converts into one, so a caller configuring everything at once
/// still passes the one struct and each connection takes its own share.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct H2Limits {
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
    /// The number of frames a peer may send without advancing a stream.
    pub max_idle_frames: u32,
    /// In bytes, the unwritten output at which the connection stops reading
    /// until the peer has taken some of it.
    pub output_high_water: u64,
    /// In bytes, the largest HPACK encoder table this end will keep.
    pub max_encoder_table_size: u64,
    /// In bytes, how much room each read from the transport is given.
    pub read_chunk_size: u64,
    /// In bytes, the largest piece a streamed body is read and sent in.
    pub stream_chunk_size: u64,
    /// In bytes, the buffer size above which an idle connection gives memory back.
    pub idle_capacity: u64,
    /// The number of commands the handles may have queued for the connection.
    pub command_backlog: u32,
    /// In seconds, how long the connection waits for octets it needs (0 waits forever).
    pub read_timeout: f64,
    /// In seconds, how long the connection waits for the peer to take output (0 waits forever).
    pub write_timeout: f64,
    /// In seconds, how long one whole message head may take to arrive (0 waits forever).
    pub receive_timeout: f64,
    /// In seconds, how long one whole message may take to send (0 waits forever).
    pub send_timeout: f64,
    /// In seconds, how long closing after a connection error keeps reading
    /// and discarding what the peer still sends (0 does not linger).
    ///
    /// A socket closed with unread input is reset, and the reset can overtake
    /// the GOAWAY that explains it.
    pub linger_timeout: f64,
}

impl H2Limits {
    /// The [`H2Limits::linger_timeout`] a connection takes unless told
    /// otherwise: long enough for a GOAWAY to cross a slow path, short
    /// enough that a peer which never closes holds the task only briefly.
    pub const DEFAULT_LINGER_TIMEOUT: f64 = 1.0;
}

impl Default for H2Limits {
    fn default() -> Self {
        Limits::default().into()
    }
}

impl From<Limits> for H2Limits {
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
            max_idle_frames: limits.max_idle_frames,
            output_high_water: limits.output_high_water,
            max_encoder_table_size: limits.max_encoder_table_size,
            read_chunk_size: limits.read_chunk_size,
            stream_chunk_size: limits.stream_chunk_size,
            idle_capacity: limits.idle_capacity,
            command_backlog: limits.command_backlog,
            read_timeout: limits.read_timeout,
            write_timeout: limits.write_timeout,
            receive_timeout: limits.receive_timeout,
            send_timeout: limits.send_timeout,
            linger_timeout: Self::DEFAULT_LINGER_TIMEOUT,
        }
    }
}

pub mod frames;

pub use frames::{Code, Flag, Frame, FrameHeader, FrameType, Settings, PREFACE};

use crate::body::{BodyFeed, BodySignal, IncomingBody};
use crate::codecs::compression::Compression;
use crate::codecs::fields::HeaderField;
use crate::codecs::hpack::{Decoder as HPACKDecoder, Encoder as HPACKEncoder};
use crate::types::{Body, BodyStream, ConnectionID, Limits, Message, Method, Piece, Role, StreamID, Version};
use crate::tls::Security;
use crate::versions::connection::Connection;
use crate::versions::common::{self, Buffer, Error};
use crate::helpers::sync;

/// Where a stream is in its lifetime.
///
/// A stream is half-closed once one side has finished, and closed once both
/// have. The two reserved states belong to server push, which is disabled
/// here, so they are never entered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamState {
    /// Nothing has been sent on it yet.
    Idle,
    /// Reserved by a push this end promised.
    ReservedLocal,
    /// Reserved by a push the peer promised.
    ReservedRemote,
    /// Both ends may still send.
    Open,
    /// This end has finished sending.
    HalfClosedLocal,
    /// The peer has finished sending.
    HalfClosedRemote,
    /// Both ends have finished.
    Closed,
}

impl StreamState {
    /// Whether the peer may still send on this stream.
    pub fn receivable(&self) -> bool {
        matches!(self, Self::Idle | Self::Open | Self::HalfClosedLocal)
    }

    /// Whether this end may still send on this stream.
    pub fn sendable(&self) -> bool {
        matches!(self, Self::Idle | Self::Open | Self::HalfClosedRemote)
    }

    /// The state after this end finishes sending.
    pub fn close_local(&self) -> Self {
        match self {
            Self::Open | Self::Idle => Self::HalfClosedLocal,
            _ => Self::Closed,
        }
    }

    /// The state after the peer finishes sending.
    pub fn close_remote(&self) -> Self {
        match self {
            Self::Open | Self::Idle => Self::HalfClosedRemote,
            _ => Self::Closed,
        }
    }
}

/// What the connection hands to whoever receives on it.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Delivery {
    /// A message whose field section has arrived; its body, if it has one
    /// still arriving, follows through the [`IncomingBody`] it carries.
    ///
    /// Left unboxed for the reason [`H3Event`](crate::versions::h3::H3Event)
    /// gives: boxing would cost an allocation per message received.
    Message(Message),
    /// Something the receiver was waiting for will not come: one stream it
    /// opened failed ([`Error::Stream`]), or the whole connection did.
    Failed(Error),
}

/// Where a client that sent a request on a stream of its own wants the
/// response, instead of in line with everything else
/// [`H2Connection::receive`] hands out.
pub type Responder = oneshot::Sender<Result<Message, Error>>;

/// The answer to a command: the stream it acted on, or why it could not.
type Reply = oneshot::Sender<Result<StreamID, Error>>;

/// What a handle asks of the connection.
#[derive(Debug)]
pub enum Command {
    /// Reports what the request on a stream asked for, so a response can be
    /// shaped for it before its field section is written.
    Describe {
        /// The stream the response will go out on.
        stream_id: StreamID,
        /// Where the answer goes.
        reply: oneshot::Sender<Result<Described, Error>>,
    },
    /// Writes a field section, with whatever of the body is already in hand.
    Head(Box<Head>),
    /// Writes body octets, or ends the stream when `end_stream` is set.
    Data {
        /// The stream to write on.
        stream_id: StreamID,
        /// The octets.
        data: Bytes,
        /// Whether these are the last octets on the stream.
        end_stream: bool,
        /// Answered once the octets have been framed.
        reply: Reply,
    },
    /// Writes a trailer section, which ends the stream.
    Trailers {
        /// The stream to write on.
        stream_id: StreamID,
        /// The trailer fields.
        fields: Vec<HeaderField>,
        /// Answered once the section has been framed.
        reply: Reply,
    },
    /// Abandons one stream with an error code.
    Reset {
        /// The stream to abandon.
        stream_id: StreamID,
        /// The RFC 9113 §7 error code.
        code: u32,
    },
    /// Reports the connection's state.
    Status {
        /// Where the answer goes.
        reply: oneshot::Sender<H2Status>,
    },
    /// Sends GOAWAY and shuts the connection down.
    Close {
        /// Answered once the connection has shut.
        reply: oneshot::Sender<()>,
    },
}

/// A field section to write, as [`Command::Head`] carries it.
#[derive(Debug)]
pub struct Head {
    /// The stream to write on; `None` opens a new one, which only a client may.
    pub stream_id: Option<StreamID>,
    /// The method of a request, kept so the response is read against it.
    pub method: Option<Method>,
    /// The field section, pseudo-fields first.
    pub fields: Vec<HeaderField>,
    /// Body octets already in hand.
    pub data: Option<Bytes>,
    /// A trailer section to follow `data`, when no streamed body does.
    pub trailers: Option<Vec<HeaderField>>,
    /// Whether a streamed body follows, through [`Command::Data`].
    pub streamed: bool,
    /// Whether the stream stays open for more: a tunnel, or an informational
    /// response with the final one still to come.
    pub open: bool,
    /// Where a client wants the response to this request.
    pub responder: Option<Responder>,
    /// Answered once the section, and whatever `data` and `trailers` came
    /// with it, has been framed.
    pub reply: Reply,
}

/// What the request on a stream asked for, as [`Command::Describe`] reports it.
#[derive(Debug, Clone, Copy, Default)]
pub struct Described {
    /// The request's method.
    pub method: Option<Method>,
    /// The best coding the request's `Accept-Encoding` permits.
    pub accepted: Option<Compression>,
}

/// A snapshot of an HTTP/2 connection's state, as [`H2Connection::status`]
/// reports it.
#[derive(Debug, Clone)]
pub struct H2Status {
    /// The settings this end advertised.
    pub settings_local: Settings,
    /// The settings the peer advertised.
    pub settings_remote: Settings,
    /// The streams still open, in no particular order.
    pub streams: Vec<StreamID>,
    /// The body octets held that no reader has taken yet.
    pub buffered: u64,
    /// The error code of the GOAWAY the peer sent, once it has.
    pub goaway: Option<u32>,
}

/// Something queued to go out on a stream, in order.
#[derive(Debug)]
enum Outgoing {
    /// Body octets; the reply, if any, is answered once the last of them is framed.
    Data { data: Bytes, end_stream: bool, reply: Option<Reply> },
    /// A trailer section, encoded only when it is framed so the HPACK state
    /// follows the order sections leave in.
    Trailers { fields: Vec<HeaderField>, reply: Option<Reply> },
}

/// One stream within an HTTP/2 connection.
///
/// Holds the message being received and what is queued to send, and the two
/// flow control windows, which are signed because a shrinking
/// `SETTINGS_INITIAL_WINDOW_SIZE` can push the send window legitimately below
/// zero.
#[derive(Debug)]
pub struct H2Stream {
    id: StreamID,
    state: StreamState,

    receive_window: i64,
    send_window: i64,

    /// Compressed field octets received, for [`Limits::max_message_size`].
    head: u64,
    /// Body octets received.
    body: u64,

    method: Option<Method>,
    accepted: Option<Compression>,

    final_head: bool,
    tunnel: bool,
    expected: Option<u64>,

    /// The message whose field section has arrived and has not been handed
    /// over yet; see [`H2Session::deliver`].
    pending: Option<Message>,
    /// Body octets that arrived before the message was handed over.
    early: BytesMut,
    /// Where the body goes once the message has been handed over.
    feed: Option<BodyFeed>,

    responder: Option<Responder>,
    outgoing: VecDeque<Outgoing>,

    /// The peer is to be asked to stop sending once this end's side is done:
    /// the reader let go of a request body the response did not need (RFC
    /// 9113 §8.1).
    stop_after_response: bool,
}

impl H2Stream {
    /// An idle stream with the given starting windows.
    pub fn new(id: StreamID, receive_window: i64, send_window: i64) -> Self {
        Self {
            id,
            state: StreamState::Idle,
            receive_window,
            send_window,
            head: 0,
            body: 0,
            method: None,
            accepted: None,
            final_head: false,
            tunnel: false,
            expected: None,
            pending: None,
            early: BytesMut::new(),
            feed: None,
            responder: None,
            outgoing: VecDeque::new(),
            stop_after_response: false,
        }
    }

    /// The stream's identifier.
    pub fn id(&self) -> StreamID {
        self.id
    }

    /// Where the stream is in its lifetime.
    pub fn state(&self) -> StreamState {
        self.state
    }

    /// How many octets of message have arrived, compressed head and body alike.
    ///
    /// This is what [`Limits::max_message_size`] is checked against.
    pub fn received(&self) -> u64 {
        self.head + self.body
    }

    /// The credit the peer has left to send on this stream.
    pub fn receive_window(&self) -> i64 {
        self.receive_window
    }

    /// The credit this end has left to send on this stream.
    pub fn send_window(&self) -> i64 {
        self.send_window
    }

    /// Body octets received and not yet taken by a reader.
    pub fn unread(&self) -> u64 {
        self.early.len() as u64 + self.feed.as_ref().map_or(0, BodyFeed::queued)
    }

    /// Body octets the connection still counts for this stream: those not
    /// yet read, and those read but not yet reported (see
    /// [`BodyFeed::take_consumed`]). Taking them clears the report.
    fn counted(&self) -> u64 {
        self.unread() + self.feed.as_ref().map_or(0, BodyFeed::take_consumed)
    }

    /// Fails everything waiting on the stream: its body's reader, a client
    /// waiting for its response, and every send queued on it.
    fn fail(&mut self, make: impl Fn() -> Error) {
        if let Some(feed) = self.feed.take() {
            feed.fail(make());
        }

        if let Some(responder) = self.responder.take() {
            let _ = responder.send(Err(make()));
        }

        for outgoing in self.outgoing.drain(..) {
            let reply = match outgoing {
                Outgoing::Data { reply, .. } | Outgoing::Trailers { reply, .. } => reply,
            };

            if let Some(reply) = reply {
                let _ = reply.send(Err(make()));
            }
        }
    }
}

/// A field section arriving across CONTINUATION frames.
#[derive(Debug)]
struct Gathering {
    stream_id: StreamID,
    end_stream: bool,
    frames: u64,
}

/// The HTTP/2 protocol for one connection, without the transport.
///
/// Octets the peer sent go in through [`H2Session::input`] and are acted on
/// by [`H2Session::process`]; octets owed to the peer collect in
/// [`H2Session::output`] for whoever writes them. Nothing here waits, so
/// nothing here can be abandoned half way.
pub struct H2Session {
    role: Role,
    limits: H2Limits,

    buffer: Buffer,
    out: BytesMut,

    streams: common::StreamMap<StreamID, H2Stream>,

    hpack_encoder: HPACKEncoder,
    hpack_decoder: HPACKDecoder,

    settings_local: Settings,
    settings_remote: Settings,
    /// The peer's settings once each SETTINGS frame of its has been applied,
    /// for a handle that has to wait for them (RFC 8441 §3).
    announced: tokio::sync::watch::Sender<Option<Settings>>,
    preface_received: bool,
    settings_received: bool,

    receive_window: i64,
    send_window: i64,

    next_stream_id: u64,
    highest_peer_stream_id: u64,
    /// The highest stream the peer opened whose message was handed over,
    /// which is what GOAWAY names as possibly processed.
    delivered_peer_stream_id: u64,
    goaway: Option<u32>,
    goaway_last: Option<StreamID>,
    goaway_sent: bool,

    deliveries: VecDeque<Delivery>,
    undelivered: VecDeque<StreamID>,
    sending: VecDeque<StreamID>,

    dependency: Option<StreamID>,
    gathering: Option<Gathering>,
    gathered: Vec<u8>,
    held: u64,
    block: Vec<u8>,

    recent_resets: VecDeque<StreamID>,
    premature_resets: u32,
    idle_frames: u32,
    progress: u64,
    failure: Option<u32>,
    idle_checked: std::time::Instant,

    signal: Arc<BodySignal>,
    marked: Vec<StreamID>,
}

impl H2Session {
    /// How many octets of payload buy back one frame of the idle budget.
    ///
    /// See [`H2Session::progress`]. A frame of control traffic costs this end
    /// about as much as this many octets of body, so a peer has to move that
    /// much data for each frame it is let off.
    pub const PROGRESS_OCTETS: u64 = 1024;

    /// How many frames of the idle budget each second of wall time buys back.
    ///
    /// See [`H2Session::idle`]. Keepalive PINGs on a connection that is
    /// otherwise quiet — gRPC sends one every ten to thirty seconds — must
    /// not add up to a flood over hours, while a real flood arrives thousands
    /// of times faster than this and is still cut off.
    pub const IDLE_REFUNDS_PER_SECOND: u64 = 10;

    /// A session that has exchanged nothing yet, picking up after whatever
    /// `buffer` already holds.
    ///
    /// The preface (for a client) and the opening SETTINGS are queued at
    /// once. `SETTINGS_MAX_HEADER_LIST_SIZE` is advertised as
    /// [`Limits::max_headers_size`], which is what the HPACK decoder is held
    /// to, so a peer is told the ceiling it will be refused past rather than
    /// discovering it.
    pub fn new(role: Role, limits: impl Into<H2Limits>, buffer: Buffer, signal: Arc<BodySignal>) -> Self {
        let limits = limits.into();
        let settings_local = Settings {
            max_concurrent_streams: Some(limits.max_concurrent_streams),
            max_header_list_size: Some(limits.max_headers_size.min(u32::MAX as u64) as u32),
            ..Settings::default()
        };

        let mut hpack_encoder = HPACKEncoder::new();
        hpack_encoder.set_capacity_limit(limits.max_encoder_table_size as usize);

        // The decoder's table keeps the size RFC 7541 starts it at until the
        // peer acknowledges the SETTINGS that change it (RFC 9113 §6.5.3);
        // see `H2Session::handle`.
        let mut hpack_decoder = HPACKDecoder::new();
        hpack_decoder.set_max_decoded_size(limits.max_headers_size as usize);

        let mut buffer = buffer;
        buffer.set_chunk_size(limits.read_chunk_size as usize);

        let mut session = Self {
            role,
            limits,
            buffer,
            out: BytesMut::new(),
            streams: common::StreamMap::default(),
            hpack_encoder,
            hpack_decoder,
            settings_local,
            settings_remote: Settings::peer(),
            announced: tokio::sync::watch::Sender::new(None),
            preface_received: role.is_client(),
            settings_received: false,
            receive_window: Settings::DEFAULT_INITIAL_WINDOW_SIZE as i64,
            send_window: Settings::DEFAULT_INITIAL_WINDOW_SIZE as i64,
            next_stream_id: if role.is_client() { 1 } else { 2 },
            highest_peer_stream_id: 0,
            delivered_peer_stream_id: 0,
            goaway: None,
            goaway_last: None,
            goaway_sent: false,
            deliveries: VecDeque::new(),
            undelivered: VecDeque::new(),
            sending: VecDeque::new(),
            dependency: None,
            gathering: None,
            gathered: Vec::new(),
            held: 0,
            block: Vec::new(),
            recent_resets: VecDeque::new(),
            premature_resets: 0,
            idle_frames: 0,
            progress: 0,
            failure: None,
            idle_checked: std::time::Instant::now(),
            signal,
            marked: Vec::new(),
        };

        if role.is_client() {
            session.out.extend_from_slice(PREFACE);
        }

        let settings = Frame::Settings { ack: false, params: session.settings_local.parameters() };
        session.queue(&settings);
        // RFC 9113 §6.9.2 starts the connection window at 65,535 octets; it
        // is raised to the full ceiling at once, rather than waiting for
        // half a window to be owed the way later credit does.
        let raise = session.connection_window() as i64 - session.receive_window;
        if raise > 0 {
            session.receive_window += raise;
            session.queue(&Frame::WindowUpdate { stream_id: StreamID(0), increment: raise as u32 });
        }

        session
    }

    /// The window this end keeps open for the connection as a whole.
    ///
    /// As large as [`Limits::max_connection_buffer_size`] allows, up to the
    /// most RFC 9113 §6.9.1 lets a window hold, so that many streams together
    /// are paced by how fast each is read rather than by a 64 KiB connection
    /// window; a stream's own window still bounds what any one stream holds.
    pub fn connection_window(&self) -> u64 {
        self.limits.max_connection_buffer_size.min(Settings::MAXIMUM_WINDOW_SIZE as u64)
    }

    /// The ceilings this session holds itself to.
    pub fn limits(&self) -> H2Limits {
        self.limits
    }

    /// Which end of the connection this is.
    pub fn role(&self) -> Role {
        self.role
    }

    /// The settings this end advertised.
    pub fn settings_local(&self) -> &Settings {
        &self.settings_local
    }

    /// The settings the peer advertised.
    pub fn settings_remote(&self) -> &Settings {
        &self.settings_remote
    }

    /// One open stream, if it is still open.
    pub fn stream(&self, stream_id: StreamID) -> Option<&H2Stream> {
        self.streams.get(&stream_id)
    }

    /// The error code the peer sent GOAWAY with, once it has.
    pub fn goaway(&self) -> Option<u32> {
        self.goaway
    }

    /// The read buffer, for whoever reads from the transport.
    pub fn input(&mut self) -> &mut Buffer {
        &mut self.buffer
    }

    /// The octets owed to the peer, for whoever writes to the transport.
    ///
    /// Whatever is written is taken off the front with `advance`.
    pub fn output(&mut self) -> &mut BytesMut {
        &mut self.out
    }

    /// The read buffer and the output together, for a driver that reads and
    /// writes at once.
    pub fn io(&mut self) -> (&mut Buffer, &BytesMut) {
        (&mut self.buffer, &self.out)
    }

    /// Whether so much output is waiting that reading should stop until the
    /// peer takes some: a peer that floods PINGs and never reads the answers
    /// would otherwise grow the output without bound.
    pub fn output_full(&self) -> bool {
        self.out.len() as u64 >= self.limits.output_high_water.max(1)
    }

    /// A snapshot of the session's state.
    pub fn status(&self) -> H2Status {
        H2Status {
            settings_local: self.settings_local,
            settings_remote: self.settings_remote,
            streams: self.streams.keys().copied().collect(),
            buffered: self.held,
            goaway: self.goaway,
        }
    }

    /// Whether the connection should stop waiting for input it is owed: a
    /// body is still arriving, a send is waiting on credit only the peer can
    /// give, or the peer has not yet opened with its SETTINGS.
    pub fn awaiting_peer(&self) -> bool {
        !self.settings_received
            || self.gathering.is_some()
            || self.streams.values().any(|stream| {
                // Waiting on the peer only while it has credit to send with:
                // a reader that has stopped has stopped the peer too, and
                // that is not the peer's delay.
                let receiving = stream.state.receivable() && stream.final_head && stream.receive_window > 0 && stream.feed.as_ref().is_some_and(|feed| !feed.abandoned());
                let blocked = !stream.outgoing.is_empty() && (self.send_window <= 0 || stream.send_window <= 0);
                receiving || blocked
            })
    }

    /// How many streams this end may open at once.
    ///
    /// The peer's advertised ceiling where it gave one, and
    /// [`Limits::max_concurrent_streams`] otherwise. Never zero, so that a
    /// peer advertising none cannot deadlock the connection.
    pub fn local_stream_ceiling(&self) -> usize {
        let advertised = self.settings_remote.max_concurrent_streams.unwrap_or(self.limits.max_concurrent_streams);
        (advertised as usize).max(1)
    }

    /// Whether the session has finished: GOAWAY was sent or received and no
    /// stream is left that anyone could still use.
    pub fn finished(&self) -> bool {
        (self.goaway_sent || (self.role.is_client() && self.goaway.is_some())) && self.streams.is_empty()
    }

    /// Adds a frame to the output.
    pub fn queue(&mut self, frame: &Frame) {
        frame.encode_into(&mut self.out);
    }

    /// Acts on every whole frame the read buffer holds.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when a server's peer does not begin with
    /// [`PREFACE`], for a frame that breaks the protocol, and when a field
    /// block is interrupted; and [`Error::Limit`] when one of the [`Limits`]
    /// ceilings is passed in a way that fails the connection. A failure
    /// confined to one stream resets that stream instead.
    pub fn process(&mut self) -> Result<(), Error> {
        if !self.preface_received {
            // Checked as it arrives rather than once whole: a peer that sends
            // fewer than 24 wrong octets and waits would otherwise hold the
            // connection until the read deadline, and be dropped without the
            // GOAWAY(PROTOCOL_ERROR) RFC 9113 §3.4 calls for.
            let held = self.buffer.len().min(PREFACE.len());
            if self.buffer.as_slice()[..held] != PREFACE[..held] {
                return Err(Error::Protocol("connection preface is not the HTTP/2 preface".into()));
            }

            if held < PREFACE.len() {
                return Ok(());
            }

            self.buffer.consume(PREFACE.len());
            self.preface_received = true;
        }

        let max_frame_size = self.settings_local.max_frame_size;

        loop {
            // Asked of the raw octets, since the frame drops its priority
            // fields; see `Frame::dependency`.
            let dependency = Frame::dependency(self.buffer.as_slice());

            let (frame, length) = match Frame::take_measured(self.buffer.as_bytes_mut(), max_frame_size) {
                Ok(Some(taken)) => taken,
                Ok(None) => break,
                Err(Error::Limit(reason)) => return Err(self.fault(Code::FRAME_SIZE_ERROR, Error::Limit(reason))),
                Err(error) => return Err(error),
            };

            self.dependency = dependency;

            match (frame, self.gathering.is_some()) {
                (Ok(frame), false) => self.handle(frame, length)?,
                (Ok(frame), true) => self.continue_block(frame)?,
                // Frames of unknown type are ignored (RFC 9113 §4.1), except
                // inside a field block, where nothing else may come at all.
                (Err(kind), true) => return Err(Error::Protocol(format!("a frame of type {kind:#x} interrupted a field block"))),
                (Err(_), false) => {}
            }
        }

        if self.buffer.is_empty() {
            self.buffer.reclaim(self.limits.idle_capacity as usize);
        }

        Ok(())
    }

    /// Acts on one frame outside a field block.
    ///
    /// `length` is the frame's payload length on the wire, which DATA is
    /// charged against flow control by; see [`Frame::take_measured`].
    ///
    /// # Errors
    ///
    /// As [`H2Session::process`].
    pub fn handle(&mut self, frame: Frame, length: u32) -> Result<(), Error> {
        // RFC 9113 §3.4: the peer's connection preface ends in a SETTINGS
        // frame, so nothing else may come first.
        if !self.settings_received {
            if !matches!(frame, Frame::Settings { ack: false, .. }) {
                return Err(Error::Protocol(format!("the peer opened with {:?} rather than SETTINGS", frame.kind())));
            }
            self.settings_received = true;
        }

        match frame {
            Frame::Settings { ack: false, params } => {
                self.idle()?;
                self.apply_settings(params)
            }

            Frame::Settings { ack: true, .. } => {
                self.idle()?;
                // RFC 9113 §6.5.3: the peer applies this end's SETTINGS only
                // once it acknowledges them, so the decoder's ceiling changes
                // here and not before.
                self.hpack_decoder.set_max_capacity(self.settings_local.header_table_size as usize);
                Ok(())
            }

            Frame::Ping { ack: true, .. } => self.idle(),

            Frame::Ping { ack: false, payload } => {
                self.idle()?;
                self.queue(&Frame::Ping { ack: true, payload });
                Ok(())
            }

            Frame::WindowUpdate { stream_id, increment } => {
                self.idle()?;
                self.credit(stream_id, increment)
            }

            Frame::GoAway { last_stream_id, error_code, .. } => {
                self.idle()?;
                self.went_away(last_stream_id, error_code);
                Ok(())
            }

            Frame::RstStream { stream_id, error_code } => {
                self.idle()?;
                self.peer_reset(stream_id, error_code)
            }

            Frame::Priority { stream_id, dependency, .. } => {
                self.idle()?;

                if dependency == stream_id {
                    self.self_dependent(stream_id)?;
                }

                Ok(())
            }

            Frame::PushPromise { .. } => Err(Error::Protocol("PUSH_PROMISE arrived with push disabled".into())),

            Frame::Headers { stream_id, end_stream, end_headers, block } => {
                let dependency = self.dependency.take();
                self.begin_stream(stream_id)?;

                // RFC 9113 §5.3.1: a stream may not depend on itself. The
                // stream is reset first and its block still decoded below, so
                // the HPACK tables stay in step and the section is dropped
                // like any on a stream this end reset.
                if dependency == Some(stream_id) && self.streams.contains_key(&stream_id) {
                    self.reject(stream_id, Code::PROTOCOL_ERROR)?;
                }

                if end_headers {
                    return self.finish_headers(stream_id, &block, end_stream);
                }

                self.gathered.clear();
                self.gathered.extend_from_slice(&block);
                self.gathering = Some(Gathering { stream_id, end_stream, frames: 1 });
                self.check_gathered()
            }

            Frame::Continuation { .. } => Err(Error::Protocol("CONTINUATION arrived outside a header block".into())),

            Frame::Data { stream_id, end_stream, data } => self.receive_data(stream_id, end_stream, data, length),
        }
    }

    /// Takes in one frame while a field block is being gathered.
    ///
    /// Nothing but CONTINUATION on the same stream may come between a
    /// HEADERS frame and the end of its block (RFC 9113 §6.10).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when any other frame interrupts the block,
    /// [`Error::Limit`] as [`H2Session::check_gathered`] does, and otherwise
    /// as [`H2Session::finish_headers`].
    fn continue_block(&mut self, frame: Frame) -> Result<(), Error> {
        let Some(gathering) = &mut self.gathering else {
            return Ok(());
        };

        let Frame::Continuation { stream_id, end_headers, block } = frame else {
            return Err(Error::Protocol("a field block was interrupted".into()));
        };

        if stream_id != gathering.stream_id {
            return Err(Error::Protocol("a field block was interrupted".into()));
        }

        gathering.frames += 1;
        self.gathered.extend_from_slice(&block);
        self.check_gathered()?;

        if !end_headers {
            return Ok(());
        }

        let Some(Gathering { stream_id, end_stream, .. }) = self.gathering.take() else {
            return Ok(());
        };

        let gathered = std::mem::take(&mut self.gathered);
        let finished = self.finish_headers(stream_id, &gathered, end_stream);

        self.gathered = gathered;
        self.gathered.clear();
        common::Buffer::reclaim_octets(&mut self.gathered, self.limits.idle_capacity as usize);

        finished
    }

    /// Holds a field block being gathered to its ceilings.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] when the block goes past
    /// [`Limits::max_headers_size`] or spans more than
    /// [`Limits::max_header_count`] frames — a CONTINUATION flood otherwise
    /// costs unbounded memory.
    fn check_gathered(&self) -> Result<(), Error> {
        if self.gathered.len() as u64 > self.limits.max_headers_size {
            return Err(Error::Limit(format!("field block exceeds {} octets", self.limits.max_headers_size)));
        }

        if self.gathering.as_ref().is_some_and(|gathering| gathering.frames > self.limits.max_header_count as u64) {
            return Err(Error::Limit(format!("field block spans more than {} CONTINUATION frames", self.limits.max_header_count)));
        }

        Ok(())
    }

    /// Takes in the peer's RST_STREAM.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for one on an idle stream, and
    /// [`Error::Limit`] as [`H2Session::spend_reset`] does for one that ended
    /// a stream before this end finished sending on it.
    fn peer_reset(&mut self, stream_id: StreamID, error_code: u32) -> Result<(), Error> {
        if !self.streams.contains_key(&stream_id) {
            if self.idle_stream(stream_id) {
                return Err(Error::Protocol(format!("RST_STREAM on idle stream {}", stream_id.0)));
            }

            // A stream already closed: RFC 9113 §5.1 lets a reset cross with
            // this end's own close.
            return Ok(());
        }

        let premature = self.streams.get(&stream_id).is_some_and(|stream| stream.state.sendable());

        // Whoever is waiting on the stream is told it is gone (RFC 9113 §6.4:
        // the reset terminates it), rather than left to wait out a deadline.
        let reason = format!("the peer reset the stream with error code {error_code:#x}");
        self.tell_in_line(stream_id, Error::stream(stream_id, u64::from(error_code), reason.clone()));
        self.forget(stream_id, || Error::stream(stream_id, u64::from(error_code), reason.clone()));
        self.replenish(None);

        if premature {
            self.spend_reset()?;
        }

        Ok(())
    }

    /// Applies the parameters of one SETTINGS frame the peer sent, and queues
    /// the acknowledgement.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] as [`Settings::apply`] does, when a server
    /// enables push (RFC 9113 §6.5.2), and when a change to
    /// `SETTINGS_INITIAL_WINDOW_SIZE` takes a stream's send window past
    /// [`Settings::MAXIMUM_WINDOW_SIZE`] (RFC 9113 §6.9.2) — that one and an
    /// initial window above the maximum recorded as `FLOW_CONTROL_ERROR`.
    pub fn apply_settings(&mut self, params: Vec<(u16, u32)>) -> Result<(), Error> {
        let window_before = self.settings_remote.initial_window_size;

        // The smallest table size this frame passed through, and the one it
        // settled on: RFC 7541 §4.2 has the encoder announce both.
        let mut table: Option<(u32, u32)> = None;

        for (id, value) in params {
            if id == Settings::ENABLE_PUSH && value != 0 && self.role.is_client() {
                return Err(Error::Protocol("a server may not enable push".into()));
            }

            if let Err(error) = self.settings_remote.apply(id, value) {
                return Err(match id {
                    Settings::INITIAL_WINDOW_SIZE => self.fault(Code::FLOW_CONTROL_ERROR, error),
                    _ => error,
                });
            }

            if id == Settings::HEADER_TABLE_SIZE {
                table = Some(table.map_or((value, value), |(smallest, _)| (smallest.min(value), value)));
            }
        }

        let change = self.settings_remote.initial_window_size as i64 - window_before as i64;
        if change != 0 {
            let mut overflowed = false;

            for stream in self.streams.values_mut() {
                stream.send_window += change;
                overflowed |= stream.send_window > Settings::MAXIMUM_WINDOW_SIZE as i64;
            }

            if overflowed {
                let error = Error::Protocol("SETTINGS_INITIAL_WINDOW_SIZE took a stream window past the maximum".into());
                return Err(self.fault(Code::FLOW_CONTROL_ERROR, error));
            }
        }

        // Only a change the peer actually made is passed on, so a SETTINGS
        // frame that leaves the table alone costs no size update.
        if let Some((smallest, last)) = table {
            self.hpack_encoder.set_max_capacity(smallest as usize);
            self.hpack_encoder.set_max_capacity(last as usize);
        }

        self.queue(&Frame::Settings { ack: true, params: Vec::new() });
        self.announced.send_replace(Some(self.settings_remote));
        self.wake_senders();
        Ok(())
    }

    /// A watch on the peer's settings, `None` until its first SETTINGS frame
    /// has been applied.
    pub fn announced(&self) -> tokio::sync::watch::Receiver<Option<Settings>> {
        self.announced.subscribe()
    }

    /// Adds flow control credit from a WINDOW_UPDATE.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for credit on an idle stream (RFC 9113
    /// §5.1) and for a connection window taken past
    /// [`Settings::MAXIMUM_WINDOW_SIZE`] (RFC 9113 §6.9.1, recorded as
    /// `FLOW_CONTROL_ERROR`). A stream window taken past it resets that
    /// stream, as [`H2Session::reject`] does. Credit for a stream that has
    /// closed is ignored, since it may cross with the close.
    pub fn credit(&mut self, stream_id: StreamID, increment: u32) -> Result<(), Error> {
        if stream_id == StreamID(0) {
            self.send_window += increment as i64;

            if self.send_window > Settings::MAXIMUM_WINDOW_SIZE as i64 {
                return Err(self.fault(Code::FLOW_CONTROL_ERROR, Error::Protocol("connection send window overflowed".into())));
            }

            self.wake_senders();
            return Ok(());
        }

        let Some(stream) = self.streams.get_mut(&stream_id) else {
            if self.idle_stream(stream_id) {
                return Err(Error::Protocol(format!("WINDOW_UPDATE on idle stream {}", stream_id.0)));
            }

            return Ok(());
        };

        stream.send_window += increment as i64;

        if stream.send_window > Settings::MAXIMUM_WINDOW_SIZE as i64 {
            return self.reject(stream_id, Code::FLOW_CONTROL_ERROR);
        }

        if !stream.outgoing.is_empty() && !self.sending.contains(&stream_id) {
            self.sending.push_back(stream_id);
        }

        Ok(())
    }

    /// Puts every stream with something queued back in line to send, after
    /// the connection window or every stream's window has grown.
    fn wake_senders(&mut self) {
        for (stream_id, stream) in self.streams.iter() {
            if !stream.outgoing.is_empty() && !self.sending.contains(stream_id) {
                self.sending.push_back(*stream_id);
            }
        }
    }

    /// Takes in the peer's GOAWAY.
    ///
    /// RFC 9113 §6.8: streams this end opened above `last_stream_id` were
    /// never processed and never will be, so they are dropped here, and no
    /// new stream is opened afterwards. A later GOAWAY may only lower the
    /// identifier, so the lowest seen is the one kept.
    pub fn went_away(&mut self, last_stream_id: StreamID, error_code: u32) {
        let last = self.goaway_last.map_or(last_stream_id.0, |seen| seen.0.min(last_stream_id.0));

        self.goaway = Some(error_code);
        self.goaway_last = Some(StreamID(last));

        let unprocessed: Vec<StreamID> = self.streams.keys().copied().filter(|stream_id| stream_id.0 > last && self.ours(*stream_id)).collect();

        for stream_id in unprocessed {
            // REFUSED_STREAM is the code RFC 9113 §8.7 gives a request that
            // was not processed and may safely be retried.
            let reason = "the peer went away before processing the stream";
            self.tell_in_line(stream_id, Error::stream(stream_id, Code::REFUSED_STREAM as u64, reason));
            self.forget(stream_id, || Error::stream(stream_id, Code::REFUSED_STREAM as u64, reason));
        }

        self.replenish(None);
    }

    /// Takes in one DATA frame.
    ///
    /// `length` is what the frame occupied on the wire, padding included,
    /// which is what both windows are charged; only `data` joins the body.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for DATA past the connection window
    /// (recorded as `FLOW_CONTROL_ERROR`), on an idle stream, or on a stream
    /// that closed without this end resetting it (recorded as
    /// `STREAM_CLOSED`). DATA on a stream the peer already ended, past the
    /// stream's window, before its final field section, past its
    /// `Content-Length`, or past [`Limits::max_message_body_size`] or
    /// [`Limits::max_message_size`] resets that stream, as
    /// [`H2Session::reject`] does.
    pub fn receive_data(&mut self, stream_id: StreamID, end_stream: bool, data: Bytes, length: u32) -> Result<(), Error> {
        // The connection window is spent by every DATA frame that arrives,
        // whatever becomes of the stream carrying it, and padding included.
        // Credit for octets nobody will hold is given straight back by
        // `replenish`, since never returning it would shrink the connection
        // window for good and stall every other stream on it.
        self.receive_window -= length as i64;
        if self.receive_window < 0 {
            return Err(self.fault(Code::FLOW_CONTROL_ERROR, Error::Protocol("connection receive window overflowed".into())));
        }

        let Some(stream) = self.streams.get(&stream_id) else {
            if self.idle_stream(stream_id) {
                return Err(Error::Protocol(format!("DATA on idle stream {}", stream_id.0)));
            }

            if !self.was_reset(stream_id) {
                return Err(self.fault(Code::STREAM_CLOSED, Error::Protocol(format!("DATA on closed stream {}", stream_id.0))));
            }

            // RFC 9113 §5.1: frames the peer sent before it saw this end's
            // reset are ignored.
            self.idle()?;
            self.replenish(None);
            return Ok(());
        };

        // RFC 9113 §5.1: the peer already ended its side of the stream.
        if !stream.state.receivable() {
            self.replenish(None);
            return self.reject(stream_id, Code::STREAM_CLOSED);
        }

        // RFC 9113 §8.1: DATA belongs after the final field section, never
        // before it or between informational responses.
        if !stream.final_head {
            self.replenish(None);
            return self.malformed(stream_id, "DATA arrived before the final field section");
        }

        if length == 0 && !end_stream {
            self.idle()?;
        } else {
            self.progress(length as u64);
        }

        let limits = self.limits;
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(());
        };

        stream.receive_window -= length as i64;
        if stream.receive_window < 0 {
            self.replenish(None);
            return self.reject(stream_id, Code::FLOW_CONTROL_ERROR);
        }

        // RFC 9113 §8.1.1: more DATA than `Content-Length` declared is
        // malformed, and caught before it is held.
        if stream.expected.is_some_and(|expected| stream.body + data.len() as u64 > expected) {
            self.replenish(None);
            return self.malformed(stream_id, "the body runs past its content-length");
        }

        stream.body += data.len() as u64;

        // One body too large is that stream's failure, not the connection's:
        // its reader is told, the peer is asked to stop, and every other
        // stream carries on.
        let ceiling = if stream.body > limits.max_message_body_size {
            Some(format!("body exceeds {} octets", limits.max_message_body_size))
        } else if stream.received() > limits.max_message_size {
            Some(format!("message exceeds {} octets", limits.max_message_size))
        } else {
            None
        };

        if let Some(reason) = ceiling {
            self.replenish(None);
            self.forget(stream_id, || Error::Limit(reason.clone()));
            self.remember_reset(stream_id);
            self.queue(&Frame::RstStream { stream_id, error_code: Code::CANCEL });
            return self.spend_reset();
        }

        // Octets for a reader that let go are dropped, and their credit
        // given straight back.
        let length = data.len() as u64;
        let accepted = match &stream.feed {
            Some(feed) => feed.push(data),
            None => {
                stream.early.extend_from_slice(&data);
                true
            }
        };

        // Octets for a reader that let go are dropped, and their credit
        // given straight back below.
        if accepted {
            self.held += length;
        }

        if end_stream {
            self.replenish(None);
            return self.finish_stream(stream_id);
        }

        self.replenish(Some(stream_id));
        Ok(())
    }

    /// Opens the stream a HEADERS frame names, if the peer may open it.
    ///
    /// Clients open odd identifiers, each higher than the last; servers open
    /// none here, since push is never enabled. HEADERS on a stream already
    /// open — a response, or a trailer section — needs nothing opened, and
    /// neither does one on a stream this end recently reset, whose section is
    /// still decoded but then dropped.
    ///
    /// A stream past [`Settings::max_concurrent_streams`] is refused with
    /// `REFUSED_STREAM` rather than failing the connection, as RFC 9113 §5.1.2
    /// asks, and its field section is still decoded so the HPACK tables stay
    /// in step. The refusal counts as [`H2Session::reject`] does, since a
    /// peer that opens streams only to have them refused costs this end the
    /// decoding of every one.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the stream is not the peer's to open
    /// or does not exceed the last it opened, and [`Error::Limit`] as
    /// [`H2Session::reject`] does.
    pub fn begin_stream(&mut self, stream_id: StreamID) -> Result<(), Error> {
        if self.streams.contains_key(&stream_id) || self.was_reset(stream_id) {
            return Ok(());
        }

        if self.role.is_client() || self.ours(stream_id) {
            return Err(Error::Protocol(format!("stream {} is not the peer's to open", stream_id.0)));
        }

        if stream_id.0 <= self.highest_peer_stream_id {
            return Err(Error::Protocol(format!("stream {} does not exceed the last stream the peer opened", stream_id.0)));
        }
        self.highest_peer_stream_id = stream_id.0;

        // RFC 9113 §6.8: past the GOAWAY this end sent, a stream is not
        // processed, and the peer was told so; it may retry it elsewhere.
        // Its field section is still decoded, as for any stream refused.
        if self.goaway_sent {
            self.remember_reset(stream_id);
            self.queue(&Frame::RstStream { stream_id, error_code: Code::REFUSED_STREAM });
            return Ok(());
        }

        if let Some(max) = self.settings_local.max_concurrent_streams
            && self.streams.len() as u32 >= max
        {
            self.remember_reset(stream_id);
            self.queue(&Frame::RstStream { stream_id, error_code: Code::REFUSED_STREAM });
            return self.spend_reset();
        }

        let receive_window = self.settings_local.initial_window_size as i64;
        let send_window = self.settings_remote.initial_window_size as i64;
        self.streams.insert(stream_id, H2Stream::new(stream_id, receive_window, send_window));

        Ok(())
    }

    /// Decodes a complete field section and folds it into the stream.
    ///
    /// Every section is decoded, whatever becomes of its stream: the HPACK
    /// tables belong to the connection, and one section skipped would leave
    /// them out of step with the peer's for good. A section on a stream this
    /// end refused or reset is then dropped.
    ///
    /// The first final section on a stream becomes the message; a second
    /// becomes its trailers. A section on a stream the peer already ended, or
    /// on a tunnel, resets the stream (RFC 9113 §5.1 and §8.5).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the section will not decode (recorded
    /// as `COMPRESSION_ERROR`), [`Error::Limit`] past
    /// [`Limits::max_header_count`], and otherwise as
    /// [`H2Session::finish_head`], [`H2Session::finish_trailers`] and
    /// [`H2Session::reject`].
    pub fn finish_headers(&mut self, stream_id: StreamID, block: &[u8], end_stream: bool) -> Result<(), Error> {
        let decoded = match self.hpack_decoder.decode(block) {
            Ok(decoded) => decoded,
            Err(error) => return Err(self.fault(Code::COMPRESSION_ERROR, error.into())),
        };

        if decoded.len() > self.limits.max_header_count as usize {
            return Err(Error::Limit(format!("more than {} header fields", self.limits.max_header_count)));
        }

        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(());
        };

        stream.head += block.len() as u64;
        let (received, receivable, tunnel, final_head) = (stream.received(), stream.state.receivable(), stream.tunnel, stream.final_head);

        if received > self.limits.max_message_size {
            let reason = format!("message exceeds {} octets", self.limits.max_message_size);
            self.forget(stream_id, || Error::Limit(reason.clone()));
            self.remember_reset(stream_id);
            self.queue(&Frame::RstStream { stream_id, error_code: Code::CANCEL });
            return self.spend_reset();
        }

        if !receivable {
            return self.reject(stream_id, Code::STREAM_CLOSED);
        }

        if tunnel {
            return self.malformed(stream_id, "a field section arrived on a tunnel");
        }

        if final_head {
            // A trailer section ends a stream, so it buys back one unit.
            self.progress(Self::PROGRESS_OCTETS);
            return self.finish_trailers(stream_id, decoded, end_stream);
        }

        self.finish_head(stream_id, decoded, end_stream)
    }

    /// Folds a stream's first field section — or an informational one — into
    /// a message, to be handed over by [`H2Session::deliver`].
    ///
    /// A malformed message (RFC 9113 §8.1.1) resets its stream with
    /// `PROTOCOL_ERROR` through [`H2Session::malformed`]: a section
    /// [`common::Fields::into_message`] refuses, a request arriving at a
    /// client or a response arriving at a server (§8.1), a `:protocol` this
    /// end never allowed with `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 8441
    /// §3), a malformed `Content-Length`, or an informational response that
    /// ends the stream.
    ///
    /// # Errors
    ///
    /// As [`H2Session::malformed`].
    pub fn finish_head(&mut self, stream_id: StreamID, decoded: Vec<HeaderField>, end_stream: bool) -> Result<(), Error> {
        let mut message = match common::Fields::into_message(decoded, Version::V2_0) {
            Ok(message) => message,
            Err(error) => return self.malformed(stream_id, error.to_string()),
        };

        // Requests flow from client to server and responses back; a section
        // the other way round is malformed however well it is formed.
        let refusal = if self.role.is_client() && !message.is_response() {
            Some("a client was sent a request")
        } else if !self.role.is_client() && !message.is_request() {
            Some("a server was sent a response")
        } else if !self.settings_local.enable_connect_protocol && message.headers.contains(":protocol") {
            Some("extended CONNECT arrived without being enabled")
        } else {
            None
        };

        if let Some(reason) = refusal {
            return self.malformed(stream_id, reason);
        }

        message.stream_id = Some(stream_id);

        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(());
        };

        if message.is_request() {
            stream.method = message.method;
            stream.accepted = message.accepted();
        }

        if message.is_informational() {
            // RFC 9113 §8.1: an informational response precedes the final
            // one, so it cannot end the stream.
            if end_stream {
                return self.malformed(stream_id, "an informational response ended the stream");
            }

            // An interim response advances nothing, so a peer cannot send
            // them forever: each is charged to the idle budget.
            self.idle()?;

            let Some(stream) = self.streams.get_mut(&stream_id) else {
                return Ok(());
            };

            stream.state = if stream.state == StreamState::Idle { StreamState::Open } else { stream.state };

            // A client waiting on its own stream wants only the final
            // response; one receiving in line is shown the interim ones too.
            if stream.responder.is_none() {
                self.deliveries.push_back(Delivery::Message(message));
            }

            return Ok(());
        }

        // RFC 9113 §8.1.1: DATA must add up to `Content-Length`. A response
        // that carries no content by definition — to HEAD, or a 204 or 304 —
        // may declare a length but must send nothing, and a tunnel's octets
        // are not content at all (RFC 9110 §9.3.6).
        let tunneling = message.opens_tunnel(stream.method);

        let expected = if tunneling {
            None
        } else if message.is_bodyless(stream.method) {
            Some(0)
        } else {
            match common::Fields::content_length(&message.headers) {
                Ok(length) => length,
                Err(error) => return self.malformed(stream_id, error.to_string()),
            }
        };

        // A final field section is a stream advanced, so it buys back one unit.
        self.progress(Self::PROGRESS_OCTETS);

        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(());
        };

        stream.expected = expected;
        stream.final_head = true;
        stream.tunnel = tunneling;
        stream.state = if stream.state == StreamState::Idle { StreamState::Open } else { stream.state };
        stream.pending = Some(message);
        self.undelivered.push_back(stream_id);

        if end_stream {
            return self.finish_stream(stream_id);
        }

        Ok(())
    }

    /// Folds a trailer section into the message on a stream.
    ///
    /// A trailer section that does not end the stream (RFC 9113 §8.1), or
    /// that [`common::Fields::into_trailers`] refuses, makes the message
    /// malformed and resets the stream through [`H2Session::malformed`].
    ///
    /// # Errors
    ///
    /// As [`H2Session::malformed`].
    pub fn finish_trailers(&mut self, stream_id: StreamID, decoded: Vec<HeaderField>, end_stream: bool) -> Result<(), Error> {
        if !end_stream {
            return self.malformed(stream_id, "a trailer section did not end the stream");
        }

        let trailers = match common::Fields::into_trailers(decoded) {
            Ok(trailers) => trailers,
            Err(error) => return self.malformed(stream_id, error.to_string()),
        };

        if let Some(stream) = self.streams.get_mut(&stream_id) {
            match (&mut stream.pending, &stream.feed) {
                // Not handed over yet: the trailers travel with the message.
                (Some(message), _) => message.trailers = Some(trailers),
                // Being read: the body ends with them.
                (None, Some(feed)) => feed.finish(Some(trailers)),
                (None, None) => {}
            }
        }

        self.finish_stream(stream_id)
    }

    /// Ends the peer's side of a stream, holding its body to the length its
    /// field section declared.
    ///
    /// # Errors
    ///
    /// A body that does not add up to its `Content-Length` (RFC 9113 §8.1.1)
    /// resets the stream, as [`H2Session::reject`] does.
    pub fn finish_stream(&mut self, stream_id: StreamID) -> Result<(), Error> {
        let short = self.streams.get(&stream_id).is_some_and(|stream| stream.expected.is_some_and(|expected| expected != stream.body));

        if short {
            return self.malformed(stream_id, "the body does not add up to its content-length");
        }

        if let Some(stream) = self.streams.get_mut(&stream_id) {
            stream.state = stream.state.close_remote();

            if let Some(feed) = &stream.feed
                && !feed.ended()
            {
                feed.finish(None);
            }
        }

        self.retire(stream_id);
        Ok(())
    }

    /// Hands over every message whose field section has arrived, to be
    /// collected with [`H2Session::take_deliveries`].
    ///
    /// Called once all the input in hand has been processed, so that a
    /// message whose body arrived in the same read as its field section —
    /// most small ones — is handed over whole, with its body in memory, and
    /// only a body still arriving is read through an [`IncomingBody`].
    pub fn deliver(&mut self) {
        while let Some(stream_id) = self.undelivered.pop_front() {
            let signal = self.signal.clone();
            let Some(stream) = self.streams.get_mut(&stream_id) else {
                continue;
            };

            let Some(mut message) = stream.pending.take() else {
                continue;
            };

            let early = std::mem::take(&mut stream.early).freeze();
            let mut inline = 0;

            if stream.state.receivable() {
                let (feed, body) = BodyFeed::channel(stream_id, signal, stream.expected);
                feed.push(early);
                stream.feed = Some(feed);
                message.body = Some(Body::Stream(BodyStream::incoming(body)));
            } else if !early.is_empty() {
                inline = early.len() as u64;
                message.body = Some(Body::Data(early));
            }

            match self.streams.get_mut(&stream_id).and_then(|stream| stream.responder.take()) {
                // Whoever waits on its own stream takes the message at once.
                Some(responder) => {
                    self.held = self.held.saturating_sub(inline);
                    let _ = responder.send(Ok(message));
                }
                // A body handed over whole still counts until a receiver
                // takes the message (see `H2Session::release`); otherwise a
                // receiver that stalls would let every stream fill to
                // `max_message_body_size` past `max_connection_buffer_size`.
                None => self.deliveries.push_back(Delivery::Message(message)),
            }

            self.retire(stream_id);
        }

        if self.held == 0 {
            self.replenish(None);
        }
    }

    /// Stops counting `octets` of bodies that [`H2Session::deliver`] handed
    /// over whole, once a receiver has taken the messages carrying them, and
    /// gives the peer the credit back.
    pub fn release(&mut self, octets: u64) {
        if octets == 0 {
            return;
        }

        self.held = self.held.saturating_sub(octets);
        self.replenish(None);
    }

    /// Moves everything handed over into `into`.
    pub fn take_deliveries(&mut self, into: &mut impl FnMut(Delivery)) {
        while let Some(delivery) = self.deliveries.pop_front() {
            into(delivery);
        }
    }

    /// Acts on every stream whose reader took octets or let go.
    ///
    /// Taken octets stop counting against the connection, and the peer is
    /// given the credit back. A reader that let go of a body still arriving
    /// stops the stream: a client sends `CANCEL`, since it wants no more of
    /// the response; a server asks the peer to stop with `NO_ERROR` once its
    /// own response is complete (RFC 9113 §8.1), and until then discards
    /// what arrives.
    pub fn take_marked(&mut self) {
        let mut marked = std::mem::take(&mut self.marked);
        self.signal.take(&mut marked);

        for stream_id in marked.drain(..) {
            let Some(stream) = self.streams.get_mut(&stream_id) else {
                continue;
            };

            let Some(feed) = &stream.feed else {
                continue;
            };

            let consumed = feed.take_consumed();
            self.held = self.held.saturating_sub(consumed);

            if feed.abandoned() && stream.state.receivable() {
                if self.role.is_client() {
                    self.reset(stream_id, Code::CANCEL);
                    continue;
                }

                if !stream.state.sendable() {
                    self.reset(stream_id, Code::NO_ERROR);
                    continue;
                }

                stream.stop_after_response = true;
            }

            self.replenish(Some(stream_id));

            // A stream that closed while its reader was behind finishes once
            // the reader has caught up, or let go.
            self.retire(stream_id);
        }

        self.marked = marked;
        self.replenish(None);
    }

    /// Answers a [`Command::Describe`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Stream`] when the stream is no longer open.
    pub fn describe(&self, stream_id: StreamID) -> Result<Described, Error> {
        let stream = self.streams.get(&stream_id).ok_or_else(|| Self::gone(stream_id))?;
        Ok(Described { method: stream.method, accepted: stream.accepted })
    }

    /// Takes on a [`Command::Head`]: writes the field section, and queues the
    /// body octets and trailer section that came with it.
    pub fn head(&mut self, head: Head) {
        let Head { stream_id, method, fields, data, trailers, streamed, open, responder, reply } = head;

        let stream_id = match self.open_for(stream_id) {
            Ok(stream_id) => stream_id,
            Err(error) => {
                let _ = reply.send(Err(error));
                return;
            }
        };

        let Some(stream) = self.streams.get_mut(&stream_id) else {
            let _ = reply.send(Err(Self::gone(stream_id)));
            return;
        };

        // Recorded before anything is written, so that a response arriving
        // while the request body is still going out is read against the
        // method that asked for it.
        if method.is_some() {
            stream.method = method;
        }

        if responder.is_some() {
            stream.responder = responder;
        }

        let data = data.filter(|data| !data.is_empty());
        let end_stream = !open && data.is_none() && !streamed && trailers.is_none();

        self.block.clear();
        self.hpack_encoder.encode_into(&mut self.block, &fields);
        let block = std::mem::take(&mut self.block);
        self.write_block(stream_id, &block, end_stream);
        self.block = block;
        common::Buffer::reclaim_octets(&mut self.block, self.limits.idle_capacity as usize);

        if end_stream {
            self.close_local(stream_id);
            let _ = reply.send(Ok(stream_id));
            return;
        }

        let mut reply = Some(reply);

        if let Some(data) = data {
            let last = trailers.is_none();
            let end_stream = last && !open && !streamed;
            self.enqueue(stream_id, Outgoing::Data { data, end_stream, reply: if last { reply.take() } else { None } });
        }

        if let Some(fields) = trailers {
            self.enqueue(stream_id, Outgoing::Trailers { fields, reply: reply.take() });
        }

        if let Some(reply) = reply {
            let _ = reply.send(Ok(stream_id));
        }
    }

    /// Takes on a [`Command::Data`].
    pub fn data(&mut self, stream_id: StreamID, data: Bytes, end_stream: bool, reply: Reply) {
        self.enqueue(stream_id, Outgoing::Data { data, end_stream, reply: Some(reply) });
    }

    /// Takes on a [`Command::Trailers`].
    pub fn trailers(&mut self, stream_id: StreamID, fields: Vec<HeaderField>, reply: Reply) {
        self.enqueue(stream_id, Outgoing::Trailers { fields, reply: Some(reply) });
    }

    /// The stream a field section goes out on: the one named, which must
    /// still be open, or a new one this end opens.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Stream`] for a named stream no longer open,
    /// [`Error::Protocol`] for a server asked to open a stream (push is never
    /// enabled, so a server only ever answers the peer's), [`Error::Closed`]
    /// once the peer has sent GOAWAY, and [`Error::Limit`] when as many
    /// streams are open as the peer allows.
    fn open_for(&mut self, stream_id: Option<StreamID>) -> Result<StreamID, Error> {
        if let Some(stream_id) = stream_id {
            // A stream the caller names is one that already exists: the
            // request it answers opened it. Making one here instead would
            // resurrect a stream the peer had reset.
            if !self.streams.contains_key(&stream_id) {
                return Err(Self::gone(stream_id));
            }

            return Ok(stream_id);
        }

        if self.role.is_server() {
            return Err(Error::Invalid("a server only sends on a stream the peer opened".into()));
        }

        // RFC 9113 §6.8: once the peer has sent GOAWAY, a stream opened after
        // it will never be processed.
        if self.goaway.is_some() {
            return Err(Error::Closed);
        }

        let ceiling = self.local_stream_ceiling();
        if self.streams.len() >= ceiling {
            return Err(Error::Limit(format!("more than {ceiling} streams are open at once")));
        }

        // RFC 9113 §5.1.1: stream identifiers are 31 bits and never reused.
        if self.next_stream_id > Settings::MAXIMUM_WINDOW_SIZE as u64 {
            return Err(Error::Closed);
        }

        // Allocated only as its field section is written, so identifiers
        // reach the wire in the order they were given out however many
        // tasks are opening streams at once.
        let stream_id = StreamID(self.next_stream_id);
        self.next_stream_id += 2;

        let receive_window = self.settings_local.initial_window_size as i64;
        let send_window = self.settings_remote.initial_window_size as i64;
        self.streams.insert(stream_id, H2Stream::new(stream_id, receive_window, send_window));
        Ok(stream_id)
    }

    /// Queues something to go out on a stream.
    fn enqueue(&mut self, stream_id: StreamID, outgoing: Outgoing) {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            let reply = match outgoing {
                Outgoing::Data { reply, .. } | Outgoing::Trailers { reply, .. } => reply,
            };

            if let Some(reply) = reply {
                let _ = reply.send(Err(Self::gone(stream_id)));
            }

            return;
        };

        stream.outgoing.push_back(outgoing);

        if !self.sending.contains(&stream_id) {
            self.sending.push_back(stream_id);
        }
    }

    /// Frames what is queued to send, as far as flow control and
    /// [`Limits::output_high_water`] allow.
    ///
    /// Streams take turns a frame at a time, so one large body cannot hold
    /// back every other stream on the connection.
    pub fn send_queued(&mut self) {
        let max_frame_size = self.settings_remote.max_frame_size.max(1) as usize;

        while !self.output_full() {
            let Some(stream_id) = self.sending.pop_front() else {
                break;
            };

            let send_window = self.send_window;
            let Some(stream) = self.streams.get_mut(&stream_id) else {
                continue;
            };

            let Some(outgoing) = stream.outgoing.front_mut() else {
                continue;
            };

            match outgoing {
                Outgoing::Data { data, end_stream, .. } => {
                    let window = send_window.min(stream.send_window).max(0) as usize;
                    let size = data.len().min(window).min(max_frame_size);

                    // Out of credit; the peer's WINDOW_UPDATE puts it back in line.
                    if size == 0 && !data.is_empty() {
                        continue;
                    }

                    let chunk = data.split_to(size);
                    let last = data.is_empty();
                    let flags = if last && *end_stream { Flag::END_STREAM } else { 0 };
                    FrameHeader::write(&mut self.out, FrameType::Data, flags, stream_id, &chunk);

                    stream.send_window -= size as i64;
                    self.send_window -= size as i64;

                    // The WINDOW_UPDATE frames this send will draw from the
                    // peer are paid for here, by the octets that earn them.
                    self.progress(size as u64);

                    if last {
                        self.complete_outgoing(stream_id);
                    }
                }

                Outgoing::Trailers { fields, .. } => {
                    let fields = std::mem::take(fields);
                    self.block.clear();
                    self.hpack_encoder.encode_into(&mut self.block, &fields);
                    let block = std::mem::take(&mut self.block);
                    self.write_block(stream_id, &block, true);
                    self.block = block;

                    self.complete_outgoing(stream_id);
                }
            }

            if self.streams.get(&stream_id).is_some_and(|stream| !stream.outgoing.is_empty()) {
                self.sending.push_back(stream_id);
            }
        }
    }

    /// Takes a fully framed item off a stream's queue, answers its sender,
    /// and closes this end's side when that item ended the stream.
    fn complete_outgoing(&mut self, stream_id: StreamID) {
        let Some(outgoing) = self.streams.get_mut(&stream_id).and_then(|stream| stream.outgoing.pop_front()) else {
            return;
        };

        let (ended, reply) = match outgoing {
            Outgoing::Data { end_stream, reply, .. } => (end_stream, reply),
            Outgoing::Trailers { reply, .. } => (true, reply),
        };

        if let Some(reply) = reply {
            let _ = reply.send(Ok(stream_id));
        }

        if ended {
            self.close_local(stream_id);
        }
    }

    /// Ends this end's side of a stream.
    ///
    /// A server whose reader let go of the request body asks the peer to stop
    /// sending it now that the response is complete (RFC 9113 §8.1).
    fn close_local(&mut self, stream_id: StreamID) {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return;
        };

        stream.state = stream.state.close_local();

        if stream.stop_after_response && stream.state.receivable() {
            self.reset(stream_id, Code::NO_ERROR);
            return;
        }

        self.retire(stream_id);
    }

    /// Abandons one stream and tells the peer why.
    ///
    /// The stream is remembered for a while, so that frames the peer had
    /// already sent on it are ignored as they arrive, as RFC 9113 §5.1
    /// requires, rather than taken for a protocol error.
    ///
    /// This does not count against [`Limits::max_premature_resets`]; a reset
    /// the peer provoked goes through [`H2Session::reject`], which does.
    pub fn reset(&mut self, stream_id: StreamID, error_code: u32) {
        let reason = format!("the stream was reset with error code {error_code:#x}");
        self.forget(stream_id, || Error::stream(stream_id, u64::from(error_code), reason.clone()));
        self.remember_reset(stream_id);
        self.queue(&Frame::RstStream { stream_id, error_code });
        self.replenish(None);
    }

    /// Resets one stream because of something the peer sent on it.
    ///
    /// Every reset this end is made to send costs it a frame and a stream's
    /// worth of work, which is the same cost a peer resetting its own streams
    /// imposes (rapid reset, CVE-2023-44487) — and a peer that can provoke
    /// resets on demand imposes it just as cheaply (MadeYouReset,
    /// CVE-2025-8671). So both draw on the one budget,
    /// [`Limits::max_premature_resets`].
    ///
    /// # Errors
    ///
    /// As [`H2Session::spend_reset`].
    pub fn reject(&mut self, stream_id: StreamID, error_code: u32) -> Result<(), Error> {
        self.reset(stream_id, error_code);
        self.spend_reset()
    }

    /// Resets a stream whose message is malformed (RFC 9113 §8.1.1).
    ///
    /// A malformed request or response is a stream error of type
    /// `PROTOCOL_ERROR`, not a connection error: the field block has already
    /// been decoded, so the HPACK tables are in step and the other streams
    /// can carry on. The reset goes through [`H2Session::reject`], so a peer
    /// that sends malformed messages on purpose spends its reset budget doing
    /// it. Whoever is waiting on the stream is told with [`Error::Stream`].
    ///
    /// # Errors
    ///
    /// As [`H2Session::reject`].
    pub fn malformed(&mut self, stream_id: StreamID, reason: impl Into<String>) -> Result<(), Error> {
        let reason = reason.into();

        self.tell_in_line(stream_id, Error::stream(stream_id, Code::PROTOCOL_ERROR as u64, reason.clone()));

        self.forget(stream_id, || Error::stream(stream_id, Code::PROTOCOL_ERROR as u64, reason.clone()));
        self.remember_reset(stream_id);
        self.queue(&Frame::RstStream { stream_id, error_code: Code::PROTOCOL_ERROR });
        self.replenish(None);
        self.spend_reset()
    }

    /// Tells a client receiving in line — not waiting on its own stream, and
    /// not yet reading the stream's body — that the response it waits for
    /// will not come, rather than leave it to wait out its deadline.
    fn tell_in_line(&mut self, stream_id: StreamID, error: Error) {
        let waiting = self.streams.get(&stream_id).is_some_and(|stream| stream.responder.is_none() && stream.feed.is_none());

        if self.role.is_client() && waiting {
            self.deliveries.push_back(Delivery::Failed(error));
        }
    }

    /// Answers a PRIORITY frame by which a stream depends on itself.
    ///
    /// RFC 9113 §5.3.1 makes that a stream error of type `PROTOCOL_ERROR`.
    /// PRIORITY may arrive on a stream in any state, idle included, and an
    /// idle stream must not gain state from it. So a stream this end holds is
    /// reset as [`H2Session::reject`] does; an idle one fails the connection,
    /// since RFC 9113 §6.4 forbids RST_STREAM on an idle stream and §5.4
    /// allows a stream error to be treated as a connection error; and a
    /// closed one is only charged to the same budget.
    ///
    /// # Errors
    ///
    /// As [`H2Session::spend_reset`].
    pub fn self_dependent(&mut self, stream_id: StreamID) -> Result<(), Error> {
        if self.streams.contains_key(&stream_id) {
            return self.reject(stream_id, Code::PROTOCOL_ERROR);
        }

        if stream_id.0 > self.highest_peer_stream_id || !self.peer_initiated(stream_id) {
            let reason = format!("PRIORITY makes idle stream {} depend on itself", stream_id.0);
            return Err(self.fault(Code::PROTOCOL_ERROR, Error::Protocol(reason)));
        }

        self.spend_reset()
    }

    /// Whether the peer opened `stream_id`: odd ids are a client's, even ones
    /// a server's (RFC 9113 §5.1.1).
    pub fn peer_initiated(&self, stream_id: StreamID) -> bool {
        (stream_id.0 % 2 == 1) == self.role.is_server()
    }

    /// Whether a stream identifier is one this end opens.
    pub fn ours(&self, stream_id: StreamID) -> bool {
        !self.peer_initiated(stream_id)
    }

    /// Counts one stream that ended early against [`Limits::max_premature_resets`].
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

    /// Notes a stream this end reset, so frames already in flight on it are
    /// ignored rather than refused.
    ///
    /// Only the most recent [`Limits::max_concurrent_streams`] are kept: a
    /// reset is answered within a round trip, so a stream that old has had
    /// its chance, and the memory this takes stays bounded however many
    /// streams a connection resets.
    pub fn remember_reset(&mut self, stream_id: StreamID) {
        let capacity = self.limits.max_concurrent_streams.max(1) as usize;

        while self.recent_resets.len() >= capacity {
            self.recent_resets.pop_front();
        }

        self.recent_resets.push_back(stream_id);
    }

    /// Whether this end reset a stream recently enough that frames on it are
    /// still to be ignored; see [`H2Session::remember_reset`].
    pub fn was_reset(&self, stream_id: StreamID) -> bool {
        self.recent_resets.contains(&stream_id)
    }

    /// Whether a stream is still idle: not yet opened by whichever end opens it.
    ///
    /// RFC 9113 §5.1 admits only HEADERS and PRIORITY on an idle stream, so
    /// anything else on one is a connection error. This is told apart from a
    /// closed stream by the identifier alone, since every identifier below
    /// the highest each end has used is spent.
    pub fn idle_stream(&self, stream_id: StreamID) -> bool {
        if self.ours(stream_id) {
            stream_id.0 >= self.next_stream_id
        } else {
            stream_id.0 > self.highest_peer_stream_id
        }
    }

    /// Records the error code the GOAWAY for `error` should carry, where the
    /// kind of error alone does not say.
    ///
    /// [`H2Session::abandon`] otherwise sends `PROTOCOL_ERROR` for
    /// [`Error::Protocol`] and `ENHANCE_YOUR_CALM` for [`Error::Limit`]; an
    /// HPACK failure, a flow control failure and an oversized frame each have
    /// a code of their own in RFC 9113 §7.
    pub fn fault(&mut self, code: u32, error: Error) -> Error {
        self.failure = Some(code);
        error
    }

    /// Queues the GOAWAY a connection error calls for, and fails every stream.
    ///
    /// RFC 9113 §5.4.1: GOAWAY goes out with the error code the failure
    /// calls for — the one [`H2Session::fault`] recorded, or the one the kind
    /// of error implies — naming the last stream that may have been
    /// processed. A failure of the transport itself has no one to tell, so
    /// nothing is queued for it. Returns whether a GOAWAY was queued.
    pub fn abandon(&mut self, error: &Error) -> bool {
        let implied = match error {
            Error::Protocol(_) => Some(Code::PROTOCOL_ERROR),
            Error::Limit(_) => Some(Code::ENHANCE_YOUR_CALM),
            _ => None,
        };

        let queued = match self.failure.take().or(implied) {
            Some(error_code) if !self.goaway_sent => {
                self.goaway_sent = true;
                let goaway = Frame::GoAway { last_stream_id: StreamID(self.delivered_peer_stream_id), error_code, debug_data: Vec::new() };
                self.queue(&goaway);
                true
            }
            _ => false,
        };

        self.fail_all(|| Error::Closed);
        queued
    }

    /// Queues the GOAWAY an orderly close sends.
    ///
    /// RFC 9113 §6.8: GOAWAY names the last stream that might have been
    /// processed. A stream the peer opened whose message never reached a
    /// receiver was not, so it is left above the id, where the peer knows it
    /// may safely retry it elsewhere.
    pub fn go_away(&mut self) {
        if self.goaway_sent {
            return;
        }

        self.goaway_sent = true;
        let last_stream_id = StreamID(self.delivered_peer_stream_id);
        self.queue(&Frame::GoAway { last_stream_id, error_code: Code::NO_ERROR, debug_data: Vec::new() });

        // A stream the peer opened that no receiver took was not processed,
        // and GOAWAY just said so: it is refused, so the peer retries it
        // rather than waiting on it.
        let unprocessed: Vec<StreamID> = self.streams.keys().copied().filter(|stream_id| self.peer_initiated(*stream_id) && stream_id.0 > last_stream_id.0).collect();
        for stream_id in unprocessed {
            self.reset(stream_id, Code::REFUSED_STREAM);
        }
    }

    /// Notes that a receiver took the message on `stream_id`, which is what a
    /// GOAWAY then names as possibly processed.
    pub fn taken(&mut self, stream_id: u64) {
        if self.peer_initiated(StreamID(stream_id)) {
            self.delivered_peer_stream_id = self.delivered_peer_stream_id.max(stream_id);
        }
    }

    /// Fails every stream, as the connection goes down.
    pub fn fail_all(&mut self, make: impl Fn() -> Error) {
        for (_, mut stream) in self.streams.drain() {
            stream.fail(&make);
        }

        self.sending.clear();
        self.undelivered.clear();
        self.held = 0;
    }

    /// Counts one frame that did not advance any stream.
    ///
    /// PING and SETTINGS floods cost a server work while costing the peer
    /// almost nothing, so frames that move nothing forward are capped. What
    /// buys the budget back is [`H2Session::progress`], in proportion to the
    /// data that actually moved — not merely any frame that looks like
    /// progress, since a one-octet DATA frame between every thousand PINGs
    /// would otherwise let the flood run forever (CVE-2019-9512,
    /// CVE-2019-9515).
    ///
    /// Time buys the budget back too, at
    /// [`H2Session::IDLE_REFUNDS_PER_SECOND`], so that a long-lived quiet
    /// connection kept alive by PING never exhausts it, while a flood — many
    /// frames a second — still does.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] past [`Limits::max_idle_frames`].
    pub fn idle(&mut self) -> Result<(), Error> {
        self.decay(std::time::Instant::now());
        self.idle_frames = self.idle_frames.saturating_add(1);

        if self.idle_frames > self.limits.max_idle_frames {
            let reason = format!("more than {} frames arrived without advancing a stream", self.limits.max_idle_frames);
            return Err(Error::Limit(reason));
        }

        Ok(())
    }

    /// Refunds the idle budget for the time that has passed by `now`.
    ///
    /// Only whole refunds are taken, and the clock is moved on by exactly the
    /// time they account for, so frames arriving faster than one refund's
    /// worth of time apart still accumulate their share rather than losing it.
    pub fn decay(&mut self, now: std::time::Instant) {
        let elapsed = now.saturating_duration_since(self.idle_checked);
        let refund = (elapsed.as_secs_f64() * Self::IDLE_REFUNDS_PER_SECOND as f64) as u64;

        if refund == 0 {
            return;
        }

        self.idle_frames = self.idle_frames.saturating_sub(refund.min(u32::MAX as u64) as u32);
        self.idle_checked += std::time::Duration::from_secs_f64(refund as f64 / Self::IDLE_REFUNDS_PER_SECOND as f64);
    }

    /// Credits payload that moved against the idle budget.
    ///
    /// Every [`H2Session::PROGRESS_OCTETS`] of payload — received or sent,
    /// since a peer's WINDOW_UPDATE frames are what this end's sending costs
    /// it — buys back one frame counted by [`H2Session::idle`]. Octets below
    /// that carry over to the next call rather than being lost, so a stream
    /// of small DATA frames earns its keep as surely as one large one.
    pub fn progress(&mut self, octets: u64) {
        self.progress = self.progress.saturating_add(octets);

        let refund = self.progress / Self::PROGRESS_OCTETS;
        self.progress %= Self::PROGRESS_OCTETS;
        self.idle_frames = self.idle_frames.saturating_sub(refund.min(u32::MAX as u64) as u32);
    }

    /// Gives the peer back flow control credit for what readers have taken.
    ///
    /// WINDOW_UPDATE only goes out once at least half of a window is owed, so
    /// a run of small DATA frames is not answered frame for frame; answering
    /// every DATA frame with two WINDOW_UPDATEs would let a peer make this end
    /// write more frames than it reads.
    ///
    /// The connection window is held so that what is buffered and what the
    /// peer may still send together stay within
    /// [`Limits::max_connection_buffer_size`]. A stream's window is held so
    /// that what its reader has not taken and what the peer may still send
    /// together stay within the stream's initial window: a reader that stops
    /// reading stops that stream, and only that stream.
    pub fn replenish(&mut self, stream_id: Option<StreamID>) {
        let room = (self.connection_window().saturating_sub(self.held)) as i64;
        let increment = room - self.receive_window;

        if increment > 0 && increment * 2 >= room {
            self.receive_window += increment;
            self.queue(&Frame::WindowUpdate { stream_id: StreamID(0), increment: increment as u32 });
        }

        let target = self.settings_local.initial_window_size as i64;

        let owed = stream_id.and_then(|stream_id| self.streams.get_mut(&stream_id)).and_then(|stream| {
            if !stream.state.receivable() {
                return None;
            }

            let wanted = (target - stream.unread() as i64).max(0);
            let increment = wanted - stream.receive_window;

            (increment > 0 && increment * 2 >= wanted).then(|| {
                stream.receive_window += increment;
                (stream.id, increment as u32)
            })
        });

        if let Some((stream_id, increment)) = owed {
            self.queue(&Frame::WindowUpdate { stream_id, increment });
        }
    }

    /// Drops a stream, failing whatever still waits on it with `make`.
    fn forget(&mut self, stream_id: StreamID, make: impl Fn() -> Error) {
        if let Some(mut stream) = self.streams.remove(&stream_id) {
            self.held = self.held.saturating_sub(stream.counted());
            stream.fail(make);
        }
    }

    /// Drops a stream if it has finished, so its state is not held forever.
    ///
    /// A stream whose message has not been handed over, or whose body a
    /// reader is still taking, has not finished for this purpose: the body's
    /// octets still count until they are read.
    fn retire(&mut self, stream_id: StreamID) {
        let finished = self.streams.get(&stream_id).is_some_and(|stream| {
            stream.state == StreamState::Closed && stream.pending.is_none() && stream.outgoing.is_empty() && stream.feed.as_ref().is_none_or(|feed| feed.queued() == 0)
        });

        if finished && let Some(stream) = self.streams.remove(&stream_id) {
            // Octets the reader took and the connection has not counted off
            // yet are counted off here, since the stream will not be marked
            // again. A finished feed is dropped without failing its body; the
            // reader takes what is left and sees the end.
            self.held = self.held.saturating_sub(stream.counted());
            drop(stream.feed);
        }
    }

    /// Queues a field section, split across CONTINUATION frames if it is large.
    ///
    /// Field sections are not flow controlled, so this never waits.
    pub fn write_block(&mut self, stream_id: StreamID, block: &[u8], end_stream: bool) {
        let size = self.settings_remote.max_frame_size as usize;
        let mut chunks = block.chunks(size.max(1));

        let first = chunks.next().unwrap_or_default();
        let mut rest = chunks.peekable();

        let end_headers = if rest.peek().is_none() { Flag::END_HEADERS } else { 0 };
        let flags = end_headers | if end_stream { Flag::END_STREAM } else { 0 };
        FrameHeader::write(&mut self.out, FrameType::Headers, flags, stream_id, first);

        while let Some(chunk) = rest.next() {
            let flags = if rest.peek().is_none() { Flag::END_HEADERS } else { 0 };
            FrameHeader::write(&mut self.out, FrameType::Continuation, flags, stream_id, chunk);
        }
    }

    /// The error a send on a stream that is no longer open gets.
    fn gone(stream_id: StreamID) -> Error {
        Error::stream(stream_id, Code::STREAM_CLOSED as u64, format!("stream {} is no longer open", stream_id.0))
    }
}

/// Runs one HTTP/2 connection: owns the transport, and drives the
/// [`H2Session`] as octets and commands arrive.
pub struct H2Driver<R, W> {
    session: H2Session,
    reader: R,
    writer: W,
    commands: mpsc::Receiver<Command>,
    events: mpsc::UnboundedSender<Delivery>,
    signal: Arc<BodySignal>,
    shared: Arc<Shared>,
}

/// What woke an [`H2Driver`].
enum Event {
    Written(std::io::Result<Option<usize>>),
    Read(Result<bool, Error>),
    Command(Option<Command>),
    Marked,
    ReadTimeout,
    WriteTimeout,
}

/// What the handles of one connection share with its driver.
#[derive(Debug)]
struct Shared {
    /// Cleared once the connection can carry no new exchange.
    reusable: AtomicBool,
    /// Octets of bodies handed over whole that a receiver has since taken,
    /// for the driver to pass to [`H2Session::release`].
    released: AtomicU64,
    /// The highest stream the peer opened whose message a receiver took.
    taken: AtomicU64,
}

impl<R, W> H2Driver<R, W>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    /// Runs the connection until it closes, then fails whatever still waits
    /// on it.
    pub async fn run(mut self) {
        let outcome = self.drive().await;
        self.shared.reusable.store(false, Ordering::Relaxed);

        match outcome {
            Ok(reply) => {
                self.shutdown().await;
                self.session.fail_all(|| Error::Closed);
                if let Some(reply) = reply {
                    let _ = reply.send(());
                }
            }
            Err(error) => {
                let queued = self.session.abandon(&error);
                let _ = self.events.send(Delivery::Failed(error));

                if queued {
                    self.shutdown().await;
                    self.linger().await;
                }
            }
        }
    }

    /// The connection's loop; returns once it has gone away in an orderly
    /// way and has no stream left.
    async fn drive(&mut self) -> Result<Option<oneshot::Sender<()>>, Error> {
        let limits = self.session.limits();
        // Whoever asked for the close, answered once the GOAWAY is written.
        let mut closing: Vec<oneshot::Sender<()>> = Vec::new();
        let mut flushed = true;

        let read_deadline = tokio::time::sleep(std::time::Duration::ZERO);
        let write_deadline = tokio::time::sleep(std::time::Duration::ZERO);
        tokio::pin!(read_deadline, write_deadline);
        let mut read_armed = false;
        let mut write_armed = false;

        loop {
            self.session.process()?;
            self.session.deliver();
            let events = &self.events;
            self.session.take_deliveries(&mut |delivery| {
                let _ = events.send(delivery);
            });

            self.session.release(self.shared.released.swap(0, Ordering::Relaxed));

            while let Ok(command) = self.commands.try_recv() {
                if let Some(reply) = self.apply(command) {
                    closing.push(reply);
                }
            }

            self.session.take_marked();
            self.session.send_queued();

            if self.session.role().is_client() && self.session.goaway().is_some() {
                self.shared.reusable.store(false, Ordering::Relaxed);
            }

            let output = !self.session.output().is_empty();

            // A close is answered once its GOAWAY has gone out; the
            // connection itself carries on until every stream it still has
            // is done, so a body being read is not cut off by it.
            if !output && flushed {
                for reply in closing.drain(..) {
                    let _ = reply.send(());
                }

                if self.session.finished() {
                    return Ok(None);
                }
            }

            // A deadline runs only while the connection is waiting on the
            // peer for something: an idle connection waits for its next
            // request as long as whoever receives on it cares to.
            let awaiting = self.session.awaiting_peer();
            if awaiting
                && !read_armed
                && let Some(wait) = sync::Timeout::duration(limits.read_timeout)
            {
                read_deadline.as_mut().reset(tokio::time::Instant::now() + wait);
                read_armed = true;
            }
            read_armed &= awaiting;

            if output
                && !write_armed
                && let Some(wait) = sync::Timeout::duration(limits.write_timeout)
            {
                write_deadline.as_mut().reset(tokio::time::Instant::now() + wait);
                write_armed = true;
            }
            write_armed &= output;

            let reading = !self.session.output_full() && !self.session.input().eof();
            let writing = output || !flushed;

            let event = {
                let (input, out) = self.session.io();
                let (reader, writer) = (&mut self.reader, &mut self.writer);

                tokio::select! {
                    biased;

                    written = Self::write_or_flush(writer, out), if writing => Event::Written(written),
                    read = input.fill(reader, 0.0), if reading => Event::Read(read),
                    command = self.commands.recv(), if !self.commands.is_closed() => Event::Command(command),
                    () = self.signal.marked() => Event::Marked,
                    () = &mut read_deadline, if read_armed => Event::ReadTimeout,
                    () = &mut write_deadline, if write_armed => Event::WriteTimeout,
                }
            };

            match event {
                Event::Written(written) => {
                    let written = written?;
                    write_armed = false;

                    match written {
                        // Nothing was left to write: that was the flush.
                        None => flushed = true,
                        Some(0) => return Err(Error::Closed),
                        Some(written) => {
                            bytes::Buf::advance(self.session.output(), written);
                            flushed = false;

                            if self.session.output().is_empty() {
                                common::Buffer::reclaim_bytes(self.session.output(), limits.idle_capacity as usize);
                            }
                        }
                    }
                }

                Event::Read(read) => {
                    read_armed = false;

                    if !read? {
                        // The peer closed its side. What already arrived is
                        // acted on first; past that there is nothing more to
                        // wait for.
                        self.session.process()?;
                        self.session.deliver();
                        let events = &self.events;
                        self.session.take_deliveries(&mut |delivery| {
                            let _ = events.send(delivery);
                        });
                        return Err(Error::Closed);
                    }
                }

                Event::Command(Some(command)) => {
                    if let Some(reply) = self.apply(command) {
                        closing.push(reply);
                    }
                }

                // Every handle has gone: nobody can open another exchange,
                // so the connection goes away once its streams are done.
                Event::Command(None) => {
                    self.commands.close();
                    self.session.taken(self.shared.taken.load(Ordering::Relaxed));
                    self.session.go_away();
                }

                Event::Marked => {}

                Event::ReadTimeout => {
                    return Err(Error::Timeout(format!("no input arrived within {} seconds", limits.read_timeout)));
                }

                Event::WriteTimeout => {
                    return Err(Error::Timeout(format!("the peer took no output within {} seconds", limits.write_timeout)));
                }
            }
        }
    }

    /// Writes some of `out`, or flushes once it is empty; `None` for a flush.
    async fn write_or_flush(writer: &mut W, out: &BytesMut) -> std::io::Result<Option<usize>> {
        if out.is_empty() {
            writer.flush().await?;
            return Ok(None);
        }

        writer.write(out).await.map(Some)
    }

    /// Acts on one command; returns where to answer a close.
    fn apply(&mut self, command: Command) -> Option<oneshot::Sender<()>> {
        // What receivers have taken so far, so a GOAWAY this command sends
        // names everything they took.
        self.session.taken(self.shared.taken.load(Ordering::Relaxed));

        match command {
            Command::Describe { stream_id, reply } => {
                let _ = reply.send(self.session.describe(stream_id));
            }
            Command::Head(head) => self.session.head(*head),
            Command::Data { stream_id, data, end_stream, reply } => self.session.data(stream_id, data, end_stream, reply),
            Command::Trailers { stream_id, fields, reply } => self.session.trailers(stream_id, fields, reply),
            Command::Reset { stream_id, code } => {
                if self.session.stream(stream_id).is_some() {
                    self.session.reset(stream_id, code);
                }
            }
            Command::Status { reply } => {
                let _ = reply.send(self.session.status());
            }
            Command::Close { reply } => {
                self.session.go_away();
                return Some(reply);
            }
        }

        None
    }

    /// Writes what is still owed and shuts the transport, within
    /// [`Limits::write_timeout`].
    async fn shutdown(&mut self) {
        let limits = self.session.limits();
        let output = std::mem::take(self.session.output());
        let writer = &mut self.writer;

        let _ = sync::Timeout::within(limits.write_timeout, async {
            writer.write_all(&output).await?;
            writer.flush().await?;
            writer.shutdown().await
        })
        .await;
    }

    /// Reads and discards what the peer still sends, for at most
    /// [`H2Limits::linger_timeout`], after a connection error.
    ///
    /// A TCP socket closed with input still unread answers with a reset, and
    /// a peer that receives the reset may discard the GOAWAY it had not yet
    /// read — so it sees "connection reset" instead of the error code that
    /// explains why (RFC 9113 §5.4.1, and the GOAWAY RFC 9113 §6.8 says a
    /// connection SHOULD always end with). It stops at end of stream, on a
    /// read error, or at the deadline; what it reads is never held.
    async fn linger(&mut self) {
        let limits = self.session.limits();

        // A zero or non-finite deadline means no lingering at all, rather
        // than the "wait forever" it means to the other timeouts.
        if !sync::Timeout::armed(limits.linger_timeout) {
            return;
        }

        let mut scratch = [0u8; 1024];
        let reader = &mut self.reader;

        let _ = sync::Timeout::within(limits.linger_timeout, async {
            while let Ok(read) = reader.read(&mut scratch).await
                && read > 0
            {}
        })
        .await;
    }
}

/// One HTTP/2 connection, as the rest of the crate holds it.
///
/// A handle to a connection that runs on a task of its own (see
/// [`H2Driver`]). Cloning it is cheap, and every clone sends and receives on
/// the same connection, which is how many streams are answered at once: one
/// task receives requests with [`H2Connection::receive`], and each response
/// is sent from wherever it was produced with [`H2Connection::send`].
///
/// The connection shuts once [`Connection::close`] is called or every handle
/// is dropped.
#[derive(Clone)]
pub struct H2Connection {
    commands: mpsc::Sender<Command>,
    announced: tokio::sync::watch::Receiver<Option<Settings>>,
    events: Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<Delivery>>>,
    shared: Arc<Shared>,
    signal: Arc<BodySignal>,
    role: Role,
    id: ConnectionID,
    client: Option<std::net::SocketAddr>,
    limits: H2Limits,
    request_finalizer: crate::finalizer::RequestFinalizer,
    response_finalizer: crate::finalizer::ResponseFinalizer,
    security: Security,
}

impl H2Connection {
    /// A connection over a transport nothing has been read from yet.
    ///
    /// The connection's task starts at once, on the current Tokio runtime,
    /// and sends the preface (for a client) and the opening SETTINGS.
    pub fn new<T>(transport: T, role: Role, id: ConnectionID, limits: impl Into<H2Limits>) -> Self
    where
        T: AsyncRead + AsyncWrite + Send + 'static,
    {
        Self::resume(transport, role, id, limits, Buffer::new())
    }

    /// A connection over a transport that has already been read from.
    ///
    /// This is what preface sniffing on a plaintext port needs: the octets
    /// read to recognise HTTP/2 are handed over rather than lost.
    pub fn resume<T>(transport: T, role: Role, id: ConnectionID, limits: impl Into<H2Limits>, buffer: Buffer) -> Self
    where
        T: AsyncRead + AsyncWrite + Send + 'static,
    {
        let limits = limits.into();
        let signal = BodySignal::new();
        let session = H2Session::new(role, limits, buffer, signal.clone());
        let announced = session.announced();

        let (commands, receiver) = mpsc::channel(limits.command_backlog.max(1) as usize);
        let (events, deliveries) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared { reusable: AtomicBool::new(true), released: AtomicU64::new(0), taken: AtomicU64::new(0) });

        let (reader, writer) = tokio::io::split(transport);
        let driver = H2Driver { session, reader, writer, commands: receiver, events, signal: signal.clone(), shared: shared.clone() };
        tokio::spawn(driver.run());

        Self {
            commands,
            announced,
            events: Arc::new(tokio::sync::Mutex::new(deliveries)),
            shared,
            signal,
            role,
            id,
            client: None,
            limits,
            request_finalizer: crate::finalizer::RequestFinalizer::default(),
            response_finalizer: crate::finalizer::ResponseFinalizer::new(None),
            security: Security::default(),
        }
    }

    /// The ceilings this connection holds itself to.
    pub fn limits(&self) -> H2Limits {
        self.limits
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
    pub fn with_response_finalizer(mut self, finalizer: crate::finalizer::ResponseFinalizer) -> Self {
        self.response_finalizer = finalizer;
        self
    }

    /// Attaches what the handshake settled, to be stamped on every message
    /// this connection receives.
    pub fn with_security(mut self, security: Security) -> Self {
        self.security = security;
        self
    }

    /// Attaches the address the peer connected from, to be stamped on every
    /// request this connection receives.
    pub fn with_client(mut self, client: Option<std::net::SocketAddr>) -> Self {
        self.client = client;
        self
    }

    /// The settings the peer advertised, waiting for its SETTINGS frame if it
    /// has not arrived yet.
    ///
    /// What a client has to wait for before it may send what a setting
    /// permits — an extended `CONNECT`, say (RFC 8441 §3).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] when the connection shuts before the peer's
    /// SETTINGS arrived.
    pub async fn settings_remote(&self) -> Result<Settings, Error> {
        let mut announced = self.announced.clone();
        let settings = announced.wait_for(Option::is_some).await.map_err(|_| Error::Closed)?;
        (*settings).ok_or(Error::Closed)
    }

    /// A snapshot of the connection's state.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] once the connection has shut.
    pub async fn status(&self) -> Result<H2Status, Error> {
        let (reply, answer) = oneshot::channel();
        self.command(Command::Status { reply }).await?;
        answer.await.map_err(|_| Error::Closed)
    }

    /// Abandons one stream with an RFC 9113 §7 error code.
    ///
    /// Whatever is waiting on the stream is told it failed.
    pub async fn reset(&self, stream_id: StreamID, code: u32) {
        let _ = self.command(Command::Reset { stream_id, code }).await;
    }

    /// Receives the next message the connection hands over.
    ///
    /// On a server that is the next request, on whichever stream it arrived;
    /// on a client, the next response not sent with
    /// [`H2Connection::request`], informational ones included.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] once the connection has shut, the error that
    /// shut it if it failed, and [`Error::Stream`] for a stream this client
    /// opened that failed.
    pub async fn receive_message(&self) -> Result<Message, Error> {
        let delivery = self.events.lock().await.recv().await;

        match delivery {
            Some(Delivery::Message(mut message)) => {
                self.release(&message);
                self.stamp(&mut message).await?;
                Ok(message)
            }
            Some(Delivery::Failed(error)) => Err(error),
            None => Err(Error::Closed),
        }
    }

    /// Sends one message.
    ///
    /// A request with no [`Message::stream_id`] opens a new stream; a
    /// response goes out on the stream of the request it answers. The stream
    /// is left open for a tunnel or an informational response, since more is
    /// to follow on it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for a trailer section
    /// [`common::Fields::check_trailer`] refuses and for a message that
    /// cannot be framed, [`Error::Stream`] when the stream failed or was
    /// reset — the connection and its other streams carry on — and
    /// [`Error::Closed`] once the connection has shut.
    pub async fn send_message(&self, message: Message) -> Result<(), Error> {
        let stream_id = message.stream_id;

        match self.transmit(message, None).await {
            Ok(_) => Ok(()),
            Err(error @ (Error::Stream { .. } | Error::Closed)) => Err(error),
            // A response that could not be framed leaves its stream with no
            // answer; resetting it tells the peer, and the connection's other
            // streams carry on.
            Err(error) => match stream_id {
                Some(stream_id) => {
                    self.reset(stream_id, Code::INTERNAL_ERROR).await;
                    Err(Error::stream(stream_id, Code::INTERNAL_ERROR as u64, format!("the message could not be sent: {error}")))
                }
                None => Err(error),
            },
        }
    }

    /// Sends a request on a stream of its own and waits for its final
    /// response, which no other receiver sees.
    ///
    /// This is how several requests are in flight on one connection at once:
    /// each waits on its own stream.
    ///
    /// # Errors
    ///
    /// As [`H2Connection::send_message`], and [`Error::Stream`] when the
    /// response failed or the peer refused the stream.
    pub async fn request(&self, message: Message) -> Result<Message, Error> {
        let (responder, response) = oneshot::channel();
        self.transmit(message, Some(responder)).await?;

        let mut message = response.await.map_err(|_| Error::Closed)??;
        self.stamp(&mut message).await?;
        Ok(message)
    }

    /// Turns one stream into a plain byte stream: octets read come from
    /// `inbound`, the body of the message that opened it, and octets written
    /// go out as DATA on it.
    ///
    /// The connection and its other streams carry on, which is what a
    /// `CONNECT` tunnel — and so WebSocket over HTTP/2 (RFC 8441) — needs.
    pub fn tunnel(&self, stream_id: StreamID, inbound: Option<IncomingBody>) -> H2Tunnel {
        H2Tunnel { connection: self.clone(), stream_id, inbound, pending: Bytes::new(), writing: None, finished: false }
    }

    /// Stamps a received message with what the connection knows of itself,
    /// and undoes a response's content coding on a client.
    ///
    /// Only a client decodes on its own: a server leaves a request body
    /// coded, so a peer cannot make it inflate a small body into a large one
    /// by asking (see `.docs/security/messages.md`).
    async fn stamp(&self, message: &mut Message) -> Result<(), Error> {
        message.connection_id = Some(self.id.clone());
        message.client = self.client;
        self.security.apply(message);

        if self.role.is_client() && message.is_compressed() {
            // Content codings are undone whole, so a coded body is read in
            // first, held to the ceiling on what it may arrive as.
            message.collect_body(self.limits.max_message_body_size).await?;
            message.decompress(self.limits.max_decompressed_body_size)?;
        }

        Ok(())
    }

    /// Tells the connection that a body it handed over whole has been taken,
    /// so it stops counting against [`Limits::max_connection_buffer_size`].
    fn release(&self, message: &Message) {
        if let Some(stream_id) = message.stream_id {
            self.shared.taken.fetch_max(stream_id.0, Ordering::Relaxed);
        }

        let Some(Body::Data(data)) = &message.body else {
            return;
        };

        if data.is_empty() {
            return;
        }

        self.shared.released.fetch_add(data.len() as u64, Ordering::Relaxed);

        // Only to wake the driver; the stream need not still be open.
        if let Some(stream_id) = message.stream_id {
            self.signal.mark(stream_id);
        }
    }

    /// Hands a command to the connection.
    async fn command(&self, command: Command) -> Result<(), Error> {
        self.commands.send(command).await.map_err(|_| Error::Closed)
    }

    /// Hands a command to the connection and waits for its answer.
    async fn call(&self, command: impl FnOnce(Reply) -> Command) -> Result<StreamID, Error> {
        let (reply, answer) = oneshot::channel();
        self.command(command(reply)).await?;
        answer.await.map_err(|_| Error::Closed)?
    }

    /// [`H2Connection::send_message`], with where a client wants the response.
    async fn transmit(&self, message: Message, responder: Option<Responder>) -> Result<StreamID, Error> {
        let mut message = message;
        self.request_finalizer.finalize(self.role, &mut message);
        self.response_finalizer.finalize(self.role, self.security.secure, &mut message);

        // Checked before a stream is opened or anything written, so a refused
        // trailer section leaves nothing half sent and no stream behind.
        if let Some(trailers) = &message.trailers {
            trailers.fields().iter().try_for_each(common::Fields::check_trailer)?;
        }

        let described = match message.stream_id {
            Some(stream_id) => {
                let (reply, answer) = oneshot::channel();
                self.command(Command::Describe { stream_id, reply }).await?;
                answer.await.map_err(|_| Error::Closed)??
            }
            None => Described::default(),
        };

        message.open_body().await?;
        message.compress(if message.is_response() { described.accepted } else { None })?;

        // A message that ends at its field section carries neither DATA nor a
        // trailer section, whatever the caller attached — RFC 9112 §6.3 for
        // the `HEAD` case, and the status itself for the rest.
        let framed = !message.is_bodyless(described.method);

        // RFC 9110 §8.6: a 1xx and a 204 carry no Content-Length; a response
        // to HEAD and a 304 may carry the one a GET would have.
        let measurable = !matches!(message.status_code, Some(100..=199 | 204));

        let mut reader = message.take_stream(self.limits.stream_chunk_size)?;
        if let Some(reader) = &mut reader
            && measurable
            && let Some(length) = common::Fields::measure(&mut message.headers, reader.length())?
        {
            reader.hold_to(length);
        }
        let reader = reader.filter(|_| framed);

        let fields = common::Fields::of(&message)?;

        let data = message.body.take().and_then(|body| body.inline()).filter(|data| framed && !data.is_empty());
        let trailers = message.trailers.take().filter(|trailers| framed && !trailers.is_empty()).map(|trailers| trailers.fields().to_vec());

        let tunneling = message.method == Some(Method::CONNECT) || (matches!(message.status_code, Some(200..=299)) && described.method == Some(Method::CONNECT));
        let open = tunneling || message.is_informational();

        let streamed = reader.is_some();
        let (trailers, later) = if streamed { (None, trailers) } else { (trailers, None) };

        let head = Head {
            stream_id: message.stream_id,
            method: message.method.filter(|_| message.is_request()),
            fields,
            data,
            trailers,
            streamed,
            open,
            responder,
            reply: oneshot::channel().0,
        };

        let stream_id = self.call(|reply| Command::Head(Box::new(Head { reply, ..head }))).await?;

        if let Some(reader) = reader {
            // Whatever ends the body other than its own end — the deadline
            // dropping this future, say — resets the stream.
            let mut abandon = H2Abandon::new(self, stream_id);
            self.send_stream(stream_id, reader, later, open).await?;
            abandon.disarm();
        }

        Ok(stream_id)
    }

    /// Sends a streamed body as DATA, a piece at a time, after its HEADERS.
    ///
    /// Each piece is handed over only once the connection has framed the one
    /// before, so the peer's flow control paces how fast the source is read
    /// and about two pieces are held at a time. The body ends with
    /// `trailers` when there are some.
    ///
    /// # Errors
    ///
    /// When the source fails or ends short of its length, the stream is reset
    /// with `INTERNAL_ERROR`, so the peer sees an incomplete message rather
    /// than a short one, and [`Error::Stream`] is returned; the connection
    /// itself carries on.
    async fn send_stream(&self, stream_id: StreamID, reader: crate::types::BodyReader, trailers: Option<Vec<HeaderField>>, open: bool) -> Result<(), Error> {
        let mut reader = reader;

        loop {
            match reader.next(true).await {
                Ok(Piece::Data(data)) => match self.call(|reply| Command::Data { stream_id, data, end_stream: false, reply }).await {
                    Ok(_) => {}
                    // RFC 9113 §8.1: a server that has answered without
                    // needing the rest of the request asks for no more with
                    // NO_ERROR. That ends the body, not the exchange; the
                    // response stands.
                    Err(Error::Stream { code, .. }) if code == Code::NO_ERROR as u64 => return Ok(()),
                    Err(error) => return Err(error),
                },
                Ok(_) => break,
                Err(error) => {
                    self.reset(stream_id, Code::INTERNAL_ERROR).await;
                    return Err(Error::stream(stream_id, Code::INTERNAL_ERROR as u64, format!("the body could not be read: {error}")));
                }
            }
        }

        match trailers {
            Some(fields) => self.call(|reply| Command::Trailers { stream_id, fields, reply }).await?,
            None if !open => self.call(|reply| Command::Data { stream_id, data: Bytes::new(), end_stream: true, reply }).await?,
            None => stream_id,
        };

        Ok(())
    }
}

impl Connection for H2Connection {
    fn version(&self) -> Version {
        Version::V2_0
    }

    fn role(&self) -> Role {
        self.role
    }

    fn id(&self) -> ConnectionID {
        self.id.clone()
    }

    /// False once the connection has shut, and on a client once the peer has
    /// sent GOAWAY, since no new request may then be opened on it. A server
    /// goes on answering the streams it already has after a client's GOAWAY,
    /// so that alone does not end its reuse.
    fn reusable(&self) -> bool {
        self.shared.reusable.load(Ordering::Relaxed) && !self.commands.is_closed()
    }

    fn security(&self) -> Security {
        self.security
    }

    fn client(&self) -> Option<std::net::SocketAddr> {
        self.client
    }

    async fn send(&mut self, message: Message) -> Result<(), Error> {
        let sending = std::pin::pin!(self.send_message(message));
        sync::Timeout::within(self.limits.send_timeout, sending).await?
    }

    async fn receive(&mut self) -> Result<Message, Error> {
        let receiving = std::pin::pin!(self.receive_message());
        sync::Timeout::within(self.limits.receive_timeout, receiving).await?
    }

    /// Sends GOAWAY naming the last stream that may have been processed —
    /// RFC 9113 §6.8 — writes what is still owed, and shuts the transport.
    async fn close(&mut self) {
        let (reply, closed) = oneshot::channel();
        if self.command(Command::Close { reply }).await.is_ok() {
            let _ = closed.await;
        }
    }
}

/// Resets a stream when it is dropped, unless it was disarmed.
///
/// A send left part way — its future dropped at the send deadline, or the
/// task answering the stream gone — must still end the stream, or the peer
/// waits on it and it holds a concurrency slot for the life of the
/// connection. Dropping cannot await, so the reset is queued if there is room
/// and handed to a task otherwise. The counterpart of HTTP/3's
/// [`H3Abandon`](crate::versions::h3::H3Abandon).
pub struct H2Abandon {
    commands: mpsc::Sender<Command>,
    stream_id: StreamID,
    armed: bool,
}

impl H2Abandon {
    /// Arms a reset of `stream_id` with `INTERNAL_ERROR`.
    pub fn new(connection: &H2Connection, stream_id: StreamID) -> Self {
        Self { commands: connection.commands.clone(), stream_id, armed: true }
    }

    /// Leaves the stream alone when this is dropped.
    pub fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for H2Abandon {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }

        let command = Command::Reset { stream_id: self.stream_id, code: Code::INTERNAL_ERROR };
        if let Err(mpsc::error::TrySendError::Full(command)) = self.commands.try_send(command)
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let commands = self.commands.clone();
            runtime.spawn(async move {
                let _ = commands.send(command).await;
            });
        }
    }
}

/// One HTTP/2 stream as a plain byte stream.
///
/// Reads and writes as any transport does, so a protocol that expects one —
/// WebSocket, say — can run over it unchanged, while the connection's other
/// streams carry on. Octets read come from the body of the message that
/// opened the stream; octets written go out as DATA, one write in flight at
/// a time, so flow control reaches the writer.
pub struct H2Tunnel {
    connection: H2Connection,
    stream_id: StreamID,
    inbound: Option<IncomingBody>,
    pending: Bytes,
    writing: Option<Writing>,
    finished: bool,
}

/// A write an [`H2Tunnel`] has handed to the connection and not yet seen framed.
type Writing = std::pin::Pin<Box<dyn std::future::Future<Output = Result<StreamID, Error>> + Send>>;

impl H2Tunnel {
    /// The stream the tunnel runs over.
    pub fn stream_id(&self) -> StreamID {
        self.stream_id
    }

    /// Waits for the write in flight, if there is one.
    fn poll_written(&mut self, context: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        let Some(writing) = &mut self.writing else {
            return std::task::Poll::Ready(Ok(()));
        };

        let outcome = std::task::ready!(writing.as_mut().poll(context));
        self.writing = None;
        std::task::Poll::Ready(outcome.map(|_| ()).map_err(std::io::Error::other))
    }

    /// Starts writing `data` on the stream, ending it when `end_stream` is set.
    fn start_write(&mut self, data: Bytes, end_stream: bool) {
        let connection = self.connection.clone();
        let stream_id = self.stream_id;

        self.writing = Some(Box::pin(async move { connection.call(|reply| Command::Data { stream_id, data, end_stream, reply }).await }));
    }
}

impl AsyncRead for H2Tunnel {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>, buffer: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        let this = &mut *self;

        if this.pending.is_empty() {
            let Some(inbound) = &mut this.inbound else {
                return std::task::Poll::Ready(Ok(()));
            };

            match std::task::ready!(inbound.poll_next(context)) {
                Some(Ok(data)) => this.pending = data,
                Some(Err(error)) => return std::task::Poll::Ready(Err(std::io::Error::other(error))),
                None => return std::task::Poll::Ready(Ok(())),
            }
        }

        let taken = this.pending.len().min(buffer.remaining());
        buffer.put_slice(&this.pending.split_to(taken));
        std::task::Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H2Tunnel {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>, data: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        let this = &mut *self;
        std::task::ready!(this.poll_written(context))?;

        if this.finished {
            return std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }

        let size = data.len().min(this.connection.limits.stream_chunk_size.max(1) as usize);
        this.start_write(Bytes::copy_from_slice(&data[..size]), false);
        std::task::Poll::Ready(Ok(size))
    }

    fn poll_flush(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        self.poll_written(context)
    }

    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        let this = &mut *self;
        std::task::ready!(this.poll_written(context))?;

        if !this.finished {
            this.finished = true;
            this.start_write(Bytes::new(), true);
            return this.poll_written(context);
        }

        std::task::Poll::Ready(Ok(()))
    }
}
