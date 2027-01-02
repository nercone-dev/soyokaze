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
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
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
    /// In bytes, how much payload buys back one frame of the idle budget
    /// ([`H2Limits::max_idle_frames`]). Zero is read as one octet.
    pub progress_octets: u64,
    /// Octets per second a body being received must keep up while its reader waits (0 sets no floor).
    pub min_body_rate: u64,
    /// In seconds, how long a body's reader may wait before [`H2Limits::min_body_rate`] applies.
    pub body_rate_grace: f64,
    /// How a body this connection codes is encoded; see [`Limits::encoder`].
    pub encoder: EncoderSettings,
    /// In seconds, how long the connection may go without hearing from the peer before it sends a PING (0 sends none).
    pub keepalive_interval: f64,
    /// In seconds, how long a keepalive PING waits for anything from the peer before the connection is closed (0 waits forever).
    pub keepalive_timeout: f64,
    /// One frame in this many goes to the stream that has waited longest, whatever its priority (0 leaves the order to priority alone); see [`Limits::h2_fair_share`].
    pub fair_share: u32,
    /// In bytes, the flow control window each stream gives the peer, advertised as `SETTINGS_INITIAL_WINDOW_SIZE`; see [`Limits::h2_initial_window_size`].
    pub initial_window_size: u32,
    /// In bytes, the largest DATA or field block frame this end sends, below whatever the peer's `SETTINGS_MAX_FRAME_SIZE` allows; see [`Limits::h2_max_send_frame_size`].
    pub max_send_frame_size: u32,
    /// The number of streams the peer may open over the connection's lifetime before it is wound down with GOAWAY (0 serves forever); see [`Limits::max_requests_per_connection`].
    pub max_requests_per_connection: u64,
    /// Whether a client connection adds `Accept-Encoding` and decodes what comes back; see [`Limits::content_codings`].
    pub content_codings: bool,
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
            linger_timeout: limits.h2_linger_timeout,
            progress_octets: limits.h2_progress_octets,
            min_body_rate: limits.min_body_rate,
            body_rate_grace: limits.body_rate_grace,
            encoder: limits.encoder(),
            keepalive_interval: limits.keepalive_interval,
            keepalive_timeout: limits.keepalive_timeout,
            fair_share: limits.h2_fair_share,
            initial_window_size: limits.h2_initial_window_size,
            max_send_frame_size: limits.h2_max_send_frame_size,
            max_requests_per_connection: limits.max_requests_per_connection,
            content_codings: limits.content_codings,
        }
    }
}

pub mod frames;

pub use frames::{Code, Flag, Frame, FrameHeader, FrameType, PREFACE, Settings};

use crate::body::{BodyFeed, BodySignal, IncomingBody};
use crate::codecs::compression::{Compression, EncoderSettings};
use crate::codecs::fields::HeaderField;
use crate::codecs::hpack::{Decoder as HPACKDecoder, Encoder as HPACKEncoder, Error as HPACKError};
use crate::helpers::sync::{self, Pace};
use crate::priority::Priority;
use crate::tls::Security;
use crate::types::{Body, BodyStream, ConnectionID, Headers, Limits, Message, Method, Piece, Role, StreamID, Version};
use crate::versions::common::{self, Buffer, Error};
use crate::versions::connection::Connection;

/// Where a stream is in its lifetime.
///
/// A stream is half-closed once one side has finished, and closed once both
/// have. RFC 9113 §5.1 also has two reserved states, which only server push
/// enters; push is disabled here (`SETTINGS_ENABLE_PUSH` is 0 and a
/// PUSH_PROMISE is refused), so they have no variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamState {
    /// Nothing has been sent on it yet.
    Idle,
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
pub enum Delivery {
    /// A message whose field section has arrived; its body, if it has one
    /// still arriving, follows through the [`IncomingBody`] it carries.
    ///
    /// Boxed for the reason [`H3Event`](crate::versions::h3::H3Event) gives:
    /// the channel these go through sets aside room for 32 of them as soon
    /// as it is made, which unboxed is ten kilobytes on every connection.
    Message(Box<Message>),
    /// Something the receiver was waiting for will not come: one stream it
    /// opened failed ([`Error::Stream`]), or the whole connection did.
    Failed(Error),
}

/// Where a client that sent a request on a stream of its own wants the
/// response, instead of in line with everything else
/// [`H2Connection::receive`] hands out.
pub type Responder = oneshot::Sender<Result<Message, Error>>;

/// A streamed body still to be sent after its field section, as
/// [`H2Connection::start`] hands it back.
///
/// It sends only while it is polled, and dropping it before it finished
/// resets the stream, so the peer is not left waiting on a body that will
/// never end.
type Sending = std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), Error>> + Send>>;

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
    /// Has `gone` told why once the stream can no longer be sent on, or
    /// dropped when it ends without a failure; a stream already gone drops it
    /// at once. This is how a sender waiting on its body's source learns
    /// there is nothing left to send on, rather than waiting for the source.
    Watch {
        /// The stream to watch.
        stream_id: StreamID,
        /// Told the stream's failure, or dropped once it has ended.
        gone: oneshot::Sender<Error>,
    },
    /// Abandons one stream with an error code.
    Reset {
        /// The stream to abandon.
        stream_id: StreamID,
        /// The RFC 9113 §7 error code.
        code: u32,
    },
    /// Changes where a stream stands in line; see [`H2Session::prioritize`].
    Prioritize {
        /// The stream.
        stream_id: StreamID,
        /// Its new priority.
        priority: Priority,
        /// Whether anything changed or was sent.
        reply: oneshot::Sender<Result<bool, Error>>,
    },
    /// Reports the connection's state.
    Status {
        /// Where the answer goes.
        reply: oneshot::Sender<H2Status>,
    },
    /// Reports the peer's settings once its first SETTINGS frame has been
    /// applied, waiting for it if it has not.
    Settings {
        /// Where the answer goes; dropped unanswered if the connection
        /// shuts first.
        reply: oneshot::Sender<Settings>,
    },
    /// Writes the field section of a request, as [`Command::Head`] does, on a
    /// stream [`Command::Withdraw`] can give up.
    Request {
        /// The section, with a body already in hand if there is one.
        head: Box<Head>,
        /// What the stream is known by until its sender learns its
        /// identifier. Zero for none.
        ticket: u64,
        /// Answered once the head's `data` and `trailers` have been framed,
        /// for a sender that has something else to wait for meanwhile; its
        /// `reply` is then answered once the section alone has been.
        sent: Option<Reply>,
    },
    /// Gives up the request sent under [`Command::Request`]'s `ticket`: whoever
    /// asked for it has stopped waiting, so its stream, if it still has one,
    /// is reset with `CANCEL`.
    Withdraw {
        /// The ticket the request was sent under.
        ticket: u64,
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
    /// Where a client wants the interim (1xx) responses to this request as
    /// they arrive, ahead of the final one sent to `responder`; see
    /// [`Message::interim`].
    pub interim: Option<crate::types::Interim>,
    /// Whether the stream this opens was reserved with
    /// [`H2Connection::reserve`], which the driver lets go of once the
    /// stream counts among the open ones.
    pub reserved: bool,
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
    /// The informational responses that arrived for a responder's request,
    /// handed over with the final one as [`Message::informational`].
    informational: Vec<Message>,
    /// Where a responder's request wants its informational responses as
    /// they arrive; see [`Head::interim`].
    interim: Option<crate::types::Interim>,
    outgoing: VecDeque<Outgoing>,
    /// Whether the stream stands in [`H2Session`]'s line of senders.
    queued: bool,
    /// Whether this end's final response, or a tunnel's, has been sent.
    answered: bool,
    /// See [`Command::Request`]'s ticket.
    ticket: u64,
    /// Told the stream's failure; see [`Command::Watch`].
    watch: Option<oneshot::Sender<Error>>,

    /// The peer is to be asked to stop sending once this end's side is done:
    /// the reader let go of a request body the response did not need (RFC
    /// 9113 §8.1).
    stop_after_response: bool,

    /// Where the response on this stream stands in line (RFC 9218).
    priority: Priority,
    /// Whether a PRIORITY_UPDATE has set `priority`, which then outranks
    /// the request's `Priority` field (RFC 9218 §7).
    reprioritized: bool,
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
            informational: Vec::new(),
            interim: None,
            outgoing: VecDeque::new(),
            queued: false,
            answered: false,
            ticket: 0,
            watch: None,
            stop_after_response: false,
            priority: Priority::DEFAULT,
            reprioritized: false,
        }
    }

    /// Where the response on this stream stands in line (RFC 9218).
    pub fn priority(&self) -> Priority {
        self.priority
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
        self.early.len() as u64 + self.feed.as_ref().map_or(0, BodyFeed::take_counted)
    }

    /// Fails everything waiting on the stream: its body's reader, a client
    /// waiting for its response, a sender watching it, and every send queued
    /// on it.
    fn fail(&mut self, make: impl Fn() -> Error) {
        if let Some(feed) = self.feed.take() {
            feed.fail(make());
        }

        if let Some(watch) = self.watch.take() {
            let _ = watch.send(make());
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
    continuations: u64,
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
    preface_received: bool,
    settings_received: bool,
    /// Whether the peer has acknowledged this end's SETTINGS, after which it
    /// holds new streams to the window this end advertised (RFC 9113 §6.9.3).
    settings_acked: bool,

    receive_window: i64,
    send_window: i64,

    next_stream_id: u64,
    highest_peer_stream_id: u64,
    /// How many streams the peer has opened, for
    /// [`H2Limits::max_requests_per_connection`].
    peer_streams: u64,
    /// How many of `streams` are closed and kept only until their body is
    /// read, which RFC 9113 §5.1.2 does not count as open.
    closed_streams: usize,
    /// The highest stream the peer opened whose message was handed over,
    /// which is what GOAWAY names as possibly processed.
    delivered_peer_stream_id: u64,
    /// The highest stream the peer opened whose message a receiver may take
    /// without the session hearing of it: every one out of
    /// [`H2Session::deliver`].
    offered_peer_stream_id: u64,
    goaway: Option<u32>,
    goaway_sent: bool,
    /// The last stream the GOAWAY this end sent named, which a later one may
    /// not raise (RFC 9113 §6.8).
    goaway_last: u64,

    deliveries: VecDeque<Delivery>,
    undelivered: VecDeque<StreamID>,
    sending: VecDeque<StreamID>,

    gathering: Option<Gathering>,
    gathered: Vec<u8>,
    held: u64,
    block: Vec<u8>,

    /// The bodies of streams that are gone and that a reader still has
    /// octets of to take. They are in memory until it has, so they count in
    /// `held` until then: a peer that sends bodies and resets their streams
    /// would otherwise fill memory past
    /// [`Limits::max_connection_buffer_size`].
    draining: common::StreamMap<StreamID, BodyFeed>,

    recent_resets: VecDeque<StreamID>,
    /// The highest stream dropped from `recent_resets` to keep it bounded;
    /// see [`H2Session::was_reset`].
    forgotten_resets: u64,
    peer_resets: VecDeque<(StreamID, u32)>,
    premature_resets: u32,
    idle_frames: u32,
    progress: u64,
    failure: Option<u32>,
    idle_checked: std::time::Instant,

    signal: Arc<BodySignal>,
    marked: Vec<StreamID>,
    /// How many keepalive PINGs have been sent; see [`H2Session::ping`].
    pings_sent: u64,

    /// Whether the peer's first SETTINGS frame has been applied, after which
    /// `SETTINGS_NO_RFC7540_PRIORITIES` may not change (RFC 9218 §2.1).
    settings_applied: bool,
    /// The latest PRIORITY_UPDATE for each stream the peer has yet to open
    /// (RFC 9218 §7), at most as many as it may open.
    early_priorities: Vec<(StreamID, Priority)>,
    /// Frames sent since the stream that waited longest last had a turn;
    /// see [`H2Limits::fair_share`].
    turns: u32,
}

impl H2Session {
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
    /// discovering it. `SETTINGS_INITIAL_WINDOW_SIZE` is
    /// [`H2Limits::initial_window_size`], held to 1 and
    /// [`Settings::MAXIMUM_WINDOW_SIZE`]: a window of zero would stall every
    /// body until a WINDOW_UPDATE nothing would send.
    ///
    /// The opening SETTINGS leaves out what is at its initial value, which
    /// the peer assumes already ([`Settings::peer`]), and a client does not
    /// send `SETTINGS_ENABLE_CONNECT_PROTOCOL`, whose receipt by a server
    /// has no impact (RFC 8441 §3). Apache Traffic Server up to 10.1
    /// disconnects a client whose SETTINGS carries more than seven parameters
    /// (`proxy.config.http2.max_settings_per_frame`).
    pub fn new(role: Role, limits: impl Into<H2Limits>, buffer: Buffer, signal: Arc<BodySignal>) -> Self {
        let limits = limits.into();
        let settings_local = Settings {
            max_concurrent_streams: Some(limits.max_concurrent_streams),
            initial_window_size: limits.initial_window_size.clamp(1, Settings::MAXIMUM_WINDOW_SIZE),
            max_header_list_size: Some(limits.max_headers_size.min(u32::MAX as u64) as u32),
            enable_connect_protocol: !role.is_client(),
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
            preface_received: role.is_client(),
            settings_received: false,
            settings_acked: false,
            receive_window: Settings::DEFAULT_INITIAL_WINDOW_SIZE as i64,
            send_window: Settings::DEFAULT_INITIAL_WINDOW_SIZE as i64,
            next_stream_id: if role.is_client() { 1 } else { 2 },
            highest_peer_stream_id: 0,
            peer_streams: 0,
            closed_streams: 0,
            delivered_peer_stream_id: 0,
            offered_peer_stream_id: 0,
            goaway: None,
            goaway_sent: false,
            goaway_last: 0,
            deliveries: VecDeque::new(),
            undelivered: VecDeque::new(),
            sending: VecDeque::new(),
            gathering: None,
            gathered: Vec::new(),
            held: 0,
            block: Vec::new(),
            draining: common::StreamMap::default(),
            recent_resets: VecDeque::new(),
            forgotten_resets: 0,
            peer_resets: VecDeque::new(),
            premature_resets: 0,
            idle_frames: 0,
            progress: 0,
            failure: None,
            idle_checked: std::time::Instant::now(),
            signal,
            marked: Vec::new(),
            pings_sent: 0,
            settings_applied: false,
            early_priorities: Vec::new(),
            turns: 0,
        };

        if role.is_client() {
            session.out.extend_from_slice(PREFACE);
        }

        let initial = Settings::peer().parameters();
        let mut params = session.settings_local.parameters();
        params.retain(|param| !initial.contains(param));
        session.queue(&Frame::Settings { ack: false, params });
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

    /// Whether so much output is waiting that no more DATA should be framed
    /// until the peer takes some.
    pub fn output_full(&self) -> bool {
        self.out.len() as u64 >= self.limits.output_high_water.max(1)
    }

    /// Whether so much output is waiting that reading should stop until the
    /// peer takes some: a peer that floods PINGs and never reads the answers
    /// would otherwise grow the output without bound.
    ///
    /// The mark is above what [`H2Session::send_queued`] fills the output to,
    /// by as much again, so only answers to what was read reach it. Bodies
    /// being sent keep the output at [`H2Session::output_full`] for as long
    /// as they last, and must not stop the reading: the peer's RST_STREAM,
    /// PING and WINDOW_UPDATE matter most then, and two peers both sending
    /// and neither reading would wait on each other for good.
    pub fn output_choked(&self) -> bool {
        let filled = self.limits.output_high_water.max(1).saturating_add(self.send_frame_size() as u64);
        self.out.len() as u64 >= filled.saturating_add(self.limits.output_high_water)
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

    /// How many streams are open, in any state short of closed.
    ///
    /// A closed stream whose body a reader is still taking is held until it
    /// has, but no longer counts: RFC 9113 §5.1.2 counts only streams that
    /// are open or half-closed against `SETTINGS_MAX_CONCURRENT_STREAMS`.
    pub fn open_streams(&self) -> usize {
        self.streams.len().saturating_sub(self.closed_streams)
    }

    /// The window a stream starts with for what the peer sends on it.
    ///
    /// What this end advertised as `SETTINGS_INITIAL_WINDOW_SIZE`, except
    /// that until the peer acknowledges it a window below RFC 9113 §6.9.2's
    /// 65,535 is not yet in force: the peer may send by 65,535 until it has
    /// applied the smaller one, and §6.9.3 has the receiver accept that.
    pub fn initial_receive_window(&self) -> i64 {
        let advertised = self.settings_local.initial_window_size as i64;
        if self.settings_acked { advertised } else { advertised.max(Settings::DEFAULT_INITIAL_WINDOW_SIZE as i64) }
    }

    /// The largest frame payload this end sends: the peer's
    /// `SETTINGS_MAX_FRAME_SIZE`, held to [`H2Limits::max_send_frame_size`].
    pub fn send_frame_size(&self) -> usize {
        self.settings_remote.max_frame_size.min(self.limits.max_send_frame_size.max(1)) as usize
    }

    /// Whether the connection should stop waiting for input it is owed: a
    /// body is still arriving, a send is waiting on credit only the peer can
    /// give, or the peer has not yet opened with its SETTINGS.
    ///
    /// A tunnel with nothing arriving owes nothing: its peer speaks when it
    /// has something to say, and a quiet one must not cost the connection
    /// and every other stream on it. Whoever runs the tunnel decides how long
    /// it may be quiet (RFC 9298 §3.1 wants two minutes for UDP). Nor does a
    /// server that has begun to answer a request still being sent: it may wait
    /// for the rest of it before it goes on.
    pub fn awaiting_peer(&self) -> bool {
        !self.settings_received
            || self.gathering.is_some()
            || self.streams.values().any(|stream| {
                // Waiting on the peer only while it has credit to send with:
                // a reader that has stopped has stopped the peer too, and
                // that is not the peer's delay.
                let receiving = stream.state.receivable()
                    && stream.final_head
                    && !stream.tunnel
                    && !(self.role.is_client() && stream.state.sendable())
                    && stream.receive_window > 0
                    && stream.feed.as_ref().is_some_and(|feed| !feed.abandoned());
                let blocked = !stream.outgoing.is_empty() && (self.send_window <= 0 || stream.send_window <= 0);
                receiving || blocked
            })
    }

    /// How many streams this end may open at once.
    ///
    /// The peer's advertised ceiling where it gave one, and
    /// [`Limits::max_concurrent_streams`] otherwise. A peer may advertise
    /// zero, and RFC 9113 §5.1.2 forbids exceeding it, so no stream is opened
    /// until it raises the ceiling; opening one is refused rather than
    /// waited for, so this cannot deadlock.
    pub fn local_stream_ceiling(&self) -> usize {
        self.settings_remote.max_concurrent_streams.unwrap_or(self.limits.max_concurrent_streams) as usize
    }

    /// Whether the session has finished: GOAWAY was sent or received and no
    /// stream is left that anyone could still use.
    pub fn finished(&self) -> bool {
        (self.goaway_sent || (self.role.is_client() && self.goaway.is_some())) && self.streams.is_empty()
    }

    /// Queues a PING (RFC 9113 §6.7) the peer has to acknowledge, which is
    /// how a quiet connection asks whether its peer is still there. Its
    /// payload is a count of the PINGs sent, which nothing reads back: any
    /// input from the peer answers the question.
    pub fn ping(&mut self) {
        self.pings_sent = self.pings_sent.wrapping_add(1);
        self.queue(&Frame::Ping { ack: false, payload: self.pings_sent.to_be_bytes() });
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
            let (frame, length) = match Frame::take(self.buffer.as_bytes_mut(), max_frame_size) {
                Ok(Some(taken)) => taken,
                Ok(None) => break,
                Err(Error::Limit(reason)) => return Err(self.fault(Code::FRAME_SIZE_ERROR, Error::Limit(reason))),
                // A whole frame that is wrong on one stream (RFC 9113 §6.3,
                // §6.9) resets that stream alone. On a stream that is still
                // idle there is nothing to reset (§5.1 forbids RST_STREAM
                // there), and inside a field block nothing else may come at
                // all (§6.10), so either fails the connection instead.
                Err(Error::Stream { id, code, reason }) => {
                    // RFC 9113 §3.4: the peer's preface ends in SETTINGS,
                    // so nothing else, broken or not, may come first.
                    if !self.settings_received {
                        return Err(Error::Protocol(format!("the peer opened with a frame other than SETTINGS: {reason}")));
                    }
                    if self.idle_stream(id) || self.gathering.is_some() {
                        return Err(self.fault(code as u32, Error::Protocol(reason)));
                    }
                    if !self.was_reset(id) {
                        self.reject(id, code as u32)?;
                    }
                    continue;
                }
                Err(error) => return Err(error),
            };

            match (frame, self.gathering.is_some()) {
                (Ok(frame), false) => self.handle(frame, length)?,
                (Ok(frame), true) => self.continue_block(frame)?,
                // Frames of unknown type are ignored (RFC 9113 §4.1), except
                // inside a field block, where nothing else may come at all.
                (Err(kind), true) => return Err(Error::Protocol(format!("a frame of type {kind:#x} interrupted a field block"))),
                // RFC 9113 §3.4: not even a frame of unknown type may come
                // before the peer's SETTINGS.
                (Err(kind), false) if !self.settings_received => {
                    return Err(Error::Protocol(format!("the peer opened with a frame of type {kind:#x} rather than SETTINGS")));
                }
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
    /// charged against flow control by; see [`Frame::take`].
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
                self.acknowledged();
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

            Frame::PriorityUpdate { prioritized, value } => {
                self.idle()?;
                self.priority_update(prioritized, &value)
            }

            Frame::Headers { stream_id, end_stream, end_headers, dependency, block } => {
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
                self.gathering = Some(Gathering { stream_id, end_stream, continuations: 0 });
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

        gathering.continuations += 1;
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
    /// [`Limits::max_headers_size`], or when its CONTINUATION frames' headers
    /// alone would: see [`H2Session::max_continuations`].
    fn check_gathered(&self) -> Result<(), Error> {
        if self.gathered.len() as u64 > self.limits.max_headers_size {
            return Err(Error::Limit(format!("field block exceeds {} octets", self.limits.max_headers_size)));
        }

        let ceiling = self.max_continuations();
        if self.gathering.as_ref().is_some_and(|gathering| gathering.continuations > ceiling) {
            return Err(Error::Limit(format!("field block spans more than {ceiling} CONTINUATION frames")));
        }

        Ok(())
    }

    /// The most CONTINUATION frames one field block may span.
    ///
    /// The octet ceiling alone does not bound them, since a CONTINUATION
    /// frame may be empty: a peer could otherwise send them without end and
    /// never pass [`Limits::max_headers_size`] (the CONTINUATION flood of
    /// CVE-2024-27316 and its kin). Each one still costs a nine-octet frame
    /// header on the wire, so the bound is how many of those headers fit in
    /// [`Limits::max_headers_size`]: a block may not spend more on framing
    /// than it may spend on fields. A real peer is nowhere near it, since
    /// every frame but the last can carry at least 16,384 octets (RFC 9113
    /// §4.2), and the work a flood can force is no more than that of
    /// receiving the largest block allowed.
    pub fn max_continuations(&self) -> u64 {
        self.limits.max_headers_size / FrameHeader::SIZE as u64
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

        // RFC 9113 §8.1: a server that has sent a complete response may ask
        // for no more of the request with NO_ERROR. That ends the exchange as
        // it should end, so it is not counted as a stream cut short.
        let answered = self.role.is_client() && error_code == Code::NO_ERROR;
        let premature =
            self.streams.get(&stream_id).is_some_and(|stream| stream.state.sendable() && !(answered && stream.state == StreamState::HalfClosedRemote));
        self.remember_peer_reset(stream_id, error_code);

        // A message the peer finished before resetting with NO_ERROR is
        // whole, and is handed over now, before the stream is forgotten: the
        // reset and the message's end often arrive in one read, and the reset
        // ends only what was still to be sent.
        if error_code == Code::NO_ERROR && self.streams.get(&stream_id).is_some_and(|stream| !stream.state.receivable() && stream.pending.is_some()) {
            self.deliver();
        }
        if !self.streams.contains_key(&stream_id) {
            return if premature { self.spend_reset() } else { Ok(()) };
        }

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
        // How far SETTINGS_INITIAL_WINDOW_SIZE moved, across every time the
        // frame set it.
        let mut change = 0i64;

        // The smallest table size this frame passed through, and the one it
        // settled on: RFC 7541 §4.2 has the encoder announce both.
        let mut table: Option<(u32, u32)> = None;

        for (id, value) in params {
            if id == Settings::ENABLE_PUSH && value != 0 && self.role.is_client() {
                return Err(Error::Protocol("a server may not enable push".into()));
            }

            // RFC 9218 §2.1: the setting belongs in the first SETTINGS frame,
            // and a change afterwards MAY be treated as PROTOCOL_ERROR. It is
            // here, since the peer's choice of scheme has already shaped what
            // this end sent.
            if id == Settings::NO_RFC7540_PRIORITIES && self.settings_applied && value <= 1 && (value == 1) != self.settings_remote.no_rfc7540_priorities {
                return Err(Error::Protocol("SETTINGS_NO_RFC7540_PRIORITIES changed after the first SETTINGS".into()));
            }

            match self.settings_remote.apply(id, value) {
                Ok(moved) => change += moved,
                Err(error) if id == Settings::INITIAL_WINDOW_SIZE => return Err(self.fault(Code::FLOW_CONTROL_ERROR, error)),
                Err(error) => return Err(error),
            }

            if id == Settings::HEADER_TABLE_SIZE {
                table = Some(table.map_or((value, value), |(smallest, _)| (smallest.min(value), value)));
            }
        }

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
        self.settings_applied = true;
        self.wake_senders();
        Ok(())
    }

    /// Takes in a PRIORITY_UPDATE (RFC 9218 §7.1).
    ///
    /// The update applies to the stream at once when it is open, waits for
    /// it when the peer has yet to open it (§7: the latest one only), and is
    /// discarded when the stream has closed. A value that does not parse
    /// leaves the defaults, as for the `Priority` field: §7 lets a receiver
    /// treat it as a connection error, and ignoring a hint is the gentler
    /// choice.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when a client receives one, when it names
    /// stream zero or a push stream (push is never enabled, so every push
    /// stream is idle), and when it would leave more streams prioritised
    /// while idle, plus open, than this end allows to be open (§7.1).
    pub fn priority_update(&mut self, prioritized: StreamID, value: &[u8]) -> Result<(), Error> {
        if self.role.is_client() {
            return Err(Error::Protocol("a server sent PRIORITY_UPDATE".into()));
        }

        if prioritized == StreamID(0) {
            return Err(Error::Protocol("PRIORITY_UPDATE names stream 0".into()));
        }

        if self.ours(prioritized) {
            return Err(Error::Protocol(format!("PRIORITY_UPDATE names push stream {}, which is idle", prioritized.0)));
        }

        let priority = Priority::parse(value);

        if let Some(stream) = self.streams.get_mut(&prioritized) {
            stream.priority = priority;
            stream.reprioritized = true;
            return Ok(());
        }

        if !self.idle_stream(prioritized) {
            return Ok(());
        }

        if let Some(entry) = self.early_priorities.iter_mut().find(|(stream_id, _)| *stream_id == prioritized) {
            entry.1 = priority;
            return Ok(());
        }

        let ceiling = self.settings_local.max_concurrent_streams.map_or(usize::MAX, |max| max as usize);
        if self.early_priorities.len() + self.open_streams() >= ceiling {
            return Err(Error::Protocol("PRIORITY_UPDATE left more streams prioritised or open than SETTINGS_MAX_CONCURRENT_STREAMS".into()));
        }

        self.early_priorities.push((prioritized, priority));
        Ok(())
    }

    /// Changes where a stream stands in line.
    ///
    /// On a server, this reorders the response on the stream, as a handler
    /// overriding the client's signal does (RFC 9218 §8); it is applied at
    /// once. On a client, this sends a PRIORITY_UPDATE for its own request
    /// (RFC 9218 §7.1), unless the server's SETTINGS did not set
    /// `SETTINGS_NO_RFC7540_PRIORITIES` to 1, in which case §2.1 asks that
    /// none be sent.
    ///
    /// Returns whether anything changed or was sent: `false` for a stream
    /// that has closed, or a server that does not take updates.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a client naming a stream that is not
    /// its own to open.
    pub fn prioritize(&mut self, stream_id: StreamID, priority: Priority) -> Result<bool, Error> {
        let priority = Priority::new(priority.urgency, priority.incremental);

        if self.role.is_server() {
            return Ok(match self.streams.get_mut(&stream_id) {
                Some(stream) => {
                    stream.priority = priority;
                    true
                }
                None => false,
            });
        }

        if stream_id == StreamID(0) || !self.ours(stream_id) || stream_id.0 > u64::from(Frame::LOW_31_BITS) {
            return Err(Error::Invalid(format!("stream {} is not this client's", stream_id.0)));
        }

        if self.settings_received && !self.settings_remote.no_rfc7540_priorities {
            return Ok(false);
        }

        // RFC 9218 §7.1: an update is for a stream the response may still
        // arrive on, or one about to be opened.
        let open = self.streams.get(&stream_id).is_some_and(|stream| stream.state.receivable());
        if !open && stream_id.0 < self.next_stream_id {
            return Ok(false);
        }

        if let Some(stream) = self.streams.get_mut(&stream_id) {
            stream.priority = priority;
        }

        self.queue(&Frame::PriorityUpdate { prioritized: stream_id, value: Bytes::from(priority.to_field()) });
        Ok(true)
    }

    /// The peer's settings, `None` until its first SETTINGS frame has been
    /// applied: what a handle has to wait for before it may send what a
    /// setting permits (RFC 8441 §3).
    pub fn settings_announced(&self) -> Option<Settings> {
        self.settings_received.then_some(self.settings_remote)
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

        self.line_up(stream_id);
        Ok(())
    }

    /// Puts a stream with something queued in line to send, once.
    fn line_up(&mut self, stream_id: StreamID) {
        if let Some(stream) = self.streams.get_mut(&stream_id)
            && !stream.outgoing.is_empty()
            && !std::mem::replace(&mut stream.queued, true)
        {
            self.sending.push_back(stream_id);
        }
    }

    /// Puts every stream with something queued back in line to send, after
    /// the connection window or every stream's window has grown.
    fn wake_senders(&mut self) {
        for (stream_id, stream) in self.streams.iter_mut() {
            if !stream.outgoing.is_empty() && !std::mem::replace(&mut stream.queued, true) {
                self.sending.push_back(*stream_id);
            }
        }
    }

    /// Takes in the peer's GOAWAY.
    ///
    /// RFC 9113 §6.8: streams this end opened above `last_stream_id` were
    /// never processed and never will be, so they are dropped here, and no
    /// new stream is opened afterwards. A later GOAWAY therefore needs no
    /// memory of an earlier one: whatever the earlier one dropped is gone,
    /// and nothing was opened since, so a later identifier that is higher —
    /// which §6.8 forbids — finds nothing more to keep.
    pub fn went_away(&mut self, last_stream_id: StreamID, error_code: u32) {
        self.goaway = Some(error_code);

        let unprocessed: Vec<StreamID> = self.streams.keys().copied().filter(|stream_id| stream_id.0 > last_stream_id.0 && self.ours(*stream_id)).collect();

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
            // reset are ignored. Their octets earn their keep as on an open
            // stream, or a peer with a window's worth of uploads under way
            // would be taken for a flood once they were all refused.
            self.progress(u64::from(length));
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
            return self.exceeded(stream_id, reason);
        }

        // Octets for a reader that let go are dropped, and their credit
        // given straight back below.
        let length = data.len() as u64;
        let accepted = match &stream.feed {
            Some(feed) => feed.push(data),
            None => {
                stream.early.extend_from_slice(&data);
                true
            }
        };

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
        self.peer_streams = self.peer_streams.saturating_add(1);

        // An update that came first stands (RFC 9218 §7). Those for streams
        // the peer has now skipped will never apply: those streams are
        // closed (RFC 9113 §5.1.1).
        let early = self.early_priorities.iter().position(|(waiting, _)| *waiting == stream_id).map(|index| self.early_priorities.swap_remove(index).1);
        self.early_priorities.retain(|(waiting, _)| waiting.0 > stream_id.0);

        // RFC 9113 §6.8: past the GOAWAY this end sent, a stream is not
        // processed, and the peer was told so; it may retry it elsewhere.
        // Its field section is still decoded, as for any stream refused.
        if self.goaway_sent {
            self.remember_reset(stream_id);
            self.queue(&Frame::RstStream { stream_id, error_code: Code::REFUSED_STREAM });
            return Ok(());
        }

        if let Some(max) = self.settings_local.max_concurrent_streams
            && self.open_streams() as u64 >= u64::from(max)
        {
            self.remember_reset(stream_id);
            self.queue(&Frame::RstStream { stream_id, error_code: Code::REFUSED_STREAM });
            self.wind_down();
            return self.spend_reset();
        }

        let receive_window = self.initial_receive_window();
        let send_window = self.settings_remote.initial_window_size as i64;
        let mut stream = H2Stream::new(stream_id, receive_window, send_window);

        if let Some(priority) = early {
            stream.priority = priority;
            stream.reprioritized = true;
        }

        self.streams.insert(stream_id, stream);
        self.wind_down();

        Ok(())
    }

    /// Winds the connection down once the peer has opened
    /// [`H2Limits::max_requests_per_connection`] streams.
    ///
    /// A GOAWAY with `NO_ERROR` names the last stream the peer opened, so
    /// every stream already taken in is still served (RFC 9113 §6.8); any
    /// opened after it is refused with `REFUSED_STREAM`, which tells the peer
    /// it may retry it on a new connection. The connection ends once its
    /// last stream has. Only a server does this: a client opens the streams
    /// itself, and decides for itself when to stop.
    pub fn wind_down(&mut self) {
        let limit = self.limits.max_requests_per_connection;

        if self.role.is_client() || self.goaway_sent || limit == 0 || self.peer_streams < limit {
            return;
        }

        self.say_goodbye(self.highest_peer_stream_id, Code::NO_ERROR);
    }

    /// Takes in the peer's acknowledgement of this end's SETTINGS.
    ///
    /// The first one puts this end's `SETTINGS_INITIAL_WINDOW_SIZE` in force
    /// (see [`H2Session::initial_receive_window`]). The peer has moved every
    /// stream's window by the difference from 65,535 as it applied the
    /// setting (RFC 9113 §6.9.2), so a smaller window shrinks the windows of
    /// the streams opened before here by as much.
    pub fn acknowledged(&mut self) {
        if self.settings_acked {
            return;
        }

        let before = self.initial_receive_window();
        self.settings_acked = true;
        let shrink = before - self.initial_receive_window();

        if shrink <= 0 {
            return;
        }

        for stream in self.streams.values_mut() {
            stream.receive_window -= shrink;
        }

        // What the peer sent under the larger window may have been read
        // already, and then nothing else would give it credit: it can send
        // nothing whose reading would.
        let streams: Vec<StreamID> = self.streams.keys().copied().collect();
        for stream_id in streams {
            self.replenish(Some(stream_id));
        }
    }

    /// Decodes a complete field section and folds it into the stream.
    ///
    /// Every section is decoded, whatever becomes of its stream: the HPACK
    /// tables belong to the connection, and one section skipped would leave
    /// them out of step with the peer's for good. A section on a stream this
    /// end refused or reset is then dropped, and charged to
    /// [`Limits::max_idle_frames`] as [`H2Session::idle`] does.
    ///
    /// The first final section on a stream becomes the message; a second
    /// becomes its trailers. A section on a stream the peer already ended, or
    /// on a tunnel, resets the stream (RFC 9113 §5.1 and §8.5).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the section will not decode (recorded
    /// as `COMPRESSION_ERROR`), and otherwise as
    /// [`H2Session::finish_head`], [`H2Session::finish_trailers`],
    /// [`H2Session::reject`] and [`H2Session::idle`].
    pub fn finish_headers(&mut self, stream_id: StreamID, block: &[u8], end_stream: bool) -> Result<(), Error> {
        let decoded = match self.hpack_decoder.decode(block) {
            Ok(decoded) => decoded,
            // Decoded to its end, so the tables are in step and the section
            // costs only its stream (RFC 9113 §10.5.1).
            Err(HPACKError::DecodedSizeExceeded) => {
                let reason = format!("field section decodes past {} octets", self.limits.max_headers_size);
                return self.too_large(stream_id, end_stream, reason);
            }
            Err(error) => return Err(self.fault(Code::COMPRESSION_ERROR, error.into())),
        };

        let Some(stream) = self.streams.get_mut(&stream_id) else {
            // A section on a stream this end refused or reset advances
            // nothing, yet costs its decoding: charged to the idle budget,
            // so a peer cannot keep this end decoding sections it drops.
            return self.idle();
        };

        stream.head += block.len() as u64;
        let (received, receivable, tunnel, final_head) = (stream.received(), stream.state.receivable(), stream.tunnel, stream.final_head);

        // The section is decoded and the HPACK tables are in step, so a limit
        // passed concerns this stream alone.
        if decoded.len() > self.limits.max_header_count as usize {
            return self.too_large(stream_id, end_stream, format!("more than {} header fields", self.limits.max_header_count));
        }

        if received > self.limits.max_message_size {
            return self.exceeded(stream_id, format!("message exceeds {} octets", self.limits.max_message_size));
        }

        if !receivable {
            return self.reject(stream_id, Code::STREAM_CLOSED);
        }

        if tunnel {
            return self.malformed(stream_id, "a field section arrived on a tunnel");
        }

        if final_head {
            // A trailer section ends a stream, so it buys back one unit.
            self.progress(self.limits.progress_octets);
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

        // RFC 9113 §8.1: an informational response precedes the final one,
        // so it cannot end the stream.
        if message.is_informational() && end_stream {
            return self.malformed(stream_id, "an informational response ended the stream");
        }

        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(());
        };

        stream.state = if stream.state == StreamState::Idle { StreamState::Open } else { stream.state };

        if message.is_informational() {
            // A client waiting on its own stream wants only the final
            // response; one receiving in line is shown the interim ones too.
            let shown = stream.responder.is_none();

            // An interim response advances nothing, so a peer cannot send
            // them forever: each is charged to the idle budget.
            self.idle()?;

            if shown {
                self.deliveries.push_back(Delivery::Message(Box::new(message)));
            } else if let Some(stream) = self.streams.get_mut(&stream_id)
                && stream.informational.len() < Message::MAX_INFORMATIONAL
            {
                // Posted, not sent: the session must go on reading. Only
                // those kept are posted, so what waits to be sent on is
                // bounded however many the peer sends.
                if let Some(interim) = &stream.interim {
                    interim.post_message(&message);
                }

                stream.informational.push(message);
            }

            return Ok(());
        }

        if message.is_request() {
            stream.method = message.method;
            stream.accepted = message.accepted();

            if !stream.reprioritized {
                stream.priority = Priority::of(&message.headers);
            }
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

        stream.expected = expected;
        stream.final_head = true;
        stream.tunnel = tunneling;
        stream.pending = Some(message);
        self.undelivered.push_back(stream_id);

        // A final field section is a stream advanced, so it buys back one unit.
        self.progress(self.limits.progress_octets);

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

        self.end_body(stream_id, Some(trailers))
    }

    /// Ends the peer's side of a stream, holding its body to the length its
    /// field section declared.
    ///
    /// # Errors
    ///
    /// A body that does not add up to its `Content-Length` (RFC 9113 §8.1.1)
    /// resets the stream, as [`H2Session::reject`] does.
    pub fn finish_stream(&mut self, stream_id: StreamID) -> Result<(), Error> {
        self.end_body(stream_id, None)
    }

    // Finish the feed only after checking the length. Once a reader sees
    // EOF, a subsequent reset cannot retract it or the trailers.
    fn end_body(&mut self, stream_id: StreamID, trailers: Option<Headers>) -> Result<(), Error> {
        let short = self.streams.get(&stream_id).is_some_and(|stream| stream.expected.is_some_and(|expected| expected != stream.body));

        if short {
            return self.malformed(stream_id, "the body does not add up to its content-length");
        }

        if let Some(stream) = self.streams.get_mut(&stream_id) {
            let before = stream.state;
            stream.state = stream.state.close_remote();
            self.closed_streams += usize::from(before != StreamState::Closed && stream.state == StreamState::Closed);

            if let Some(feed) = &stream.feed {
                feed.finish(trailers);
            } else if let Some(message) = &mut stream.pending {
                message.trailers = trailers;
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
                let (feed, mut body) = BodyFeed::channel(stream_id, signal, stream.expected);
                // A tunnel's octets come when the peer has something to say,
                // which no rate describes.
                if !stream.tunnel {
                    body.pace(Pace::new(self.limits.min_body_rate, self.limits.body_rate_grace));
                }
                feed.push(early);
                stream.feed = Some(feed);
                message.body = Some(Body::Stream(BodyStream::incoming(body)));
            } else if !early.is_empty() {
                inline = early.len() as u64;
                message.body = Some(Body::Data(early));
            }

            match self
                .streams
                .get_mut(&stream_id)
                .and_then(|stream| stream.responder.take().map(|responder| (responder, std::mem::take(&mut stream.informational))))
            {
                // Whoever waits on its own stream takes the message at once,
                // with the interim responses that came before it.
                Some((responder, informational)) => {
                    message.informational = informational;
                    self.held = self.held.saturating_sub(inline);
                    let _ = responder.send(Ok(message));
                }
                // A body handed over whole still counts until a receiver
                // takes the message (see `H2Session::release`); otherwise a
                // receiver that stalls would let every stream fill to
                // `max_message_body_size` past `max_connection_buffer_size`.
                None => {
                    if self.peer_initiated(stream_id) {
                        self.offered_peer_stream_id = self.offered_peer_stream_id.max(stream_id.0);
                    }
                    self.deliveries.push_back(Delivery::Message(Box::new(message)));
                }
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
                self.drain_gone(stream_id);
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

    /// Stops counting what a reader has taken of a body whose stream is gone,
    /// and lets go of the body once nothing of it is left.
    fn drain_gone(&mut self, stream_id: StreamID) {
        if let Some(feed) = self.draining.get(&stream_id) {
            self.held = self.held.saturating_sub(feed.take_consumed());
            if feed.queued() == 0 {
                self.draining.remove(&stream_id);
            }
        }
    }

    /// Answers a [`Command::Describe`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Stream`] when the stream is no longer open.
    pub fn describe(&self, stream_id: StreamID) -> Result<Described, Error> {
        let stream = self.streams.get(&stream_id).ok_or_else(|| self.closed(stream_id))?;
        Ok(Described { method: stream.method, accepted: stream.accepted })
    }

    /// Takes on a [`Command::Head`]: writes the field section, and queues the
    /// body octets and trailer section that came with it.
    pub fn head(&mut self, head: Head) {
        self.request(head, 0, None);
    }

    /// Takes on a [`Command::Request`], as [`H2Session::head`] does a
    /// [`Command::Head`].
    pub fn request(&mut self, head: Head, ticket: u64, sent: Option<Reply>) {
        let Head { stream_id, method, fields, data, trailers, streamed, open, responder, interim, reply, reserved: _ } = head;

        // Checked before a stream is opened for it, so a request the peer
        // will not take leaves nothing behind. A response's stream the peer
        // already opened; `send_message` resets it on this error.
        if let Err(error) = self.fits_peer(&fields).and_then(|()| trailers.as_deref().map_or(Ok(()), |trailers| self.fits_peer(trailers))) {
            let _ = reply.send(Err(error));
            return;
        }

        let stream_id = match self.open_for(stream_id) {
            Ok(stream_id) => stream_id,
            Err(error) => {
                let _ = reply.send(Err(error));
                return;
            }
        };

        let Some(stream) = self.streams.get_mut(&stream_id) else {
            let _ = reply.send(Err(self.closed(stream_id)));
            return;
        };

        // RFC 9113 §8.1: one final response to a request, and nothing after
        // it but its body and trailer section. A second would put HEADERS
        // among the first's DATA, or after its END_STREAM (§5.1).
        if stream.answered || !stream.state.sendable() {
            let _ = reply.send(Err(Self::gone(stream_id)));
            return;
        }
        stream.answered = method.is_none() && !fields.iter().any(|field| field.name == ":status" && field.value.as_bytes().starts_with(b"1"));
        stream.ticket = ticket;

        // Recorded before anything is written, so that a response arriving
        // while the request body is still going out is read against the
        // method that asked for it.
        if method.is_some() {
            stream.method = method;
        }

        if responder.is_some() {
            stream.responder = responder;
            stream.interim = interim;
        }

        // RFC 9218 §8: a server's own `Priority` field overrides the
        // parameters it names, and keeps the client's for the rest.
        if self.role.is_server() {
            let mut lines = fields.iter().filter(|field| field.name == "priority").peekable();
            if lines.peek().is_some() {
                let joined = lines.map(|field| field.value.as_bytes()).collect::<Vec<_>>().join(&b", "[..]);
                stream.priority = stream.priority.merged(&joined);
            }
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

        let mut reply = Some(match sent {
            Some(sent) => {
                let _ = reply.send(Ok(stream_id));
                sent
            }
            None => reply,
        });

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

    /// Takes on a [`Command::Withdraw`].
    pub fn withdraw(&mut self, ticket: u64) {
        let withdrawn = self.streams.values().find(|stream| ticket != 0 && stream.ticket == ticket).map(|stream| stream.id);

        if let Some(stream_id) = withdrawn {
            self.reset(stream_id, Code::CANCEL);
        }
    }

    /// Takes on a [`Command::Data`].
    pub fn data(&mut self, stream_id: StreamID, data: Bytes, end_stream: bool, reply: Reply) {
        self.enqueue(stream_id, Outgoing::Data { data, end_stream, reply: Some(reply) });
    }

    /// Takes on a [`Command::Watch`].
    ///
    /// A stream already gone is told why at once, as a send on it would be,
    /// so a peer's reset that arrived first is reported with its own code
    /// rather than as a closed connection.
    pub fn watch(&mut self, stream_id: StreamID, gone: oneshot::Sender<Error>) {
        match self.streams.get_mut(&stream_id) {
            Some(stream) => stream.watch = Some(gone),
            None => {
                let _ = gone.send(self.closed(stream_id));
            }
        }
    }

    /// Takes on a [`Command::Trailers`].
    pub fn trailers(&mut self, stream_id: StreamID, fields: Vec<HeaderField>, reply: Reply) {
        if let Err(error) = self.fits_peer(&fields) {
            let _ = reply.send(Err(error));
            return;
        }

        self.enqueue(stream_id, Outgoing::Trailers { fields, reply: Some(reply) });
    }

    /// Whether the peer takes a field section this large.
    ///
    /// RFC 9113 §6.5.2: an endpoint that has been told
    /// `SETTINGS_MAX_HEADER_LIST_SIZE` should send nothing larger, which the
    /// peer would only refuse after it had cost both ends its encoding.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] when the section is larger than the peer
    /// accepts.
    pub fn fits_peer(&self, fields: &[HeaderField]) -> Result<(), Error> {
        let size = HeaderField::section_size(fields);
        match self.settings_remote.max_header_list_size {
            Some(max) if size > u64::from(max) => Err(Error::Limit(format!("a field section of {size} octets exceeds the {max} the peer accepts"))),
            _ => Ok(()),
        }
    }

    /// The stream a field section goes out on: the one named, which must
    /// still be open, or a new one this end opens.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Stream`] for a named stream no longer open,
    /// [`Error::Protocol`] for a server asked to open a stream (push is never
    /// enabled, so a server only ever answers the peer's),
    /// [`H2Session::unsent`] once either end has sent GOAWAY or the
    /// identifiers have run out, and [`Error::Limit`] when as many streams are
    /// open as the peer allows.
    fn open_for(&mut self, stream_id: Option<StreamID>) -> Result<StreamID, Error> {
        if let Some(stream_id) = stream_id {
            // A stream the caller names is one that already exists: the
            // request it answers opened it. Making one here instead would
            // resurrect a stream the peer had reset.
            if !self.streams.contains_key(&stream_id) {
                return Err(self.closed(stream_id));
            }

            return Ok(stream_id);
        }

        if self.role.is_server() {
            return Err(Error::Invalid("a server only sends on a stream the peer opened".into()));
        }

        // RFC 9113 §6.8: once the peer has sent GOAWAY, a stream opened after
        // it will never be processed.
        if self.goaway.is_some() || self.goaway_sent {
            return Err(Self::unsent());
        }

        let ceiling = self.local_stream_ceiling();
        if self.open_streams() >= ceiling {
            return Err(Error::Limit(format!("more than {ceiling} streams are open at once")));
        }

        if self.exhausted() {
            return Err(Self::unsent());
        }

        // Allocated only as its field section is written, so identifiers
        // reach the wire in the order they were given out however many
        // tasks are opening streams at once.
        let stream_id = StreamID(self.next_stream_id);
        self.next_stream_id += 2;

        let receive_window = self.initial_receive_window();
        let send_window = self.settings_remote.initial_window_size as i64;
        self.streams.insert(stream_id, H2Stream::new(stream_id, receive_window, send_window));
        Ok(stream_id)
    }

    /// The error a request gets that the connection never sent, because the
    /// peer or the connection had gone by then. `REFUSED_STREAM`, as for one
    /// the peer's GOAWAY left out: it was not processed and may safely be sent
    /// again, whatever its method (RFC 9113 §8.7). No stream was opened for it,
    /// so it names stream zero.
    pub fn unsent() -> Error {
        Error::stream(StreamID(0), u64::from(Code::REFUSED_STREAM), "the connection went away before the request was sent")
    }

    /// Whether this end has used every stream identifier it may: they are 31
    /// bits and never reused, and RFC 9113 §5.1.1 has a client that runs out
    /// open a new connection.
    pub fn exhausted(&self) -> bool {
        self.next_stream_id > u64::from(Frame::LOW_31_BITS)
    }

    /// Whether this end can open another stream at all, now or once one it
    /// has open ends: neither end has sent GOAWAY (RFC 9113 §6.8), and there
    /// are identifiers left.
    pub fn openable(&self) -> bool {
        self.goaway.is_none() && !self.goaway_sent && !self.exhausted()
    }

    /// Queues something to go out on a stream.
    fn enqueue(&mut self, stream_id: StreamID, outgoing: Outgoing) {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            let reply = match outgoing {
                Outgoing::Data { reply, .. } | Outgoing::Trailers { reply, .. } => reply,
            };

            if let Some(reply) = reply {
                let _ = reply.send(Err(self.closed(stream_id)));
            }

            return;
        };

        // RFC 9113 §5.1: once this end has sent END_STREAM, or queued what
        // will carry it, nothing more may follow on the stream.
        let ended = !stream.state.sendable() || matches!(stream.outgoing.back(), Some(Outgoing::Data { end_stream: true, .. } | Outgoing::Trailers { .. }));
        if ended {
            let reply = match outgoing {
                Outgoing::Data { reply, .. } | Outgoing::Trailers { reply, .. } => reply,
            };

            if let Some(reply) = reply {
                let _ = reply.send(Err(Error::Invalid(format!("stream {} has already ended this end's side", stream_id.0))));
            }

            return;
        }

        stream.outgoing.push_back(outgoing);
        self.line_up(stream_id);
    }

    /// Frames what is queued to send, as far as flow control and
    /// [`Limits::output_high_water`] allow.
    ///
    /// Streams take turns a frame at a time, so one large body cannot hold
    /// back every other stream on the connection. A server picks whose turn
    /// it is by priority (RFC 9218 §10): the most urgent first, a response
    /// that is not incremental whole before the next, incremental ones and
    /// tunnels in turn, and every [`H2Limits::fair_share`]th frame to the
    /// stream that has waited longest.
    pub fn send_queued(&mut self) {
        let max_frame_size = self.send_frame_size();

        while !self.output_full() {
            let Some(stream_id) = self.next_sender() else {
                break;
            };

            let send_window = self.send_window;
            let Some(stream) = self.streams.get_mut(&stream_id) else {
                continue;
            };
            stream.queued = false;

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

            self.line_up(stream_id);
        }
    }

    /// Takes the stream whose turn it is to send off the line (RFC 9218 §10).
    ///
    /// A client sends its requests in turn. A server serves the most urgent
    /// streams first: among those, a stream that is not incremental goes
    /// before one that is, lowest identifier first, so a response the
    /// client can use only whole arrives as soon as it can; incremental
    /// ones, tunnels among them (§11), share by taking turns. Every
    /// [`H2Limits::fair_share`]th frame goes to the stream that has waited
    /// longest instead, whatever its urgency, so a steady supply of urgent
    /// responses cannot starve the rest (§10).
    fn next_sender(&mut self) -> Option<StreamID> {
        if self.role.is_client() || self.sending.len() < 2 {
            return self.sending.pop_front();
        }

        let fair_share = self.limits.fair_share;
        if fair_share > 0 {
            self.turns += 1;
            if self.turns >= fair_share {
                self.turns = 0;
                return self.sending.pop_front();
            }
        }

        // (urgency, whether incremental, identifier for a stream that is
        // not), compared as a tuple: the smallest goes first, and incremental
        // streams compare equal, so the first in line among them wins.
        let mut best: Option<(usize, (u8, bool, u64))> = None;
        for (index, stream_id) in self.sending.iter().enumerate() {
            let Some(stream) = self.streams.get(stream_id) else {
                return self.sending.remove(index);
            };

            let incremental = stream.priority.incremental || stream.tunnel;
            let rank = (stream.priority.urgency, incremental, if incremental { 0 } else { stream_id.0 });
            if best.is_none_or(|(_, held)| rank < held) {
                best = Some((index, rank));
            }
        }

        self.sending.remove(best?.0)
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

        let before = stream.state;
        stream.state = stream.state.close_local();
        self.closed_streams += usize::from(before != StreamState::Closed && stream.state == StreamState::Closed);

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
        self.cancel(stream_id, error_code, || Error::stream(stream_id, u64::from(error_code), reason.clone()));
    }

    /// Drops one stream, failing whoever waits on it with the error `make`
    /// builds, and sends RST_STREAM with `error_code`.
    ///
    /// The stream is remembered as reset, so frames already in flight on it
    /// are ignored (RFC 9113 §5.1), and the flow control credit its unread
    /// octets held is given back to the connection.
    pub fn cancel(&mut self, stream_id: StreamID, error_code: u32, make: impl Fn() -> Error) {
        self.forget(stream_id, make);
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
        let reason = format!("the peer broke the protocol on the stream, which was reset with error code {error_code:#x}");
        self.tell_in_line(stream_id, Error::stream(stream_id, u64::from(error_code), reason));
        self.reset(stream_id, error_code);
        self.spend_reset()
    }

    /// Resets a stream whose message passed one of this end's limits, telling
    /// whoever waits on it with [`Error::Limit`].
    ///
    /// # Errors
    ///
    /// As [`H2Session::spend_reset`].
    pub fn exceeded(&mut self, stream_id: StreamID, reason: String) -> Result<(), Error> {
        self.tell_in_line(stream_id, Error::stream(stream_id, u64::from(Code::CANCEL), reason.clone()));
        self.cancel(stream_id, Code::CANCEL, || Error::Limit(reason.clone()));
        self.spend_reset()
    }

    /// Answers a field section larger than this end takes, which has been
    /// decoded (so the HPACK tables are in step) but not kept.
    ///
    /// `SETTINGS_MAX_HEADER_LIST_SIZE` is advisory (RFC 9113 §6.5.2), so a
    /// section past it costs its stream, never the connection. A server
    /// answers a request head with `431 Request Header Fields Too Large`
    /// (RFC 6585 §5), which RFC 9113 §10.5.1 names for this, and then asks
    /// the peer to stop sending the request with `RST_STREAM(NO_ERROR)` if it
    /// has not finished it (§8.1). Anything else — a trailer section, a
    /// response, a stream already answering — is reset as
    /// [`H2Session::exceeded`] does. A section on a stream this end already
    /// refused or reset is charged to the idle budget, as
    /// [`H2Session::finish_headers`] charges any such section.
    ///
    /// Either way the reset counts against [`Limits::max_premature_resets`],
    /// since the peer made this end decode the whole section for nothing.
    ///
    /// # Errors
    ///
    /// As [`H2Session::spend_reset`] and [`H2Session::idle`].
    pub fn too_large(&mut self, stream_id: StreamID, end_stream: bool, reason: String) -> Result<(), Error> {
        let Some(stream) = self.streams.get(&stream_id) else {
            return self.idle();
        };

        let answerable = self.role.is_server() && !stream.final_head && stream.state.sendable() && stream.outgoing.is_empty();
        if !answerable {
            return self.exceeded(stream_id, reason);
        }

        self.block.clear();
        self.hpack_encoder.encode_into(&mut self.block, &[HeaderField::new(":status", "431")]);
        let block = std::mem::take(&mut self.block);
        self.write_block(stream_id, &block, true);
        self.block = block;

        if end_stream {
            // Both sides have now ended: the stream is closed, and there is
            // nothing to reset.
            self.forget(stream_id, || Error::Limit(reason.clone()));
        } else {
            self.cancel(stream_id, Code::NO_ERROR, || Error::Limit(reason.clone()));
        }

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
        let reason: String = reason.into();
        let error = || Error::stream(stream_id, u64::from(Code::PROTOCOL_ERROR), reason.clone());

        self.tell_in_line(stream_id, error());
        self.cancel(stream_id, Code::PROTOCOL_ERROR, error);
        self.spend_reset()
    }

    /// Tells a client receiving in line — not waiting on its own stream, and
    /// not yet given the response — that the response it waits for will not
    /// come, rather than leave it to wait out its deadline.
    fn tell_in_line(&mut self, stream_id: StreamID, error: Error) {
        let waiting = self.streams.get(&stream_id).is_some_and(|stream| stream.responder.is_none() && (stream.pending.is_some() || !stream.final_head));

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
    /// The budget is a balance rather than a lifetime total: every stream
    /// that finishes normally gives one back as it is dropped, so
    /// a long-lived connection that cancels now and then — a browser
    /// navigating away, a client giving up on a slow response — never runs
    /// out, while a peer that resets streams faster than it completes them
    /// still does. A peer can then make this end reset no more streams than
    /// it has had served in full, plus the budget, and
    /// [`H2Limits::max_requests_per_connection`] bounds those.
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
    /// Only the most recent [`Limits::max_concurrent_streams`] are kept by
    /// name, so the memory this takes stays bounded however many streams a
    /// connection resets. Of the rest only the highest is, which is enough
    /// never to mistake one for a stream that ended by itself.
    pub fn remember_reset(&mut self, stream_id: StreamID) {
        let capacity = self.limits.max_concurrent_streams.max(1) as usize;

        while self.recent_resets.len() >= capacity {
            let forgotten = self.recent_resets.pop_front().map_or(0, |stream_id| stream_id.0);
            self.forgotten_resets = self.forgotten_resets.max(forgotten);
        }

        self.recent_resets.push_back(stream_id);
    }

    /// Notes a stream the peer reset, with the error code it gave, so a send
    /// that comes after is told how the stream ended rather than only that it
    /// has.
    ///
    /// Bounded as [`H2Session::remember_reset`] is.
    pub fn remember_peer_reset(&mut self, stream_id: StreamID, error_code: u32) {
        let capacity = self.limits.max_concurrent_streams.max(1) as usize;

        while self.peer_resets.len() >= capacity {
            self.peer_resets.pop_front();
        }

        self.peer_resets.push_back((stream_id, error_code));
    }

    /// The error code the peer reset a stream with, if it did so recently;
    /// see [`H2Session::remember_peer_reset`].
    pub fn peer_reset_code(&self, stream_id: StreamID) -> Option<u32> {
        self.peer_resets.iter().rev().find(|(id, _)| *id == stream_id).map(|(_, code)| *code)
    }

    /// Whether this end reset a stream, so that frames on it are still to be
    /// ignored; see [`H2Session::remember_reset`].
    ///
    /// A stream at or below the highest one forgotten may have been reset,
    /// and is taken to have been. RFC 9113 §5.1 has an endpoint ignore what
    /// arrives on a stream it reset, however many it reset within the round
    /// trip, while failing the connection over a frame on a stream that
    /// closed otherwise is only what it may do. What is ignored is charged to
    /// the idle budget either way.
    pub fn was_reset(&self, stream_id: StreamID) -> bool {
        let forgotten = stream_id.0 <= self.forgotten_resets && !self.idle_stream(stream_id);
        forgotten || self.recent_resets.contains(&stream_id)
    }

    /// Whether a stream is still idle: not yet opened by whichever end opens it.
    ///
    /// RFC 9113 §5.1 admits only HEADERS and PRIORITY on an idle stream, so
    /// anything else on one is a connection error. This is told apart from a
    /// closed stream by the identifier alone, since every identifier below
    /// the highest each end has used is spent.
    pub fn idle_stream(&self, stream_id: StreamID) -> bool {
        if self.ours(stream_id) { stream_id.0 >= self.next_stream_id } else { stream_id.0 > self.highest_peer_stream_id }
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

    /// Queues a GOAWAY naming `last_stream_id`, or the last stream an earlier
    /// one named if that was lower: RFC 9113 §6.8 has the identifier never
    /// rise, since the peer may already have retried what was above it.
    fn say_goodbye(&mut self, last_stream_id: u64, error_code: u32) {
        self.goaway_last = if self.goaway_sent { self.goaway_last.min(last_stream_id) } else { last_stream_id };
        self.goaway_sent = true;
        self.queue(&Frame::GoAway { last_stream_id: StreamID(self.goaway_last), error_code, debug_data: Vec::new() });
    }

    /// Queues the GOAWAY a connection error calls for, and fails every stream.
    ///
    /// One goes out even after the GOAWAY of an orderly wind-down, which said
    /// nothing of the error (RFC 9113 §6.8 allows several).
    ///
    /// RFC 9113 §5.4.1: GOAWAY goes out with the error code the failure
    /// calls for — the one [`H2Session::fault`] recorded, or the one the kind
    /// of error implies — naming the last stream that may have been
    /// processed. A failure of the transport itself has no one to tell, so
    /// nothing is queued for it. Returns whether a GOAWAY was queued.
    ///
    /// A deadline that passed is no error of the peer's, and its GOAWAY says
    /// `NO_ERROR`: §6.8 has one sent before any close, so that the peer knows
    /// which requests it may send again. One that passed because the peer
    /// takes no output gets none, since it would only wait behind the rest.
    ///
    /// The last stream named is the last one a receiver may have: a message
    /// handed over is there to be taken, and acted on, until the receiver
    /// reaches the error behind it.
    pub fn abandon(&mut self, error: &Error) -> bool {
        let implied = match error {
            Error::Protocol(_) => Some(Code::PROTOCOL_ERROR),
            Error::Limit(_) => Some(Code::ENHANCE_YOUR_CALM),
            Error::Timeout(_) if self.out.is_empty() => Some(Code::NO_ERROR),
            _ => None,
        };

        let queued = match self.failure.take().or(implied) {
            Some(error_code) => {
                self.say_goodbye(self.delivered_peer_stream_id.max(self.offered_peer_stream_id), error_code);
                true
            }
            None => false,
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

        let last_stream_id = StreamID(self.delivered_peer_stream_id);
        self.say_goodbye(last_stream_id.0, Code::NO_ERROR);

        // A stream the peer opened that no receiver took was not processed,
        // and GOAWAY just said so: it is refused, so the peer retries it
        // rather than waiting on it.
        let unprocessed: Vec<StreamID> =
            self.streams.keys().copied().filter(|stream_id| self.peer_initiated(*stream_id) && stream_id.0 > last_stream_id.0).collect();
        for stream_id in unprocessed {
            self.reset(stream_id, Code::REFUSED_STREAM);
        }
    }

    /// Resets every stream of the peer's that still waits for the end of its
    /// response, once nobody is left who could send it.
    ///
    /// The request was taken, so the peer is not told it may send it again:
    /// `INTERNAL_ERROR`, as for a handler that ends without answering.
    pub fn leave_unanswered(&mut self) {
        let ending = |outgoing: Option<&Outgoing>| matches!(outgoing, Some(Outgoing::Data { end_stream: true, .. } | Outgoing::Trailers { .. }));
        let unanswered: Vec<StreamID> = self
            .streams
            .iter()
            .filter(|(stream_id, stream)| self.peer_initiated(**stream_id) && stream.state.sendable() && !ending(stream.outgoing.back()))
            .map(|(stream_id, _)| *stream_id)
            .collect();

        for stream_id in unanswered {
            self.reset(stream_id, Code::INTERNAL_ERROR);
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
        self.closed_streams = 0;

        self.sending.clear();
        self.undelivered.clear();
        self.draining.clear();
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
    /// Every [`H2Limits::progress_octets`] of payload — received or sent,
    /// since a peer's WINDOW_UPDATE frames are what this end's sending costs
    /// it — buys back one frame counted by [`H2Session::idle`]. Octets below
    /// that carry over to the next call rather than being lost, so a stream
    /// of small DATA frames earns its keep as surely as one large one.
    pub fn progress(&mut self, octets: u64) {
        self.progress = self.progress.saturating_add(octets);

        let per_refund = self.limits.progress_octets.max(1);
        let refund = self.progress / per_refund;
        self.progress %= per_refund;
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

        // Before the peer has applied a smaller window, its streams start at
        // 65,535 (see `H2Session::initial_receive_window`) and stay above the
        // target, so no credit is owed until it has.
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
            self.closed_streams -= usize::from(stream.state == StreamState::Closed);
            self.held = self.held.saturating_sub(stream.early.len() as u64);

            if let Some(feed) = stream.feed.take() {
                feed.fail(make());
                self.draining.insert(stream_id, feed);
                self.drain_gone(stream_id);
            }
            stream.fail(make);
        }
    }

    /// Drops a stream if it has finished, so its state is not held forever.
    ///
    /// A stream whose message has not been handed over, or whose body a
    /// reader is still taking, has not finished for this purpose: the body's
    /// octets still count until they are read. A stream that finishes here
    /// ended as it should, both sides closed without a reset, and gives one
    /// back to the budget [`H2Session::spend_reset`] draws on.
    fn retire(&mut self, stream_id: StreamID) {
        let finished = self.streams.get(&stream_id).is_some_and(|stream| {
            stream.state == StreamState::Closed
                && stream.pending.is_none()
                && stream.outgoing.is_empty()
                && stream.feed.as_ref().is_none_or(|feed| feed.queued() == 0)
        });

        if finished && let Some(stream) = self.streams.remove(&stream_id) {
            self.closed_streams -= 1;
            self.premature_resets = self.premature_resets.saturating_sub(1);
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
        let mut chunks = block.chunks(self.send_frame_size());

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

    /// The error a send on a stream that is no longer open gets: the code
    /// the peer reset it with, when it did, and STREAM_CLOSED otherwise.
    fn closed(&self, stream_id: StreamID) -> Error {
        match self.peer_reset_code(stream_id) {
            Some(code) => Error::stream(stream_id, u64::from(code), format!("the peer reset the stream with error code {code:#x}")),
            None => Self::gone(stream_id),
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
    /// Handles waiting for the peer's first SETTINGS frame.
    announcing: Vec<oneshot::Sender<Settings>>,
    /// Reserved streams taken on since `open` was last published, let go
    /// of once it has been.
    unreserved: u64,
}

/// What woke an [`H2Driver`].
enum Event {
    Written(std::io::Result<Option<usize>>),
    Read(Result<bool, Error>),
    Command(Option<Command>),
    Marked,
    ReadTimeout,
    WriteTimeout,
    Keepalive,
}

/// What the handles of one connection share with its driver.
#[derive(Debug)]
struct Shared {
    /// Cleared once the connection can carry no new exchange.
    reusable: AtomicBool,
    /// Octets of bodies handed over whole that a receiver has since taken,
    /// for the driver to pass to [`H2Session::release`].
    released: crate::helpers::sync::Counter,
    /// The highest stream the peer opened whose message a receiver took.
    taken: crate::helpers::sync::Counter,
    /// How many streams the session holds open, as of the driver's last
    /// pass: [`H2Session::open_streams`].
    open: crate::helpers::sync::Counter,
    /// How many streams this end may open at once, as of the driver's last
    /// pass: [`H2Session::local_stream_ceiling`].
    ceiling: crate::helpers::sync::Counter,
    /// Streams handles have reserved ([`H2Connection::reserve`]) that are
    /// not yet counted in `open`.
    reserved: crate::helpers::sync::Counter,
    /// The last [`Command::Request`]'s ticket given out.
    tickets: crate::helpers::sync::Counter,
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

                self.turn_away().await;

                // A client still taking the last response goes on sending
                // WINDOW_UPDATE for it, and a socket that is gone answers
                // that with a reset, which cuts the response short.
                if self.session.role().is_server() {
                    Box::pin(self.linger()).await;
                }
            }
            Err(error) => {
                let queued = self.session.abandon(&error);
                let _ = self.events.send(Delivery::Failed(error));

                if queued {
                    self.shutdown().await;
                }
                self.turn_away().await;

                if queued {
                    // Boxed: lingering reads into room of its own, which in
                    // line would be carried by every connection's task for
                    // its whole life to serve the rare one that fails.
                    Box::pin(self.linger()).await;
                }
            }
        }
    }

    /// Lets go of whoever waits on the connection, which is over: a receiver
    /// learns that nothing more will come, and every command that came too
    /// late to be acted on is turned away. A request is told it was never
    /// sent, and whoever waits on another sees its answer dropped.
    ///
    /// Ahead of [`H2Driver::linger`], whose length is the peer's to choose:
    /// nobody is to wait for a peer that goes on sending to a connection that
    /// has ended.
    ///
    /// Dropping the receiver instead would not do: a command whose sender had
    /// its permit before the receiver went is left in the channel, which lasts
    /// as long as any handle does, and the handle waiting on that very command
    /// is one of them, so it would wait for ever. `recv` on a closed channel
    /// returns `None` only once no permit is outstanding.
    async fn turn_away(&mut self) {
        drop(std::mem::replace(&mut self.events, mpsc::unbounded_channel().0));
        self.commands.close();
        while let Some(command) = self.commands.recv().await {
            if let Command::Request { head, .. } = command
                && head.stream_id.is_none()
            {
                let _ = head.reply.send(Err(H2Session::unsent()));
            }
        }
    }

    /// Takes in what the peer sent before it stopped taking output, on a
    /// client whose write has failed.
    ///
    /// A server that goes away closes the transport once its GOAWAY is out, so
    /// a request written meanwhile fails while the GOAWAY, which says that the
    /// server did not process it (RFC 9113 §6.8), still waits to be read. Held
    /// to [`H2Limits::linger_timeout`], and to [`common::Linger::QUIET`] with
    /// nothing arriving.
    async fn hear_out(&mut self) {
        let limits = self.session.limits();
        if !self.session.role().is_client() || !sync::Timeout::armed(limits.linger_timeout) {
            return;
        }

        let _ = sync::Timeout::within(limits.linger_timeout, async {
            while self.session.process().is_ok() && matches!(self.session.input().fill(&mut self.reader, common::Linger::QUIET).await, Ok(true)) {}
        })
        .await;
        self.session.deliver();
        let events = &self.events;
        self.session.take_deliveries(&mut |delivery| {
            let _ = events.send(delivery);
        });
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
        // Runs from the last input heard: past the interval a PING goes out,
        // and past the timeout after that the peer is taken to be gone. Any
        // input at all puts it back to the interval.
        let keepalive_interval = sync::Timeout::duration(limits.keepalive_interval);
        let keepalive = tokio::time::sleep(keepalive_interval.unwrap_or(std::time::Duration::ZERO));
        tokio::pin!(read_deadline, write_deadline, keepalive);
        let mut read_armed = false;
        let mut write_armed = false;
        let mut pinged = false;
        // Whether every handle has gone, and been acted on. The channel says
        // it is closed as soon as the last one goes, before that.
        let mut orphaned = false;

        loop {
            if let Err(error) = self.session.process() {
                // A response that arrived whole ahead of the fault is a
                // client's all the same. A server hands over no request it
                // could not answer.
                if self.session.role().is_client() {
                    self.session.deliver();
                    let events = &self.events;
                    self.session.take_deliveries(&mut |delivery| {
                        let _ = events.send(delivery);
                    });
                }
                return Err(error);
            }
            self.session.deliver();
            let events = &self.events;
            self.session.take_deliveries(&mut |delivery| {
                let _ = events.send(delivery);
            });

            self.session.release(self.shared.released.swap(0));

            if !self.announcing.is_empty()
                && let Some(settings) = self.session.settings_announced()
            {
                for reply in self.announcing.drain(..) {
                    let _ = reply.send(settings);
                }
            }

            while let Ok(command) = self.commands.try_recv() {
                if let Some(reply) = self.apply(command) {
                    closing.push(reply);
                }
            }

            self.session.take_marked();
            self.session.send_queued();

            if self.session.role().is_client() && !self.session.openable() {
                self.shared.reusable.store(false, Ordering::Relaxed);
            }

            self.shared.open.swap(self.session.open_streams() as u64);
            self.shared.ceiling.swap(self.session.local_stream_ceiling() as u64);
            // Only now that `open` counts them: a reader adding the two never
            // sees a reserved stream in neither.
            self.shared.reserved.sub(std::mem::take(&mut self.unreserved));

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

            let reading = !self.session.output_choked() && !self.session.input().eof();
            let writing = output || !flushed;

            // A deadline runs only while the connection is waiting on the
            // peer for something: an idle connection waits for its next
            // request as long as whoever receives on it cares to. Input this
            // end has stopped reading is not the peer's delay.
            let awaiting = reading && self.session.awaiting_peer();
            if awaiting
                && !read_armed
                && let Some(deadline) = sync::Timeout::deadline(limits.read_timeout)
            {
                read_deadline.as_mut().reset(deadline);
                read_armed = true;
            }
            read_armed &= awaiting;

            if output
                && !write_armed
                && let Some(deadline) = sync::Timeout::deadline(limits.write_timeout)
            {
                write_deadline.as_mut().reset(deadline);
                write_armed = true;
            }
            write_armed &= output;

            let event = {
                let (input, out) = self.session.io();
                let (reader, writer) = (&mut self.reader, &mut self.writer);

                // Not biased: a peer that takes a long body as fast as it is
                // written leaves the write always ready, and a write always
                // tried first would keep everything else waiting until the
                // body had gone out.
                let working = async {
                    tokio::select! {
                        written = Self::write_or_flush(writer, out), if writing => Event::Written(written),
                        read = input.fill(reader, 0.0), if reading => Event::Read(read),
                        command = self.commands.recv(), if !orphaned => Event::Command(command),
                        () = self.signal.marked() => Event::Marked,
                    }
                };

                // Biased: after the process was paused, input that arrived
                // meanwhile and the deadline for it are both ready.
                tokio::select! {
                    biased;

                    event = working => event,
                    () = &mut read_deadline, if read_armed => Event::ReadTimeout,
                    () = &mut write_deadline, if write_armed => Event::WriteTimeout,
                    () = &mut keepalive, if keepalive_interval.is_some() => Event::Keepalive,
                }
            };

            match event {
                Event::Written(written) => {
                    let written = match written {
                        Ok(written) => written,
                        Err(error) => {
                            Box::pin(self.hear_out()).await;
                            return Err(error.into());
                        }
                    };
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

                    if let Some(deadline) = sync::Timeout::deadline(limits.keepalive_interval) {
                        keepalive.as_mut().reset(deadline);
                        pinged = false;
                    }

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
                // or answer one taken already, so the connection goes away
                // once what is on its way out has gone.
                Event::Command(None) => {
                    orphaned = true;
                    self.session.taken(self.shared.taken.load());
                    self.session.go_away();
                    self.session.leave_unanswered();
                }

                Event::Marked => {}

                Event::ReadTimeout => {
                    return Err(Error::Timeout(format!("no input arrived within {} seconds", limits.read_timeout)));
                }

                Event::WriteTimeout => {
                    return Err(Error::Timeout(format!("the peer took no output within {} seconds", limits.write_timeout)));
                }

                Event::Keepalive if pinged => {
                    return Err(Error::Timeout(format!("the peer did not answer a keepalive PING within {} seconds", limits.keepalive_timeout)));
                }

                Event::Keepalive => {
                    self.session.ping();
                    pinged = true;
                    // Without a timeout it waits as long as it takes: only
                    // input sets it again.
                    let deadline = sync::Timeout::deadline(limits.keepalive_timeout);
                    keepalive.as_mut().reset(deadline.unwrap_or_else(|| tokio::time::Instant::now() + sync::Timeout::FOREVER));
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
        self.session.taken(self.shared.taken.load());

        match command {
            Command::Describe { stream_id, reply } => {
                let _ = reply.send(self.session.describe(stream_id));
            }
            Command::Head(head) => {
                self.unreserved += u64::from(head.reserved);
                self.session.head(*head);
            }
            Command::Request { head, ticket, sent } => {
                self.unreserved += u64::from(head.reserved);
                self.session.request(*head, ticket, sent);
            }
            Command::Data { stream_id, data, end_stream, reply } => self.session.data(stream_id, data, end_stream, reply),
            Command::Trailers { stream_id, fields, reply } => self.session.trailers(stream_id, fields, reply),
            Command::Watch { stream_id, gone } => self.session.watch(stream_id, gone),
            Command::Reset { stream_id, code } => {
                if self.session.stream(stream_id).is_some() {
                    self.session.reset(stream_id, code);
                }
            }
            Command::Withdraw { ticket } => self.session.withdraw(ticket),
            Command::Prioritize { stream_id, priority, reply } => {
                let _ = reply.send(self.session.prioritize(stream_id, priority));
            }
            Command::Status { reply } => {
                let _ = reply.send(self.session.status());
            }
            Command::Settings { reply } => match self.session.settings_announced() {
                Some(settings) => {
                    let _ = reply.send(settings);
                }
                None => self.announcing.push(reply),
            },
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

    /// Reads and discards what the peer still sends after the last frame,
    /// for at most [`H2Limits::linger_timeout`]; see [`common::Linger`].
    ///
    /// What a reset would take from the peer is the GOAWAY it had not yet
    /// read, so that it sees "connection reset" instead of the error code
    /// that explains why (RFC 9113 §5.4.1, and the GOAWAY RFC 9113 §6.8 says
    /// a connection SHOULD always end with), or the end of a response.
    async fn linger(&mut self) {
        let limits = self.session.limits();

        common::Linger::drain(&mut self.reader, limits.linger_timeout).await;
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
pub struct H2Connection {
    commands: mpsc::Sender<Command>,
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
    /// Set while this handle holds a reserved stream
    /// ([`H2Connection::reserve`]) it has not opened yet.
    reservation: AtomicBool,
}

impl Clone for H2Connection {
    /// Another handle on the same connection. A reserved stream stays with
    /// the handle it was reserved for.
    fn clone(&self) -> Self {
        Self {
            commands: self.commands.clone(),
            events: self.events.clone(),
            shared: self.shared.clone(),
            signal: self.signal.clone(),
            role: self.role,
            id: self.id.clone(),
            client: self.client,
            limits: self.limits,
            request_finalizer: self.request_finalizer.clone(),
            response_finalizer: self.response_finalizer,
            security: self.security.clone(),
            reservation: AtomicBool::new(false),
        }
    }
}

/// A reserved stream on its way to the driver, given back when it is dropped
/// still `held`.
struct Reservation<'a> {
    shared: &'a Shared,
    held: bool,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if self.held {
            self.shared.reserved.sub(1);
        }
    }
}

impl Drop for H2Connection {
    /// Gives back a reserved stream the handle never opened.
    fn drop(&mut self) {
        if self.reservation.swap(false, Ordering::Relaxed) {
            self.shared.reserved.sub(1);
        }
    }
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

        let (commands, receiver) = mpsc::channel(limits.command_backlog.max(1) as usize);
        let (events, deliveries) = mpsc::unbounded_channel();
        let ceiling = u64::from(limits.max_concurrent_streams);
        let shared = Arc::new(Shared {
            reusable: AtomicBool::new(true),
            released: crate::helpers::sync::Counter::new(0),
            taken: crate::helpers::sync::Counter::new(0),
            open: crate::helpers::sync::Counter::new(0),
            ceiling: crate::helpers::sync::Counter::new(ceiling),
            reserved: crate::helpers::sync::Counter::new(0),
            tickets: crate::helpers::sync::Counter::new(0),
        });

        let (reader, writer) = tokio::io::split(transport);
        let driver = H2Driver {
            session,
            reader,
            writer,
            commands: receiver,
            events,
            signal: signal.clone(),
            shared: shared.clone(),
            announcing: Vec::new(),
            unreserved: 0,
        };
        tokio::spawn(driver.run());

        Self {
            commands,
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
            reservation: AtomicBool::new(false),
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
        let (reply, answer) = oneshot::channel();
        self.command(Command::Settings { reply }).await?;
        answer.await.map_err(|_| Error::Closed)
    }

    /// How many streams the connection holds open, as the driver last
    /// counted them: requests waiting on a response, and responses whose
    /// body is still arriving.
    ///
    /// Read without waiting on the driver, so it may trail a stream opened
    /// or closed a moment ago; [`H2Connection::status`] asks the driver.
    pub fn open_streams(&self) -> usize {
        usize::try_from(self.shared.open.load()).unwrap_or(usize::MAX)
    }

    /// How many streams this end may have open at once: the peer's
    /// `SETTINGS_MAX_CONCURRENT_STREAMS` (RFC 9113 §6.5.2) once it has
    /// arrived, [`Limits::max_concurrent_streams`] before. Read as
    /// [`H2Connection::open_streams`] is.
    pub fn stream_ceiling(&self) -> usize {
        usize::try_from(self.shared.ceiling.load()).unwrap_or(usize::MAX)
    }

    /// Whether `other` is a handle on the same connection as this one —
    /// one made from it by `clone`, or the one it was made from.
    pub fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.shared, &other.shared)
    }

    /// A handle on this connection holding a stream reserved for the next
    /// request it sends, or `None` when the open and reserved streams
    /// already reach [`H2Connection::stream_ceiling`] or the connection
    /// takes no new streams.
    ///
    /// This is how several tasks share one connection without opening more
    /// streams than the peer allows (RFC 9113 §5.1.2): each takes a
    /// reservation before it sends, and the reservation turns into an open
    /// stream as the request goes out, or is given back when the handle is
    /// dropped unused. A stream counts once, as reserved or as open, never
    /// both and never neither. Reservations taken from separate threads at
    /// once may overshoot the ceiling by the few that race; the stream
    /// opened past it then fails locally rather than reaching the peer.
    pub fn reserve(&self) -> Option<Self> {
        let taken = self.open_streams().saturating_add(usize::try_from(self.shared.reserved.load()).unwrap_or(usize::MAX));
        if !Connection::reusable(self) || taken >= self.stream_ceiling() {
            return None;
        }

        self.shared.reserved.add(1);
        let handle = self.clone();
        handle.reservation.store(true, Ordering::Relaxed);
        Some(handle)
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

    /// Changes where a stream stands in line (RFC 9218).
    ///
    /// A client sends a PRIORITY_UPDATE for one of its requests; a server
    /// reorders its response on the stream. Returns whether anything changed
    /// or was sent, as [`H2Session::prioritize`] says.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] once the connection has shut, and
    /// [`Error::Invalid`] as [`H2Session::prioritize`] does.
    pub async fn prioritize(&self, stream_id: StreamID, priority: Priority) -> Result<bool, Error> {
        let (reply, answer) = oneshot::channel();
        self.command(Command::Prioritize { stream_id, priority, reply }).await?;
        answer.await.map_err(|_| Error::Closed)?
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
            Some(Delivery::Message(message)) => {
                let mut message = *message;
                self.release(&message);
                self.stamp(&mut message)?;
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

        match self.transmit(message).await {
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
    /// The response is returned as soon as it arrives, even when a streamed
    /// request body has not all been sent: RFC 9113 §8.1 lets a server answer
    /// before the request ends, and a stream carries both ways at once (§5).
    /// The rest of the body then goes on being sent on a task of its own
    /// until it ends, the stream is reset, the connection closes, or
    /// [`H2Limits::send_timeout`] passes from when the response was handed
    /// over. A body that fails, ends short of its length or runs out of time
    /// resets the stream, which the response's body then reports. Until that
    /// task has finished, it keeps the connection open as a handle would.
    ///
    /// # Errors
    ///
    /// As [`H2Connection::send_message`], and [`Error::Stream`] when the
    /// response failed or the peer refused the stream.
    ///
    /// # Cancellation
    ///
    /// Dropped before the response, it resets the stream with `CANCEL`, so
    /// the peer stops working on it and the stream is free for another.
    pub async fn request(&self, message: Message) -> Result<Message, Error> {
        let (responder, mut response) = oneshot::channel();
        let ticket = self.shared.tickets.add(1).wrapping_add(1);
        let mut withdraw = self.withdraw(ticket);
        let (_, sending) = self.start(message, Some(responder), ticket).await?;

        let response = match sending {
            None => response.await,
            Some(mut sending) => tokio::select! {
                // A response and a failed send that are both in hand: the
                // response stands (RFC 9113 §8.1), and the send has nothing
                // left to do.
                biased;
                response = &mut response => {
                    // The rest of the send is held to a send deadline of its
                    // own, as `Connection::send` is: a peer that stops
                    // granting credit would otherwise keep the stream, and
                    // the connection, open for as long as the task waited.
                    if matches!(response, Ok(Ok(_))) {
                        tokio::spawn(sync::Timeout::within(self.limits.send_timeout, sending));
                    }
                    response
                }
                sent = &mut sending => {
                    sent?;
                    response.await
                }
            },
        };

        // From here on the response's body answers for the stream.
        withdraw.disarm();
        let mut message = response.map_err(|_| Error::Closed)??;
        self.stamp(&mut message)?;
        Ok(message)
    }

    /// Turns one stream into a plain byte stream: octets read come from
    /// `inbound`, the body of the message that opened it, and octets written
    /// go out as DATA on it. A tunnel dropped before it was shut down resets
    /// the stream with `CANCEL`.
    ///
    /// The connection and its other streams carry on, which is what a
    /// `CONNECT` tunnel — and so WebSocket over HTTP/2 (RFC 8441) — needs.
    pub fn tunnel(&self, stream_id: StreamID, inbound: Option<IncomingBody>) -> H2Tunnel {
        let abandon = sync::SendOnDrop::new(self.commands.clone(), stream_id, |stream_id| Command::Reset { stream_id, code: Code::CANCEL });
        H2Tunnel { connection: self.clone(), stream_id, inbound, pending: Bytes::new(), writing: None, finished: false, abandon }
    }

    /// A guard that resets `stream_id` with `INTERNAL_ERROR` when it is
    /// dropped, unless it was disarmed.
    ///
    /// A send left part way — its future dropped at the send deadline, or the
    /// task answering the stream gone — must still end the stream, or the
    /// peer waits on it and it holds a concurrency slot for the life of the
    /// connection.
    pub fn abandon(&self, stream_id: StreamID) -> sync::SendOnDrop<Command, StreamID> {
        sync::SendOnDrop::new(self.commands.clone(), stream_id, |stream_id| Command::Reset { stream_id, code: Code::INTERNAL_ERROR })
    }

    /// A guard that gives up the request sent under `ticket` when it is
    /// dropped, unless it was disarmed; see [`Command::Withdraw`].
    fn withdraw(&self, ticket: u64) -> sync::SendOnDrop<Command, u64> {
        sync::SendOnDrop::new(self.commands.clone(), ticket, |ticket| Command::Withdraw { ticket })
    }

    /// [`Message::stamp`] and [`Message::decode_received`], the two steps
    /// every message this connection hands over takes.
    fn stamp(&self, message: &mut Message) -> Result<(), Error> {
        message.stamp(self.id.clone(), self.client, self.security.clone());
        if !self.limits.content_codings {
            return Ok(());
        }

        message.decode_received(self.role, self.limits.max_decompressed_body_size, self.limits.stream_chunk_size)
    }

    /// Tells the connection that a body it handed over whole has been taken,
    /// so it stops counting against [`Limits::max_connection_buffer_size`].
    fn release(&self, message: &Message) {
        if let Some(stream_id) = message.stream_id {
            self.shared.taken.raise(stream_id.0);
        }

        let Some(Body::Data(data)) = &message.body else {
            return;
        };

        if data.is_empty() {
            return;
        }

        self.shared.released.add(data.len() as u64);

        // Only to wake the driver; the stream need not still be open.
        if let Some(stream_id) = message.stream_id {
            self.signal.mark(stream_id);
        }
    }

    /// Hands a command to the connection.
    async fn command(&self, command: Command) -> Result<(), Error> {
        Self::order(&self.commands, command).await
    }

    /// Hands a command to the connection and waits for its answer.
    async fn call(&self, command: impl FnOnce(Reply) -> Command) -> Result<StreamID, Error> {
        Self::ask(&self.commands, command).await
    }

    /// [`H2Connection::command`] through `commands` alone, for a send that
    /// outlives the handle that started it.
    async fn order(commands: &mpsc::Sender<Command>, command: Command) -> Result<(), Error> {
        commands.send(command).await.map_err(|_| Error::Closed)
    }

    /// [`H2Connection::call`] through `commands` alone.
    async fn ask(commands: &mpsc::Sender<Command>, command: impl FnOnce(Reply) -> Command) -> Result<StreamID, Error> {
        let (reply, answer) = oneshot::channel();
        Self::order(commands, command(reply)).await?;
        answer.await.map_err(|_| Error::Closed)?
    }

    /// [`H2Connection::send_message`], leaving its errors as they are.
    ///
    /// Dropped part way, it resets the stream: what it had queued would
    /// otherwise wait on the peer's credit for the life of the connection.
    async fn transmit(&self, message: Message) -> Result<StreamID, Error> {
        let (stream_id, sending) = match message.stream_id {
            Some(stream_id) => {
                let mut abandon = self.abandon(stream_id);
                let started = self.start(message, None, 0).await;
                abandon.disarm();
                started?
            }
            None => {
                let ticket = self.shared.tickets.add(1).wrapping_add(1);
                let mut withdraw = self.withdraw(ticket);
                let started = self.start(message, None, ticket).await;
                withdraw.disarm();
                started?
            }
        };

        if let Some(sending) = sending {
            sending.await?;
        }

        Ok(stream_id)
    }

    /// Writes a message's field section, with whatever of its body is in
    /// hand, and returns the stream it went out on and the [`Sending`] that
    /// sends the rest: a streamed body, or, with a `responder`, one in hand,
    /// since the response may come before the peer has given credit for it.
    async fn start(&self, message: Message, responder: Option<Responder>, ticket: u64) -> Result<(StreamID, Option<Sending>), Error> {
        let mut message = message;
        self.request_finalizer.finalize_with(self.role, self.limits.content_codings, &mut message);
        self.response_finalizer.finalize(self.role, self.security.secure, &mut message);

        // Checked before a stream is opened or anything written, so a refused
        // trailer section leaves nothing half sent and no stream behind.
        if let Some(trailers) = &message.trailers {
            common::Fields::check_trailers(trailers)?;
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
        message.compress_with(if message.is_response() { described.accepted } else { None }, &self.limits.encoder)?;

        // A message that ends at its field section carries neither DATA nor a
        // trailer section, whatever the caller attached — RFC 9112 §6.3 for
        // the `HEAD` case, and the status itself for the rest.
        let framed = !message.is_bodyless(described.method);

        message.measure_stream()?;
        message.check_length(framed)?;
        let reader = message.take_stream(self.limits.stream_chunk_size)?.filter(|_| framed);

        let fields = common::Fields::of(&message)?;

        let data = message.body.take().and_then(|body| body.inline()).filter(|data| framed && !data.is_empty());
        let trailers = message.trailers.take().filter(|trailers| framed && !trailers.is_empty()).map(|trailers| trailers.fields().to_vec());

        let carried = if message.is_request() { message.method } else { described.method };
        let open = message.opens_tunnel(carried) || message.is_informational();

        let streamed = reader.is_some();
        let (trailers, later) = if streamed { (None, trailers) } else { (trailers, None) };

        let (sent, framed) = match responder.is_some() && data.is_some() {
            true => {
                let (sent, framed) = oneshot::channel();
                (Some(sent), Some(framed))
            }
            false => (None, None),
        };

        // The handle's reservation goes with the command, and the driver
        // lets go of it once the command is its to act on. Until then it is
        // this send's to give back, should the send be dropped as it waits
        // for room.
        let reserved = message.stream_id.is_none() && self.reservation.swap(false, Ordering::Relaxed);
        let mut reservation = Reservation { shared: &self.shared, held: reserved };

        let head = Head {
            stream_id: message.stream_id,
            method: message.method.filter(|_| message.is_request()),
            fields,
            data,
            trailers,
            streamed,
            open,
            interim: message.interim.take().filter(|_| responder.is_some() && message.is_request()),
            responder,
            reserved,
            reply: oneshot::channel().0,
        };

        let opens = head.stream_id.is_none() && self.role.is_client();
        let (reply, answer) = oneshot::channel();
        if let Err(closed) = self.command(Command::Request { head: Box::new(Head { reply, ..head }), ticket, sent }).await {
            return Err(if opens { H2Session::unsent() } else { closed });
        }
        reservation.held = false;
        let stream_id = answer.await.map_err(|_| Error::Closed)??;

        let sending = framed.map(|framed| -> Sending {
            let abandon = self.abandon(stream_id);
            let role = self.role;

            Box::pin(async move {
                let mut abandon = abandon;
                Self::body_ended(role, framed.await.map_err(|_| Error::Closed)?)?;
                abandon.disarm();
                Ok(())
            })
        });

        let sending = sending.or_else(|| {
            reader.map(|reader| -> Sending {
                // Whatever ends the body other than its own end — the deadline
                // dropping the send, say, even before it was first polled —
                // resets the stream.
                let abandon = self.abandon(stream_id);
                let commands = self.commands.clone();
                let role = self.role;

                Box::pin(async move {
                    let mut abandon = abandon;
                    Self::send_stream(&commands, role, stream_id, reader, later, open).await?;
                    abandon.disarm();
                    Ok(())
                })
            })
        });

        Ok((stream_id, sending))
    }

    /// What the end of sending a body says of the send.
    ///
    /// RFC 9113 §8.1: a server that has answered without needing the rest of
    /// the request asks for no more with NO_ERROR. That ends the body, not the
    /// exchange; the response stands. Only a server may say so: a client that
    /// resets a response midway has cut it short.
    fn body_ended(role: Role, result: Result<StreamID, Error>) -> Result<(), Error> {
        match result {
            Ok(_) => Ok(()),
            Err(Error::Stream { code, .. }) if role.is_client() && code == Code::NO_ERROR as u64 => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Sends a streamed body as DATA, a piece at a time, after its HEADERS.
    ///
    /// Each piece is handed over only once the connection has framed the one
    /// before, so the peer's flow control paces how fast the source is read
    /// and about two pieces are held at a time. The body ends with a
    /// trailer section when there is one: `trailers`, followed by the one
    /// the source ended with ([`BodyReader::end_trailers`]). Once the stream is gone — reset by
    /// either end, or the connection closed — the source is not read again.
    ///
    /// # Errors
    ///
    /// When the source fails or ends short of its length, the stream is reset
    /// with `INTERNAL_ERROR`, so the peer sees an incomplete message rather
    /// than a short one, and [`Error::Stream`] is returned; the connection
    /// itself carries on. A stream gone before the body ended returns why,
    /// as [`Error::Stream`] or [`Error::Closed`] — except a server's
    /// `NO_ERROR` to a client (RFC 9113 §8.1), which ends the body cleanly.
    async fn send_stream(
        commands: &mpsc::Sender<Command>,
        role: Role,
        stream_id: StreamID,
        reader: crate::types::BodyReader,
        trailers: Option<Vec<HeaderField>>,
        open: bool,
    ) -> Result<(), Error> {
        let mut reader = reader;

        let ended = |result: Result<StreamID, Error>| Self::body_ended(role, result);

        // A stream reset while the source has nothing to give is not left
        // waiting on the source, which may never give anything again.
        let (gone, mut stopped) = oneshot::channel();
        Self::order(commands, Command::Watch { stream_id, gone }).await?;

        loop {
            let piece = tokio::select! {
                biased;
                failure = &mut stopped => return ended(Err(failure.unwrap_or(Error::Closed))),
                piece = reader.next(true) => piece,
            };

            match piece {
                Ok(Piece::Data(data)) => match Self::ask(commands, |reply| Command::Data { stream_id, data, end_stream: false, reply }).await {
                    Ok(_) => {}
                    failed => return ended(failed),
                },
                Ok(_) => break,
                Err(error) => {
                    let _ = Self::order(commands, Command::Reset { stream_id, code: Code::INTERNAL_ERROR }).await;
                    return Err(Error::stream(stream_id, Code::INTERNAL_ERROR as u64, format!("the body could not be read: {error}")));
                }
            }
        }

        // The message's own section, then the one the source ended with.
        let held = trailers.map(|fields| {
            fields.into_iter().fold(crate::types::Headers::new(), |mut held, field| {
                held.append(field.name, field.value);
                held
            })
        });
        let trailers = reader.end_trailers(held).map(|trailers| trailers.fields().to_vec());

        ended(match trailers {
            Some(fields) => Self::ask(commands, |reply| Command::Trailers { stream_id, fields, reply }).await,
            None if !open => Self::ask(commands, |reply| Command::Data { stream_id, data: Bytes::new(), end_stream: true, reply }).await,
            None => Ok(stream_id),
        })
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
        self.security.clone()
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
    /// Resets the stream unless this end's side of it was ended.
    abandon: sync::SendOnDrop<Command, StreamID>,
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
        if self.finished && outcome.is_ok() {
            self.abandon.disarm();
        }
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
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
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

        // Polled once, so that what was written is on its way without a
        // flush, as on any transport. Whether it went out is for the next
        // call to wait for.
        if let std::task::Poll::Ready(Err(error)) = this.poll_written(context) {
            return std::task::Poll::Ready(Err(error));
        }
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
