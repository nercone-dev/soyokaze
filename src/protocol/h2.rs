//! HTTP/2.
//!
//! Many concurrent streams over one connection, framed as fixed nine-octet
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
//! Several counters here exist only to blunt floods that cost the server far
//! more than the peer: [`Limits::max_premature_resets`] against rapid reset,
//! and [`Limits::max_idle_frames`] against frames that never advance a stream.
//!
//! [`hpack`]: crate::helpers::hpack

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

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
    /// In bytes, the buffered output size at which a body write flushes.
    pub output_high_water: u64,
    /// In bytes, the largest HPACK encoder table this end will keep.
    pub max_encoder_table_size: u64,
    /// In bytes, how much room each read from the transport is given.
    pub read_chunk_size: u64,
    /// In bytes, the buffer size above which an idle connection gives memory back.
    pub idle_capacity: u64,
    /// In seconds, how long one read may wait (0 waits forever).
    pub read_timeout: f64,
    /// In seconds, how long one write may wait (0 waits forever).
    pub write_timeout: f64,
    /// In seconds, how long one whole message may take to arrive (0 waits forever).
    pub receive_timeout: f64,
    /// In seconds, how long one whole message may take to send (0 waits forever).
    pub send_timeout: f64,
    /// In seconds, how long closing after a connection error keeps reading
    /// and discarding what the peer still sends (0 does not linger).
    ///
    /// See [`H2Connection::linger`]: a socket closed with unread input is
    /// reset, and the reset can overtake the GOAWAY that explains it.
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
            idle_capacity: limits.idle_capacity,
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

use crate::helpers::compression::Compression;
use crate::helpers::fields::HeaderField;
use crate::helpers::hpack::{Decoder as HPACKDecoder, Encoder as HPACKEncoder};
use crate::models::{Body, ConnectionID, Limits, Message, Method, Role, StreamID, Version};
use crate::tls::Security;
use crate::protocol::base::{Connection, Stream};
use crate::protocol::common::{self, Buffer, Error};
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

/// One stream within an HTTP/2 connection.
///
/// Holds the message being assembled and the two flow control windows, which
/// are signed because a shrinking `SETTINGS_INITIAL_WINDOW_SIZE` can push the
/// send window legitimately below zero.
pub struct H2Stream {
    id: StreamID,
    state: StreamState,

    window_local: i64,
    window_remote: i64,

    head: u64,
    body: BytesMut,
    headers: Option<Message>,
    method: Option<Method>,
    accepted: Option<Compression>,

    final_head: bool,
    tunnel: bool,
    expected: Option<u64>,

    pending_reset: Option<u64>,
    resets: Arc<AtomicBool>,
}

impl H2Stream {
    /// An idle stream with the given starting windows.
    ///
    /// `resets` is the connection's flag saying some stream has asked to be
    /// reset; see [`H2Connection::flush_resets`].
    pub fn new(id: StreamID, window_local: i64, window_remote: i64, resets: Arc<AtomicBool>) -> Self {
        Self {
            id,
            state: StreamState::Idle,
            window_local,
            window_remote,
            head: 0,
            body: BytesMut::new(),
            headers: None,
            method: None,
            accepted: None,
            final_head: false,
            tunnel: false,
            expected: None,
            pending_reset: None,
            resets,
        }
    }

    /// Where the stream is in its lifetime.
    pub fn state(&self) -> StreamState {
        self.state
    }

    /// The best coding the request on this stream said it would take.
    ///
    /// Set when the request arrives, and read when the response goes out, so
    /// that [`Compression::Auto`] settles on something the peer can read.
    pub fn accepted(&self) -> Option<Compression> {
        self.accepted
    }

    /// How many octets of message have arrived, compressed head and body alike.
    ///
    /// This is what [`Limits::max_message_size`] is checked against.
    pub fn received(&self) -> u64 {
        self.head + self.body.len() as u64
    }

    /// The credit the peer has left to send on this stream.
    pub fn window_local(&self) -> i64 {
        self.window_local
    }

    /// The credit this end has left to send on this stream.
    pub fn window_remote(&self) -> i64 {
        self.window_remote
    }

    /// Whether the peer's final field section has arrived.
    ///
    /// Informational responses come before it and do not count. Once it has
    /// arrived, the only field section the peer may still send is a trailer
    /// section, and that must end the stream.
    pub fn final_head(&self) -> bool {
        self.final_head
    }

    /// Whether the stream has become a `CONNECT` tunnel, which carries octets
    /// rather than a message and admits no further field section.
    pub fn tunnel(&self) -> bool {
        self.tunnel
    }

    /// The body length the peer's `Content-Length` declared, which the DATA
    /// it sends must add up to.
    pub fn expected(&self) -> Option<u64> {
        self.expected
    }
}

impl Stream for H2Stream {
    fn id(&self) -> StreamID {
        self.id
    }

    async fn reset(&mut self, code: u64) {
        self.state = StreamState::Closed;
        self.pending_reset = Some(code);
        self.resets.store(true, Ordering::Relaxed);
    }
}

/// An HTTP/2 connection.
///
/// Many streams multiplexed over one transport. Frames are queued into an
/// output buffer and flushed together, so a message that spans several frames
/// costs one write rather than one per frame.
///
/// [`Connection::receive`] drives the whole connection, not just the stream a
/// caller is waiting on: it answers PING and SETTINGS, tracks flow control,
/// and hands back messages as they complete, whichever stream they arrived on.
pub struct H2Connection<T> {
    transport: T,
    role: Role,
    id: ConnectionID,
    client: Option<std::net::SocketAddr>,
    limits: H2Limits,
    buffer: Buffer,

    streams: common::StreamMap<StreamID, H2Stream>,

    hpack_encoder: HPACKEncoder,
    hpack_decoder: HPACKDecoder,

    settings_local: Settings,
    settings_remote: Settings,
    settings_received: bool,

    window_local: i64,
    window_remote: i64,

    next_stream_id: u64,
    highest_peer_stream_id: u64,
    /// The highest stream the peer opened whose message reached the caller,
    /// which is what GOAWAY names as possibly processed.
    delivered_peer_stream_id: u64,
    started: bool,
    goaway: Option<u32>,
    goaway_last: Option<StreamID>,
    goaway_sent: bool,
    ready: VecDeque<Message>,
    failures: VecDeque<Error>,
    dependency: Option<StreamID>,
    held: u64,
    out: BytesMut,
    block: Vec<u8>,
    gathered: Vec<u8>,
    fields: Vec<HeaderField>,

    resets: Arc<AtomicBool>,
    recent_resets: VecDeque<StreamID>,
    premature_resets: u32,
    idle_frames: u32,
    progress: u64,
    failure: Option<u32>,
    idle_checked: std::time::Instant,
    sending: bool,
    writing: bool,
    gathering: bool,
    poisoned: bool,
    request_finalizer: crate::finalizer::RequestFinalizer,
    response_finalizer: crate::finalizer::ResponseFinalizer,
    security: Security,
}

impl<T> H2Connection<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    /// The connection-level receive window this end keeps open, in octets.
    ///
    /// RFC 9113 §6.9.2 starts every connection window here, and this end never
    /// widens it: what it gives back is bounded instead by
    /// [`Limits::max_connection_buffer_size`]; see [`H2Connection::replenish`].
    pub const CONNECTION_WINDOW: u32 = Settings::DEFAULT_INITIAL_WINDOW_SIZE;

    /// How many octets of payload buy back one frame of the idle budget.
    ///
    /// See [`H2Connection::progress`]. A frame of control traffic costs this
    /// end about as much as this many octets of body, so a peer has to move
    /// that much data for each frame it is let off.
    pub const PROGRESS_OCTETS: u64 = 1024;

    /// How many frames of the idle budget each second of wall time buys back.
    ///
    /// See [`H2Connection::idle`]. Keepalive PINGs on a connection that is
    /// otherwise quiet — gRPC sends one every ten to thirty seconds — must
    /// not add up to a flood over hours, while a real flood arrives thousands
    /// of times faster than this and is still cut off.
    pub const IDLE_REFUNDS_PER_SECOND: u64 = 10;

    /// A connection over a transport nothing has been read from yet.
    ///
    /// The preface and the opening SETTINGS are not sent until the first
    /// [`H2Connection::start`], which every send and receive does for itself.
    pub fn new(transport: T, role: Role, id: ConnectionID, limits: impl Into<H2Limits>) -> Self {
        let limits = limits.into();
        Self::resume(transport, role, id, limits, Buffer::new())
    }

    /// A connection over a transport that has already been read from.
    ///
    /// This is what preface sniffing on a plaintext port needs: the octets
    /// read to recognise HTTP/2 are handed over rather than lost.
    ///
    /// `SETTINGS_MAX_HEADER_LIST_SIZE` is advertised as
    /// [`Limits::max_headers_size`], which is what the HPACK decoder is held
    /// to, so a peer is told the ceiling it will be refused past rather than
    /// discovering it.
    pub fn resume(transport: T, role: Role, id: ConnectionID, limits: impl Into<H2Limits>, buffer: Buffer) -> Self {
        let limits = limits.into();
        let settings_local = Settings {
            max_concurrent_streams: Some(limits.max_concurrent_streams),
            max_header_list_size: Some(limits.max_headers_size.min(u32::MAX as u64) as u32),
            ..Settings::default()
        };

        let mut hpack_encoder = HPACKEncoder::new();
        hpack_encoder.set_capacity_limit(limits.max_encoder_table_size as usize);

        let mut buffer = buffer;
        buffer.set_chunk_size(limits.read_chunk_size as usize);

        Self {
            transport,
            role,
            id,
            client: None,
            limits,
            buffer,
            streams: common::StreamMap::default(),
            hpack_encoder,
            hpack_decoder: HPACKDecoder::new(),
            settings_local,
            settings_remote: Settings::peer(),
            settings_received: false,
            window_local: Self::CONNECTION_WINDOW as i64,
            window_remote: Settings::DEFAULT_INITIAL_WINDOW_SIZE as i64,
            next_stream_id: if role.is_client() { 1 } else { 2 },
            highest_peer_stream_id: 0,
            delivered_peer_stream_id: 0,
            started: false,
            goaway: None,
            goaway_last: None,
            goaway_sent: false,
            ready: VecDeque::new(),
            failures: VecDeque::new(),
            dependency: None,
            held: 0,
            out: BytesMut::new(),
            block: Vec::new(),
            gathered: Vec::new(),
            fields: Vec::new(),
            resets: Arc::new(AtomicBool::new(false)),
            recent_resets: VecDeque::new(),

            premature_resets: 0,
            idle_frames: 0,
            progress: 0,
            failure: None,
            idle_checked: std::time::Instant::now(),
            sending: false,
            writing: false,
            gathering: false,
            poisoned: false,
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
    ///
    /// The counterpart of [`H2Connection::with_request_finalizer`], and for the
    /// same reason.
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
    ///
    /// A client connection is told none, and neither is one over a Unix
    /// socket, so [`Message::client`] stays absent on both.
    pub fn with_client(mut self, client: Option<std::net::SocketAddr>) -> Self {
        self.client = client;
        self
    }

    /// The settings this end advertised.
    pub fn settings_local(&self) -> &Settings {
        &self.settings_local
    }

    /// The settings the peer advertised.
    pub fn settings_remote(&self) -> &Settings {
        &self.settings_remote
    }

    /// The HPACK encoder for this direction.
    pub fn hpack_encoder(&self) -> &HPACKEncoder {
        &self.hpack_encoder
    }

    /// The HPACK decoder for the other direction.
    pub fn hpack_decoder(&self) -> &HPACKDecoder {
        &self.hpack_decoder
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

    /// One open stream, if it is still open.
    pub fn stream(&self, stream_id: StreamID) -> Option<&H2Stream> {
        self.streams.get(&stream_id)
    }

    /// One open stream, mutably.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the stream is no longer open.
    pub fn open_stream(&mut self, stream_id: StreamID) -> Result<&mut H2Stream, Error> {
        self.streams
            .get_mut(&stream_id)
            .ok_or_else(|| Error::Protocol(format!("stream {} is no longer open", stream_id.0)))
    }

    /// The error code the peer sent GOAWAY with, once it has.
    pub fn goaway(&self) -> Option<u32> {
        self.goaway
    }

    /// Whether the connection can no longer be trusted to carry anything.
    ///
    /// Set once a connection error has been raised, once a write to the
    /// transport has failed, and once something was abandoned part way that
    /// leaves the connection inconsistent when its future is dropped — by a
    /// timeout or by the caller:
    ///
    /// - a send, which may have encoded a field section the peer never saw or
    ///   left a stream's body unfinished;
    /// - a write or flush, which may have put half a frame on the wire;
    /// - the gathering of a field section across CONTINUATION frames, whose
    ///   block would otherwise be lost without ever reaching the HPACK
    ///   decoder.
    ///
    /// A receive cut off while it waits for the next frame leaves nothing
    /// half done, so it does not poison anything: a keep-alive connection
    /// that reaches [`Limits::receive_timeout`] can still close with GOAWAY.
    /// Nothing is sent or received on a poisoned connection.
    pub fn poisoned(&self) -> bool {
        self.poisoned || self.sending || self.writing || self.gathering
    }

    /// Exchanges the preface and sends the opening SETTINGS, once.
    ///
    /// Every send and receive calls this for itself, so it rarely needs
    /// calling directly. Repeat calls do nothing.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when a server's peer does not begin with
    /// [`PREFACE`], and otherwise as [`Buffer::require`] and
    /// [`H2Connection::flush_out`].
    pub async fn start(&mut self) -> Result<(), Error> {
        if self.started {
            return Ok(());
        }
        self.started = true;

        if self.role.is_client() {
            self.out.extend_from_slice(PREFACE);
        } else {
            // Checked as it arrives rather than once whole: a peer that sends
            // fewer than 24 wrong octets and waits would otherwise hold the
            // connection until the read deadline, and be dropped without the
            // GOAWAY(PROTOCOL_ERROR) RFC 9113 §3.4 calls for.
            loop {
                let held = self.buffer.len().min(PREFACE.len());
                if self.buffer.as_slice()[..held] != PREFACE[..held] {
                    return Err(Error::Protocol("connection preface is not the HTTP/2 preface".into()));
                }

                if held == PREFACE.len() {
                    break;
                }

                if !self.buffer.fill(&mut self.transport, self.limits.read_timeout).await? {
                    return Err(Error::Closed);
                }
            }
            self.buffer.consume(PREFACE.len());
        }

        self.hpack_decoder.set_max_capacity(self.settings_local.header_table_size as usize);
        self.hpack_decoder.set_max_decoded_size(self.limits.max_headers_size as usize);

        let settings = Frame::Settings { ack: false, params: self.settings_local.parameters() };
        self.queue(&settings);
        self.flush_out().await
    }

    /// Adds a frame to the output buffer, without writing anything yet.
    pub fn queue(&mut self, frame: &Frame) {
        frame.encode_into(&mut self.out);
    }

    /// Writes and flushes everything queued.
    ///
    /// The buffer is kept and reused, and given back with [`Buffer::reclaim_bytes`]
    /// once it has grown past what an idle connection should hold. A write
    /// that fails or times out may have put part of a frame on the wire, so it
    /// leaves the connection [`H2Connection::poisoned`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Timeout`] past [`Limits::write_timeout`], and
    /// [`Error::IO`] when the transport fails.
    pub async fn flush_out(&mut self) -> Result<(), Error> {
        if self.out.is_empty() {
            return Ok(());
        }

        // Left set if this future is dropped mid-write, which is what makes
        // a cut-off write poison the connection; see `poisoned`.
        self.writing = true;

        let out = std::mem::take(&mut self.out);
        let transport = &mut self.transport;

        let result = sync::Timeout::within(self.limits.write_timeout, async move {
            transport.write_all(&out).await?;
            transport.flush().await.map(|()| out)
        })
        .await;

        self.writing = false;

        match result {
            Ok(Ok(out)) => {
                self.out = out;
                self.out.clear();
                common::Buffer::reclaim_bytes(&mut self.out, self.limits.idle_capacity as usize);
                Ok(())
            }
            Ok(Err(error)) => {
                self.poisoned = true;
                Err(error.into())
            }
            Err(elapsed) => {
                self.poisoned = true;
                Err(elapsed.into())
            }
        }
    }

    /// Queues one frame and flushes.
    ///
    /// # Errors
    ///
    /// As [`H2Connection::flush_out`].
    pub async fn write(&mut self, frame: &Frame) -> Result<(), Error> {
        self.queue(frame);
        self.flush_out().await
    }

    /// Refuses an exchange on a connection that can no longer be trusted.
    ///
    /// A mark still set from an earlier exchange — a send, a write or a field
    /// section being gathered — means its future was dropped part way, so the
    /// connection is poisoned there and then; see [`H2Connection::poisoned`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] once the connection is
    /// [`H2Connection::poisoned`].
    pub fn enter(&mut self) -> Result<(), Error> {
        if self.poisoned() {
            self.poisoned = true;
            return Err(Error::Closed);
        }

        Ok(())
    }

    /// Drives the connection until a message completes.
    ///
    /// Messages that completed while an earlier send was blocked on flow
    /// control are handed back first.
    ///
    /// # Errors
    ///
    /// As [`H2Connection::enter`] and [`H2Connection::next_message`].
    pub async fn receive_message(&mut self) -> Result<Message, Error> {
        self.enter()?;
        self.next_message().await
    }

    /// [`H2Connection::receive_message`], without marking the exchange.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] on a client once the peer has sent GOAWAY
    /// and no stream is left; [`Error::Stream`] for a response on this
    /// client's stream that was malformed and reset (see
    /// [`H2Connection::malformed`]); and otherwise as [`H2Connection::pump`]
    /// and [`Message::decompress`].
    ///
    /// A server goes on reading after the peer's GOAWAY. The client has said
    /// it opens no more streams, not that it sends nothing more: it may still
    /// PING, finish a body, or reset a stream, and RFC 9113 §6.8 expects
    /// those answered. Stopping at once would also close the socket with that
    /// input unread, which resets it under the peer. The server stops when
    /// the peer closes, or at the read deadline as any idle connection does.
    pub async fn next_message(&mut self) -> Result<Message, Error> {
        loop {
            if let Some(failure) = self.failures.pop_front() {
                return Err(failure);
            }

            if self.role.is_client() && self.ready.is_empty() && self.goaway.is_some() && self.streams.is_empty() {
                return Err(Error::Closed);
            }

            let arrived = match self.ready.pop_front() {
                Some(message) => {
                    self.release(&message);
                    Some(message)
                }
                None => self.pump().await?,
            };

            if let Some(mut message) = arrived {
                // Only a client decodes on its own: a server leaves a request
                // body coded, so a peer cannot make it inflate a small body
                // into a large one by asking (see `.docs/security/messages.md`).
                if self.role.is_client() {
                    message.decompress(self.limits.max_decompressed_body_size)?;
                }

                return Ok(message);
            }
        }
    }

    /// Sends one whole message on a stream.
    ///
    /// # Errors
    ///
    /// As [`H2Connection::enter`] and [`H2Connection::transmit`].
    pub async fn send_message(&mut self, message: Message) -> Result<(), Error> {
        self.enter()?;

        // Left set if this future is dropped part way; see `poisoned`.
        self.sending = true;
        let sent = self.transmit(message).await;
        self.sending = false;
        sent
    }

    /// Opens a stream for a message this end is about to send, and returns
    /// its id.
    ///
    /// The counterpart of [`H3Connection::open`]: a request sent with the
    /// returned [`Message::stream_id`] goes out on that stream, so the caller
    /// knows which response and which stream errors are its own. Stream ids
    /// must go out in the order they were opened (RFC 9113 §5.1.1: opening a
    /// stream implicitly closes every idle one below it), so send on streams
    /// opened here in the same order. A stream opened and never sent on stays
    /// counted against the concurrency ceiling until the connection ends.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] once the peer has sent GOAWAY, and
    /// [`Error::Limit`] when as many streams are open as the peer allows.
    ///
    /// [`H3Connection::open`]: crate::protocol::h3::H3Connection::open
    pub fn open(&mut self) -> Result<StreamID, Error> {
        let window_local = self.settings_local.initial_window_size as i64;
        let window_remote = self.settings_remote.initial_window_size as i64;
        self.allocate(window_local, window_remote)
    }

    /// Allocates the next stream id this end may open and records the stream,
    /// as [`H2Connection::open`] and [`H2Connection::transmit`] both need.
    ///
    /// # Errors
    ///
    /// As [`H2Connection::open`].
    pub fn allocate(&mut self, window_local: i64, window_remote: i64) -> Result<StreamID, Error> {
        // RFC 9113 §6.8: once the peer has sent GOAWAY, a stream opened after
        // it will never be processed.
        if self.goaway.is_some() {
            return Err(Error::Closed);
        }

        let ceiling = self.local_stream_ceiling();
        if self.streams.len() >= ceiling {
            return Err(Error::Limit(format!("more than {ceiling} streams are open at once")));
        }

        let stream_id = StreamID(self.next_stream_id);
        self.next_stream_id += 2;

        self.streams.insert(stream_id, H2Stream::new(stream_id, window_local, window_remote, self.resets.clone()));
        Ok(stream_id)
    }

    /// [`H2Connection::send_message`], without marking the exchange.
    ///
    /// A message with no [`Message::stream_id`] opens a new stream; one with a
    /// stream identifier uses that stream, which is how a server answers the
    /// request it was asked. The stream is left open for a tunnel or an
    /// informational response, since more is to follow on it.
    ///
    /// Body writes block on flow control, and pump the connection while they
    /// wait, so messages that complete meanwhile are held for the next
    /// [`H2Connection::receive_message`] rather than dropped.
    ///
    /// The message is flushed at once unless input from the peer is still
    /// buffered, in which case it batches with the answers that input is owed
    /// and goes out in one write — as [`Limits::output_high_water`] is
    /// crossed, or as the connection next waits on the transport in
    /// [`H2Connection::read_frame`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for a trailer section
    /// [`common::Fields::check_trailer`] refuses, [`Error::Closed`] when
    /// opening a stream after the peer sent GOAWAY, [`Error::Limit`] when
    /// opening a stream would go past
    /// [`H2Connection::local_stream_ceiling`], and otherwise as
    /// [`H2Connection::start`], [`common::Fields::of`], [`Body::into_bytes`],
    /// [`H2Connection::write_data`] and [`H2Connection::flush_out`].
    pub async fn transmit(&mut self, message: Message) -> Result<(), Error> {
        let mut message = message;
        self.request_finalizer.finalize(self.role, &mut message);
        self.response_finalizer.finalize(self.role, self.security.secure, &mut message);

        // Checked before a stream is opened or anything written, so a refused
        // trailer section leaves nothing half sent and no stream behind.
        if let Some(trailers) = &message.trailers {
            trailers.fields().iter().try_for_each(common::Fields::check_trailer)?;
        }

        self.start().await?;
        self.flush_resets();

        let window_local = self.settings_local.initial_window_size as i64;
        let window_remote = self.settings_remote.initial_window_size as i64;

        let stream_id = match message.stream_id {
            // A stream the caller names is one that already exists: the
            // request it answers opened it. Making one here instead would
            // resurrect a stream the peer had reset, and since a resurrected
            // stream never reaches `Closed` it would never be retired either,
            // so the map would grow for the life of the connection and the
            // concurrency ceiling would close over it.
            Some(stream_id) => {
                if !self.streams.contains_key(&stream_id) {
                    let reason = format!("stream {} is no longer open", stream_id.0);
                    return Err(Error::stream(stream_id, Code::STREAM_CLOSED as u64, reason));
                }

                stream_id
            }

            None => self.allocate(window_local, window_remote)?,
        };

        // Recorded before anything is written, so that a response arriving
        // while the request body is still going out is read against the
        // method that asked for it.
        if message.is_request()
            && let Some(stream) = self.streams.get_mut(&stream_id)
        {
            stream.method = message.method;
        }

        message.materialize().await?;
        message.compress(message.is_response().then(|| self.streams.get(&stream_id)?.accepted).flatten())?;

        self.fields.clear();
        common::Fields::write(&message, &mut self.fields)?;

        let mut block = std::mem::take(&mut self.block);
        block.clear();
        self.hpack_encoder.encode_into(&mut block, &self.fields);

        // A message that ends at its field section carries neither DATA nor a
        // trailer section, whatever the caller attached — RFC 9112 §6.3 for
        // the `HEAD` case, and the status itself for the rest.
        let framed = !message.bodyless(self.streams.get(&stream_id).and_then(|stream| stream.method));

        let body = message.body.take().and_then(|body| body.inline());

        let body = body.filter(|body| framed && !body.is_empty());
        let trailers = message.trailers.as_ref().filter(|trailers| framed && !trailers.is_empty());

        let tunneling = message.method == Some(Method::CONNECT)
            || (matches!(message.status_code, Some(200..=299))
                && self.streams.get(&stream_id).is_some_and(|stream| stream.method == Some(Method::CONNECT)));

        let open = tunneling || message.is_informational();

        let end_stream = !open && body.is_none() && trailers.is_none();
        self.write_block(stream_id, &block, end_stream);
        self.block = block;
        common::Buffer::reclaim_octets(&mut self.block, self.limits.idle_capacity as usize);

        if let Some(body) = body {
            self.write_data(stream_id, &body, trailers.is_none()).await?;
        }

        if let Some(trailers) = trailers {
            self.fields.clear();
            self.fields.extend_from_slice(trailers.fields());

            let mut block = std::mem::take(&mut self.block);
            block.clear();
            self.hpack_encoder.encode_into(&mut block, &self.fields);

            self.write_block(stream_id, &block, true);
            self.block = block;
            common::Buffer::reclaim_octets(&mut self.block, self.limits.idle_capacity as usize);
        }

        if let Some(stream) = self.streams.get_mut(&stream_id)
            && !open
        {
            stream.state = stream.state.close_local();
        }

        self.retire(stream_id);

        if self.buffer.is_empty() {
            self.flush_out().await?;
        }

        Ok(())
    }

    /// Abandons one stream and tells the peer why.
    ///
    /// The RST_STREAM is queued rather than written, so that a run of resets
    /// leaves in one write with whatever else is owed instead of a write
    /// apiece. The stream is remembered for a while, so that frames the peer
    /// had already sent on it are ignored as they arrive, as RFC 9113 §5.1
    /// requires, rather than taken for a protocol error.
    ///
    /// This does not count against [`Limits::max_premature_resets`]; a reset
    /// the peer provoked goes through [`H2Connection::reject`], which does.
    pub fn reset(&mut self, stream_id: StreamID, error_code: u32) {
        self.forget(stream_id);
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
    /// As [`H2Connection::spend_reset`].
    pub fn reject(&mut self, stream_id: StreamID, error_code: u32) -> Result<(), Error> {
        self.reset(stream_id, error_code);
        self.spend_reset()
    }

    /// Reads and discards what the peer still sends, for at most
    /// [`H2Limits::linger_timeout`], once this end has shut its side.
    ///
    /// A TCP socket closed with input still unread answers with a reset, and
    /// a peer that receives the reset may discard the GOAWAY it had not yet
    /// read — so it sees "connection reset" instead of the error code that
    /// explains why (RFC 9113 §5.4.1, and the GOAWAY RFC 9113 §6.8 says a
    /// connection SHOULD always end with). This only runs when a GOAWAY went
    /// out and there is reason to think input is pending: after a connection
    /// error, or with octets already buffered. It stops at end of stream,
    /// on a read error, or at the deadline; what it reads is never held.
    pub async fn linger(&mut self) {
        // A zero or non-finite deadline means no lingering at all, rather
        // than the "wait forever" it means to the other timeouts.
        if !sync::Timeout::armed(self.limits.linger_timeout) || !self.goaway_sent || !(self.poisoned || !self.buffer.is_empty()) {
            return;
        }

        let mut scratch = [0u8; 1024];
        let transport = &mut self.transport;

        let _ = sync::Timeout::within(self.limits.linger_timeout, async {
            while let Ok(read) = transport.read(&mut scratch).await
                && read > 0
            {}
        })
        .await;
    }

    /// Resets a stream whose message is malformed (RFC 9113 §8.1.1).
    ///
    /// A malformed request or response is a stream error of type
    /// `PROTOCOL_ERROR`, not a connection error: the field block has already
    /// been decoded, so the HPACK tables are in step and the other streams
    /// can carry on. The reset goes through [`H2Connection::reject`], so a
    /// peer that sends malformed messages on purpose spends its reset budget
    /// doing it.
    ///
    /// A server drops the request without its handler seeing it. A client is
    /// waiting on the stream, so the failure is queued and handed to the next
    /// [`H2Connection::next_message`] as [`Error::Stream`]; otherwise the
    /// caller would wait out its deadline for a response that was refused.
    ///
    /// # Errors
    ///
    /// As [`H2Connection::reject`].
    pub fn malformed(&mut self, stream_id: StreamID, reason: impl Into<String>) -> Result<(), Error> {
        let reason = reason.into();
        self.reject(stream_id, Code::PROTOCOL_ERROR)?;

        if self.role.is_client() {
            self.failures.push_back(Error::stream(stream_id, Code::PROTOCOL_ERROR as u64, reason));
        }

        Ok(())
    }

    /// Answers a PRIORITY frame by which a stream depends on itself.
    ///
    /// RFC 9113 §5.3.1 makes that a stream error of type `PROTOCOL_ERROR`.
    /// PRIORITY may arrive on a stream in any state, idle included, and an
    /// idle stream must not gain state from it: the stream would otherwise
    /// count as opened, or a later HEADERS on it be dropped as one this end
    /// reset. So a stream this end holds is reset as
    /// [`H2Connection::reject`] does; an idle one fails the connection, since
    /// RFC 9113 §6.4 forbids RST_STREAM on an idle stream and §5.4 allows a
    /// stream error to be treated as a connection error; and a closed one is
    /// only charged to the same budget.
    ///
    /// # Errors
    ///
    /// As [`H2Connection::spend_reset`].
    pub fn self_dependent(&mut self, stream_id: StreamID) -> Result<(), Error> {
        if self.streams.contains_key(&stream_id) {
            return self.reject(stream_id, Code::PROTOCOL_ERROR);
        }

        // RFC 9113 §5.3.1 makes this a stream error, but §6.4 forbids
        // RST_STREAM on an idle stream, and a peer receiving one fails the
        // whole connection. §5.4 lets an endpoint treat a stream error as a
        // connection error, which satisfies both: GOAWAY(PROTOCOL_ERROR), and
        // a connection error cannot be repeated into a flood either.
        if stream_id.0 > self.highest_peer_stream_id || !self.peer_initiated(stream_id) {
            let reason = format!("PRIORITY makes idle stream {} depend on itself", stream_id.0);
            return Err(self.fault(Code::PROTOCOL_ERROR, Error::Protocol(reason)));
        }

        // A stream that was open and is now closed has nothing left to reset;
        // the frame is only charged against the reset budget.
        self.spend_reset()
    }

    /// Whether the peer opened `stream_id`: odd ids are a client's, even ones
    /// a server's (RFC 9113 §5.1.1).
    pub fn peer_initiated(&self, stream_id: StreamID) -> bool {
        (stream_id.0 % 2 == 1) == self.role.is_server()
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
    /// still to be ignored; see [`H2Connection::remember_reset`].
    pub fn was_reset(&self, stream_id: StreamID) -> bool {
        self.recent_resets.contains(&stream_id)
    }

    /// Whether a stream identifier is one this end opens.
    ///
    /// Clients open odd-numbered streams and servers even-numbered ones, RFC
    /// 9113 §5.1.1.
    pub fn ours(&self, stream_id: StreamID) -> bool {
        (stream_id.0 % 2 == 1) == self.role.is_client()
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

    /// Sends GOAWAY with `ENHANCE_YOUR_CALM` and builds the matching error.
    ///
    /// Used where the peer is costing far more than it is spending. Failing to
    /// send the GOAWAY is ignored: the connection is going down regardless.
    pub async fn overloaded(&mut self, reason: impl Into<String>) -> Error {
        self.abandon(Error::Limit(reason.into())).await
    }

    /// Records the error code the GOAWAY for `error` should carry, where the
    /// kind of error alone does not say.
    ///
    /// [`H2Connection::abandon`] otherwise sends `PROTOCOL_ERROR` for
    /// [`Error::Protocol`] and `ENHANCE_YOUR_CALM` for [`Error::Limit`]; an
    /// HPACK failure, a flow control failure and an oversized frame each have
    /// a code of their own in RFC 9113 §7.
    pub fn fault(&mut self, code: u32, error: Error) -> Error {
        self.failure = Some(code);
        error
    }

    /// Ends the connection over a connection error, telling the peer why.
    ///
    /// RFC 9113 §5.4.1: GOAWAY goes out with the error code the failure
    /// calls for — the one [`H2Connection::fault`] recorded, or the one the
    /// kind of error implies — and the highest stream the peer opened, which
    /// is the last this end may have processed. The connection is
    /// [`H2Connection::poisoned`] from then on. A failure of the transport
    /// itself has no one to tell, and [`Error::Stream`] is not a connection
    /// error at all, so neither sends anything.
    ///
    /// Failing to send the GOAWAY is ignored: the connection is going down
    /// regardless. The error comes back unchanged.
    pub async fn abandon(&mut self, error: Error) -> Error {
        if matches!(error, Error::Stream { .. }) {
            return error;
        }

        self.poisoned = true;

        let implied = match &error {
            Error::Protocol(_) => Some(Code::PROTOCOL_ERROR),
            Error::Limit(_) => Some(Code::ENHANCE_YOUR_CALM),
            _ => None,
        };

        if let Some(error_code) = self.failure.take().or(implied)
            && !self.goaway_sent
        {
            self.goaway_sent = true;

            let goaway = Frame::GoAway { last_stream_id: StreamID(self.delivered_peer_stream_id), error_code, debug_data: Vec::new() };
            self.queue(&goaway);
            let _ = self.flush_out().await;
        }

        error
    }

    /// Counts one frame that did not advance any stream.
    ///
    /// PING and SETTINGS floods cost a server work while costing the peer
    /// almost nothing, so frames that move nothing forward are capped. What
    /// buys the budget back is [`H2Connection::progress`], in proportion to
    /// the data that actually moved — not merely any frame that looks like
    /// progress, since a one-octet DATA frame between every thousand PINGs
    /// would otherwise let the flood run forever (CVE-2019-9512,
    /// CVE-2019-9515).
    ///
    /// Time buys the budget back too, at
    /// [`H2Connection::IDLE_REFUNDS_PER_SECOND`], so that a long-lived quiet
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

        // Past the whole budget's worth, the remainder of a long silence buys
        // nothing more, so the clock simply catches up.
        let accounted = std::time::Duration::from_secs_f64(refund as f64 / Self::IDLE_REFUNDS_PER_SECOND as f64);
        self.idle_checked = if refund > self.limits.max_idle_frames as u64 { now } else { self.idle_checked + accounted };
    }

    /// Credits octets that moved a stream forward against the idle budget.
    ///
    /// Every [`H2Connection::PROGRESS_OCTETS`] of payload — received or sent,
    /// since a peer's WINDOW_UPDATE frames are what this end's sending costs
    /// it — buys back one frame counted by [`H2Connection::idle`]. Octets
    /// below that carry over to the next call rather than being lost, so a
    /// stream of small DATA frames earns its keep as surely as one large one.
    pub fn progress(&mut self, octets: u64) {
        self.progress = self.progress.saturating_add(octets);

        let refund = self.progress / Self::PROGRESS_OCTETS;
        self.progress %= Self::PROGRESS_OCTETS;
        self.idle_frames = self.idle_frames.saturating_sub(refund.min(u32::MAX as u64) as u32);
    }

    /// How much body the connection is holding that no caller has taken yet.
    ///
    /// Bodies still arriving, bodies of messages that completed while a send
    /// was blocked and are waiting in line for
    /// [`H2Connection::receive_message`], and tunnel octets not yet drained
    /// all count. Checked against [`Limits::max_connection_buffer_size`], so
    /// that many streams each within their own limit cannot add up without
    /// bound.
    pub fn buffered(&self) -> u64 {
        self.held
    }

    /// Whether the connection is holding more than
    /// [`Limits::max_connection_buffer_size`] across all of its streams.
    ///
    /// [`H2Connection::buffered`] is kept exactly as octets arrive and leave,
    /// so this costs one comparison rather than a walk over every stream.
    pub fn overbuffered(&self) -> bool {
        self.held > self.limits.max_connection_buffer_size
    }

    /// Hands a message's body over to the caller, so that it no longer counts
    /// against what the connection holds, and gives the peer the credit back.
    ///
    /// Every message [`H2Connection::complete`] hands back still counts until
    /// this is called for it. [`H2Connection::pump`] and
    /// [`H2Connection::next_message`] do so; a caller taking messages from
    /// [`H2Connection::step`] or [`H2Connection::handle`] directly has to.
    pub fn release(&mut self, message: &Message) {
        let octets = message.body.as_ref().and_then(Body::len).unwrap_or(0) as u64;
        self.held = self.held.saturating_sub(octets);
        self.replenish(None);

        // From here the caller may act on it, so a GOAWAY has to name it.
        if let Some(stream_id) = message.stream_id
            && self.peer_initiated(stream_id)
        {
            self.delivered_peer_stream_id = self.delivered_peer_stream_id.max(stream_id.0);
        }
    }

    /// Gives the peer back flow control credit for what this end has taken
    /// off its hands.
    ///
    /// WINDOW_UPDATE only goes out once at least half of a window is owed, so
    /// a run of small DATA frames is not answered frame for frame; answering
    /// every DATA frame with two WINDOW_UPDATEs would let a peer make this end
    /// write more frames than it reads.
    ///
    /// The connection window is held so that what is buffered and what the
    /// peer may still send together stay within
    /// [`Limits::max_connection_buffer_size`]: as bodies pile up unread, the
    /// peer is slowed rather than the connection failed. A message stream's
    /// window is given back as its body arrives, since the body has to arrive
    /// whole before anyone reads it and [`Limits::max_message_body_size`]
    /// bounds it; a tunnel's is given back only as its octets are drained,
    /// since a tunnel nobody reads should stop the peer, not grow.
    ///
    /// When the ceiling is reached, the peer has no credit left, and what is
    /// held is only bodies still arriving, no caller can ever free room for
    /// them: the connection would stall until a timeout. [`H2Connection::shed`]
    /// is asked to break that instead.
    pub fn replenish(&mut self, stream_id: Option<StreamID>) {
        let room = self.limits.max_connection_buffer_size.saturating_sub(self.held).min(Self::CONNECTION_WINDOW as u64) as i64;
        let increment = room - self.window_local;

        if increment > 0 && increment * 2 >= room {
            self.window_local += increment;
            self.queue(&Frame::WindowUpdate { stream_id: StreamID(0), increment: increment as u32 });
        }

        if self.window_local <= 0 && room <= 0 {
            self.shed();
        }

        let target = self.settings_local.initial_window_size as i64;

        let owed = stream_id.and_then(|stream_id| self.streams.get_mut(&stream_id)).and_then(|stream| {
            if !stream.state.receivable() {
                return None;
            }

            let unread = if stream.tunnel { stream.body.len() as i64 } else { 0 };
            let wanted = (target - unread).max(0);
            let increment = wanted - stream.window_local;

            (increment > 0 && increment * 2 >= wanted).then(|| {
                stream.window_local += increment;
                (stream.id, increment as u32)
            })
        });

        if let Some((stream_id, increment)) = owed {
            self.queue(&Frame::WindowUpdate { stream_id, increment });
        }
    }

    /// Resets the stream with the largest body still arriving, when nothing
    /// else held can be taken by a caller to make room.
    ///
    /// Bodies still arriving can only be finished with more connection
    /// credit, and that credit is bounded by
    /// [`Limits::max_connection_buffer_size`]. Once they alone fill it —
    /// one body larger than the ceiling, or several that together are — none
    /// of them can complete. Resetting the largest with `ENHANCE_YOUR_CALM`
    /// (RFC 9113 §7) frees the most room at once and lets the others finish,
    /// rather than leaving both ends waiting for a timeout. Completed bodies
    /// and tunnel octets are left alone: a caller taking them frees room, so
    /// while any is held the peer is only being slowed. This end chose the
    /// reset, so it does not count against the peer's reset budget.
    pub fn shed(&mut self) {
        let arriving = |stream: &&H2Stream| !stream.tunnel && stream.headers.is_some() && !stream.body.is_empty();

        let still_arriving: u64 = self.streams.values().filter(arriving).map(|stream| stream.body.len() as u64).sum();
        if still_arriving < self.held {
            return;
        }

        let largest = self.streams.values().filter(arriving).max_by_key(|stream| stream.body.len()).map(|stream| stream.id);

        if let Some(stream_id) = largest {
            self.reset(stream_id, Code::ENHANCE_YOUR_CALM);
        }
    }

    /// Drops a stream, giving back whatever body it was holding.
    pub fn forget(&mut self, stream_id: StreamID) -> Option<H2Stream> {
        let stream = self.streams.remove(&stream_id)?;
        self.held = self.held.saturating_sub(stream.body.len() as u64);
        Some(stream)
    }

    /// Drops a stream if it has finished, so its state is not held forever.
    pub fn retire(&mut self, stream_id: StreamID) {
        if self.streams.get(&stream_id).is_some_and(|stream| stream.state == StreamState::Closed) {
            self.forget(stream_id);
        }
    }

    /// Reads until one whole frame has arrived.
    ///
    /// Frames of unknown type are read past and discarded inside
    /// [`Frame::parse`] rather than failing the connection, so what comes back
    /// is always a frame this end understands.
    ///
    /// Everything queued is flushed before waiting on the transport, so output
    /// batches up while whole frames are still buffered and goes out in one
    /// write the moment the peer's next move is what matters. This is what
    /// keeps a multiplexed burst of responses from costing a write per frame.
    ///
    /// # Errors
    ///
    /// As [`H2Connection::read_measured`].
    pub async fn read_frame(&mut self) -> Result<Frame, Error> {
        Ok(self.read_frame_measured().await?.0)
    }

    /// [`H2Connection::read_frame`], with the payload length the frame
    /// occupied on the wire; see [`Frame::take_measured`].
    ///
    /// # Errors
    ///
    /// As [`H2Connection::read_measured`].
    pub async fn read_frame_measured(&mut self) -> Result<(Frame, u32), Error> {
        loop {
            if let (Ok(frame), length) = self.read_measured().await? {
                return Ok((frame, length));
            }
        }
    }

    /// [`H2Connection::read_frame`], reporting a frame of unknown type rather
    /// than reading past it.
    ///
    /// What [`H2Connection::continue_headers`] reads through, since nothing at
    /// all may come between a HEADERS frame and its CONTINUATION frames.
    ///
    /// # Errors
    ///
    /// As [`H2Connection::read_measured`].
    pub async fn read_frame_kept(&mut self) -> Result<Result<Frame, u8>, Error> {
        Ok(self.read_measured().await?.0)
    }

    /// Reads until one whole frame of any type has arrived, and returns it
    /// with its payload length on the wire.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] when the transport ends mid-frame, and
    /// otherwise as [`Frame::take_measured`] — an oversized frame recorded as
    /// `FRAME_SIZE_ERROR` for the GOAWAY, RFC 9113 §4.2 — and as
    /// [`H2Connection::flush_out`] and [`Buffer::fill`].
    pub async fn read_measured(&mut self) -> Result<(Result<Frame, u8>, u32), Error> {
        let max_frame_size = self.settings_local.max_frame_size;

        loop {
            // Asked of the raw octets, since the frame drops its priority
            // fields; see `Frame::dependency`. Only kept when the frame is
            // whole and taken, so it always describes the frame returned.
            let dependency = Frame::dependency(self.buffer.as_slice());

            match Frame::take_measured(self.buffer.as_bytes_mut(), max_frame_size) {
                Ok(Some(taken)) => {
                    self.dependency = dependency;
                    return Ok(taken);
                }
                Ok(None) => {}
                Err(Error::Limit(reason)) => return Err(self.fault(Code::FRAME_SIZE_ERROR, Error::Limit(reason))),
                Err(error) => return Err(error),
            }

            self.flush_out().await?;

            if !self.buffer.fill(&mut self.transport, self.limits.read_timeout).await? {
                return Err(Error::Closed);
            }
        }
    }

    /// Reads and handles one frame, returning a message if that completed one.
    ///
    /// The message's body is [`H2Connection::release`]d on the way out, since
    /// it is the caller's from here.
    ///
    /// # Errors
    ///
    /// As [`H2Connection::step`].
    pub async fn pump(&mut self) -> Result<Option<Message>, Error> {
        let message = self.step().await?;

        if let Some(message) = &message {
            self.release(message);
        }

        Ok(message)
    }

    /// [`H2Connection::pump`], leaving a completed message's body counted
    /// against the connection.
    ///
    /// This is what a send blocked on flow control pumps through: what it
    /// gets back waits in line for [`H2Connection::receive_message`], and
    /// keeps counting against [`Limits::max_connection_buffer_size`] until it
    /// is taken.
    ///
    /// # Errors
    ///
    /// As [`H2Connection::advance`]. A connection error is first sent to the
    /// peer with [`H2Connection::abandon`].
    pub async fn step(&mut self) -> Result<Option<Message>, Error> {
        match self.advance().await {
            Ok(message) => Ok(message),
            Err(error) => Err(self.abandon(error).await),
        }
    }

    /// [`H2Connection::step`], without telling the peer about a failure.
    ///
    /// # Errors
    ///
    /// As [`H2Connection::start`], [`H2Connection::read_frame_measured`],
    /// [`H2Connection::handle`] and [`H2Connection::flush_out`].
    pub async fn advance(&mut self) -> Result<Option<Message>, Error> {
        self.start().await?;
        self.flush_resets();

        let (frame, length) = self.read_frame_measured().await?;
        let message = self.handle(frame, length).await?;

        if self.buffer.is_empty() {
            self.flush_out().await?;
            self.buffer.reclaim(self.limits.idle_capacity as usize);
        }

        Ok(message)
    }

    /// Acts on one frame, returning a message if that completed one.
    ///
    /// `length` is the frame's payload length on the wire, which DATA is
    /// charged against flow control by; see [`Frame::take_measured`].
    ///
    /// This is where the connection is actually run: settings applied, PINGs
    /// answered, flow control credit tracked and replenished, and field blocks
    /// and body octets gathered into messages.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for a frame that breaks the protocol — a
    /// first frame other than SETTINGS, a PUSH_PROMISE with push disabled, a
    /// CONTINUATION outside a field block, a frame other than HEADERS or
    /// PRIORITY on an idle stream, a window overflowed — and [`Error::Limit`]
    /// when one of the [`Limits`] ceilings is passed. A failure confined to
    /// one stream resets that stream instead.
    pub async fn handle(&mut self, frame: Frame, length: u32) -> Result<Option<Message>, Error> {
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
                self.apply_settings(params)?;
                Ok(None)
            }

            Frame::Settings { ack: true, .. } => {
                self.idle()?;
                Ok(None)
            }

            Frame::Ping { ack: false, payload } => {
                self.idle()?;
                self.queue(&Frame::Ping { ack: true, payload });
                Ok(None)
            }

            Frame::Ping { ack: true, .. } => {
                self.idle()?;
                Ok(None)
            }

            Frame::WindowUpdate { stream_id, increment } => {
                self.idle()?;
                self.credit(stream_id, increment)?;
                Ok(None)
            }

            Frame::GoAway { last_stream_id, error_code, .. } => {
                self.idle()?;
                self.went_away(last_stream_id, error_code);
                Ok(None)
            }

            Frame::RstStream { stream_id, .. } => {
                self.idle()?;

                if !self.streams.contains_key(&stream_id) {
                    if self.idle_stream(stream_id) {
                        return Err(Error::Protocol(format!("RST_STREAM on idle stream {}", stream_id.0)));
                    }

                    // A stream already closed: RFC 9113 §5.1 lets a reset
                    // cross with this end's own close.
                    return Ok(None);
                }

                let premature = self.forget(stream_id).is_some_and(|stream| stream.state.sendable());
                self.replenish(None);

                if premature {
                    self.spend_reset()?;
                }

                Ok(None)
            }

            Frame::Priority { stream_id, dependency, .. } => {
                self.idle()?;

                if dependency == stream_id {
                    self.self_dependent(stream_id)?;
                }

                Ok(None)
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

                self.continue_headers(stream_id, end_stream).await
            }

            Frame::Continuation { .. } => {
                Err(Error::Protocol("CONTINUATION arrived outside a header block".into()))
            }

            Frame::Data { stream_id, end_stream, data } => self.receive_data(stream_id, end_stream, &data, length),
        }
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
                stream.window_remote += change;
                overflowed |= stream.window_remote > Settings::MAXIMUM_WINDOW_SIZE as i64;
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
        Ok(())
    }

    /// Adds flow control credit from a WINDOW_UPDATE.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for credit on an idle stream (RFC 9113
    /// §5.1) and for a connection window taken past
    /// [`Settings::MAXIMUM_WINDOW_SIZE`] (RFC 9113 §6.9.1, recorded as
    /// `FLOW_CONTROL_ERROR`). A stream window taken past it resets that
    /// stream, as [`H2Connection::reject`] does. Credit for a stream that has
    /// closed is ignored, since it may cross with the close.
    pub fn credit(&mut self, stream_id: StreamID, increment: u32) -> Result<(), Error> {
        if stream_id == StreamID(0) {
            self.window_remote += increment as i64;

            if self.window_remote > Settings::MAXIMUM_WINDOW_SIZE as i64 {
                return Err(self.fault(Code::FLOW_CONTROL_ERROR, Error::Protocol("connection send window overflowed".into())));
            }

            return Ok(());
        }

        let Some(stream) = self.streams.get_mut(&stream_id) else {
            if self.idle_stream(stream_id) {
                return Err(Error::Protocol(format!("WINDOW_UPDATE on idle stream {}", stream_id.0)));
            }

            return Ok(());
        };

        stream.window_remote += increment as i64;

        if stream.window_remote > Settings::MAXIMUM_WINDOW_SIZE as i64 {
            return self.reject(stream_id, Code::FLOW_CONTROL_ERROR);
        }

        Ok(())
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
            self.forget(stream_id);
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
    /// `STREAM_CLOSED`), and [`Error::Limit`] past
    /// [`Limits::max_message_body_size`], [`Limits::max_message_size`] or
    /// [`Limits::max_connection_buffer_size`]. DATA on a stream the peer
    /// already ended, past the stream's window, before its final field
    /// section, or past its `Content-Length` resets that stream, as
    /// [`H2Connection::reject`] does.
    pub fn receive_data(&mut self, stream_id: StreamID, end_stream: bool, data: &[u8], length: u32) -> Result<Option<Message>, Error> {
        // The connection window is spent by every DATA frame that arrives,
        // whatever becomes of the stream carrying it, and padding included.
        // Credit for octets nobody will hold is given straight back by
        // `replenish`, since never returning it would shrink the connection
        // window for good and stall every other stream on it.
        self.window_local -= length as i64;
        if self.window_local < 0 {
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
            return Ok(None);
        };

        // RFC 9113 §5.1: the peer already ended its side of the stream.
        if !stream.state.receivable() {
            self.reject(stream_id, Code::STREAM_CLOSED)?;
            return Ok(None);
        }

        // RFC 9113 §8.1: DATA belongs after the final field section, never
        // before it or between informational responses.
        if !stream.final_head {
            self.malformed(stream_id, "DATA arrived before the final field section")?;
            return Ok(None);
        }

        if length == 0 && !end_stream {
            self.idle()?;
        } else {
            self.progress(length as u64);
        }

        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(None);
        };

        stream.window_local -= length as i64;
        if stream.window_local < 0 {
            self.reject(stream_id, Code::FLOW_CONTROL_ERROR)?;
            return Ok(None);
        }

        // RFC 9113 §8.1.1: more DATA than `Content-Length` declared is
        // malformed, and caught before it is held.
        if stream.expected.is_some_and(|expected| stream.body.len() as u64 + data.len() as u64 > expected) {
            self.malformed(stream_id, "the body runs past its content-length")?;
            return Ok(None);
        }

        stream.body.extend_from_slice(data);

        let body = stream.body.len() as u64;
        let received = stream.received();

        self.held = self.held.saturating_add(data.len() as u64);

        let limit = self.limits.max_message_body_size;
        if body > limit {
            return Err(Error::Limit(format!("body exceeds {limit} octets")));
        }

        let limit = self.limits.max_message_size;
        if received > limit {
            return Err(Error::Limit(format!("message exceeds {limit} octets")));
        }

        if self.overbuffered() {
            let limit = self.limits.max_connection_buffer_size;
            return Err(Error::Limit(format!("buffered messages exceed {limit} octets")));
        }

        if end_stream {
            self.replenish(None);
            return self.finish_stream(stream_id);
        }

        self.replenish(Some(stream_id));
        Ok(None)
    }

    /// Reads CONTINUATION frames until the field section is complete.
    ///
    /// Nothing else may arrive in between, so this reads the connection
    /// directly rather than going back through the frame loop. The section is
    /// gathered into one buffer the connection keeps, since only one can be
    /// in progress at a time.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] when the block goes past
    /// [`Limits::max_headers_size`] or spans more than
    /// [`Limits::max_header_count`] frames — a CONTINUATION flood otherwise
    /// costs unbounded memory — [`Error::Protocol`] when any other frame
    /// interrupts the block, and otherwise as [`H2Connection::read_frame`] and
    /// [`H2Connection::finish_headers`].
    pub async fn continue_headers(&mut self, stream_id: StreamID, end_stream: bool) -> Result<Option<Message>, Error> {
        // Left set if this future is dropped mid-block, since the block would
        // then never reach the HPACK decoder; see `poisoned`.
        self.gathering = true;
        let finished = self.gather_headers(stream_id, end_stream).await;
        self.gathering = false;
        finished
    }

    /// [`H2Connection::continue_headers`], without marking the block as being
    /// gathered.
    ///
    /// # Errors
    ///
    /// As [`H2Connection::continue_headers`].
    pub async fn gather_headers(&mut self, stream_id: StreamID, end_stream: bool) -> Result<Option<Message>, Error> {
        let mut frames = 0u64;

        loop {
            if self.gathered.len() as u64 > self.limits.max_headers_size {
                return Err(Error::Limit(format!("field block exceeds {} octets", self.limits.max_headers_size)));
            }

            frames += 1;
            if frames > self.limits.max_header_count as u64 {
                return Err(Error::Limit(format!("field block spans more than {} CONTINUATION frames", self.limits.max_header_count)));
            }

            match self.read_frame_kept().await?.map_err(|kind| Error::Protocol(format!("a frame of type {kind:#x} interrupted a field block")))? {
                Frame::Continuation { stream_id: other, end_headers, block } if other == stream_id => {
                    self.gathered.extend_from_slice(&block);

                    if end_headers {
                        let gathered = std::mem::take(&mut self.gathered);
                        let finished = self.finish_headers(stream_id, &gathered, end_stream);

                        self.gathered = gathered;
                        self.gathered.clear();
                        common::Buffer::reclaim_octets(&mut self.gathered, self.limits.idle_capacity as usize);

                        return finished;
                    }
                }

                _ => return Err(Error::Protocol("a field block was interrupted".into())),
            }
        }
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
    /// in step. The refusal counts as [`H2Connection::reject`] does.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the stream is not the peer's to open
    /// or does not exceed the last it opened, and [`Error::Limit`] as
    /// [`H2Connection::reject`] does.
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

        if let Some(max) = self.settings_local.max_concurrent_streams
            && self.streams.len() as u32 >= max
        {
            return self.reject(stream_id, Code::REFUSED_STREAM);
        }

        let window_local = self.settings_local.initial_window_size as i64;
        let window_remote = self.settings_remote.initial_window_size as i64;
        self.streams.insert(stream_id, H2Stream::new(stream_id, window_local, window_remote, self.resets.clone()));

        Ok(())
    }

    /// Decodes a complete field section and folds it into the stream's message.
    ///
    /// `block` is the whole compressed section, which is passed in rather than
    /// read off the stream so that a section arriving in one HEADERS frame can
    /// be decoded where it already sits in the read buffer.
    ///
    /// Every section is decoded, whatever becomes of its stream: the HPACK
    /// tables belong to the connection, and one section skipped would leave
    /// them out of step with the peer's for good. A section on a stream this
    /// end refused or reset is then dropped.
    ///
    /// The first final section on a stream becomes the message; a second
    /// becomes its trailers, see [`H2Connection::finish_trailers`]. A
    /// section on a stream the peer already ended, or on a tunnel, resets the
    /// stream (RFC 9113 §5.1 and §8.5).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the section will not decode (recorded
    /// as `COMPRESSION_ERROR`), [`Error::Limit`] past
    /// [`Limits::max_message_size`] or [`Limits::max_header_count`], and
    /// otherwise as [`H2Connection::finish_head`],
    /// [`H2Connection::finish_trailers`] and [`H2Connection::reject`].
    pub fn finish_headers(&mut self, stream_id: StreamID, block: &[u8], end_stream: bool) -> Result<Option<Message>, Error> {
        let decoded = match self.hpack_decoder.decode(block) {
            Ok(decoded) => decoded,
            Err(error) => return Err(self.fault(Code::COMPRESSION_ERROR, error.into())),
        };

        if decoded.len() > self.limits.max_header_count as usize {
            return Err(Error::Limit(format!("more than {} header fields", self.limits.max_header_count)));
        }

        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(None);
        };

        stream.head += block.len() as u64;
        let (received, receivable, tunnel, final_head) = (stream.received(), stream.state.receivable(), stream.tunnel, stream.final_head);

        let limit = self.limits.max_message_size;
        if received > limit {
            return Err(Error::Limit(format!("message exceeds {limit} octets")));
        }

        if !receivable {
            self.reject(stream_id, Code::STREAM_CLOSED)?;
            return Ok(None);
        }

        if tunnel {
            self.malformed(stream_id, "a field section arrived on a tunnel")?;
            return Ok(None);
        }

        // A field section is a stream advanced, so it buys back one unit.
        self.progress(Self::PROGRESS_OCTETS);

        if final_head {
            return self.finish_trailers(stream_id, decoded, end_stream);
        }

        self.finish_head(stream_id, decoded, end_stream)
    }

    /// Folds a stream's first field section — or an informational one — into
    /// a message.
    ///
    /// Informational responses are handed back as they are, since the real
    /// response follows on the same stream. A tunnel is handed back as soon
    /// as it opens. Anything else waits for its body.
    ///
    /// A malformed message (RFC 9113 §8.1.1) resets its stream with
    /// `PROTOCOL_ERROR` through [`H2Connection::malformed`]: a section
    /// [`common::Fields::into_message`] refuses, a request arriving at a
    /// client or a response arriving at a server (§8.1), a `:protocol` this
    /// end never allowed with `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 8441
    /// §3), a malformed `Content-Length`, or an informational response that
    /// ends the stream.
    ///
    /// # Errors
    ///
    /// As [`H2Connection::malformed`].
    pub fn finish_head(&mut self, stream_id: StreamID, decoded: Vec<HeaderField>, end_stream: bool) -> Result<Option<Message>, Error> {
        let mut message = match common::Fields::into_message(decoded, Version::V2_0) {
            Ok(message) => message,
            Err(error) => {
                self.malformed(stream_id, error.to_string())?;
                return Ok(None);
            }
        };

        // Requests flow from client to server and responses back; a section
        // the other way round is malformed however well it is formed.
        let refusal = if self.role.is_client() && !message.is_response() {
            Some("a client was sent a request")
        } else if !self.role.is_client() && !message.is_request() {
            Some("a server was sent a response")
        } else if !self.settings_local.enable_connect_protocol && message.headers.as_ref().is_some_and(|headers| headers.contains(":protocol")) {
            Some("extended CONNECT arrived without being enabled")
        } else {
            None
        };

        if let Some(reason) = refusal {
            self.malformed(stream_id, reason)?;
            return Ok(None);
        }

        message.stream_id = Some(stream_id);
        message.connection_id = Some(self.id.clone());
        message.client = self.client;
        self.security.apply(&mut message);

        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(None);
        };

        if message.is_request() {
            stream.method = message.method;
            stream.accepted = message.accepted();
        }

        if message.is_informational() {
            // RFC 9113 §8.1: an informational response precedes the final
            // one, so it cannot end the stream.
            if end_stream {
                self.malformed(stream_id, "an informational response ended the stream")?;
                return Ok(None);
            }

            stream.state = if stream.state == StreamState::Idle { StreamState::Open } else { stream.state };
            return Ok(Some(message));
        }

        // RFC 9113 §8.1.1: DATA must add up to `Content-Length`. A response
        // that carries no content by definition — to HEAD, or a 204 or 304 —
        // may declare a length but must send nothing, and a tunnel's octets
        // are not content at all (RFC 9110 §9.3.6).
        let tunneling = message.tunneling(stream.method);

        let expected = if tunneling {
            None
        } else if message.bodyless(stream.method) {
            Some(0)
        } else {
            match message.headers.as_ref().map(common::Fields::content_length).transpose() {
                Ok(length) => length.flatten(),
                Err(error) => {
                    self.malformed(stream_id, error.to_string())?;
                    return Ok(None);
                }
            }
        };

        stream.expected = expected;
        stream.final_head = true;
        stream.tunnel = tunneling;
        stream.state = if stream.state == StreamState::Idle { StreamState::Open } else { stream.state };
        stream.headers = Some(message);

        if tunneling {
            return Ok(self.complete(stream_id, end_stream));
        }

        if end_stream {
            return self.finish_stream(stream_id);
        }

        Ok(None)
    }

    /// Folds a trailer section into the message on a stream.
    ///
    /// A trailer section that does not end the stream (RFC 9113 §8.1), or
    /// that [`common::Fields::into_trailers`] refuses, makes the message
    /// malformed and resets the stream through [`H2Connection::malformed`].
    ///
    /// # Errors
    ///
    /// As [`H2Connection::malformed`].
    pub fn finish_trailers(&mut self, stream_id: StreamID, decoded: Vec<HeaderField>, end_stream: bool) -> Result<Option<Message>, Error> {
        if !end_stream {
            self.malformed(stream_id, "a trailer section did not end the stream")?;
            return Ok(None);
        }

        let trailers = match common::Fields::into_trailers(decoded) {
            Ok(trailers) => trailers,
            Err(error) => {
                self.malformed(stream_id, error.to_string())?;
                return Ok(None);
            }
        };

        if let Some(message) = self.streams.get_mut(&stream_id).and_then(|stream| stream.headers.as_mut()) {
            message.trailers = Some(trailers);
        }

        self.finish_stream(stream_id)
    }

    /// Ends the peer's side of a stream, holding its body to the length its
    /// field section declared.
    ///
    /// # Errors
    ///
    /// A body that does not add up to its `Content-Length` (RFC 9113 §8.1.1)
    /// resets the stream, as [`H2Connection::reject`] does.
    pub fn finish_stream(&mut self, stream_id: StreamID) -> Result<Option<Message>, Error> {
        let short = self
            .streams
            .get(&stream_id)
            .is_some_and(|stream| stream.expected.is_some_and(|expected| expected != stream.body.len() as u64));

        if short {
            self.malformed(stream_id, "the body does not add up to its content-length")?;
            return Ok(None);
        }

        Ok(self.complete(stream_id, true))
    }

    /// Takes the finished message off a stream, attaching whatever body arrived.
    ///
    /// `None` when the stream is gone or has no message waiting. The body
    /// still counts against the connection until it is
    /// [`H2Connection::release`]d.
    pub fn complete(&mut self, stream_id: StreamID, end_stream: bool) -> Option<Message> {
        let stream = self.streams.get_mut(&stream_id)?;
        if end_stream {
            stream.state = stream.state.close_remote();
        }

        let mut message = stream.headers.take()?;
        if !stream.body.is_empty() {
            message.body = Some(Body::Data(std::mem::take(&mut stream.body).freeze()));
        }

        self.retire(stream_id);
        Some(message)
    }

    /// Takes whatever body octets have arrived on a stream, without waiting for
    /// the message to finish.
    ///
    /// This is what a tunnel reads through, where the octets are a byte stream
    /// rather than a message. Taking them is what gives the peer its credit
    /// back; see [`H2Connection::replenish`].
    pub fn drain(&mut self, stream_id: StreamID) -> Option<Bytes> {
        let stream = self.streams.get_mut(&stream_id)?;
        let drained = (!stream.body.is_empty()).then(|| std::mem::take(&mut stream.body).freeze())?;

        self.held = self.held.saturating_sub(drained.len() as u64);
        self.replenish(Some(stream_id));
        Some(drained)
    }

    /// Queues a RST_STREAM for every stream that [`Stream::reset`] marked.
    ///
    /// [`Stream::reset`] cannot write, so it records the intent and
    /// this sends it the next time the connection is driven. These are the
    /// caller's own resets, so they do not count against
    /// [`Limits::max_premature_resets`].
    pub fn flush_resets(&mut self) {
        // Asked once per frame, where walking every stream of a connection
        // carrying many would cost a pass over all of them per frame. The flag
        // is set by the only thing that can record the intent, so a connection
        // no caller has reset never walks anything.
        if !self.resets.swap(false, Ordering::Relaxed) {
            return;
        }

        let pending: Vec<(StreamID, u64)> = self
            .streams
            .iter_mut()
            .filter_map(|(id, stream)| stream.pending_reset.take().map(|code| (*id, code)))
            .collect();

        for (stream_id, code) in pending {
            self.reset(stream_id, code as u32);
        }
    }

    /// Queues a field section, split across CONTINUATION frames if it is large.
    ///
    /// Field sections are not flow controlled, so this never blocks.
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

    /// Sends body octets, respecting flow control.
    ///
    /// Bounded by whichever of the connection and stream windows is smaller,
    /// and by the peer's maximum frame size. When credit runs out this steps
    /// the connection rather than parking, since it is the peer's
    /// WINDOW_UPDATE that will unblock it; any message that completes while
    /// waiting is held for the next [`H2Connection::receive_message`], and
    /// keeps counting against [`Limits::max_connection_buffer_size`] until
    /// then.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Stream`] once the stream is gone, and otherwise as
    /// [`H2Connection::step`] and [`H2Connection::flush_out`].
    pub async fn write_data(&mut self, stream_id: StreamID, data: &[u8], end_stream: bool) -> Result<(), Error> {
        let mut rest = data;

        loop {
            // A stream that has gone will never be given credit again, so
            // waiting on it would hold the task until the send deadline for
            // nothing. The peer reset it; say so and let the caller move on.
            let Some(stream_window) = self.streams.get(&stream_id).map(|stream| stream.window_remote) else {
                let reason = format!("stream {} is no longer open", stream_id.0);
                return Err(Error::stream(stream_id, Code::STREAM_CLOSED as u64, reason));
            };

            let window = self.window_remote.min(stream_window);

            if window <= 0 && !rest.is_empty() {
                if let Some(message) = self.step().await? {
                    self.ready.push_back(message);
                }
                continue;
            }

            let size = rest.len().min(window.max(0) as usize).min(self.settings_remote.max_frame_size as usize);
            let (chunk, remaining) = rest.split_at(size);
            rest = remaining;

            let flags = if end_stream && rest.is_empty() { Flag::END_STREAM } else { 0 };
            FrameHeader::write(&mut self.out, FrameType::Data, flags, stream_id, chunk);

            if self.out.len() >= self.limits.output_high_water as usize {
                self.flush_out().await?;
            }

            self.window_remote -= size as i64;
            if let Some(stream) = self.streams.get_mut(&stream_id) {
                stream.window_remote -= size as i64;
            }

            // The WINDOW_UPDATE frames this send will draw from the peer are
            // paid for here, by the octets that earn them.
            self.progress(size as u64);

            if rest.is_empty() {
                return Ok(());
            }
        }
    }
}

impl<T> H2Connection<T>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    /// Turns the connection into a byte stream over one of its streams.
    ///
    /// The connection is given over to a task that does nothing but relay
    /// octets, which is what a `CONNECT` tunnel — and so WebSocket over
    /// HTTP/2 — needs. Every other stream on the connection is given up.
    pub fn tunnel(self, stream_id: StreamID) -> H2Tunnel {
        let (application, internal) = tokio::io::duplex(self.limits.read_chunk_size as usize);
        let driver = tokio::spawn(async move { self.drive(stream_id, internal).await });

        H2Tunnel { stream: application, driver }
    }

    /// Relays octets between one stream and an in-memory duplex, until either
    /// end finishes.
    ///
    /// The two directions never wait on each other. Octets from the peer are
    /// handed to the application as it reads them, from `outbound`, while the
    /// relay keeps reading what the application writes and the frames the
    /// peer sends; waiting for the application to read inside one direction
    /// would stall the other, and an application that reads and writes from
    /// two tasks — a full-duplex WebSocket — could then deadlock against it.
    /// Back pressure is HTTP/2 flow control's: the stream's body is drained,
    /// and its window replenished, only once `outbound` has been handed over,
    /// so the peer can send no more than the window ahead of the application.
    ///
    /// # Errors
    ///
    /// Any [`Error`] the connection raises while relaying.
    pub async fn drive(mut self, stream_id: StreamID, internal: tokio::io::DuplexStream) -> Result<(), Error> {
        use bytes::Buf;

        let (mut reader, mut writer) = tokio::io::split(internal);
        let mut scratch = vec![0u8; self.limits.read_chunk_size as usize];
        let mut outbound = Bytes::new();

        self.start().await?;

        loop {
            self.flush_out().await?;

            if outbound.is_empty() {
                outbound = self.drain(stream_id).unwrap_or_default();
            }

            if outbound.is_empty() && self.streams.get(&stream_id).is_none_or(|stream| !stream.state.receivable()) {
                writer.shutdown().await?;
                return Ok(());
            }

            tokio::select! {
                biased;

                written = writer.write(&outbound), if !outbound.is_empty() => {
                    match written? {
                        // The application let go of its end.
                        0 => return Ok(()),
                        written => outbound.advance(written),
                    }
                }

                frame = self.read_frame_measured() => {
                    let handled = match frame {
                        Ok((frame, length)) => self.handle(frame, length).await,
                        Err(error) => Err(error),
                    };

                    // Messages on any other stream are given up with the
                    // connection, so their bodies stop counting against it.
                    match handled {
                        Ok(Some(message)) => self.release(&message),
                        Ok(None) => {}
                        Err(error) => return Err(self.abandon(error).await),
                    }
                }

                read = reader.read(&mut scratch) => {
                    match read? {
                        0 => {
                            self.write_data(stream_id, &[], true).await?;
                            return Ok(());
                        }
                        read => self.write_data(stream_id, &scratch[..read], false).await?,
                    }
                }
            }
        }
    }
}

/// One HTTP/2 stream as a plain byte stream.
///
/// Reads and writes as any transport does, so a protocol that expects one —
/// WebSocket, say — can run over it unchanged. A background task relays octets
/// between this and the connection.
pub struct H2Tunnel {
    stream: tokio::io::DuplexStream,
    driver: tokio::task::JoinHandle<Result<(), Error>>,
}

impl H2Tunnel {
    /// Stops the relay task without waiting for either end to finish.
    pub fn abort(&self) {
        self.driver.abort();
    }

    /// Whether the relay task has stopped, for any reason.
    pub fn finished(&self) -> bool {
        self.driver.is_finished()
    }
}

impl AsyncRead for H2Tunnel {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>, buffer: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl AsyncWrite for H2Tunnel {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>, data: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream).poll_write(context, data)
    }

    fn poll_flush(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

impl<T> Connection for H2Connection<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    fn version(&self) -> Version {
        Version::V2_0
    }

    fn role(&self) -> Role {
        self.role
    }

    fn id(&self) -> ConnectionID {
        self.id.clone()
    }

    /// False once the connection is [`H2Connection::poisoned`], and on a
    /// client once the peer has sent GOAWAY, since no new request may then be
    /// opened on it. A server goes on answering the streams it already has
    /// after a client's GOAWAY, so that alone does not end its reuse.
    fn reusable(&self) -> bool {
        !self.poisoned() && !(self.role.is_client() && self.goaway.is_some())
    }

    fn security(&self) -> Security {
        self.security
    }

    fn client(&self) -> Option<std::net::SocketAddr> {
        self.client
    }

    async fn send(&mut self, message: Message) -> Result<(), Error> {
        let timeout = self.limits.send_timeout;
        let sending = std::pin::pin!(self.send_message(message));

        // A send cut off by the deadline is left marked, which is what makes
        // the connection poisoned from here on; see `H2Connection::poisoned`.
        sync::Timeout::within(timeout, sending).await?
    }

    async fn receive(&mut self) -> Result<Message, Error> {
        let timeout = self.limits.receive_timeout;
        let receiving = std::pin::pin!(self.receive_message());

        // A receive cut off while it waits for a frame leaves nothing half
        // done; one cut off mid-write or mid-block is left marked, which
        // poisons the connection. See `H2Connection::poisoned`.
        sync::Timeout::within(timeout, receiving).await?
    }

    /// Sends GOAWAY naming the highest stream the peer opened — the last this
    /// end may have processed, RFC 9113 §6.8 — and shuts the transport.
    ///
    /// Nothing is sent on a connection that is [`H2Connection::poisoned`]
    /// or has already sent its GOAWAY, since a frame written after half of
    /// another would be read as garbage. See [`H2Connection::linger`] for
    /// what happens after the shutdown.
    async fn close(&mut self) {
        if !self.poisoned() && !self.goaway_sent {
            self.goaway_sent = true;

            // RFC 9113 §6.8: GOAWAY names the last stream that might have
            // been processed. A stream the peer opened whose message never
            // reached the caller — still arriving, or complete but not yet
            // received — was not, so it is left above the id, where the peer
            // knows it may safely retry it elsewhere.
            let last_stream_id = StreamID(self.delivered_peer_stream_id);
            let goaway = Frame::GoAway { last_stream_id, error_code: Code::NO_ERROR, debug_data: Vec::new() };
            let _ = self.write(&goaway).await;
        }

        let _ = self.transport.shutdown().await;
        self.linger().await;
    }
}
