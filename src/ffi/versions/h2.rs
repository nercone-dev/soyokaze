//! HTTP/2, from C.
//!
//! The wire format on its own: the connection preface, the frame header, every
//! frame, and the settings both ends exchange. A frame crosses as a handle,
//! since each kind carries different fields, and is built by the constructor
//! that names it and read back through the accessors — the same shape the
//! QPACK instructions take.

use std::mem::MaybeUninit;

use bytes::Bytes;

use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::{Buffer, Slice};
use crate::types::StreamID;
use crate::versions::h2::frames::{Code, Flag, Frame, FrameHeader, FrameType, Settings};

/// What one HTTP/2 connection may spend on the peer's behalf.
///
/// The C half of [`H2Limits`], field for field.
///
/// [`H2Limits`]: crate::versions::h2::H2Limits
#[repr(C)]
#[derive(Clone, Copy)]
pub struct H2Limits {
    /// How large one whole message may grow.
    pub max_message_size: u64,
    /// How large one message body may grow.
    pub max_message_body_size: u64,
    /// How large one message body may grow once its content coding is undone.
    pub max_decompressed_body_size: u64,
    /// How large the field section may grow.
    pub max_headers_size: u64,
    /// How many fields one section may hold.
    pub max_header_count: u16,
    /// How many streams may be open at once.
    pub max_concurrent_streams: u32,
    /// How many octets may sit buffered across every stream.
    pub max_connection_buffer_size: u64,
    /// How many streams the peer may open and abandon before it is cut off.
    pub max_premature_resets: u32,
    /// How many frames that do nothing may arrive before the peer is cut off.
    pub max_idle_frames: u32,
    /// How much output may queue before a write is forced.
    pub output_high_water: u64,
    /// How large the peer may size this end's HPACK table.
    pub max_encoder_table_size: u64,
    /// How many octets one read asks the transport for.
    pub read_chunk_size: u64,
    /// In bytes, the largest piece a file or stream body is sent in.
    pub stream_chunk_size: u64,
    /// How much of a drained buffer is kept for reuse.
    pub idle_capacity: u64,
    /// How long one read may take.
    pub read_timeout: f64,
    /// How long one write may take.
    pub write_timeout: f64,
    /// How long receiving one whole message may take.
    pub receive_timeout: f64,
    /// How long sending one whole message may take.
    pub send_timeout: f64,
    /// How many octets of payload buy back one frame of the idle budget.
    pub progress_octets: u64,
    /// How long closing after a connection error keeps reading what the peer sends.
    pub linger_timeout: f64,
    /// Octets per second a body being received must keep up while its reader waits (0 sets no floor).
    pub min_body_rate: u64,
    /// How long a body's reader may wait before `min_body_rate` applies.
    pub body_rate_grace: f64,
    /// The zstd level a body this connection codes is encoded at.
    pub zstd_level: i32,
    /// The brotli quality a body this connection codes is encoded at.
    pub brotli_quality: u32,
    /// The base-2 logarithm of the brotli window a body this connection codes is encoded with.
    pub brotli_window: u32,
    /// The gzip and deflate level a body this connection codes is encoded at.
    pub deflate_level: u32,
    /// How long the connection may go without hearing from the peer before it sends a PING (0 sends none).
    pub keepalive_interval: f64,
    /// How long a keepalive PING waits for an answer before the connection is closed (0 waits forever).
    pub keepalive_timeout: f64,
    /// One frame in this many goes to the stream that has waited longest, whatever its priority (0 leaves the order to priority alone).
    pub fair_share: u32,
    /// In bytes, the flow control window each stream gives the peer.
    pub initial_window_size: u32,
    /// In bytes, the largest frame this end sends.
    pub max_send_frame_size: u32,
    /// How many streams the peer may open before the connection is wound down (0 serves forever).
    pub max_requests_per_connection: u64,
    /// Whether a client connection adds `Accept-Encoding` and decodes the
    /// responses it receives (`Limits::content_codings`). Added after 0.9.0.
    pub content_codings: bool,
}

impl H2Limits {
    /// The C half of `limits`.
    pub fn build(limits: &crate::versions::h2::H2Limits) -> Self {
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
            read_timeout: limits.read_timeout,
            write_timeout: limits.write_timeout,
            receive_timeout: limits.receive_timeout,
            send_timeout: limits.send_timeout,
            progress_octets: limits.progress_octets,
            linger_timeout: limits.linger_timeout,
            min_body_rate: limits.min_body_rate,
            body_rate_grace: limits.body_rate_grace,
            zstd_level: limits.encoder.zstd_level,
            brotli_quality: limits.encoder.brotli_quality,
            brotli_window: limits.encoder.brotli_window,
            deflate_level: limits.encoder.deflate_level,
            keepalive_interval: limits.keepalive_interval,
            keepalive_timeout: limits.keepalive_timeout,
            fair_share: limits.fair_share,
            initial_window_size: limits.initial_window_size,
            max_send_frame_size: limits.max_send_frame_size,
            max_requests_per_connection: limits.max_requests_per_connection,
            content_codings: limits.content_codings,
        }
    }
}

/// The limits an HTTP/2 connection takes when nothing narrows them.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_limits_default() -> H2Limits {
    crate::ffi::Guard::run(move || {
        H2Limits::build(&crate::versions::h2::H2Limits::default())
    })
}

/// The limits a [`Limits`] narrows an HTTP/2 connection to.
///
/// [`Limits`]: crate::ffi::types::Limits
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_limits_of(limits: Option<&crate::ffi::types::Limits>) -> H2Limits {
    crate::ffi::Guard::run(move || {
        H2Limits::build(&crate::versions::h2::H2Limits::from(crate::ffi::types::Limits::parse_or_default(limits)))
    })
}

/// The octets an HTTP/2 connection opens with, borrowed from the library.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_preface() -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::new(crate::versions::h2::PREFACE)
    })
}

/// The HTTP/2 error codes, as they travel in `RST_STREAM` and `GOAWAY`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ErrorCode {
    /// The stream or connection ended with nothing wrong.
    NoError = 0x0,
    /// The peer broke the protocol.
    ProtocolError = 0x1,
    /// This end could not carry on.
    InternalError = 0x2,
    /// A flow control window was overrun.
    FlowControlError = 0x3,
    /// Settings went unacknowledged for too long.
    SettingsTimeout = 0x4,
    /// A frame arrived on a stream that is closed.
    StreamClosed = 0x5,
    /// A frame's length is wrong for its kind.
    FrameSizeError = 0x6,
    /// The stream was refused before anything was done with it.
    RefusedStream = 0x7,
    /// The stream is no longer wanted.
    Cancel = 0x8,
    /// The HPACK tables have diverged.
    CompressionError = 0x9,
    /// A tunnelled connection failed.
    ConnectError = 0xa,
    /// The peer is asking for too much, too fast.
    EnhanceYourCalm = 0xb,
    /// The transport underneath is not secure enough.
    InadequateSecurity = 0xc,
    /// The request must be retried over HTTP/1.1.
    HTTP11Required = 0xd,
}

/// The `END_STREAM` flag, which says the message ends with this frame.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_flag_end_stream() -> u8 {
    crate::ffi::Guard::run(move || {
        Flag::END_STREAM
    })
}

/// The `ACK` flag, which turns a `SETTINGS` or `PING` into its answer.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_flag_ack() -> u8 {
    crate::ffi::Guard::run(move || {
        Flag::ACK
    })
}

/// The `END_HEADERS` flag, which says the field section is complete.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_flag_end_headers() -> u8 {
    crate::ffi::Guard::run(move || {
        Flag::END_HEADERS
    })
}

/// The `PADDED` flag, which says a padding length leads the payload.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_flag_padded() -> u8 {
    crate::ffi::Guard::run(move || {
        Flag::PADDED
    })
}

/// The `PRIORITY` flag, which says priority information leads the block.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_flag_priority() -> u8 {
    crate::ffi::Guard::run(move || {
        Flag::PRIORITY
    })
}

/// Which frame this is.
///
/// The C half of [`FrameType`], numbered as the wire numbers them.
///
/// [`FrameType`]: crate::versions::h2::frames::FrameType
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// `DATA`: message body octets.
    Data = 0x0,
    /// `HEADERS`: a compressed field section.
    Headers = 0x1,
    /// `PRIORITY`: a priority hint, which this implementation reads and ignores.
    Priority = 0x2,
    /// `RST_STREAM`: abandon one stream.
    RstStream = 0x3,
    /// `SETTINGS`: connection parameters, or their acknowledgement.
    Settings = 0x4,
    /// `PUSH_PROMISE`: a promised stream; refused here, since push is disabled.
    PushPromise = 0x5,
    /// `PING`: a liveness probe, or its acknowledgement.
    Ping = 0x6,
    /// `GOAWAY`: no further streams will be accepted.
    GoAway = 0x7,
    /// `WINDOW_UPDATE`: more flow control credit.
    WindowUpdate = 0x8,
    /// `CONTINUATION`: more of the field section a `HEADERS` frame began.
    Continuation = 0x9,
    /// `PRIORITY_UPDATE`: a client's new priority for one response (RFC 9218 §7.1).
    PriorityUpdate = 0x10,
}

impl Kind {
    /// The C half of `kind`.
    pub fn build(kind: FrameType) -> Self {
        match kind {
            FrameType::Data => Self::Data,
            FrameType::Headers => Self::Headers,
            FrameType::Priority => Self::Priority,
            FrameType::RstStream => Self::RstStream,
            FrameType::Settings => Self::Settings,
            FrameType::PushPromise => Self::PushPromise,
            FrameType::Ping => Self::Ping,
            FrameType::GoAway => Self::GoAway,
            FrameType::WindowUpdate => Self::WindowUpdate,
            FrameType::Continuation => Self::Continuation,
            FrameType::PriorityUpdate => Self::PriorityUpdate,
        }
    }
}

impl Frame {
    /// `frame` as a handle, or null when a payload of `payload_len` octets is
    /// too long for a frame header to state.
    ///
    /// A frame header has 24 bits for the payload length. A longer payload
    /// would have its length cut down to the low 24 bits on the wire, and the
    /// octets past that point would be read by the peer as the frames that
    /// follow, so every constructor here refuses one instead.
    pub fn boxed(payload_len: usize, frame: impl FnOnce() -> Frame) -> *mut Frame {
        if payload_len > Settings::MAXIMUM_FRAME_SIZE as usize {
            return std::ptr::null_mut();
        }

        Box::into_raw(Box::new(frame()))
    }
}

/// Whether a wire number names a frame this library knows.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_frame_type_known(code: u8) -> bool {
    crate::ffi::Guard::run(move || {
        FrameType::from_code(code).is_some()
    })
}

/// Whether a frame kind belongs on a stream.
///
/// `1` for a frame that must name one, `0` for one that must not, and `-1` for
/// the two that may go either way, and for a number that names no kind.
///
/// `kind` is taken as its number rather than as a [`Kind`]: a C caller can
/// pass any number, and a Rust enum holding a value it has no variant for is
/// undefined behaviour.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_frame_type_streamed(kind: i32) -> i32 {
    crate::ffi::Guard::run(move || {
        let Some(kind) = Kind::parse(kind) else {
            return -1;
        };

        match kind.streamed() {
            Some(true) => 1,
            Some(false) => 0,
            None => -1,
        }
    })
}

/// The head of a frame, as it sits on the wire.
///
/// The C half of [`FrameHeader`], field for field.
///
/// [`FrameHeader`]: crate::versions::h2::frames::FrameHeader
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Header {
    /// How long the payload is.
    pub length: u32,
    /// Which frame this is, as a [`Kind`] number.
    ///
    /// Held as its number rather than as the enum, so that a value naming no
    /// kind is a header that will not encode rather than a Rust enum holding
    /// something it has no variant for, which is undefined behaviour.
    pub kind: i32,
    /// The flags that go with it.
    pub flags: u8,
    /// The stream it names, or zero for the connection as a whole.
    pub stream_id: u64,
}

impl Kind {
    /// The frame type a `soyokaze_h2_frame_type_t` number names, or `None`
    /// when it names none.
    pub fn parse(code: i32) -> Option<FrameType> {
        u8::try_from(code).ok().and_then(FrameType::from_code)
    }
}

/// How many octets a frame header is.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_header_size() -> usize {
    crate::ffi::Guard::run(move || {
        FrameHeader::SIZE
    })
}

/// Encodes a frame header, owned by the caller. Always nine octets.
///
/// Empty when `kind` names no frame type, or when `length` is past the 24
/// bits the wire has for it.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_header_encode(header: Header) -> Buffer {
    crate::ffi::Guard::run(move || {
        let Some(kind) = Kind::parse(header.kind) else {
            return Buffer::EMPTY;
        };

        if header.length > Settings::MAXIMUM_FRAME_SIZE {
            return Buffer::EMPTY;
        }

        let header = FrameHeader { length: header.length, kind, flags: header.flags, stream_id: StreamID(header.stream_id) };

        Buffer::new(header.encode().to_vec())
    })
}

/// Decodes a frame header, writing it through `out` and its length through
/// `length`.
///
/// The length is always written, even for a frame kind this library does not
/// know, so a caller can skip past one it cannot read. Returns whether the
/// kind was one it knows.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h2_header_decode(data: *const u8, data_len: usize, out: Option<&mut MaybeUninit<Header>>, length: Option<&mut MaybeUninit<u32>>) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let Some(data) = (unsafe { Slice::borrow(data, data_len) }) else {
            return false;
        };

        let Some(octets) = data.first_chunk::<{ FrameHeader::SIZE }>() else {
            return false;
        };

        let (payload_length, header) = FrameHeader::decode(octets);

        if let Some(length) = length {
            length.write(payload_length);
        }

        let Some(header) = header else {
            return false;
        };

        if let Some(out) = out {
            out.write(Header {
                length: header.length,
                kind: Kind::build(header.kind) as i32,
                flags: header.flags,
                stream_id: header.stream_id.0,
            });
        }

        true
    })
}

/// Builds a `DATA` frame.
///
/// Null when `data_len` is past what a frame can carry.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h2_frame_data(stream_id: u64, end_stream: bool, data: *const u8, data_len: usize) -> *mut Frame {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let data = unsafe { Slice::borrow(data, data_len) }.unwrap_or_default();
        Frame::boxed(data.len(), || Frame::Data { stream_id: StreamID(stream_id), end_stream, data: Bytes::copy_from_slice(data) })
    })
}

/// Builds a `HEADERS` frame.
///
/// Null when `block_len` is past what a frame can carry.
///
/// # Safety
///
/// `block` must either be null or point to `block_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h2_frame_headers(stream_id: u64, end_stream: bool, end_headers: bool, block: *const u8, block_len: usize) -> *mut Frame {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `block` is null or points to `block_len`
        // readable octets, which outlive this call.
        let block = unsafe { Slice::borrow(block, block_len) }.unwrap_or_default();
        Frame::boxed(block.len(), || Frame::Headers { stream_id: StreamID(stream_id), end_stream, end_headers, dependency: None, block: Bytes::copy_from_slice(block) })
    })
}

/// Builds a `PRIORITY` frame.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_frame_priority(stream_id: u64, dependency: u64, exclusive: bool, weight: u8) -> *mut Frame {
    crate::ffi::Guard::run(move || {
        Box::into_raw(Box::new(Frame::Priority { stream_id: StreamID(stream_id), dependency: StreamID(dependency), exclusive, weight }))
    })
}

/// Builds a `PRIORITY_UPDATE` frame for the response on `prioritized`, with
/// `value` as its Priority Field Value; null when `value` is past what a
/// frame can carry.
///
/// # Safety
///
/// `value` must either be null or point to `value_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h2_frame_priority_update(prioritized: u64, value: *const u8, value_len: usize) -> *mut Frame {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `value` is null or points to
        // `value_len` readable octets, which outlive this call.
        let value = unsafe { Slice::borrow(value, value_len) }.unwrap_or_default();
        Frame::boxed(value.len() + 4, || Frame::PriorityUpdate { prioritized: StreamID(prioritized), value: Bytes::copy_from_slice(value) })
    })
}

/// Builds a `RST_STREAM` frame.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_frame_rst_stream(stream_id: u64, error_code: u32) -> *mut Frame {
    crate::ffi::Guard::run(move || {
        Box::into_raw(Box::new(Frame::RstStream { stream_id: StreamID(stream_id), error_code }))
    })
}

/// Builds a `SETTINGS` frame.
///
/// `params` is one identifier and value pair per two words, in the order they
/// are to be sent. An `ack` frame carries none. A null `params` carries none
/// whatever `count` says.
///
/// Null when `count` pairs are past what a frame can carry.
///
/// # Safety
///
/// `params` must either be null or point to `count` readable pairs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h2_frame_settings(ack: bool, params: *const Parameter, count: usize) -> *mut Frame {
    crate::ffi::Guard::run(move || {
        // SAFETY: `params` is null or points to `count` pairs, as the caller
        // promises.
        let params = unsafe { Slice::array(params, count) };

        if params.len() > Settings::MAXIMUM_FRAME_SIZE as usize / 6 {
            return std::ptr::null_mut();
        }

        Frame::boxed(params.len() * 6, || Frame::Settings { ack, params: params.iter().map(|parameter| (parameter.id, parameter.value)).collect() })
    })
}

/// One settings parameter: an identifier and the value it is being set to.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Parameter {
    /// Which parameter.
    pub id: u16,
    /// What it is being set to.
    pub value: u32,
}

/// Builds a `PUSH_PROMISE` frame.
///
/// Null when `block_len` is past what a frame can carry.
///
/// # Safety
///
/// `block` must either be null or point to `block_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h2_frame_push_promise(stream_id: u64, promised_stream_id: u64, block: *const u8, block_len: usize) -> *mut Frame {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `block` is null or points to `block_len`
        // readable octets, which outlive this call.
        let block = unsafe { Slice::borrow(block, block_len) }.unwrap_or_default();
        Frame::boxed(block.len().saturating_add(4), || Frame::PushPromise { stream_id: StreamID(stream_id), promised_stream_id: StreamID(promised_stream_id), block: Bytes::copy_from_slice(block) })
    })
}

/// Builds a `PING` frame.
///
/// `payload` is exactly eight octets, echoed back unchanged.
///
/// # Safety
///
/// `payload` must either be null or point to eight readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h2_frame_ping(ack: bool, payload: *const u8) -> *mut Frame {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `payload` is null or points to `8` readable
        // octets, which outlive this call.
        let payload = match unsafe { Slice::borrow(payload, 8) } {
            Some(payload) => match <[u8; 8]>::try_from(payload) {
                Ok(payload) => payload,
                Err(_) => return std::ptr::null_mut(),
            },
            None => [0; 8],
        };

        Box::into_raw(Box::new(Frame::Ping { ack, payload }))
    })
}

/// Builds a `GOAWAY` frame.
///
/// Null when `debug_data_len` is past what a frame can carry.
///
/// # Safety
///
/// `debug_data` must either be null or point to `debug_data_len` readable
/// octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h2_frame_goaway(last_stream_id: u64, error_code: u32, debug_data: *const u8, debug_data_len: usize) -> *mut Frame {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `debug_data` is null or points to
        // `debug_data_len` readable octets, which outlive this call.
        let debug_data = unsafe { Slice::borrow(debug_data, debug_data_len) }.unwrap_or_default();
        Frame::boxed(debug_data.len().saturating_add(8), || Frame::GoAway { last_stream_id: StreamID(last_stream_id), error_code, debug_data: debug_data.to_vec() })
    })
}

/// Builds a `WINDOW_UPDATE` frame.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_frame_window_update(stream_id: u64, increment: u32) -> *mut Frame {
    crate::ffi::Guard::run(move || {
        Box::into_raw(Box::new(Frame::WindowUpdate { stream_id: StreamID(stream_id), increment }))
    })
}

/// Builds a `CONTINUATION` frame.
///
/// Null when `block_len` is past what a frame can carry.
///
/// # Safety
///
/// `block` must either be null or point to `block_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h2_frame_continuation(stream_id: u64, end_headers: bool, block: *const u8, block_len: usize) -> *mut Frame {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `block` is null or points to `block_len`
        // readable octets, which outlive this call.
        let block = unsafe { Slice::borrow(block, block_len) }.unwrap_or_default();
        Frame::boxed(block.len(), || Frame::Continuation { stream_id: StreamID(stream_id), end_headers, block: Bytes::copy_from_slice(block) })
    })
}

/// Releases a frame.
///
/// # Safety
///
/// `frame` must come from one of the constructors here or from
/// [`soyokaze_h2_frame_decode`], and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h2_frame_free(frame: *mut Frame) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `frame` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(frame) }
    })
}

/// Which frame this is.
///
/// A null handle reads as `DATA`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_frame_kind(frame: Option<&Frame>) -> Kind {
    crate::ffi::Guard::run(move || {
        match frame {
            Some(frame) => Kind::build(frame.kind()),
            None => Kind::Data,
        }
    })
}

/// The stream the frame names, or zero for the connection as a whole.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_frame_stream_id(frame: Option<&Frame>) -> u64 {
    crate::ffi::Guard::run(move || {
        frame.map_or(0, |frame| frame.stream_id().0)
    })
}

/// The flags the frame carries.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_frame_flags(frame: Option<&Frame>) -> u8 {
    crate::ffi::Guard::run(move || {
        frame.map_or(0, |frame| frame.flags())
    })
}

/// The octets a `DATA`, `HEADERS`, `PUSH_PROMISE`, `CONTINUATION`, `PING`,
/// `GOAWAY` or `PRIORITY_UPDATE` frame carries, borrowed from the handle:
/// for the last, its Priority Field Value.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_frame_bytes(frame: Option<&Frame>) -> Slice {
    crate::ffi::Guard::run(move || {
        match frame {
            Some(Frame::Data { data, .. }) => Slice::new(data),
            Some(Frame::Headers { block, .. }) => Slice::new(block),
            Some(Frame::PushPromise { block, .. }) => Slice::new(block),
            Some(Frame::Continuation { block, .. }) => Slice::new(block),
            Some(Frame::Ping { payload, .. }) => Slice::new(payload),
            Some(Frame::GoAway { debug_data, .. }) => Slice::new(debug_data),
            Some(Frame::PriorityUpdate { value, .. }) => Slice::new(value),
            _ => Slice::ABSENT,
        }
    })
}

/// The error code a `RST_STREAM` or `GOAWAY` carries, or `-1`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_frame_error_code(frame: Option<&Frame>) -> i64 {
    crate::ffi::Guard::run(move || {
        match frame {
            Some(Frame::RstStream { error_code, .. }) => *error_code as i64,
            Some(Frame::GoAway { error_code, .. }) => *error_code as i64,
            _ => -1,
        }
    })
}

/// The second stream a `GOAWAY`, `PUSH_PROMISE`, `PRIORITY` or
/// `PRIORITY_UPDATE` names, or `-1`.
///
/// That is the last stream still to be processed, the stream being promised,
/// the stream depended on, or the stream being reprioritised, whichever the
/// frame is.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_frame_other_stream_id(frame: Option<&Frame>) -> i64 {
    crate::ffi::Guard::run(move || {
        match frame {
            Some(Frame::GoAway { last_stream_id, .. }) => last_stream_id.0 as i64,
            Some(Frame::PushPromise { promised_stream_id, .. }) => promised_stream_id.0 as i64,
            Some(Frame::Priority { dependency, .. }) => dependency.0 as i64,
            Some(Frame::PriorityUpdate { prioritized, .. }) => prioritized.0 as i64,
            _ => -1,
        }
    })
}

/// The credit a `WINDOW_UPDATE` adds, or `-1`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_frame_increment(frame: Option<&Frame>) -> i64 {
    crate::ffi::Guard::run(move || {
        match frame {
            Some(Frame::WindowUpdate { increment, .. }) => *increment as i64,
            _ => -1,
        }
    })
}

/// The weight a `PRIORITY` carries, or `-1`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_frame_weight(frame: Option<&Frame>) -> i32 {
    crate::ffi::Guard::run(move || {
        match frame {
            Some(Frame::Priority { weight, .. }) => *weight as i32,
            _ => -1,
        }
    })
}

/// Whether a `PRIORITY` calls its dependency exclusive.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_frame_exclusive(frame: Option<&Frame>) -> bool {
    crate::ffi::Guard::run(move || {
        matches!(frame, Some(Frame::Priority { exclusive: true, .. }))
    })
}

/// How many parameters a `SETTINGS` frame carries.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_frame_parameter_count(frame: Option<&Frame>) -> usize {
    crate::ffi::Guard::run(move || {
        match frame {
            Some(Frame::Settings { params, .. }) => params.len(),
            _ => 0,
        }
    })
}

/// The parameter at `index` in a `SETTINGS` frame.
///
/// An index past the end reads as an identifier and value of zero.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_frame_parameter(frame: Option<&Frame>, index: usize) -> Parameter {
    crate::ffi::Guard::run(move || {
        match frame {
            Some(Frame::Settings { params, .. }) => match params.get(index) {
                Some(&(id, value)) => Parameter { id, value },
                None => Parameter { id: 0, value: 0 },
            },
            _ => Parameter { id: 0, value: 0 },
        }
    })
}

/// Encodes the frame, header and payload, owned by the caller.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_frame_encode(frame: Option<&Frame>) -> Buffer {
    crate::ffi::Guard::run(move || {
        match frame {
            Some(frame) => Buffer::new(frame.encode()),
            None => Buffer::EMPTY,
        }
    })
}

/// Encodes the frame's payload alone, owned by the caller.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_frame_payload(frame: Option<&Frame>) -> Buffer {
    crate::ffi::Guard::run(move || {
        match frame {
            Some(frame) => Buffer::new(frame.payload()),
            None => Buffer::EMPTY,
        }
    })
}

impl FrameHeader {
    /// How many octets of `data` decoding its first frame takes: the whole
    /// frame when it is there, and otherwise only the header, which is
    /// enough to refuse the frame or to ask for more.
    pub fn span(data: &[u8]) -> usize {
        let Some(octets) = data.first_chunk::<{ Self::SIZE }>() else {
            return data.len();
        };

        let whole = Self::SIZE + Self::decode(octets).0 as usize;
        if whole <= data.len() { whole } else { Self::SIZE }
    }
}

/// Decodes one frame off a stream of octets.
///
/// Writes the frame through `out` and how many octets it took through `read`.
/// Returns [`Status::Ok`] when a whole frame was there, [`Status::Closed`]
/// when more octets are needed, and a protocol failure when it is malformed. A
/// frame kind this library does not know is skipped, and decoding carries on
/// past it, so a caller that sees [`Status::Closed`] with a non-zero `read`
/// should drop that many octets and try again.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets, and
/// `out` and `read` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h2_frame_decode(data: *const u8, data_len: usize, max_frame_size: u32, out: Option<&mut MaybeUninit<*mut Frame>>, read: Option<&mut MaybeUninit<usize>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let Some(data) = (unsafe { Slice::borrow(data, data_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // One frame is copied at a time, not everything after it, so that
        // walking a run of frames costs what the run is long.
        let mut taken = 0;
        let outcome = loop {
            let rest = &data[taken..];
            let mut buffer = bytes::BytesMut::from(&rest[..FrameHeader::span(rest)]);
            let before = buffer.len();

            let outcome = Frame::parse(&mut buffer, max_frame_size);
            let step = before - buffer.len();
            taken += step;

            // A frame taken with nothing to show for it was of an unknown
            // type, and the next one may be here too.
            if step == 0 || !matches!(outcome, Ok(None)) {
                break outcome;
            }
        };

        if let Some(read) = read {
            read.write(taken);
        }

        match outcome {
            Ok(Some(frame)) => {
                if let Some(out) = out {
                    out.write(Box::into_raw(Box::new(frame)));
                }

                Status::Ok
            }
            Ok(None) => ErrorHandle::incomplete(error),
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// The connection parameters both ends exchange.
///
/// The C half of [`Settings`], with the two that may be absent carried as
/// `-1`.
///
/// [`Settings`]: crate::versions::h2::frames::Settings
#[repr(C)]
#[derive(Clone, Copy)]
pub struct H2Settings {
    /// How large the peer may size its HPACK table.
    pub header_table_size: u32,
    /// Whether server push is allowed. Always false here.
    pub enable_push: bool,
    /// How many streams may be open at once, or `-1` for no ceiling.
    pub max_concurrent_streams: i64,
    /// The flow control window each new stream opens with.
    pub initial_window_size: u32,
    /// How large one frame's payload may be.
    pub max_frame_size: u32,
    /// How large one field section may be, or `-1` for no ceiling.
    pub max_header_list_size: i64,
    /// Whether extended CONNECT is allowed, which WebSocket needs.
    pub enable_connect_protocol: bool,
    /// Whether the RFC 7540 priority signals are left out in favour of RFC 9218's.
    pub no_rfc7540_priorities: bool,
}

impl H2Settings {
    /// The C half of `settings`.
    pub fn build(settings: &Settings) -> Self {
        Self {
            header_table_size: settings.header_table_size,
            enable_push: settings.enable_push,
            max_concurrent_streams: settings.max_concurrent_streams.map_or(-1, |streams| streams as i64),
            initial_window_size: settings.initial_window_size,
            max_frame_size: settings.max_frame_size,
            max_header_list_size: settings.max_header_list_size.map_or(-1, |size| size as i64),
            enable_connect_protocol: settings.enable_connect_protocol,
            no_rfc7540_priorities: settings.no_rfc7540_priorities,
        }
    }

    /// The [`Settings`] this stands for.
    ///
    /// [`Settings`]: crate::versions::h2::frames::Settings
    pub fn parse(&self) -> Settings {
        Settings {
            header_table_size: self.header_table_size,
            enable_push: self.enable_push,
            max_concurrent_streams: u32::try_from(self.max_concurrent_streams).ok(),
            initial_window_size: self.initial_window_size,
            max_frame_size: self.max_frame_size,
            max_header_list_size: u32::try_from(self.max_header_list_size).ok(),
            enable_connect_protocol: self.enable_connect_protocol,
            no_rfc7540_priorities: self.no_rfc7540_priorities,
        }
    }
}

/// The settings this end starts from.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_settings_default() -> H2Settings {
    crate::ffi::Guard::run(move || {
        H2Settings::build(&Settings::default())
    })
}

/// The settings a peer is assumed to hold until it says otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_settings_peer() -> H2Settings {
    crate::ffi::Guard::run(move || {
        H2Settings::build(&Settings::peer())
    })
}

/// How many parameters these settings would be sent as.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_settings_parameter_count(settings: Option<&H2Settings>) -> usize {
    crate::ffi::Guard::run(move || {
        match settings {
            Some(settings) => settings.parse().parameters().len(),
            None => 0,
        }
    })
}

/// The parameter at `index` these settings would be sent as.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_settings_parameter(settings: Option<&H2Settings>, index: usize) -> Parameter {
    crate::ffi::Guard::run(move || {
        let Some(settings) = settings else {
            return Parameter { id: 0, value: 0 };
        };

        match settings.parse().parameters().get(index) {
            Some(&(id, value)) => Parameter { id, value },
            None => Parameter { id: 0, value: 0 },
        }
    })
}

/// Applies one parameter the peer sent, writing through `window_delta` how
/// much every open stream's window moves as a result.
///
/// Only `SETTINGS_INITIAL_WINDOW_SIZE` moves a window; everything else writes
/// zero. A parameter this library does not know is accepted and ignored, which
/// is what the protocol asks for.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_settings_apply(settings: Option<&mut H2Settings>, id: u16, value: u32, window_delta: Option<&mut MaybeUninit<i64>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(settings) = settings else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let mut parsed = settings.parse();

        match parsed.apply(id, value) {
            Ok(delta) => {
                *settings = H2Settings::build(&parsed);

                if let Some(window_delta) = window_delta {
                    window_delta.write(delta);
                }

                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// The identifier `SETTINGS_HEADER_TABLE_SIZE` travels under.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_setting_header_table_size() -> u16 {
    crate::ffi::Guard::run(move || {
        Settings::HEADER_TABLE_SIZE
    })
}

/// The identifier `SETTINGS_ENABLE_PUSH` travels under.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_setting_enable_push() -> u16 {
    crate::ffi::Guard::run(move || {
        Settings::ENABLE_PUSH
    })
}

/// The identifier `SETTINGS_MAX_CONCURRENT_STREAMS` travels under.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_setting_max_concurrent_streams() -> u16 {
    crate::ffi::Guard::run(move || {
        Settings::MAX_CONCURRENT_STREAMS
    })
}

/// The identifier `SETTINGS_INITIAL_WINDOW_SIZE` travels under.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_setting_initial_window_size() -> u16 {
    crate::ffi::Guard::run(move || {
        Settings::INITIAL_WINDOW_SIZE
    })
}

/// The identifier `SETTINGS_MAX_FRAME_SIZE` travels under.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_setting_max_frame_size() -> u16 {
    crate::ffi::Guard::run(move || {
        Settings::MAX_FRAME_SIZE
    })
}

/// The identifier `SETTINGS_MAX_HEADER_LIST_SIZE` travels under.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_setting_max_header_list_size() -> u16 {
    crate::ffi::Guard::run(move || {
        Settings::MAX_HEADER_LIST_SIZE
    })
}

/// The identifier `SETTINGS_ENABLE_CONNECT_PROTOCOL` travels under.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_setting_enable_connect_protocol() -> u16 {
    crate::ffi::Guard::run(move || {
        Settings::ENABLE_CONNECT_PROTOCOL
    })
}

/// The identifier `SETTINGS_NO_RFC7540_PRIORITIES` travels under.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_setting_no_rfc7540_priorities() -> u16 {
    crate::ffi::Guard::run(move || {
        Settings::NO_RFC7540_PRIORITIES
    })
}

/// The flow control window a stream opens with before any settings arrive.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_default_initial_window_size() -> u32 {
    crate::ffi::Guard::run(move || {
        Settings::DEFAULT_INITIAL_WINDOW_SIZE
    })
}

/// The frame size a connection assumes before any settings arrive.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_default_max_frame_size() -> u32 {
    crate::ffi::Guard::run(move || {
        Settings::DEFAULT_MAX_FRAME_SIZE
    })
}

/// The largest frame size a peer may ask for.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_maximum_frame_size() -> u32 {
    crate::ffi::Guard::run(move || {
        Settings::MAXIMUM_FRAME_SIZE
    })
}

/// The largest flow control window a peer may ask for.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_maximum_window_size() -> u32 {
    crate::ffi::Guard::run(move || {
        Settings::MAXIMUM_WINDOW_SIZE
    })
}

/// A fixed name for one of the error codes, borrowed from the library.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h2_error_code_name(code: u32) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::text(match code {
            Code::NO_ERROR => "NO_ERROR",
            Code::PROTOCOL_ERROR => "PROTOCOL_ERROR",
            Code::INTERNAL_ERROR => "INTERNAL_ERROR",
            Code::FLOW_CONTROL_ERROR => "FLOW_CONTROL_ERROR",
            Code::SETTINGS_TIMEOUT => "SETTINGS_TIMEOUT",
            Code::STREAM_CLOSED => "STREAM_CLOSED",
            Code::FRAME_SIZE_ERROR => "FRAME_SIZE_ERROR",
            Code::REFUSED_STREAM => "REFUSED_STREAM",
            Code::CANCEL => "CANCEL",
            Code::COMPRESSION_ERROR => "COMPRESSION_ERROR",
            Code::CONNECT_ERROR => "CONNECT_ERROR",
            Code::ENHANCE_YOUR_CALM => "ENHANCE_YOUR_CALM",
            Code::INADEQUATE_SECURITY => "INADEQUATE_SECURITY",
            Code::HTTP_1_1_REQUIRED => "HTTP_1_1_REQUIRED",
            _ => "UNKNOWN",
        })
    })
}
