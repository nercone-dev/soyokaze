//! HTTP/3, from C.
//!
//! The wire format on its own: every frame, the kinds a unidirectional stream
//! announces itself as, and the settings both ends exchange. A frame crosses
//! as a handle, exactly as an HTTP/2 one does — the two versions are kept
//! interchangeable here on purpose.

use std::mem::MaybeUninit;

use bytes::Bytes;

use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::{Buffer, Slice};
use crate::versions::h3::frames::{Code, Frame, FrameHeader, FrameType, Settings, StreamKind};

/// What one HTTP/3 connection may spend on the peer's behalf.
///
/// The C half of [`H3Limits`], field for field.
///
/// [`H3Limits`]: crate::versions::h3::H3Limits
#[repr(C)]
#[derive(Clone, Copy)]
pub struct H3Limits {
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
    /// How many requests one connection may carry before it is retired.
    pub max_requests_per_connection: u64,
    /// How large the peer may size this end's QPACK table.
    pub max_encoder_table_size: u64,
    /// How long a stream may wait QPACK-blocked.
    pub qpack_block_timeout: f64,
    /// How long QPACK decoder feedback waits to be batched.
    pub qpack_feedback_delay: f64,
    /// The longest QPACK decoder feedback is held without stream data to carry it.
    pub qpack_feedback_timeout: f64,
    /// How many unidirectional streams the peer may open.
    pub max_peer_uni_streams: u32,
    /// How many unacknowledged field sections the encoder tracks.
    pub max_outstanding_sections: u32,
    /// How many streams may wait QPACK-blocked at once.
    pub max_blocked_streams: u32,
    /// How many tunnelled writes may queue.
    pub tunnel_backlog: u32,
    /// How many commands may queue for the connection's worker.
    pub command_backlog: u32,
    /// In bytes, the largest piece a file or stream body is sent in.
    pub stream_chunk_size: u64,
    /// How much of a drained buffer is kept for reuse.
    pub idle_capacity: u64,
    /// How long receiving one whole message may take.
    pub receive_timeout: f64,
    /// How long sending one whole message may take.
    pub send_timeout: f64,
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
    /// The largest HTTP Datagram payload sent or accepted.
    pub max_datagram_size: u64,
    /// How many received HTTP Datagrams one stream may hold unread.
    pub max_queued_datagrams: u32,
    /// Whether SETTINGS carry a reserved setting of no meaning (RFC 9114
    /// §7.2.4.1).
    pub grease: bool,
    /// Whether a client connection adds `Accept-Encoding` and decodes the
    /// responses it receives (`Limits::content_codings`). Added after 0.9.0.
    pub content_codings: bool,
}

impl H3Limits {
    /// The C half of `limits`.
    pub fn build(limits: &crate::versions::h3::H3Limits) -> Self {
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
            zstd_level: limits.encoder.zstd_level,
            brotli_quality: limits.encoder.brotli_quality,
            brotli_window: limits.encoder.brotli_window,
            deflate_level: limits.encoder.deflate_level,
            keepalive_interval: limits.keepalive_interval,
            keepalive_timeout: limits.keepalive_timeout,
            max_datagram_size: limits.max_datagram_size,
            max_queued_datagrams: limits.max_queued_datagrams,
            grease: limits.grease,
            content_codings: limits.content_codings,
        }
    }
}

/// The limits an HTTP/3 connection takes when nothing narrows them.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_limits_default() -> H3Limits {
    crate::ffi::Guard::run(move || {
        H3Limits::build(&crate::versions::h3::H3Limits::default())
    })
}

/// The limits a [`Limits`] narrows an HTTP/3 connection to.
///
/// [`Limits`]: crate::ffi::types::Limits
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_limits_of(limits: Option<&crate::ffi::types::Limits>) -> H3Limits {
    crate::ffi::Guard::run(move || {
        H3Limits::build(&crate::versions::h3::H3Limits::from(crate::ffi::types::Limits::parse_or_default(limits)))
    })
}

/// What a unidirectional stream announces itself as.
///
/// The C half of [`StreamKind`], numbered as the wire numbers the
/// unidirectional kinds. A request stream is bidirectional and announces
/// nothing, so it has no wire number of its own.
///
/// [`StreamKind`]: crate::versions::h3::frames::StreamKind
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// The control stream, carrying SETTINGS and connection-wide frames.
    Control = 0x00,
    /// A push stream. Not opened here, since push is disabled.
    Push = 0x01,
    /// The QPACK encoder stream, carrying table insertions.
    QPACKEncoder = 0x02,
    /// The QPACK decoder stream, carrying acknowledgements.
    QPACKDecoder = 0x03,
    /// A bidirectional request stream.
    Request = 0x04,
}

impl Kind {
    /// The C half of `kind`.
    pub fn build(kind: StreamKind) -> Self {
        match kind {
            StreamKind::Control => Self::Control,
            StreamKind::Push => Self::Push,
            StreamKind::QPACKEncoder => Self::QPACKEncoder,
            StreamKind::QPACKDecoder => Self::QPACKDecoder,
            StreamKind::Request => Self::Request,
        }
    }

    /// The [`StreamKind`] a `soyokaze_h3_stream_kind_t` number names, or
    /// `None` when it names none.
    ///
    /// A kind from C is always taken as its number and read here: a Rust enum
    /// holding a value it has no variant for is undefined behaviour rather
    /// than a value to be matched.
    ///
    /// [`StreamKind`]: crate::versions::h3::frames::StreamKind
    pub fn parse(code: i32) -> Option<StreamKind> {
        Some(match code {
            0x00 => StreamKind::Control,
            0x01 => StreamKind::Push,
            0x02 => StreamKind::QPACKEncoder,
            0x03 => StreamKind::QPACKDecoder,
            0x04 => StreamKind::Request,
            _ => return None,
        })
    }
}

/// The code a unidirectional stream announces itself with, or `-1` for a
/// request stream, which announces nothing, and for a number that names no
/// kind.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_stream_kind_code(kind: i32) -> i64 {
    crate::ffi::Guard::run(move || {
        match Kind::parse(kind).and_then(|kind| kind.code()) {
            Some(code) => code as i64,
            None => -1,
        }
    })
}

/// The stream kind a code names, or `-1` for one this library does not know.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_stream_kind_from_code(code: u64) -> i32 {
    crate::ffi::Guard::run(move || {
        match StreamKind::from_code(code) {
            Some(kind) => Kind::build(kind) as i32,
            None => -1,
        }
    })
}

/// Which frame this is.
///
/// The C half of [`FrameType`], numbered as the wire numbers them.
///
/// [`FrameType`]: crate::versions::h3::frames::FrameType
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FrameKind {
    /// `DATA`: message body octets.
    Data = 0x00,
    /// `HEADERS`: a QPACK-compressed field section.
    Headers = 0x01,
    /// `CANCEL_PUSH`: a promised push is no longer wanted.
    CancelPush = 0x03,
    /// `SETTINGS`: connection parameters.
    Settings = 0x04,
    /// `PUSH_PROMISE`: a promised stream; refused here, since push is disabled.
    PushPromise = 0x05,
    /// `GOAWAY`: no further requests will be accepted.
    GoAway = 0x07,
    /// `MAX_PUSH_ID`: how far push identifiers may go.
    MaxPushID = 0x0d,
    /// `PRIORITY_UPDATE` for a request stream (RFC 9218 §7.2).
    PriorityUpdateRequest = 0xf0700,
    /// `PRIORITY_UPDATE` for a push stream (RFC 9218 §7.2).
    PriorityUpdatePush = 0xf0701,
}

impl FrameKind {
    /// The C half of `kind`.
    pub fn build(kind: FrameType) -> Self {
        match kind {
            FrameType::Data => Self::Data,
            FrameType::Headers => Self::Headers,
            FrameType::CancelPush => Self::CancelPush,
            FrameType::Settings => Self::Settings,
            FrameType::PushPromise => Self::PushPromise,
            FrameType::GoAway => Self::GoAway,
            FrameType::MaxPushID => Self::MaxPushID,
            FrameType::PriorityUpdateRequest => Self::PriorityUpdateRequest,
            FrameType::PriorityUpdatePush => Self::PriorityUpdatePush,
        }
    }
}

/// Whether a wire number names a frame this library knows.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_frame_type_known(code: u64) -> bool {
    crate::ffi::Guard::run(move || {
        FrameType::from_code(code).is_some()
    })
}

/// How many frame types are reserved to catch an HTTP/2 peer.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_reserved_frame_count() -> usize {
    crate::ffi::Guard::run(move || {
        FrameType::RESERVED.len()
    })
}

/// The reserved frame type at `index`, or `-1` past the end.
///
/// A frame of one of these types means the peer is speaking HTTP/2, which ends
/// the connection rather than being ignored.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_reserved_frame(index: usize) -> i64 {
    crate::ffi::Guard::run(move || {
        match FrameType::RESERVED.get(index) {
            Some(&code) => code as i64,
            None => -1,
        }
    })
}

/// Builds a `DATA` frame.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h3_frame_data(data: *const u8, data_len: usize) -> *mut Frame {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let data = Bytes::copy_from_slice(unsafe { Slice::borrow(data, data_len) }.unwrap_or_default());
        Box::into_raw(Box::new(Frame::Data(data)))
    })
}

/// Builds a `HEADERS` frame.
///
/// # Safety
///
/// `block` must either be null or point to `block_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h3_frame_headers(block: *const u8, block_len: usize) -> *mut Frame {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `block` is null or points to `block_len`
        // readable octets, which outlive this call.
        let block = Bytes::copy_from_slice(unsafe { Slice::borrow(block, block_len) }.unwrap_or_default());
        Box::into_raw(Box::new(Frame::Headers(block)))
    })
}

impl Frame {
    /// `frame` as a handle, or null when one of `numbers` is past
    /// [`Varint::MAXIMUM`] and so cannot be written out.
    ///
    /// Every number a frame carries goes on the wire as a variable-length
    /// integer, which has 62 bits. A larger one would have its top bits
    /// overwritten by the length marker and reach the peer as a different
    /// number, so the constructors here refuse it rather than build a frame
    /// that cannot be encoded faithfully.
    ///
    /// [`Varint::MAXIMUM`]: crate::versions::quic::Varint::MAXIMUM
    pub fn boxed(numbers: &[u64], frame: impl FnOnce() -> Frame) -> *mut Frame {
        if numbers.iter().any(|&number| number > crate::versions::quic::Varint::MAXIMUM) {
            return std::ptr::null_mut();
        }

        Box::into_raw(Box::new(frame()))
    }
}

/// Builds a `CANCEL_PUSH` frame.
///
/// Null when `push_id` is past what a variable-length integer holds.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_frame_cancel_push(push_id: u64) -> *mut Frame {
    crate::ffi::Guard::run(move || {
        Frame::boxed(&[push_id], || Frame::CancelPush { push_id })
    })
}

/// Builds a `SETTINGS` frame.
///
/// A null `params` carries none whatever `count` says. Null when an
/// identifier or value is past what a variable-length integer holds.
///
/// # Safety
///
/// `params` must either be null or point to `count` readable pairs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h3_frame_settings(params: *const Parameter, count: usize) -> *mut Frame {
    crate::ffi::Guard::run(move || {
        // SAFETY: `params` is null or points to `count` pairs, as the caller
        // promises.
        let params = unsafe { Slice::array(params, count) };
        let numbers: Vec<u64> = params.iter().flat_map(|parameter| [parameter.id, parameter.value]).collect();

        Frame::boxed(&numbers, || Frame::Settings(params.iter().map(|parameter| (parameter.id, parameter.value)).collect()))
    })
}

/// One settings parameter: an identifier and the value it is being set to.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Parameter {
    /// Which parameter.
    pub id: u64,
    /// What it is being set to.
    pub value: u64,
}

/// Builds a `PUSH_PROMISE` frame.
///
/// Null when `push_id` is past what a variable-length integer holds.
///
/// # Safety
///
/// `block` must either be null or point to `block_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h3_frame_push_promise(push_id: u64, block: *const u8, block_len: usize) -> *mut Frame {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `block` is null or points to `block_len`
        // readable octets, which outlive this call.
        let block = unsafe { Slice::borrow(block, block_len) }.unwrap_or_default();
        Frame::boxed(&[push_id], || Frame::PushPromise { push_id, block: Bytes::copy_from_slice(block) })
    })
}

/// Builds a `GOAWAY` frame.
///
/// Null when `id` is past what a variable-length integer holds.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_frame_goaway(id: u64) -> *mut Frame {
    crate::ffi::Guard::run(move || {
        Frame::boxed(&[id], || Frame::GoAway { id })
    })
}

/// Builds a `MAX_PUSH_ID` frame.
///
/// Null when `push_id` is past what a variable-length integer holds.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_frame_max_push_id(push_id: u64) -> *mut Frame {
    crate::ffi::Guard::run(move || {
        Frame::boxed(&[push_id], || Frame::MaxPushID { push_id })
    })
}

/// Builds a `PRIORITY_UPDATE` frame for the request stream, or the push
/// when `push` is set, that `id` names, with `value` as its Priority Field
/// Value.
///
/// Null when `id` is past what a variable-length integer holds.
///
/// # Safety
///
/// `value` must either be null or point to `value_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h3_frame_priority_update(push: bool, id: u64, value: *const u8, value_len: usize) -> *mut Frame {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `value` is null or points to
        // `value_len` readable octets, which outlive this call.
        let value = unsafe { Slice::borrow(value, value_len) }.unwrap_or_default();
        Frame::boxed(&[id], || Frame::PriorityUpdate { push, id, value: Bytes::copy_from_slice(value) })
    })
}

/// Releases a frame.
///
/// # Safety
///
/// `frame` must come from one of the constructors here or from
/// [`soyokaze_h3_frame_decode`], and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h3_frame_free(frame: *mut Frame) {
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
pub extern "C" fn soyokaze_h3_frame_kind(frame: Option<&Frame>) -> FrameKind {
    crate::ffi::Guard::run(move || {
        match frame {
            Some(frame) => FrameKind::build(frame.kind()),
            None => FrameKind::Data,
        }
    })
}

/// The octets a `DATA`, `HEADERS`, `PUSH_PROMISE` or `PRIORITY_UPDATE` frame
/// carries, borrowed from the handle: for the last, its Priority Field
/// Value.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_frame_bytes(frame: Option<&Frame>) -> Slice {
    crate::ffi::Guard::run(move || {
        match frame {
            Some(Frame::Data(data)) => Slice::new(data),
            Some(Frame::Headers(block)) => Slice::new(block),
            Some(Frame::PushPromise { block, .. }) => Slice::new(block),
            Some(Frame::PriorityUpdate { value, .. }) => Slice::new(value),
            _ => Slice::ABSENT,
        }
    })
}

/// The identifier a `CANCEL_PUSH`, `PUSH_PROMISE`, `GOAWAY`, `MAX_PUSH_ID`
/// or `PRIORITY_UPDATE` carries, or `-1`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_frame_id(frame: Option<&Frame>) -> i64 {
    crate::ffi::Guard::run(move || {
        match frame {
            Some(Frame::CancelPush { push_id }) => *push_id as i64,
            Some(Frame::PushPromise { push_id, .. }) => *push_id as i64,
            Some(Frame::GoAway { id }) => *id as i64,
            Some(Frame::MaxPushID { push_id }) => *push_id as i64,
            Some(Frame::PriorityUpdate { id, .. }) => *id as i64,
            _ => -1,
        }
    })
}

/// How many parameters a `SETTINGS` frame carries.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_frame_parameter_count(frame: Option<&Frame>) -> usize {
    crate::ffi::Guard::run(move || {
        match frame {
            Some(Frame::Settings(params)) => params.len(),
            _ => 0,
        }
    })
}

/// The parameter at `index` in a `SETTINGS` frame.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_frame_parameter(frame: Option<&Frame>, index: usize) -> Parameter {
    crate::ffi::Guard::run(move || {
        match frame {
            Some(Frame::Settings(params)) => match params.get(index) {
                Some(&(id, value)) => Parameter { id, value },
                None => Parameter { id: 0, value: 0 },
            },
            _ => Parameter { id: 0, value: 0 },
        }
    })
}

/// How long the frame's payload is.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_frame_payload_len(frame: Option<&Frame>) -> usize {
    crate::ffi::Guard::run(move || {
        frame.map_or(0, |frame| frame.payload_len())
    })
}

/// Encodes the frame, type and length included, owned by the caller.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_frame_encode(frame: Option<&Frame>) -> Buffer {
    crate::ffi::Guard::run(move || {
        match frame {
            Some(frame) => Buffer::new(frame.encode()),
            None => Buffer::EMPTY,
        }
    })
}

/// Encodes the frame's payload alone, owned by the caller.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_frame_payload(frame: Option<&Frame>) -> Buffer {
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
        let Some(header) = Self::parse(data) else {
            return data.len();
        };

        let whole = usize::try_from(header.length).ok().and_then(|length| header.size.checked_add(length));
        whole.filter(|whole| *whole <= data.len()).unwrap_or(header.size)
    }
}

/// Decodes one frame off a stream of octets.
///
/// As [`soyokaze_h2_frame_decode`], for HTTP/3. A frame of a type this library
/// does not know is consumed and skipped, so a caller that sees
/// [`Status::Closed`] with a non-zero `read` should drop that many octets and
/// try again.
///
/// [`soyokaze_h2_frame_decode`]: crate::ffi::versions::h2::soyokaze_h2_frame_decode
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets, and
/// `out` and `read` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h3_frame_decode(data: *const u8, data_len: usize, out: Option<&mut MaybeUninit<*mut Frame>>, read: Option<&mut MaybeUninit<usize>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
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

            let outcome = Frame::parse(&mut buffer);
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

/// The parameters one end of a connection has announced.
///
/// The C half of [`Settings`], with the one that may be absent carried as
/// `-1`.
///
/// [`Settings`]: crate::versions::h3::frames::Settings
#[repr(C)]
#[derive(Clone, Copy)]
pub struct H3Settings {
    /// The QPACK dynamic table capacity this end is willing to hold.
    pub qpack_max_table_capacity: u64,
    /// How many streams may be QPACK-blocked at once.
    pub qpack_blocked_streams: u64,
    /// How large one field section may be, or `-1` for no ceiling.
    pub max_field_section_size: i64,
    /// Whether extended CONNECT is allowed, which WebSocket needs.
    pub enable_connect_protocol: bool,
    /// Whether HTTP Datagrams may be sent (RFC 9297 §2.1.1).
    pub h3_datagram: bool,
}

impl H3Settings {
    /// The C half of `settings`.
    pub fn build(settings: &Settings) -> Self {
        Self {
            qpack_max_table_capacity: settings.qpack_max_table_capacity,
            qpack_blocked_streams: settings.qpack_blocked_streams,
            max_field_section_size: settings.max_field_section_size.map_or(-1, |size| size as i64),
            enable_connect_protocol: settings.enable_connect_protocol,
            h3_datagram: settings.h3_datagram,
        }
    }

    /// The [`Settings`] this stands for.
    ///
    /// [`Settings`]: crate::versions::h3::frames::Settings
    pub fn parse(&self) -> Settings {
        Settings {
            qpack_max_table_capacity: self.qpack_max_table_capacity,
            qpack_blocked_streams: self.qpack_blocked_streams,
            max_field_section_size: u64::try_from(self.max_field_section_size).ok(),
            enable_connect_protocol: self.enable_connect_protocol,
            h3_datagram: self.h3_datagram,
        }
    }
}

/// The settings this end starts from.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_settings_default() -> H3Settings {
    crate::ffi::Guard::run(move || {
        H3Settings::build(&Settings::default())
    })
}

/// The settings a peer is assumed to hold until it says otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_settings_peer() -> H3Settings {
    crate::ffi::Guard::run(move || {
        H3Settings::build(&Settings::peer())
    })
}

/// How many parameters these settings would be sent as.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_settings_parameter_count(settings: Option<&H3Settings>) -> usize {
    crate::ffi::Guard::run(move || {
        match settings {
            Some(settings) => settings.parse().parameters().len(),
            None => 0,
        }
    })
}

/// The parameter at `index` these settings would be sent as.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_settings_parameter(settings: Option<&H3Settings>, index: usize) -> Parameter {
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

/// Applies one parameter the peer sent.
///
/// A parameter this library does not know is accepted and ignored, which is
/// what the protocol asks for; a reserved one ends the connection, since it
/// means the peer is speaking HTTP/2.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_settings_apply(settings: Option<&mut H3Settings>, id: u64, value: u64, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(settings) = settings else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let mut parsed = settings.parse();

        match parsed.apply(id, value) {
            Ok(()) => {
                *settings = H3Settings::build(&parsed);
                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// The identifier `SETTINGS_QPACK_MAX_TABLE_CAPACITY` travels under.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_setting_qpack_max_table_capacity() -> u64 {
    crate::ffi::Guard::run(move || {
        Settings::QPACK_MAX_TABLE_CAPACITY
    })
}

/// The identifier `SETTINGS_MAX_FIELD_SECTION_SIZE` travels under.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_setting_max_field_section_size() -> u64 {
    crate::ffi::Guard::run(move || {
        Settings::MAX_FIELD_SECTION_SIZE
    })
}

/// The identifier `SETTINGS_QPACK_BLOCKED_STREAMS` travels under.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_setting_qpack_blocked_streams() -> u64 {
    crate::ffi::Guard::run(move || {
        Settings::QPACK_BLOCKED_STREAMS
    })
}

/// The identifier `SETTINGS_ENABLE_CONNECT_PROTOCOL` travels under.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_setting_enable_connect_protocol() -> u64 {
    crate::ffi::Guard::run(move || {
        Settings::ENABLE_CONNECT_PROTOCOL
    })
}

/// The identifier `SETTINGS_H3_DATAGRAM` travels under.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_setting_h3_datagram() -> u64 {
    crate::ffi::Guard::run(move || {
        Settings::H3_DATAGRAM
    })
}

/// How many settings identifiers are reserved to catch an HTTP/2 peer.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_reserved_setting_count() -> usize {
    crate::ffi::Guard::run(move || {
        Settings::RESERVED.len()
    })
}

/// The reserved settings identifier at `index`, or `-1` past the end.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_reserved_setting(index: usize) -> i64 {
    crate::ffi::Guard::run(move || {
        match Settings::RESERVED.get(index) {
            Some(&id) => id as i64,
            None => -1,
        }
    })
}

/// A fixed name for one of the error codes, borrowed from the library.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h3_error_code_name(code: u64) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::text(match code {
            Code::NO_ERROR => "H3_NO_ERROR",
            Code::GENERAL_PROTOCOL_ERROR => "H3_GENERAL_PROTOCOL_ERROR",
            Code::INTERNAL_ERROR => "H3_INTERNAL_ERROR",
            Code::STREAM_CREATION_ERROR => "H3_STREAM_CREATION_ERROR",
            Code::CLOSED_CRITICAL_STREAM => "H3_CLOSED_CRITICAL_STREAM",
            Code::FRAME_UNEXPECTED => "H3_FRAME_UNEXPECTED",
            Code::FRAME_ERROR => "H3_FRAME_ERROR",
            Code::EXCESSIVE_LOAD => "H3_EXCESSIVE_LOAD",
            Code::ID_ERROR => "H3_ID_ERROR",
            Code::SETTINGS_ERROR => "H3_SETTINGS_ERROR",
            Code::MISSING_SETTINGS => "H3_MISSING_SETTINGS",
            Code::REQUEST_REJECTED => "H3_REQUEST_REJECTED",
            Code::REQUEST_CANCELLED => "H3_REQUEST_CANCELLED",
            Code::REQUEST_INCOMPLETE => "H3_REQUEST_INCOMPLETE",
            Code::MESSAGE_ERROR => "H3_MESSAGE_ERROR",
            Code::CONNECT_ERROR => "H3_CONNECT_ERROR",
            Code::VERSION_FALLBACK => "H3_VERSION_FALLBACK",
            Code::QPACK_DECOMPRESSION_FAILED => "QPACK_DECOMPRESSION_FAILED",
            Code::QPACK_ENCODER_STREAM_ERROR => "QPACK_ENCODER_STREAM_ERROR",
            Code::QPACK_DECODER_STREAM_ERROR => "QPACK_DECODER_STREAM_ERROR",
            Code::DATAGRAM_ERROR => "H3_DATAGRAM_ERROR",
            _ => "UNKNOWN",
        })
    })
}
