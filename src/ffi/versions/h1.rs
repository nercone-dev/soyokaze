//! HTTP/1.x, from C.
//!
//! The wire format on its own: the start line, one field, one chunk, and how a
//! body's length is worked out. Nothing here touches a connection, so a caller
//! can frame and parse HTTP/1.x messages without opening one — which is what
//! [`crate::versions::h1`] separates the same way.

use std::mem::MaybeUninit;

use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::types::HeaderCase;
use crate::ffi::{Buffer, Slice};
use crate::types::{Headers, Message, Method, Version};
use crate::versions::h1::{BodyLength, Chunk, Field, Number, Octets, Persistence, StartLine};

/// What one HTTP/1.x connection may spend on the peer's behalf.
///
/// The C half of [`H1Limits`], field for field. Derived from a [`Limits`] when
/// a connection is built, so a caller sets these through that rather than
/// here.
///
/// [`H1Limits`]: crate::versions::h1::H1Limits
/// [`Limits`]: crate::ffi::types::Limits
#[repr(C)]
#[derive(Clone, Copy)]
pub struct H1Limits {
    /// How large one whole message may grow.
    pub max_message_size: u64,
    /// How large one message body may grow.
    pub max_message_body_size: u64,
    /// How large one message body may grow once its content coding is undone.
    pub max_decompressed_body_size: u64,
    /// How long the start line may be.
    pub max_start_line_size: u32,
    /// How large the field section may grow.
    pub max_headers_size: u64,
    /// How many fields one section may hold.
    pub max_header_count: u16,
    /// How long one chunk header may be.
    pub max_chunk_header_size: u32,
    /// How large a body may be before it is streamed rather than held.
    pub inline_body_size: u64,
    /// How many requests may be in flight at once.
    pub max_concurrent_streams: u32,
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
    /// Whether a client connection adds `Accept-Encoding` and decodes the
    /// responses it receives (`Limits::content_codings`). Added after 0.9.0.
    pub content_codings: bool,
    /// How long a closing server reads and discards what the client still
    /// sends (`Limits::h1_linger_timeout`). Added after 2.0.0.
    pub linger_timeout: f64,
}

impl H1Limits {
    /// The C half of `limits`.
    pub fn build(limits: &crate::versions::h1::H1Limits) -> Self {
        Self {
            max_message_size: limits.max_message_size,
            max_message_body_size: limits.max_message_body_size,
            max_decompressed_body_size: limits.max_decompressed_body_size,
            max_start_line_size: limits.max_start_line_size,
            max_headers_size: limits.max_headers_size,
            max_header_count: limits.max_header_count,
            max_chunk_header_size: limits.max_chunk_header_size,
            inline_body_size: limits.inline_body_size,
            max_concurrent_streams: limits.max_concurrent_streams,
            read_chunk_size: limits.read_chunk_size,
            stream_chunk_size: limits.stream_chunk_size,
            idle_capacity: limits.idle_capacity,
            read_timeout: limits.read_timeout,
            write_timeout: limits.write_timeout,
            receive_timeout: limits.receive_timeout,
            send_timeout: limits.send_timeout,
            min_body_rate: limits.min_body_rate,
            body_rate_grace: limits.body_rate_grace,
            zstd_level: limits.encoder.zstd_level,
            brotli_quality: limits.encoder.brotli_quality,
            brotli_window: limits.encoder.brotli_window,
            deflate_level: limits.encoder.deflate_level,
            content_codings: limits.content_codings,
            linger_timeout: limits.linger_timeout,
        }
    }
}

/// The limits an HTTP/1.x connection takes when nothing narrows them.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h1_limits_default() -> H1Limits {
    crate::ffi::Guard::run(move || H1Limits::build(&crate::versions::h1::H1Limits::default()))
}

/// The limits a [`Limits`] narrows an HTTP/1.x connection to.
///
/// [`Limits`]: crate::ffi::types::Limits
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h1_limits_of(limits: Option<&crate::ffi::types::Limits>) -> H1Limits {
    crate::ffi::Guard::run(move || H1Limits::build(&crate::versions::h1::H1Limits::from(crate::ffi::types::Limits::parse_or_default(limits))))
}

/// The classification bit for an octet that may appear in a token.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h1_token() -> u8 {
    crate::ffi::Guard::run(move || Octets::TOKEN)
}

/// The classification bit for an octet that may appear in a field value.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h1_field() -> u8 {
    crate::ffi::Guard::run(move || Octets::FIELD)
}

/// The 256-entry classification table the parsers walk, borrowed from the
/// library.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h1_octet_table() -> Slice {
    crate::ffi::Guard::run(move || Slice::new(Octets::TABLE))
}

/// Whether an octet is a control character, which no field may carry.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h1_is_control(octet: u8) -> bool {
    crate::ffi::Guard::run(move || Octets::is_control(octet))
}

/// Whether every octet may appear in a token.
///
/// # Safety
///
/// `text` must either be null or point to `text_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h1_is_token(text: *const u8, text_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `text` is null or points to `text_len`
        // readable octets, which outlive this call.
        Octets::is_token_bytes(unsafe { Slice::borrow(text, text_len) }.unwrap_or_default())
    })
}

/// Whether a message may be followed by another on the same connection.
///
/// A null `headers` reads as a message carrying no fields at all, which for
/// HTTP/1.1 keeps the connection and for HTTP/1.0 does not.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h1_keep_alive(headers: Option<&Headers>, version: i32) -> bool {
    crate::ffi::Guard::run(move || {
        let version = Version::of(version);

        Persistence::keep_alive(headers, version)
    })
}

/// Writes a message's start line, owned by the caller.
///
/// An empty buffer with a null pointer means the message could not be written
/// — a request with no method or target, or a response with no status code.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h1_start_line_encode(message: Option<&Message>) -> Buffer {
    crate::ffi::Guard::run(move || {
        let Some(message) = message else {
            return Buffer::EMPTY;
        };

        match StartLine::encode(message) {
            Ok(line) => Buffer::new(line),
            Err(_) => Buffer::EMPTY,
        }
    })
}

/// Reads a start line into a message with nothing else filled in.
///
/// # Safety
///
/// `line` must either be null or point to `line_len` readable octets, and
/// `out` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h1_start_line_parse(
    line: *const u8,
    line_len: usize,
    out: Option<&mut MaybeUninit<*mut Message>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `line` is null or points to `line_len`
        // readable octets, which outlive this call.
        let Some(line) = (unsafe { Slice::borrow(line, line_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match StartLine::parse_bytes(line) {
            Ok(message) => {
                if let Some(out) = out {
                    out.write(Box::into_raw(Box::new(message)));
                }

                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// The status code a malformed start line is answered with.
///
/// A method longer than any this end implements earns `501`, a version it
/// will not speak `505`, and everything else `400`, a method that is not a
/// token included.
///
/// # Safety
///
/// `line` must either be null or point to `line_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h1_start_line_error_status(line: *const u8, line_len: usize) -> u16 {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `line` is null or points to `line_len`
        // readable octets, which outlive this call.
        StartLine::error_status_bytes(unsafe { Slice::borrow(line, line_len) }.unwrap_or_default())
    })
}

/// The version a start line's `HTTP/x.y` token names.
///
/// # Safety
///
/// `text` must either be null or point to `text_len` readable octets, and
/// `out` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h1_version_parse(
    text: *const u8,
    text_len: usize,
    out: Option<&mut MaybeUninit<Version>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `text` is null or points to `text_len`
        // readable octets, which outlive this call.
        let Some(text) = (unsafe { Slice::borrow_text(text, text_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match StartLine::version(text) {
            Ok(version) => {
                if let Some(out) = out {
                    out.write(version);
                }

                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// Writes one field line, owned by the caller.
///
/// An empty buffer with a null pointer means the name is not a token or the
/// value carries something a field may not.
///
/// # Safety
///
/// `name` and `value` must either be null or point to their stated number of
/// readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h1_field_encode(name: *const u8, name_len: usize, value: *const u8, value_len: usize, header_case: i32) -> Buffer {
    crate::ffi::Guard::run(move || {
        let header_case = HeaderCase::of(header_case);

        // SAFETY: the caller promises `name` is null or points to `name_len`
        // readable octets; `value` is null or points to `value_len` readable
        // octets; all of which outlive this call.
        let (Some(name), Some(value)) = (unsafe { Slice::borrow_text(name, name_len) }, unsafe { Slice::borrow(value, value_len) }) else {
            return Buffer::EMPTY;
        };

        match Field::encode(name, value, header_case.parse()) {
            Ok(line) => Buffer::new(line),
            Err(_) => Buffer::EMPTY,
        }
    })
}

/// Writes a whole field section, owned by the caller.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h1_field_encode_all(headers: Option<&Headers>, header_case: i32) -> Buffer {
    crate::ffi::Guard::run(move || {
        let header_case = HeaderCase::of(header_case);

        let Some(headers) = headers else {
            return Buffer::EMPTY;
        };

        match Field::encode_all(headers, header_case.parse()) {
            Ok(block) => Buffer::new(block),
            Err(_) => Buffer::EMPTY,
        }
    })
}

/// How many octets a field section costs against the headers ceiling.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h1_field_size(headers: Option<&Headers>) -> u64 {
    crate::ffi::Guard::run(move || match headers {
        Some(headers) => Field::size(headers),
        None => 0,
    })
}

/// Reads one field line, writing the name and value through `name` and
/// `value`, owned by the caller.
///
/// # Safety
///
/// `line` must either be null or point to `line_len` readable octets, and
/// `name` and `value` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h1_field_parse(
    line: *const u8,
    line_len: usize,
    name: *mut Buffer,
    value: *mut Buffer,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `line` is null or points to `line_len`
        // readable octets, which outlive this call.
        let Some(line) = (unsafe { Slice::borrow(line, line_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match Field::parse_bytes(line) {
            Ok((parsed_name, parsed_value)) => {
                if !name.is_null() {
                    // SAFETY: `name` is writable when it is not null, as the caller
                    // promises.
                    unsafe { *name = Buffer::new(parsed_name.into_bytes()) };
                }

                if !value.is_null() {
                    // SAFETY: `value` is writable when it is not null, as the
                    // caller promises.
                    unsafe { *value = Buffer::new(parsed_value.into_vec()) };
                }

                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// Reads a whole field block into a section.
///
/// The block is the octets between the start line and the empty line that ends
/// the section, the terminator not included.
///
/// # Safety
///
/// `block` must either be null or point to `block_len` readable octets, and
/// `out` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h1_field_parse_block(
    block: *const u8,
    block_len: usize,
    max_count: usize,
    out: Option<&mut MaybeUninit<*mut Headers>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `block` is null or points to `block_len`
        // readable octets, which outlive this call.
        let Some(block) = (unsafe { Slice::borrow(block, block_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match Field::parse_block(block, max_count) {
            Ok(headers) => {
                if let Some(out) = out {
                    out.write(Box::into_raw(Box::new(headers)));
                }

                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// Where a field block ends, if it has.
///
/// Writes where the field lines stop through `fields_end`, and where the
/// section as a whole ends — the blank line included — through `section_end`.
/// Returns whether the section is complete. `searched` carries how far a
/// previous call already looked, so feeding it back makes repeated calls
/// linear rather than quadratic. A `searched` past the end of `data` cannot
/// have come from this data, so the search starts over from the beginning.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets,
/// `searched` must either be null or point to an initialised, writable
/// `size_t`, and `fields_end` and `section_end` must either be null or be
/// writable. The three stay raw pointers because they share a type, and C
/// may pass the same one twice, which two `&mut` references may not be.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h1_field_block_end(
    data: *const u8,
    data_len: usize,
    searched: *mut usize,
    fields_end: *mut usize,
    section_end: *mut usize,
) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let data = unsafe { Slice::borrow(data, data_len) }.unwrap_or_default();
        // SAFETY: `searched` is not null where it is read, and the caller
        // promises it then points to an initialised `usize`.
        let mut looked = if searched.is_null() { 0 } else { unsafe { searched.read() } };

        if looked > data.len() {
            looked = 0;
        }

        let found = Field::block_end(data, &mut looked);

        if !searched.is_null() {
            // SAFETY: not null, and the caller promises it is writable.
            unsafe { searched.write(looked) };
        }

        let Some((fields, section)) = found else {
            return false;
        };

        if !fields_end.is_null() {
            // SAFETY: `fields_end` is writable when it is not null, as the caller
            // promises.
            unsafe { *fields_end = fields };
        }

        if !section_end.is_null() {
            // SAFETY: `section_end` is writable when it is not null, as the caller
            // promises.
            unsafe { *section_end = section };
        }

        true
    })
}

/// Writes one chunk, header and terminator included, owned by the caller.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h1_chunk_encode(data: *const u8, data_len: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        Buffer::new(Chunk::encode(unsafe { Slice::borrow(data, data_len) }.unwrap_or_default()))
    })
}

/// Reads a chunk header, writing the size through `size` and how many octets
/// the header took through `read`.
///
/// Returns [`Status::Ok`] when a whole header was there, [`Status::Closed`]
/// when more octets are needed, and a protocol failure when it is malformed.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets, and
/// `size` and `read` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h1_chunk_parse_size(
    data: *const u8,
    data_len: usize,
    size: *mut usize,
    read: *mut usize,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let Some(data) = (unsafe { Slice::borrow(data, data_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match Chunk::parse_size(data) {
            Ok(Some((chunk_size, consumed))) => {
                if !size.is_null() {
                    // SAFETY: `size` is writable when it is not null, as the caller
                    // promises.
                    unsafe { *size = chunk_size };
                }

                if !read.is_null() {
                    // SAFETY: `read` is writable when it is not null, as the caller
                    // promises.
                    unsafe { *read = consumed };
                }

                Status::Ok
            }
            Ok(None) => ErrorHandle::incomplete(error),
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// Reads one whole chunk, writing where its data begins and ends through
/// `start` and `end`, and how many octets the chunk took through `read`.
///
/// # Safety
///
/// As [`soyokaze_h1_chunk_parse_size`], and `start` and `end` must either be
/// null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h1_chunk_decode(
    data: *const u8,
    data_len: usize,
    start: *mut usize,
    end: *mut usize,
    read: *mut usize,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let Some(data) = (unsafe { Slice::borrow(data, data_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match Chunk::decode(data) {
            Ok((consumed, span)) => {
                if !start.is_null() {
                    // SAFETY: `start` is writable when it is not null, as the
                    // caller promises.
                    unsafe { *start = span.start };
                }

                if !end.is_null() {
                    // SAFETY: `end` is writable when it is not null, as the caller
                    // promises.
                    unsafe { *end = span.end };
                }

                if !read.is_null() {
                    // SAFETY: `read` is writable when it is not null, as the caller
                    // promises.
                    unsafe { *read = consumed };
                }

                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// How the length of a message body is determined.
///
/// The C half of [`BodyLength`], with the fixed length carried alongside
/// rather than inside the variant.
///
/// [`BodyLength`]: crate::versions::h1::BodyLength
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BodyKind {
    /// There is no body.
    None = 0,
    /// The body is chunked, and ends at a zero-length chunk.
    Chunked = 1,
    /// The body is exactly the octets `length` names.
    Fixed = 2,
    /// The body ends when the connection closes.
    Close = 3,
}

/// Works out how a message's body is framed.
///
/// `method` is the method of the request a response answers, which some
/// responses need in order to be framed at all: a response to `HEAD` has no
/// body however it is labelled, and a successful response to `CONNECT` is
/// followed by tunnelled octets rather than a body. Pass `-1` for a request.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h1_body_length(
    message: Option<&Message>,
    method: i32,
    kind: Option<&mut MaybeUninit<BodyKind>>,
    length: Option<&mut MaybeUninit<u64>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(message) = message else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match BodyLength::of(message, Method::from_code(method)) {
            Ok(framing) => {
                let (framed, fixed) = match framing {
                    BodyLength::None => (BodyKind::None, 0),
                    BodyLength::Chunked => (BodyKind::Chunked, 0),
                    BodyLength::Fixed(length) => (BodyKind::Fixed, length),
                    BodyLength::Close => (BodyKind::Close, 0),
                };

                if let Some(kind) = kind {
                    kind.write(framed);
                }

                if let Some(length) = length {
                    length.write(fixed);
                }

                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// Reads a `Content-Length` field value.
///
/// # Safety
///
/// `value` must either be null or point to `value_len` readable octets, and
/// `out` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_h1_content_length(
    value: *const u8,
    value_len: usize,
    out: Option<&mut MaybeUninit<u64>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `value` is null or points to `value_len`
        // readable octets, which outlive this call.
        let Some(value) = (unsafe { Slice::borrow(value, value_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match crate::versions::common::Fields::content_length_value(value) {
            Ok(length) => {
                if let Some(out) = out {
                    out.write(length);
                }

                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// Writes a decimal number, owned by the caller.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h1_decimal(value: u64) -> Buffer {
    crate::ffi::Guard::run(move || {
        let mut digits = [0u8; 20];
        let at = Number::decimal(value, &mut digits);
        Buffer::new(digits[at..].to_vec())
    })
}

/// Writes a hexadecimal number, owned by the caller.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_h1_hexadecimal(value: u64) -> Buffer {
    crate::ffi::Guard::run(move || {
        let mut digits = [0u8; 16];
        let at = Number::hexadecimal(value, &mut digits);
        Buffer::new(digits[at..].to_vec())
    })
}
