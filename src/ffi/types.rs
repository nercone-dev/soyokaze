//! Carrying [`URL`] and [`Message`] across the boundary.
//!
//! A [`Message`] is reached as a handle, and its field section and body are
//! reached through it rather than as handles of their own — there is no way to
//! hold a section apart from the message it belongs to, and so no way to free
//! one twice.

use std::mem::MaybeUninit;

use bytes::Bytes;

use crate::errors::Error;
use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::{Buffer, Runtime, Slice};
use crate::types::{Body, BodySender, BodyStream, Message, Method, Role, URL, Version};

/// Which transport a port names, and so which versions it can carry.
///
/// The C half of [`Port`], which cannot cross as an enum because one of its
/// variants carries a path.
///
/// [`Port`]: crate::types::Port
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PortKind {
    /// A Unix domain socket, named by `path`.
    UDS = 0,
    /// A TCP port, named by `number`.
    TCP = 1,
    /// A UDP port carrying QUIC, named by `number`.
    QUIC = 2,
}

/// A port to dial or bind.
///
/// `number` is read for [`PortKind::TCP`] and [`PortKind::QUIC`], and `path`
/// and `path_len` for [`PortKind::UDS`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Port {
    /// Which transport the port names, as a [`PortKind`] number.
    ///
    /// Held as its number rather than as the enum, so that a value naming no
    /// kind is a port that will not parse rather than a Rust enum holding
    /// something it has no variant for, which is undefined behaviour.
    pub kind: i32,
    /// The port number, for a TCP or QUIC port.
    pub number: u16,
    /// The socket path, for a Unix domain socket.
    pub path: *const u8,
    /// How long the socket path is.
    pub path_len: usize,
}

impl PortKind {
    /// The kind a `soyokaze_port_kind_t` names, or `None` when it names none.
    pub fn from_code(code: i32) -> Option<Self> {
        Some(match code {
            0 => Self::UDS,
            1 => Self::TCP,
            2 => Self::QUIC,
            _ => return None,
        })
    }
}

impl Port {
    /// The [`Port`] this names.
    ///
    /// Returns `None` when the kind names none, or when a Unix socket path is
    /// absent or is not UTF-8.
    ///
    /// [`Port`]: crate::types::Port
    ///
    /// # Safety
    ///
    /// `path` must either be null or point to `path_len` readable octets.
    pub unsafe fn parse(&self) -> Option<crate::types::Port> {
        match PortKind::from_code(self.kind)? {
            PortKind::TCP => Some(crate::types::Port::TCP(self.number)),
            PortKind::QUIC => Some(crate::types::Port::QUIC(self.number)),
            // SAFETY: the caller of this method promises `self.path` is null or
            // points to `self.path_len` readable octets, which outlive this
            // call.
            PortKind::UDS => Some(crate::types::Port::UDS(unsafe { Slice::borrow_text(self.path, self.path_len) }?.to_owned())),
        }
    }

    /// Reads `count` ports out of a C array.
    ///
    /// A null array is empty, as [`Slice::array`] reads every array. `None`
    /// when any entry will not parse.
    ///
    /// # Safety
    ///
    /// `ports` must either be null or point to `count` readable [`Port`]
    /// values whose own pointers are valid.
    pub unsafe fn parse_all(ports: *const Port, count: usize) -> Option<Vec<crate::types::Port>> {
        // SAFETY: passed on from this function's own contract.
        let ports = unsafe { Slice::array(ports, count) };

        // SAFETY: each port's own pointers are valid, as the caller promises.
        ports.iter().map(|port| unsafe { port.parse() }).collect()
    }
}

/// Parses an absolute URL.
///
/// # Safety
///
/// `url` must point to `url_len` readable octets, and `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_url_parse(url: *const u8, url_len: usize, out: Option<&mut MaybeUninit<*mut URL>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    let Some(out) = out else {
        return ErrorHandle::refuse(error, Status::Invalid);
    };

    // SAFETY: the caller promises `url` is null or points to `url_len` readable
    // octets, which outlive this call.
    let Some(text) = (unsafe { Slice::borrow_text(url, url_len) }) else {
        return ErrorHandle::refuse(error, Status::Invalid);
    };

    let result = URL::parse(text);
    ErrorHandle::complete(out, error, result.map(|url| Box::into_raw(Box::new(url))))
}

/// Releases a [`URL`].
///
/// # Safety
///
/// `url` must come from [`soyokaze_url_parse`] and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_url_free(url: *mut URL) {
    // SAFETY: the caller promises `url` is null or a live handle from
    // `Box::into_raw` that nobody else owns.
    unsafe { crate::ffi::Owned::free(url) }
}

/// The scheme, lowercased, borrowed from `url`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_url_scheme(url: Option<&URL>) -> Slice {
    Slice::maybe(url.map(|url| url.scheme.as_str()))
}

/// The host, borrowed from `url`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_url_host(url: Option<&URL>) -> Slice {
    Slice::maybe(url.map(|url| url.host.as_str()))
}

/// The request target — path, query and fragment — borrowed from `url`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_url_target(url: Option<&URL>) -> Slice {
    Slice::maybe(url.map(|url| url.target.as_str()))
}

/// The port, or zero when `url` is null.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_url_port(url: Option<&URL>) -> u16 {
    url.map_or(0, |url| url.port)
}

/// Whether the scheme is a secure one.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_url_is_secure(url: Option<&URL>) -> bool {
    url.is_some_and(|url| url.is_secure())
}

/// The authority — host, and port when it is not the default for the scheme.
///
/// Owned by the caller, since it is assembled rather than stored. An empty
/// buffer comes back when `url` is null.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_url_authority(url: Option<&URL>) -> Buffer {
    match url {
        Some(url) => Buffer::new(url.authority().into_bytes()),
        None => Buffer::EMPTY,
    }
}

/// Builds an empty message, neither a request nor a response yet.
///
/// [`soyokaze_message_request`] and [`soyokaze_message_response`] are the
/// usual entry points; this is for the rare caller assembling one by hand.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_new(version: i32) -> *mut Message {
    Box::into_raw(Box::new(Message::new(Version::of(version))))
}

/// Builds a request.
///
/// # Safety
///
/// `target` must point to `target_len` readable octets. Returns null when it is
/// not UTF-8, or when `method` names no method.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_message_request(method: i32, target: *const u8, target_len: usize, version: i32) -> *mut Message {
    // SAFETY: the caller promises `target` is null or points to `target_len`
    // readable octets, which outlive this call.
    match (Method::from_code(method), unsafe { Slice::borrow_text(target, target_len) }) {
        (Some(method), Some(target)) => Box::into_raw(Box::new(Message::request(method, target, Version::of(version)))),
        _ => std::ptr::null_mut(),
    }
}

/// Builds a response.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_response(status_code: u16, version: i32) -> *mut Message {
    Box::into_raw(Box::new(Message::response(status_code, Version::of(version))))
}

/// Releases a [`Message`].
///
/// # Safety
///
/// `message` must be a handle the caller owns and has not freed. A message
/// handed to a call documented as consuming it must not be freed again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_message_free(message: *mut Message) {
    // SAFETY: the caller promises `message` is null or a live handle from
    // `Box::into_raw` that nobody else owns.
    unsafe { crate::ffi::Owned::free(message) }
}

/// The version that framed the message.
///
/// A null `message` reads as [`Version::V1_1`].
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_version(message: Option<&Message>) -> Version {
    message.map_or(Version::V1_1, |message| message.version)
}

/// The method, or `-1` on a response.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_method(message: Option<&Message>) -> i32 {
    match message.and_then(|message| message.method) {
        Some(method) => method as i32,
        None => -1,
    }
}

/// The status code, or `-1` on a request.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_status_code(message: Option<&Message>) -> i32 {
    match message.and_then(|message| message.status_code) {
        Some(status_code) => status_code as i32,
        None => -1,
    }
}

/// The request target, borrowed from `message`, or absent on a response.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_target(message: Option<&Message>) -> Slice {
    Slice::maybe(message.and_then(|message| message.target.as_deref()))
}

/// Whether the message is a request.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_is_request(message: Option<&Message>) -> bool {
    message.is_some_and(|message| message.is_request())
}

/// Whether the message is a response.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_is_response(message: Option<&Message>) -> bool {
    message.is_some_and(|message| message.is_response())
}

/// Whether the message is an informational (1xx) response.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_is_informational(message: Option<&Message>) -> bool {
    message.is_some_and(|message| message.is_informational())
}

/// Whether the message travelled over a secure transport.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_secure(message: Option<&Message>) -> bool {
    message.is_some_and(|message| message.security.secure)
}

/// How many fields the message's section holds.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_header_count(message: Option<&Message>) -> usize {
    message.map_or(0, |message| message.headers.len())
}

/// The name of the field at `index`, borrowed from `message`.
///
/// Absent when there is no such field. Names are stored lowercase.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_header_name(message: Option<&Message>, index: usize) -> Slice {
    let field = message.and_then(|message| message.headers.iter().nth(index)).map(|(name, _)| name);

    Slice::maybe(field)
}

/// The value of the field at `index`, borrowed from `message`.
///
/// Absent when there is no such field.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_header_value(message: Option<&Message>, index: usize) -> Slice {
    let field = message.and_then(|message| message.headers.iter().nth(index)).map(|(_, value)| value);

    Slice::maybe(field)
}

/// The first value stored under `name`, borrowed from `message`.
///
/// Absent when the field is not there, which is not the same as a field that is
/// there and empty. The name is matched case-insensitively.
///
/// # Safety
///
/// `message` must either be null or be a handle that has not been freed, and
/// `name` must point to `name_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_message_header(message: Option<&Message>, name: *const u8, name_len: usize) -> Slice {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets, which outlive this call.
    let Some(name) = (unsafe { Slice::borrow_text(name, name_len) }) else {
        return Slice::ABSENT;
    };

    Slice::maybe(message.and_then(|message| message.headers.get(name)))
}

/// Adds a field, keeping any field already stored under the same name.
///
/// Returns whether it was added; it is refused when an argument is null or is
/// not UTF-8.
///
/// # Safety
///
/// `message` must either be null or be a handle that has not been freed, and
/// `name` and `value` must point to their stated number of readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_message_append_header(message: Option<&mut Message>, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets; `value` is null or points to `value_len` readable
    // octets; all of which outlive this call.
    let (Some(message), Some(name), Some(value)) = (message, unsafe { Slice::borrow_text(name, name_len) }, unsafe { Slice::borrow_text(value, value_len) })
    else {
        return false;
    };

    message.headers.append(name, value);
    true
}

/// Adds a field, dropping any field already stored under the same name.
///
/// Returns whether it was set, as [`soyokaze_message_append_header`].
///
/// # Safety
///
/// As [`soyokaze_message_append_header`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_message_set_header(message: Option<&mut Message>, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets; `value` is null or points to `value_len` readable
    // octets; all of which outlive this call.
    let (Some(message), Some(name), Some(value)) = (message, unsafe { Slice::borrow_text(name, name_len) }, unsafe { Slice::borrow_text(value, value_len) })
    else {
        return false;
    };

    message.headers.set(name, value);
    true
}

/// Drops every field stored under `name`.
///
/// Returns whether anything was there to drop.
///
/// # Safety
///
/// `message` must either be null or be a handle that has not been freed, and
/// `name` must point to `name_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_message_remove_header(message: Option<&mut Message>, name: *const u8, name_len: usize) -> bool {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets, which outlive this call.
    let (Some(message), Some(name)) = (message, unsafe { Slice::borrow_text(name, name_len) }) else {
        return false;
    };

    message.headers.remove(name)
}

/// How many fields the message's trailer section holds.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_trailer_count(message: Option<&Message>) -> usize {
    message.and_then(|message| message.trailers.as_ref()).map_or(0, |trailers| trailers.len())
}

/// The name of the trailer field at `index`, borrowed from `message`.
///
/// Absent when there is no such field. Names are stored lowercase.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_trailer_name(message: Option<&Message>, index: usize) -> Slice {
    let field = message.and_then(|message| message.trailers.as_ref()).and_then(|trailers| trailers.iter().nth(index)).map(|(name, _)| name);

    Slice::maybe(field)
}

/// The value of the trailer field at `index`, borrowed from `message`.
///
/// Absent when there is no such field.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_trailer_value(message: Option<&Message>, index: usize) -> Slice {
    let field = message.and_then(|message| message.trailers.as_ref()).and_then(|trailers| trailers.iter().nth(index)).map(|(_, value)| value);

    Slice::maybe(field)
}

/// The first trailer value stored under `name`, borrowed from `message`.
///
/// Absent when the field is not there. The name is matched case-insensitively.
///
/// # Safety
///
/// As [`soyokaze_message_header`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_message_trailer(message: Option<&Message>, name: *const u8, name_len: usize) -> Slice {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets, which outlive this call.
    let Some(name) = (unsafe { Slice::borrow_text(name, name_len) }) else {
        return Slice::ABSENT;
    };

    Slice::maybe(message.and_then(|message| message.trailers.as_ref()).and_then(|trailers| trailers.get(name)))
}

/// Adds a trailer field, keeping any field already stored under the same name.
///
/// Returns whether it was added, as [`soyokaze_message_append_header`].
///
/// # Safety
///
/// As [`soyokaze_message_append_header`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_message_append_trailer(message: Option<&mut Message>, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets; `value` is null or points to `value_len` readable
    // octets; all of which outlive this call.
    let (Some(message), Some(name), Some(value)) = (message, unsafe { Slice::borrow_text(name, name_len) }, unsafe { Slice::borrow_text(value, value_len) })
    else {
        return false;
    };

    message.trailers.get_or_insert_default().append(name, value);
    true
}

/// Adds a trailer field, dropping any field already stored under the same name.
///
/// Returns whether it was set, as [`soyokaze_message_append_header`].
///
/// # Safety
///
/// As [`soyokaze_message_append_header`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_message_set_trailer(message: Option<&mut Message>, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets; `value` is null or points to `value_len` readable
    // octets; all of which outlive this call.
    let (Some(message), Some(name), Some(value)) = (message, unsafe { Slice::borrow_text(name, name_len) }, unsafe { Slice::borrow_text(value, value_len) })
    else {
        return false;
    };

    message.trailers.get_or_insert_default().set(name, value);
    true
}

/// Drops every trailer field stored under `name`.
///
/// Returns whether anything was there to drop.
///
/// # Safety
///
/// As [`soyokaze_message_remove_header`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_message_remove_trailer(message: Option<&mut Message>, name: *const u8, name_len: usize) -> bool {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets, which outlive this call.
    let (Some(message), Some(name)) = (message, unsafe { Slice::borrow_text(name, name_len) }) else {
        return false;
    };

    message.trailers.as_mut().is_some_and(|trailers| trailers.remove(name))
}

/// The stream the message belongs to, or `-1` when it belongs to none.
///
/// HTTP/1.x has no streams; HTTP/2 and HTTP/3 stamp this on every message they
/// hand over.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_stream_id(message: Option<&Message>) -> i64 {
    match message.and_then(|message| message.stream_id) {
        Some(stream_id) => stream_id.0 as i64,
        None => -1,
    }
}

/// Stamps the message with a stream, or clears it with a negative `stream_id`.
///
/// A server sending responses through `soyokaze_connection_send` must echo the
/// request's stream identifier this way; the serve callbacks do it themselves.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_set_stream_id(message: Option<&mut Message>, stream_id: i64) -> bool {
    let Some(message) = message else {
        return false;
    };

    message.stream_id = u64::try_from(stream_id).ok().map(crate::types::StreamID);
    true
}

/// The identifier of the connection the message arrived on, borrowed from
/// `message`.
///
/// Absent when the message has not crossed a connection.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_connection_id(message: Option<&Message>) -> Slice {
    match message.and_then(|message| message.connection_id.as_ref()) {
        Some(id) => Slice::new(&id.0),
        None => Slice::ABSENT,
    }
}

/// The address the request was received from, and its port, as text.
///
/// Empty on a response, on a message the caller built, and on a connection
/// over a Unix socket, whose accepted address names nothing. Free the result
/// with [`soyokaze_buffer_free`].
///
/// [`soyokaze_buffer_free`]: crate::ffi::soyokaze_buffer_free
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_client(message: Option<&Message>) -> Buffer {
    match message.and_then(|message| message.client) {
        Some(client) => Buffer::new(client.to_string().into_bytes()),
        None => Buffer::EMPTY,
    }
}

/// The content coding the body is to go out in, or `-1` when there is none.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_compression(message: Option<&Message>) -> i32 {
    match message.and_then(|message| message.compression) {
        Some(compression) => compression as i32,
        None => -1,
    }
}

/// Sets the content coding the body is to go out in; `-1` clears it.
///
/// Refuses a code that names no coding.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_set_compression(message: Option<&mut Message>, compression: i32) -> bool {
    let Some(message) = message else {
        return false;
    };

    if compression < 0 {
        message.compression = None;
        return true;
    }

    let Some(compression) = crate::ffi::codecs::compression::coding(compression) else {
        return false;
    };

    message.compression = Some(compression);
    true
}

/// Whether the body is currently carried compressed, per `Content-Encoding`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_is_compressed(message: Option<&Message>) -> bool {
    message.is_some_and(Message::is_compressed)
}

/// The best coding the message's `Accept-Encoding` permits, or `-1` for none.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_accepted(message: Option<&Message>) -> i32 {
    match message.and_then(Message::accepted) {
        Some(compression) => compression as i32,
        None => -1,
    }
}

/// Reads a body that is still a file into memory, so that it can be coded.
///
/// Needs a runtime because reading the file is asynchronous; every other body
/// is left alone and no I/O happens.
///
/// Takes the runtime first, as every call that needs one does.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_materialize(runtime: Option<&Runtime>, message: Option<&mut Message>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    let (Some(message), Some(runtime)) = (message, runtime) else {
        return ErrorHandle::refuse(error, Status::Invalid);
    };

    let result = runtime.0.block_on(message.materialize());
    ErrorHandle::conclude(error, result)
}

/// Encodes the body in the coding the message carries.
///
/// `accepted` is the coding the exchange permits, which is what
/// `SOYOKAZE_COMPRESSION_AUTO` settles on; `-1` permits none. The body must
/// already be in memory — see [`soyokaze_message_materialize`].
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_compress(message: Option<&mut Message>, accepted: i32, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    let Some(message) = message else {
        return ErrorHandle::refuse(error, Status::Invalid);
    };

    let accepted = match accepted {
        ..0 => None,
        code => match crate::ffi::codecs::compression::coding(code) {
            Some(compression) => Some(compression),
            None => return ErrorHandle::refuse(error, Status::Invalid),
        },
    };

    let result = message.compress(accepted);
    ErrorHandle::conclude(error, result)
}

/// Decodes a body that arrived coded, and takes `Content-Encoding` off it:
/// [`Message::decompress`].
///
/// `max` bounds what the decoded body may reach; passing it is
/// [`Status::Limit`]. A body held in memory is decoded here. A body still
/// arriving is decoded as it is read (`soyokaze_message_next_body_piece`,
/// `soyokaze_message_materialize`), and that is where passing `max`, or a
/// body that will not decode, is reported.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_decompress(message: Option<&mut Message>, max: u64, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    let Some(message) = message else {
        return ErrorHandle::refuse(error, Status::Invalid);
    };

    let result = message.decompress(max);
    ErrorHandle::conclude(error, result)
}

/// Marks the message as travelling over a secure transport, or not.
///
/// This is what the `:scheme` pseudo-header reflects on HTTP/2 and HTTP/3.
/// [`soyokaze_client_send`] sets it from the URL itself; this is for requests
/// sent through `soyokaze_connection_send`.
///
/// [`soyokaze_client_send`]: crate::ffi::api::client::soyokaze_client_send
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_set_secure(message: Option<&mut Message>, secure: bool) -> bool {
    let Some(message) = message else {
        return false;
    };

    message.security.secure = secure;
    true
}

/// Whether the request arrived in TLS early data, and so may be a replay.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_early_data(message: Option<&Message>) -> bool {
    message.is_some_and(|message| message.security.early_data)
}

/// Whether the transport underneath was TLS.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_tls(message: Option<&Message>) -> bool {
    message.is_some_and(|message| message.security.tls)
}

/// The negotiated TLS version as its two-octet wire code, or `-1`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_tls_version(message: Option<&Message>) -> i32 {
    match message.and_then(|message| message.security.tls_version) {
        Some(version) => version.0 as i32,
        None => -1,
    }
}

/// The negotiated TLS named group as its two-octet wire code, or `-1`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_tls_group(message: Option<&Message>) -> i32 {
    match message.and_then(|message| message.security.tls_group) {
        Some(group) => group.0 as i32,
        None => -1,
    }
}

/// The negotiated TLS cipher suite as its two-octet wire code, or `-1`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_tls_cipher(message: Option<&Message>) -> i32 {
    match message.and_then(|message| message.security.tls_cipher) {
        Some(cipher) => cipher.0 as i32,
        None => -1,
    }
}

/// Whether the transport underneath was QUIC.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_quic(message: Option<&Message>) -> bool {
    message.is_some_and(|message| message.security.quic)
}

/// The negotiated QUIC version, or `-1`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_quic_version(message: Option<&Message>) -> i64 {
    match message.and_then(|message| message.security.quic_version) {
        Some(version) => version as i64,
        None => -1,
    }
}

/// Sets the body to octets held in memory, copied out of `data`.
///
/// # Safety
///
/// `message` must either be null or be a handle that has not been freed, and
/// `data` must point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_message_set_body_data(message: Option<&mut Message>, data: *const u8, data_len: usize) -> bool {
    // SAFETY: the caller promises `data` is null or points to `data_len`
    // readable octets, which outlive this call.
    let (Some(message), Some(data)) = (message, unsafe { Slice::borrow(data, data_len) }) else {
        return false;
    };

    message.body = Some(Body::Data(Bytes::copy_from_slice(data)));
    true
}

/// Sets the body to UTF-8 text held in memory, copied out of `text`.
///
/// Refused when the octets are not UTF-8; [`soyokaze_message_set_body_data`]
/// takes octets that are not.
///
/// # Safety
///
/// `message` must either be null or be a handle that has not been freed, and
/// `text` must point to `text_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_message_set_body_text(message: Option<&mut Message>, text: *const u8, text_len: usize) -> bool {
    // SAFETY: the caller promises `text` is null or points to `text_len`
    // readable octets, which outlive this call.
    let (Some(message), Some(text)) = (message, unsafe { Slice::borrow_text(text, text_len) }) else {
        return false;
    };

    message.body = Some(Body::Text(text.to_owned()));
    true
}

/// Sets the body to a path, read only when the body is actually sent.
///
/// # Safety
///
/// `message` must either be null or be a handle that has not been freed, and
/// `path` must point to `path_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_message_set_body_file(message: Option<&mut Message>, path: *const u8, path_len: usize) -> bool {
    // SAFETY: the caller promises `path` is null or points to `path_len`
    // readable octets, which outlive this call.
    let (Some(message), Some(path)) = (message, unsafe { Slice::borrow_text(path, path_len) }) else {
        return false;
    };

    message.body = Some(Body::File(path.to_owned()));
    true
}

/// Sets the body to a stream the caller feeds a piece at a time, and returns
/// the handle that feeds it.
///
/// The body is read only while the message is sent, so it is never held whole
/// in memory. `capacity` is how many pieces may wait before
/// [`soyokaze_body_sender_send`] blocks, which is what paces a producer to the
/// peer. `length` is the body's length in octets, or `-1` when it is not
/// known; a body with a length must deliver exactly that many octets, or the
/// send fails and the peer sees an incomplete message.
///
/// Feed the stream from a thread of its own, after the message has been handed
/// over to be sent: nothing is read before then, so feeding it first blocks
/// once `capacity` pieces wait. Free the handle with
/// [`soyokaze_body_sender_free`] to end the body, or
/// [`soyokaze_body_sender_abort`] to cut it off.
///
/// Returns null, and leaves the body as it was, when `message` is null.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_set_body_channel(message: Option<&mut Message>, capacity: usize, length: i64) -> *mut BodySender {
    let Some(message) = message else {
        return std::ptr::null_mut();
    };

    let (sender, stream) = BodyStream::channel(capacity, u64::try_from(length).ok());
    message.body = Some(Body::Stream(stream));
    Box::into_raw(Box::new(sender))
}

/// Moves the body of `from` onto `to`, leaving `from` without one.
///
/// For a binding that keeps its own message objects and must carry a body it
/// cannot represent — a stream the library is reading — from one native
/// message to another without reading it. Returns false, and moves nothing,
/// when either handle is null or both are the same.
///
/// # Safety
///
/// `to` and `from` must either be null or be handles that have not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_message_move_body(to: *mut Message, from: *mut Message) -> bool {
    // Kept as raw pointers: C may pass one message as both, which two `&mut`
    // arguments could not stand for even for the length of the check.
    if std::ptr::eq(to, from) {
        return false;
    }

    // SAFETY: each is null or a live handle, as the caller promises, and the
    // two were just seen to differ, so the references do not overlap.
    let (Some(to), Some(from)) = (unsafe { to.as_mut() }, unsafe { from.as_mut() }) else {
        return false;
    };

    to.body = from.body.take();
    true
}

/// Sends one piece of a body, blocking while the stream is full.
///
/// Returns `SOYOKAZE_STATUS_CLOSED` once nothing will read the stream — the
/// message was dropped, the peer went away, or the send failed — so the
/// producer knows to stop. Must not be called on one of the runtime's own
/// threads.
///
/// # Safety
///
/// `sender` must be a handle from [`soyokaze_message_set_body_channel`] that
/// has not been freed, and `data` must point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_body_sender_send(sender: Option<&BodySender>, data: *const u8, data_len: usize, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    // SAFETY: the caller promises `data` is null or points to `data_len`
    // readable octets, which outlive this call.
    let (Some(sender), Some(data)) = (sender, unsafe { Slice::borrow(data, data_len) }) else {
        return ErrorHandle::refuse(error, Status::Invalid);
    };

    // A thread inside the runtime cannot block on it; refusing is better than
    // the panic `blocking_send` would raise across the boundary.
    if tokio::runtime::Handle::try_current().is_ok() {
        return ErrorHandle::refuse(error, Status::Runtime);
    }

    let result = sender.blocking_send(Bytes::copy_from_slice(data));
    ErrorHandle::conclude(error, result)
}

/// Cuts a body off, so that the peer sees an incomplete message rather than
/// one that looks complete, and frees the handle. Never blocks.
///
/// `reason` may be null. Does nothing when `sender` is null.
///
/// # Safety
///
/// `sender` must either be null or be a handle from
/// [`soyokaze_message_set_body_channel`] that has not been freed; it is freed
/// here. `reason` must either be null or point to `reason_len` readable
/// octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_body_sender_abort(sender: *mut BodySender, reason: *const u8, reason_len: usize) {
    if sender.is_null() {
        return;
    }

    // SAFETY: `sender` is not null, and the caller promises it is a live handle
    // from `Box::into_raw`, which it hands over here.
    let sender = unsafe { Box::from_raw(sender) };
    // SAFETY: the caller promises `reason` is null or points to `reason_len`
    // readable octets, which outlive this call.
    let reason = unsafe { Slice::borrow_text(reason, reason_len) }.unwrap_or("the producer aborted the body");

    // Never blocks, so it is safe on any thread, the runtime's included.
    sender.abort(reason);
}

/// Ends a body normally and frees the handle.
///
/// # Safety
///
/// `sender` must either be null or be a handle from
/// [`soyokaze_message_set_body_channel`] that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_body_sender_free(sender: *mut BodySender) {
    // SAFETY: the caller promises `sender` is null or a live handle from
    // `Box::into_raw` that nobody else owns.
    unsafe { crate::ffi::Owned::free(sender) }
}

/// How long the body is, or `-1` when there is none or it is a file that has
/// not been read.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_body_len(message: Option<&Message>) -> i64 {
    match message.and_then(|message| message.body.as_ref()).and_then(|body| body.len()) {
        Some(len) => len as i64,
        None => -1,
    }
}

/// Reads the body, reading the file behind it if there is one.
///
/// Writes an empty buffer when the message has no body. Needs a runtime because
/// a [`Body::File`] is read from the filesystem.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_body(runtime: Option<&Runtime>, message: Option<&Message>, out: Option<&mut MaybeUninit<Buffer>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    let (Some(runtime), Some(message)) = (runtime, message) else {
        return ErrorHandle::refuse(error, Status::Invalid);
    };

    let Some(out) = out else {
        return ErrorHandle::refuse(error, Status::Invalid);
    };

    let Some(body) = message.body.as_ref() else {
        out.write(Buffer::EMPTY);
        return Status::Ok;
    };

    let result = runtime.0.block_on(body.bytes());
    ErrorHandle::complete(out, error, result.map(|octets| Buffer::new(octets.to_vec())).map_err(Error::IO))
}

/// Takes the next piece of a message's body, as it arrives.
///
/// The ABI side of [`Message::next_body_piece`]: a body arriving from a peer
/// is read a piece at a time, waiting for each, and `*ended` is set once
/// there is no more — at which point the trailer section, if one came, is on
/// the message. Any other body comes as one piece. `*out` is an empty buffer
/// once the body has ended.
///
/// A null `out` or `ended` is refused with [`Status::Invalid`] before
/// anything is read.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_next_body_piece(runtime: Option<&Runtime>, message: Option<&mut Message>, out: Option<&mut MaybeUninit<Buffer>>, ended: Option<&mut MaybeUninit<bool>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    let (Some(runtime), Some(message), Some(out), Some(ended)) = (runtime, message, out, ended) else {
        return ErrorHandle::refuse(error, Status::Invalid);
    };

    match runtime.0.block_on(message.next_body_piece()) {
        Ok(piece) => {
            ended.write(piece.is_none());
            out.write(piece.map_or(Buffer::EMPTY, |piece| Buffer::new(piece.to_vec())));
            Status::Ok
        }
        Err(failure) => ErrorHandle::fail(error, &failure),
    }
}

/// What one connection is allowed to spend on the peer's behalf.
///
/// The C half of [`Limits`], field for field. Passing null wherever one of
/// these is asked for takes every default; a caller that wants to change one
/// ceiling starts from [`soyokaze_limits_default`] and adjusts it.
///
/// [`Limits`]: crate::types::Limits
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Limits {
    /// In bytes, the total size of the HTTP message allowed for reception.
    pub max_message_size: u64,
    /// In bytes, the size of the HTTP message body allowed for reception.
    pub max_message_body_size: u64,
    /// In bytes, the size a received body may reach once its content coding is undone.
    pub max_decompressed_body_size: u64,

    /// In bytes, the request/status line ceiling.
    pub max_start_line_size: u32,
    /// In bytes, the whole header (or trailer) block.
    pub max_headers_size: u64,
    /// The number of header fields allowed in one block.
    pub max_header_count: u16,
    /// In bytes, the chunk-size line ceiling for chunked transfer encoding.
    pub max_chunk_header_size: u32,

    /// In bytes, how much room each read from a transport is given.
    pub read_chunk_size: u64,
    /// In bytes, the largest piece a file or stream body is sent in.
    pub stream_chunk_size: u64,
    /// In bytes, the buffer size above which an idle connection gives memory back.
    pub idle_capacity: u64,

    /// The number of connections a listener may negotiate at once.
    pub max_pending_handshakes: u32,

    /// In seconds, how long one connection may take to negotiate. Zero waits forever.
    pub handshake_timeout: f64,
    /// In seconds, how long one read may wait. Zero waits forever.
    pub read_timeout: f64,
    /// In seconds, how long one write may wait. Zero waits forever.
    pub write_timeout: f64,
    /// In seconds, how long one whole message may take to arrive. Zero waits forever.
    pub receive_timeout: f64,
    /// In seconds, how long one whole message may take to send. Zero waits forever.
    pub send_timeout: f64,

    /// In bytes, the body size up to which an HTTP/1.x head and body go out as one write.
    pub inline_body_size: u64,

    /// The number of streams a peer may have open at once, per connection.
    pub max_concurrent_streams: u32,
    /// In bytes, the unread message data one connection may hold.
    pub max_connection_buffer_size: u64,
    /// The number of streams a peer may reset before a response was sent.
    pub max_premature_resets: u32,
    /// In bytes, the largest field compression encoder table this end will keep.
    pub max_encoder_table_size: u64,

    /// The number of frames a peer may send without advancing a stream.
    pub max_idle_frames: u32,
    /// In bytes, how much payload buys back one frame of the idle budget.
    pub h2_progress_octets: u64,
    /// In seconds, how long an HTTP/2 close after a connection error lingers (0 does not linger).
    pub h2_linger_timeout: f64,
    /// In bytes, the buffered output size at which a body write flushes rather than growing.
    pub output_high_water: u64,

    /// The number of requests one connection may serve over its lifetime. Zero serves forever.
    pub max_requests_per_connection: u64,
    /// In seconds, how long to wait for a blocking QPACK reference.
    pub qpack_block_timeout: f64,
    /// In seconds, how long QPACK decoder feedback waits to be batched (0 sends it at once).
    pub qpack_feedback_delay: f64,
    /// In seconds, the longest QPACK decoder feedback is held without stream data to carry it.
    pub qpack_feedback_timeout: f64,
    /// The number of unidirectional streams a peer may open at once.
    pub max_peer_uni_streams: u32,
    /// The number of unacknowledged QPACK field sections the encoder may track.
    pub max_outstanding_sections: u32,
    /// The number of streams that may wait QPACK-blocked at once.
    pub max_blocked_streams: u32,
    /// The number of reads or writes a tunnel will hold before it applies back pressure.
    pub tunnel_backlog: u32,
    pub command_backlog: u32,

    /// In seconds, how long a WebSocket close waits for the peer's echo.
    pub websocket_linger_timeout: f64,
    /// The number of continuation frames allowed in one WebSocket message.
    pub websocket_max_fragments: u32,

    /// The number of cookies one jar may hold across all origins.
    pub max_cookies: u32,
    /// The number of cookies one jar may hold for a single domain.
    pub max_cookies_per_domain: u16,
    /// The number of hosts one HSTS store may remember.
    pub max_hsts_entries: u32,

    /// In seconds, how long a QUIC connection may hold its acknowledgement
    /// of a request for the response. Added after 0.7.0, so zero takes the
    /// default (1 ms); a negative value sends at once.
    pub quic_ack_hold: f64,
}

impl Limits {
    /// The [`Limits`] this stands for.
    ///
    /// [`Limits`]: crate::types::Limits
    pub fn parse(&self) -> crate::types::Limits {
        crate::types::Limits {
            max_message_size: self.max_message_size,
            max_message_body_size: self.max_message_body_size,
            max_decompressed_body_size: self.max_decompressed_body_size,
            max_start_line_size: self.max_start_line_size,
            max_headers_size: self.max_headers_size,
            max_header_count: self.max_header_count,
            max_chunk_header_size: self.max_chunk_header_size,
            read_chunk_size: self.read_chunk_size,
            stream_chunk_size: self.stream_chunk_size,
            idle_capacity: self.idle_capacity,
            max_pending_handshakes: self.max_pending_handshakes,
            handshake_timeout: self.handshake_timeout,
            read_timeout: self.read_timeout,
            write_timeout: self.write_timeout,
            receive_timeout: self.receive_timeout,
            send_timeout: self.send_timeout,
            inline_body_size: self.inline_body_size,
            max_concurrent_streams: self.max_concurrent_streams,
            max_connection_buffer_size: self.max_connection_buffer_size,
            max_premature_resets: self.max_premature_resets,
            max_encoder_table_size: self.max_encoder_table_size,
            max_idle_frames: self.max_idle_frames,
            h2_progress_octets: self.h2_progress_octets,
            h2_linger_timeout: self.h2_linger_timeout,
            output_high_water: self.output_high_water,
            max_requests_per_connection: self.max_requests_per_connection,
            qpack_block_timeout: self.qpack_block_timeout,
            qpack_feedback_delay: self.qpack_feedback_delay,
            qpack_feedback_timeout: self.qpack_feedback_timeout,
            max_peer_uni_streams: self.max_peer_uni_streams,
            max_outstanding_sections: self.max_outstanding_sections,
            max_blocked_streams: self.max_blocked_streams,
            tunnel_backlog: self.tunnel_backlog,
            command_backlog: self.command_backlog,
            websocket_linger_timeout: self.websocket_linger_timeout,
            websocket_max_fragments: self.websocket_max_fragments,
            max_cookies: self.max_cookies,
            max_cookies_per_domain: self.max_cookies_per_domain,
            max_hsts_entries: self.max_hsts_entries,
            quic_ack_hold: match self.quic_ack_hold {
                0.0 => crate::types::Limits::default().quic_ack_hold,
                hold if hold < 0.0 => 0.0,
                hold => hold,
            },
        }
    }

    /// The C half of `limits`.
    pub fn build(limits: &crate::types::Limits) -> Self {
        Self {
            max_message_size: limits.max_message_size,
            max_message_body_size: limits.max_message_body_size,
            max_decompressed_body_size: limits.max_decompressed_body_size,
            max_start_line_size: limits.max_start_line_size,
            max_headers_size: limits.max_headers_size,
            max_header_count: limits.max_header_count,
            max_chunk_header_size: limits.max_chunk_header_size,
            read_chunk_size: limits.read_chunk_size,
            stream_chunk_size: limits.stream_chunk_size,
            idle_capacity: limits.idle_capacity,
            max_pending_handshakes: limits.max_pending_handshakes,
            handshake_timeout: limits.handshake_timeout,
            read_timeout: limits.read_timeout,
            write_timeout: limits.write_timeout,
            receive_timeout: limits.receive_timeout,
            send_timeout: limits.send_timeout,
            inline_body_size: limits.inline_body_size,
            max_concurrent_streams: limits.max_concurrent_streams,
            max_connection_buffer_size: limits.max_connection_buffer_size,
            max_premature_resets: limits.max_premature_resets,
            max_encoder_table_size: limits.max_encoder_table_size,
            max_idle_frames: limits.max_idle_frames,
            h2_progress_octets: limits.h2_progress_octets,
            h2_linger_timeout: limits.h2_linger_timeout,
            output_high_water: limits.output_high_water,
            max_requests_per_connection: limits.max_requests_per_connection,
            qpack_block_timeout: limits.qpack_block_timeout,
            qpack_feedback_delay: limits.qpack_feedback_delay,
            qpack_feedback_timeout: limits.qpack_feedback_timeout,
            max_peer_uni_streams: limits.max_peer_uni_streams,
            max_outstanding_sections: limits.max_outstanding_sections,
            max_blocked_streams: limits.max_blocked_streams,
            tunnel_backlog: limits.tunnel_backlog,
            command_backlog: limits.command_backlog,
            websocket_linger_timeout: limits.websocket_linger_timeout,
            websocket_max_fragments: limits.websocket_max_fragments,
            max_cookies: limits.max_cookies,
            max_cookies_per_domain: limits.max_cookies_per_domain,
            max_hsts_entries: limits.max_hsts_entries,
            quic_ack_hold: if limits.quic_ack_hold > 0.0 { limits.quic_ack_hold } else { -1.0 },
        }
    }

    /// The [`Limits`] an optional argument stands for: what it holds, or the
    /// defaults when it is null.
    ///
    /// [`Limits`]: crate::types::Limits
    pub fn parse_or_default(limits: Option<&Limits>) -> crate::types::Limits {
        match limits {
            Some(limits) => limits.parse(),
            None => crate::types::Limits::default(),
        }
    }
}

/// The default [`Limits`], to be adjusted and passed back.
///
/// [`Limits`]: crate::types::Limits
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_limits_default() -> Limits {
    Limits::build(&crate::types::Limits::default())
}

impl Role {
    /// The `soyokaze_role_t` number for a [`Role`].
    ///
    /// The two enums are kept in the same order, so this is the crate's own
    /// grading rather than a narrowing of it: a caller can still tell a proxy
    /// from a user agent, and a tunnel from either.
    pub fn build(role: Role) -> i32 {
        match role {
            Role::UserAgent => 0,
            Role::Origin => 1,
            Role::Proxy => 2,
            Role::Gateway => 3,
            Role::Tunnel => 4,
        }
    }
}

/// What a port or a version runs over.
///
/// The C half of [`TransportKind`]. Nothing keys on a particular version
/// number: a port carries exactly the versions whose transport matches its
/// own, so a future version is routed by what it runs over rather than by
/// name.
///
/// [`TransportKind`]: crate::types::TransportKind
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TransportKind {
    /// An ordered byte stream: TCP, or a Unix domain socket.
    Stream = 0,
    /// QUIC, over UDP.
    QUIC = 1,
}

impl TransportKind {
    /// The C half of `transport`.
    pub fn build(transport: crate::types::TransportKind) -> Self {
        match transport {
            crate::types::TransportKind::Stream => Self::Stream,
            crate::types::TransportKind::QUIC => Self::QUIC,
        }
    }
}

/// The transport family a port carries.
///
/// A null `port`, or one whose socket path will not read, reads as
/// [`TransportKind::Stream`].
///
/// # Safety
///
/// `port` must either be null or point to a readable [`Port`] whose own
/// pointers are valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_port_transport(port: Option<&Port>) -> TransportKind {
    // SAFETY: the caller promises the path `port` holds is null or points to
    // `path_len` readable octets.
    match port.and_then(|port| unsafe { port.parse() }) {
        Some(port) => TransportKind::build(port.transport()),
        None => TransportKind::Stream,
    }
}

/// Whether a port can carry a version at all.
///
/// # Safety
///
/// As [`soyokaze_port_transport`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_port_carries(port: Option<&Port>, version: i32) -> bool {
    let Some(version) = Version::from_code(version) else {
        return false;
    };

    // SAFETY: the caller promises the path `port` holds is null or points to
    // `path_len` readable octets.
    port.and_then(|port| unsafe { port.parse() }).is_some_and(|port| port.carries(version))
}

/// Which of `versions` a port can carry, in the order they were given.
///
/// Writes at most `count` versions through `out` and returns how many there
/// were. A null `out` counts without writing.
///
/// # Safety
///
/// As [`soyokaze_port_transport`], `versions` must point to `count` readable
/// versions, and `out` must either be null or be writable for `count` of them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_port_offers(port: Option<&Port>, versions: *const i32, count: usize, out: *mut Version) -> usize {
    // SAFETY: the caller promises the path `port` holds is null or points to
    // `path_len` readable octets, and that `versions` is null or points to
    // `count` readable `i32`s.
    let (Some(port), Some(versions)) = (port.and_then(|port| unsafe { port.parse() }), unsafe { Version::read_all(versions, count) }) else {
        return 0;
    };

    let offered = port.offers(&versions);

    if !out.is_null() {
        for (index, version) in offered.iter().take(count).enumerate() {
            // SAFETY: `out` is not null, and the caller promises it is
            // writable for `count` versions; `index` stays below `count`.
            unsafe { out.add(index).write(*version) };
        }
    }

    offered.len()
}

impl Version {
    /// Reads `count` versions out of a C array of `soyokaze_version_t`
    /// numbers.
    ///
    /// A null array is empty, as [`Slice::array`] reads every array; where a
    /// call takes the versions to offer, empty stands for the default list.
    /// `None` when an entry names no version.
    ///
    /// The array is read number by number through [`Version::from_code`]
    /// rather than borrowed as a `[Version]`: a C caller can put any number in
    /// it, and a Rust enum holding a value it has no variant for is undefined
    /// behaviour.
    ///
    /// # Safety
    ///
    /// `versions` must either be null or point to `count` readable numbers.
    pub unsafe fn read_all(versions: *const i32, count: usize) -> Option<Vec<Version>> {
        // SAFETY: passed on from this function's own contract.
        let versions = unsafe { Slice::array(versions, count) };

        versions.iter().map(|&code| Version::from_code(code)).collect()
    }
}

/// The port a scheme is reached on when the URL does not say.
///
/// Zero for a scheme with no default.
///
/// # Safety
///
/// `scheme` must either be null or point to `scheme_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_url_default_port(scheme: *const u8, scheme_len: usize) -> u16 {
    // SAFETY: the caller promises `scheme` is null or points to `scheme_len`
    // readable octets, which outlive this call.
    match unsafe { Slice::borrow_text(scheme, scheme_len) } {
        Some(scheme) => URL::default_port(scheme),
        None => 0,
    }
}

/// The authority a scheme, host and port spell out, owned by the caller.
///
/// The port is left off when it is the scheme's default, which is what an
/// origin expects to see in `Host` or `:authority`.
///
/// # Safety
///
/// `scheme` and `host` must either be null or point to their stated number of
/// readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_url_authority_of(scheme: *const u8, scheme_len: usize, host: *const u8, host_len: usize, port: u16) -> Buffer {
    // SAFETY: the caller promises `scheme` is null or points to `scheme_len`
    // readable octets; `host` is null or points to `host_len` readable octets;
    // all of which outlive this call.
    let (Some(scheme), Some(host)) = (unsafe { Slice::borrow_text(scheme, scheme_len) }, unsafe { Slice::borrow_text(host, host_len) }) else {
        return Buffer::EMPTY;
    };

    Buffer::new(URL::authority_of(scheme, host, port).into_bytes())
}

/// The ALPN identifier a version is negotiated under, borrowed from the
/// library.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_version_alpn(version: i32) -> Slice {
    Slice::maybe(Version::from_code(version).map(|version| version.alpn()))
}

/// The version an ALPN identifier names, or `-1` when it names none.
///
/// # Safety
///
/// `alpn` must either be null or point to `alpn_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_version_from_alpn(alpn: *const u8, alpn_len: usize) -> i32 {
    // SAFETY: the caller promises `alpn` is null or points to `alpn_len`
    // readable octets, which outlive this call.
    match unsafe { Slice::borrow(alpn, alpn_len) }.and_then(Version::from_alpn) {
        Some(version) => version as i32,
        None => -1,
    }
}

/// The major version number.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_version_major(version: i32) -> u8 {
    Version::from_code(version).map_or(0, |version| version.major())
}

/// What the version runs over.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_version_transport(version: i32) -> TransportKind {
    TransportKind::build(Version::of(version).transport())
}

/// How the version is written out, borrowed from the library.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_version_name(version: i32) -> Slice {
    Slice::maybe(Version::from_code(version).map(|version| version.as_str()))
}

/// The version a name spells out, or `-1` when it spells none.
///
/// Accepts what [`soyokaze_version_name`] produces, and the bare `1.0`, `1.1`,
/// `2` and `3` forms alongside them.
///
/// # Safety
///
/// `name` must either be null or point to `name_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_version_parse(name: *const u8, name_len: usize) -> i32 {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets, which outlive this call.
    match unsafe { Slice::borrow_text(name, name_len) }.and_then(|name| name.parse::<Version>().ok()) {
        Some(version) => version as i32,
        None => -1,
    }
}

/// The ALPN protocol list for `versions`, in the wire format a handshake
/// carries: each identifier preceded by its length.
///
/// # Safety
///
/// `versions` must either be null or point to `count` readable versions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_alpn_wire(versions: *const i32, count: usize) -> Buffer {
    // SAFETY: the caller promises `versions` is null or points to `count`
    // readable `i32`s that outlive this call.
    match unsafe { Version::read_all(versions, count) } {
        Some(versions) => Buffer::new(crate::types::ALPN::wire(&versions)),
        None => Buffer::EMPTY,
    }
}

/// Picks the first identifier a client offered that this end also offers.
///
/// Both lists are in the wire format [`soyokaze_alpn_wire`] produces. The
/// answer is borrowed from `client`, and is absent when nothing matched.
///
/// # Safety
///
/// `versions` must either be null or point to `count` readable versions, and
/// `client` must either be null or point to `client_len` readable octets that
/// outlive the returned slice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_alpn_select(versions: *const i32, count: usize, client: *const u8, client_len: usize) -> Slice {
    // SAFETY: the caller promises `versions` is null or points to `count`
    // readable `i32`s, and `client` is null or points to `client_len` readable
    // octets.
    let (Some(versions), Some(client)) = (unsafe { Version::read_all(versions, count) }, unsafe { Slice::borrow(client, client_len) }) else {
        return Slice::ABSENT;
    };

    match crate::types::ALPN::select(&crate::types::ALPN::list(&versions), client) {
        Some(chosen) => Slice::new(chosen),
        None => Slice::ABSENT,
    }
}

/// The version an agreed ALPN identifier settles on.
///
/// A null `alpn` stands for a handshake that agreed on nothing, which settles
/// on the first HTTP/1.x in `versions` when there is one and fails otherwise.
///
/// # Safety
///
/// As [`soyokaze_alpn_select`], and `out` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_alpn_negotiated(alpn: *const u8, alpn_len: usize, versions: *const i32, count: usize, out: Option<&mut MaybeUninit<Version>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    // SAFETY: the caller promises `versions` is null or points to `count`
    // readable `i32`s that outlive this call.
    let Some(versions) = (unsafe { Version::read_all(versions, count) }) else {
        return ErrorHandle::refuse(error, Status::Invalid);
    };

    // SAFETY: the caller promises `alpn` is null or points to `alpn_len`
    // readable octets, which outlive this call.
    match crate::types::ALPN::negotiated(unsafe { Slice::borrow(alpn, alpn_len) }, &versions) {
        Ok(version) => {
            if let Some(out) = out {
                out.write(version);
            }

            Status::Ok
        }
        Err(failure) => ErrorHandle::fail(error, &failure),
    }
}

/// The method as it is written on the wire, borrowed from the library.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_method_name(method: i32) -> Slice {
    Slice::maybe(Method::from_code(method).map(|method| method.as_str()))
}

/// The method a name spells out, or `-1` when it spells none.
///
/// # Safety
///
/// `name` must either be null or point to `name_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_method_parse(name: *const u8, name_len: usize) -> i32 {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets, which outlive this call.
    match unsafe { Slice::borrow_text(name, name_len) }.and_then(|name| name.parse::<Method>().ok()) {
        Some(method) => method as i32,
        None => -1,
    }
}

/// Whether the method is read-only, so that issuing it changes nothing.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_method_is_safe(method: i32) -> bool {
    Method::from_code(method).is_some_and(|method| method.is_safe())
}

/// Whether repeating the method has the same effect as issuing it once.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_method_is_idempotent(method: i32) -> bool {
    Method::from_code(method).is_some_and(|method| method.is_idempotent())
}

/// Whether this role sends requests and reads responses.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_role_is_client(role: i32) -> bool {
    Role::from_code(role).is_some_and(|role| role.is_client())
}

/// Whether this role reads requests and sends responses.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_role_is_server(role: i32) -> bool {
    Role::from_code(role).is_some_and(|role| role.is_server())
}

/// How field names are cased on the way out.
///
/// The C half of [`HeaderCase`]. Names are always stored lowercase and
/// re-cased as they are written.
///
/// [`HeaderCase`]: crate::types::HeaderCase
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HeaderCase {
    /// `Content-Length`: each dash-separated word capitalised.
    Title = 0,
    /// `content-length`: entirely lowercase.
    Lower = 1,
}

impl HeaderCase {
    /// The [`HeaderCase`] this stands for.
    ///
    /// [`HeaderCase`]: crate::types::HeaderCase
    pub fn parse(self) -> crate::types::HeaderCase {
        match self {
            Self::Title => crate::types::HeaderCase::Title,
            Self::Lower => crate::types::HeaderCase::Lower,
        }
    }

    /// The C half of `case`.
    pub fn build(case: crate::types::HeaderCase) -> Self {
        match case {
            crate::types::HeaderCase::Title => Self::Title,
            crate::types::HeaderCase::Lower => Self::Lower,
        }
    }

    /// The casing a `soyokaze_header_case_t` names, or `None` when it names
    /// none.
    ///
    /// As [`Version::from_code`].
    pub fn from_code(code: i32) -> Option<Self> {
        Some(match code {
            0 => Self::Title,
            1 => Self::Lower,
            _ => return None,
        })
    }

    /// The casing a code names, or [`HeaderCase::Lower`] when it names none.
    ///
    /// Lowercase is what every version accepts, so it is the safe reading of a
    /// code this end does not know.
    pub fn of(code: i32) -> Self {
        Self::from_code(code).unwrap_or(Self::Lower)
    }
}

/// The casing a version expects: title case for HTTP/1.x, lowercase above.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_header_case_from_version(version: i32) -> HeaderCase {
    HeaderCase::build(crate::types::HeaderCase::from_version(Version::of(version)))
}

/// A field name in this casing, owned by the caller.
///
/// # Safety
///
/// `name` must either be null or point to `name_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_header_case_apply(case: i32, name: *const u8, name_len: usize) -> Buffer {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets, which outlive this call.
    match unsafe { Slice::borrow_text(name, name_len) } {
        Some(name) => Buffer::new(HeaderCase::of(case).parse().apply(name).into_bytes()),
        None => Buffer::EMPTY,
    }
}

/// Re-cases a field name already written into `name`, in place.
///
/// # Safety
///
/// `name` must either be null or point to `name_len` writable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_header_case_apply_in_place(case: i32, name: *mut u8, name_len: usize) -> bool {
    if name.is_null() {
        return false;
    }

    // SAFETY: `name` is not null, and the caller promises it points to
    // `name_len` writable octets nothing else reaches during this call.
    HeaderCase::of(case).parse().apply_in_place(unsafe { std::slice::from_raw_parts_mut(name, name_len) });
    true
}

pub use crate::types::Headers;

/// The presence bit that stands for a well-known field name, or zero.
///
/// A [`Headers`] keeps the bitwise or of these over every field it holds,
/// which lets a lookup for one of these names rule itself out without walking
/// the list. The name must already be lowercase.
///
/// # Safety
///
/// `name` must either be null or point to `name_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_headers_well_known(name: *const u8, name_len: usize) -> u32 {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets, which outlive this call.
    match unsafe { Slice::borrow_text(name, name_len) } {
        Some(name) => Headers::well_known(name),
        None => 0,
    }
}

/// `1 << index` when `matched`, and zero otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_headers_bit(matched: bool, index: u32) -> u32 {
    Headers::bit(matched, index)
}

/// Whether a stored lowercase name is the field `name` asks for.
///
/// # Safety
///
/// `stored` and `name` must either be null or point to their stated number of
/// readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_headers_named(stored: *const u8, stored_len: usize, name: *const u8, name_len: usize) -> bool {
    // SAFETY: the caller promises `stored` is null or points to `stored_len`
    // readable octets; `name` is null or points to `name_len` readable octets;
    // all of which outlive this call.
    let (Some(stored), Some(name)) = (unsafe { Slice::borrow_text(stored, stored_len) }, unsafe { Slice::borrow_text(name, name_len) }) else {
        return false;
    };

    Headers::named(stored, name)
}

/// Builds an empty field section.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_headers_new() -> *mut Headers {
    Box::into_raw(Box::new(Headers::new()))
}

/// Builds an empty field section with room for `fields` entries.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_headers_with_capacity(fields: usize) -> *mut Headers {
    Box::into_raw(Box::new(Headers::with_capacity(fields)))
}

/// Releases a [`Headers`].
///
/// Only one built by [`soyokaze_headers_new`] or
/// [`soyokaze_headers_with_capacity`] is freed this way; one borrowed from a
/// message belongs to that message.
///
/// # Safety
///
/// `headers` must come from one of those two calls and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_headers_free(headers: *mut Headers) {
    // SAFETY: the caller promises `headers` is null or a live handle from
    // `Box::into_raw` that nobody else owns.
    unsafe { crate::ffi::Owned::free(headers) }
}

/// How many fields the section holds.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_headers_len(headers: Option<&Headers>) -> usize {
    headers.map_or(0, |headers| headers.len())
}

/// Whether the section holds nothing.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_headers_is_empty(headers: Option<&Headers>) -> bool {
    headers.is_none_or(|headers| headers.is_empty())
}

/// The name of the field at `index`, borrowed from the section.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_headers_name(headers: Option<&Headers>, index: usize) -> Slice {
    Slice::maybe(headers.and_then(|headers| headers.fields().get(index)).map(|field| field.name.as_str()))
}

/// The value of the field at `index`, borrowed from the section.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_headers_value(headers: Option<&Headers>, index: usize) -> Slice {
    Slice::maybe(headers.and_then(|headers| headers.fields().get(index)).map(|field| field.value.as_str()))
}

/// Whether the section carries `name` at all.
///
/// # Safety
///
/// `name` must either be null or point to `name_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_headers_contains(headers: Option<&Headers>, name: *const u8, name_len: usize) -> bool {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets, which outlive this call.
    let (Some(headers), Some(name)) = (headers, unsafe { Slice::borrow_text(name, name_len) }) else {
        return false;
    };

    headers.contains(name)
}

/// Whether the section carries no field named `name`.
///
/// # Safety
///
/// As [`soyokaze_headers_contains`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_headers_absent(headers: Option<&Headers>, name: *const u8, name_len: usize) -> bool {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets, which outlive this call.
    let (Some(headers), Some(name)) = (headers, unsafe { Slice::borrow_text(name, name_len) }) else {
        return true;
    };

    headers.absent(name)
}

/// The first value stored under `name`, borrowed from the section.
///
/// # Safety
///
/// As [`soyokaze_headers_contains`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_headers_get(headers: Option<&Headers>, name: *const u8, name_len: usize) -> Slice {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets, which outlive this call.
    let (Some(headers), Some(name)) = (headers, unsafe { Slice::borrow_text(name, name_len) }) else {
        return Slice::ABSENT;
    };

    Slice::maybe(headers.get(name))
}

/// How many values are stored under `name`.
///
/// # Safety
///
/// As [`soyokaze_headers_contains`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_headers_get_all_count(headers: Option<&Headers>, name: *const u8, name_len: usize) -> usize {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets, which outlive this call.
    let (Some(headers), Some(name)) = (headers, unsafe { Slice::borrow_text(name, name_len) }) else {
        return 0;
    };

    headers.get_all(name).count()
}

/// The `index`th value stored under `name`, borrowed from the section.
///
/// # Safety
///
/// As [`soyokaze_headers_contains`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_headers_get_all(headers: Option<&Headers>, name: *const u8, name_len: usize, index: usize) -> Slice {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets, which outlive this call.
    let (Some(headers), Some(name)) = (headers, unsafe { Slice::borrow_text(name, name_len) }) else {
        return Slice::ABSENT;
    };

    Slice::maybe(headers.get_all(name).nth(index))
}

/// Appends a field, keeping whatever is already stored under the name.
///
/// # Safety
///
/// As [`soyokaze_headers_contains`], and `value` must either be null or point
/// to `value_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_headers_append(headers: Option<&mut Headers>, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets; `value` is null or points to `value_len` readable
    // octets; all of which outlive this call.
    let (Some(headers), Some(name), Some(value)) = (headers, unsafe { Slice::borrow_text(name, name_len) }, unsafe { Slice::borrow_text(value, value_len) }) else {
        return false;
    };

    headers.append(name, value);
    true
}

/// Appends a field whose name is already lowercase.
///
/// Skips the lowercasing [`soyokaze_headers_append`] does. A name that
/// carries an uppercase ASCII letter is refused, so that a caller relying on
/// the name being stored exactly as given finds out it was not lowercase.
///
/// # Safety
///
/// As [`soyokaze_headers_append`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_headers_append_lowercase(headers: Option<&mut Headers>, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets; `value` is null or points to `value_len` readable
    // octets; all of which outlive this call.
    let (Some(headers), Some(name), Some(value)) = (headers, unsafe { Slice::borrow_text(name, name_len) }, unsafe { Slice::borrow_text(value, value_len) }) else {
        return false;
    };

    if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return false;
    }

    headers.append_lowercase(name, value);
    true
}

/// Stores a field, dropping whatever was already under the name.
///
/// # Safety
///
/// As [`soyokaze_headers_append`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_headers_set(headers: Option<&mut Headers>, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets; `value` is null or points to `value_len` readable
    // octets; all of which outlive this call.
    let (Some(headers), Some(name), Some(value)) = (headers, unsafe { Slice::borrow_text(name, name_len) }, unsafe { Slice::borrow_text(value, value_len) }) else {
        return false;
    };

    headers.set(name, value);
    true
}

/// Drops every field stored under `name`, returning whether any was there.
///
/// # Safety
///
/// As [`soyokaze_headers_contains`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_headers_remove(headers: Option<&mut Headers>, name: *const u8, name_len: usize) -> bool {
    // SAFETY: the caller promises `name` is null or points to `name_len`
    // readable octets, which outlive this call.
    let (Some(headers), Some(name)) = (headers, unsafe { Slice::borrow_text(name, name_len) }) else {
        return false;
    };

    headers.remove(name)
}

/// The message's field section, borrowed from it.
///
/// Built empty when the message has none yet, so the pointer is null only when
/// `message` is. It belongs to the message and must not be freed; it stays
/// valid until the message is freed or its section is replaced.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_headers(message: Option<&mut Message>) -> *mut Headers {
    match message {
        Some(message) => &mut message.headers,
        None => std::ptr::null_mut(),
    }
}

/// The message's trailer section, borrowed from it.
///
/// As [`soyokaze_message_headers`], for the fields that follow the body.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_trailers(message: Option<&mut Message>) -> *mut Headers {
    match message {
        Some(message) => message.trailers.get_or_insert_with(Headers::new),
        None => std::ptr::null_mut(),
    }
}

/// Whether the message opens a tunnel rather than carrying a body.
///
/// `method` is the request method a response is being read against, and is
/// ignored on a request; pass `-1` when there is none.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_opens_tunnel(message: Option<&Message>, method: i32) -> bool {
    let Some(message) = message else {
        return false;
    };

    message.opens_tunnel(Method::from_code(method))
}

impl Version {
    /// The version a `soyokaze_version_t` names, or `None` when it names none.
    ///
    /// Every call that takes a version takes it as its number and comes
    /// through here. A Rust enum holding a value it has no variant for is
    /// undefined behaviour rather than a value to be matched, so nothing a C
    /// caller passes is ever taken for one until it has been read here.
    pub fn from_code(code: i32) -> Option<Self> {
        Some(match code {
            0 => Self::V1_0,
            1 => Self::V1_1,
            2 => Self::V2_0,
            3 => Self::V3_0,
            _ => return None,
        })
    }

    /// The version a code names, or [`Version::V1_1`] when it names none.
    ///
    /// For the calls that take a version alongside everything else they need
    /// and have no way to report one argument being wrong. HTTP/1.1 is what a
    /// message that was never told a version is framed as, so it is what an
    /// unreadable one falls back to.
    pub fn of(code: i32) -> Self {
        Self::from_code(code).unwrap_or(Self::V1_1)
    }
}

impl Role {
    /// The role a `soyokaze_role_t` names, or `None` when it names none.
    ///
    /// As [`Version::from_code`].
    pub fn from_code(code: i32) -> Option<Self> {
        Some(match code {
            0 => Self::UserAgent,
            1 => Self::Origin,
            2 => Self::Proxy,
            3 => Self::Gateway,
            4 => Self::Tunnel,
            _ => return None,
        })
    }
}

impl Method {
    /// The method a wire code names, or `None` when it names none.
    ///
    /// A negative code stands for an absent method, which is how a caller says
    /// it does not know which request a response answers.
    pub fn from_code(code: i32) -> Option<Self> {
        Some(match code {
            0 => Self::GET,
            1 => Self::HEAD,
            2 => Self::POST,
            3 => Self::PUT,
            4 => Self::DELETE,
            5 => Self::CONNECT,
            6 => Self::OPTIONS,
            7 => Self::TRACE,
            8 => Self::PATCH,
            _ => return None,
        })
    }
}

/// Sets which version framed the message.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_set_version(message: Option<&mut Message>, version: i32) -> bool {
    let (Some(message), Some(version)) = (message, Version::from_code(version)) else {
        return false;
    };

    message.version = version;
    true
}

/// Sets the request method, or clears it with a negative `method`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_set_method(message: Option<&mut Message>, method: i32) -> bool {
    let Some(message) = message else {
        return false;
    };

    message.method = Method::from_code(method);
    true
}

/// Sets the request target, or clears it with a null `target`.
///
/// # Safety
///
/// `target` must either be null or point to `target_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_message_set_target(message: Option<&mut Message>, target: *const u8, target_len: usize) -> bool {
    let Some(message) = message else {
        return false;
    };

    if target.is_null() {
        message.target = None;
        return true;
    }

    // SAFETY: the caller promises `target` is null or points to `target_len`
    // readable octets, which outlive this call.
    let Some(target) = (unsafe { Slice::borrow_text(target, target_len) }) else {
        return false;
    };

    message.target = Some(crate::helpers::text::Text::from_str(target));
    true
}

/// Sets the response status code, or clears it with a negative `status_code`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_set_status_code(message: Option<&mut Message>, status_code: i32) -> bool {
    let Some(message) = message else {
        return false;
    };

    message.status_code = u16::try_from(status_code).ok();
    true
}

/// Sets the connection the message belongs to, or clears it with a null `id`.
///
/// # Safety
///
/// `id` must either be null or point to `id_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_message_set_connection_id(message: Option<&mut Message>, id: *const u8, id_len: usize) -> bool {
    let Some(message) = message else {
        return false;
    };

    // SAFETY: the caller promises `id` is null or points to `id_len` readable
    // octets, which outlive this call.
    message.connection_id = unsafe { Slice::borrow(id, id_len) }.map(|id| crate::types::ConnectionID(Bytes::copy_from_slice(id)));
    true
}

/// Which kind of body a message carries.
///
/// The C half of [`Body`], with [`BodyKind::None`] added for the message that
/// carries none.
///
/// [`Body`]: crate::types::Body
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BodyKind {
    /// No body at all.
    None = 0,
    /// Octets held in memory.
    Data = 1,
    /// A UTF-8 string held in memory.
    Text = 2,
    /// A filesystem path, read when the body is needed.
    File = 3,
    /// A stream, read a piece at a time as the body is sent.
    Stream = 4,
}

/// Which kind of body the message carries.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_body_kind(message: Option<&Message>) -> BodyKind {
    match message.and_then(|message| message.body.as_ref()) {
        Some(Body::Data(_)) => BodyKind::Data,
        Some(Body::Text(_)) => BodyKind::Text,
        Some(Body::File(_)) => BodyKind::File,
        Some(Body::Stream(_)) => BodyKind::Stream,
        None => BodyKind::None,
    }
}

/// Whether the body is known to be empty.
///
/// A file that has not been read counts as non-empty, since its length is not
/// known until it is.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_body_is_empty(message: Option<&Message>) -> bool {
    message.and_then(|message| message.body.as_ref()).is_none_or(|body| body.is_empty())
}

/// The body's octets when they are already in memory, borrowed from the
/// message.
///
/// Absent for a file that has not been read, which
/// `soyokaze_message_body` reads instead.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_body_inline(message: Option<&Message>) -> Slice {
    match message.and_then(|message| message.body.as_ref()) {
        Some(Body::Data(data)) => Slice::new(data),
        Some(Body::Text(text)) => Slice::text(text),
        _ => Slice::ABSENT,
    }
}

/// The path a file body names, borrowed from the message.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_body_path(message: Option<&Message>) -> Slice {
    match message.and_then(|message| message.body.as_ref()) {
        Some(Body::File(path)) => Slice::text(path),
        _ => Slice::ABSENT,
    }
}

/// Clears the body, returning whether there was a message.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_clear_body(message: Option<&mut Message>) -> bool {
    let Some(message) = message else {
        return false;
    };

    message.body = None;
    true
}
