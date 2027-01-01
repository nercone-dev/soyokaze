//! The ready-made responses, from C.
//!
//! One call per type in [`crate::responses`] — `soyokaze_plain_text_response`
//! for [`PlainTextResponse`], and so on — each building a response message
//! with its `Content-Type` already set, so a callback can answer in a line.
//! The result is an ordinary message handle that can be adjusted further
//! before it is returned. None takes a version: a server frames the response
//! in the version of the request it answers.

use std::mem::MaybeUninit;

use bytes::Bytes;

use crate::cookies::SetCookie;
use crate::ffi::Slice;
use crate::ffi::errors::{ErrorHandle, Status};
use crate::responses::{FileResponse, HTMLResponse, JSONResponse, MarkdownResponse, PlainTextResponse, RedirectResponse};
use crate::types::{Body, Message, Response, Version};

impl Response {
    /// `response` as a message handle, or null when there is none, which is
    /// when the text argument it was built from was null or not UTF-8.
    pub fn boxed(response: Option<Self>) -> *mut Message {
        match response {
            Some(response) => Box::into_raw(Box::new(Message::from(response))),
            None => std::ptr::null_mut(),
        }
    }
}

/// A response with this status code carrying `body`, which a null leaves
/// absent.
///
/// The counterpart of `Response::new(status_code).with_body(...)`.
///
/// # Safety
///
/// `body` must either be null or point to `body_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_response_new(status_code: u16, body: *const u8, body_len: usize) -> *mut Message {
    crate::ffi::Guard::run(move || {
        let mut response = Response::new(status_code);

        // SAFETY: the caller promises `body` is null or points to `body_len`
        // readable octets, which outlive this call.
        if let Some(body) = unsafe { Slice::borrow(body, body_len) } {
            response.body = Some(Body::Data(Bytes::copy_from_slice(body)));
        }

        Response::boxed(Some(response))
    })
}

/// [`PlainTextResponse`]: a `200 OK` of `text/plain; charset=utf-8`.
///
/// Returns null when `content` is null or not UTF-8.
///
/// # Safety
///
/// `content` must either be null or point to `content_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_plain_text_response(content: *const u8, content_len: usize) -> *mut Message {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `content` is null or points to `content_len`
        // readable octets, which outlive this call.
        Response::boxed(unsafe { Slice::borrow_text(content, content_len) }.map(PlainTextResponse::new))
    })
}

/// [`HTMLResponse`]: a `200 OK` of `text/html; charset=utf-8`.
///
/// # Safety
///
/// As [`soyokaze_plain_text_response`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_html_response(content: *const u8, content_len: usize) -> *mut Message {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `content` is null or points to `content_len`
        // readable octets, which outlive this call.
        Response::boxed(unsafe { Slice::borrow_text(content, content_len) }.map(HTMLResponse::new))
    })
}

/// [`MarkdownResponse`]: a `200 OK` of `text/markdown; charset=utf-8`.
///
/// # Safety
///
/// As [`soyokaze_plain_text_response`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_markdown_response(content: *const u8, content_len: usize) -> *mut Message {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `content` is null or points to `content_len`
        // readable octets, which outlive this call.
        Response::boxed(unsafe { Slice::borrow_text(content, content_len) }.map(MarkdownResponse::new))
    })
}

/// [`JSONResponse`]: a `200 OK` of `application/json`.
///
/// The content is sent as given; nothing checks that it is valid JSON.
///
/// # Safety
///
/// As [`soyokaze_plain_text_response`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_json_response(content: *const u8, content_len: usize) -> *mut Message {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `content` is null or points to `content_len`
        // readable octets, which outlive this call.
        Response::boxed(unsafe { Slice::borrow_text(content, content_len) }.map(JSONResponse::new))
    })
}

/// [`FileResponse`]: a `200 OK` serving a file, typed by its extension.
///
/// The file is not opened here — a missing or unreadable file surfaces when
/// the body is sent.
///
/// # Safety
///
/// `path` must either be null or point to `path_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_file_response(path: *const u8, path_len: usize) -> *mut Message {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `path` is null or points to `path_len`
        // readable octets, which outlive this call.
        Response::boxed(unsafe { Slice::borrow_text(path, path_len) }.map(FileResponse::new))
    })
}

/// [`FileResponse::serve`]: answers `request` with the file at `path` the way a
/// static file server does — `Range`, the conditional fields, `304`, `206`,
/// `412`, `416` and the rest — the file being read a piece at a time as the
/// response is sent.
///
/// `request` is only read. Returns null when an argument is null, `path` is
/// not UTF-8, or `request` is not a request.
///
/// # Safety
///
/// `runtime` and `request` must either be null or be handles that have not
/// been freed, and `path` must either be null or point to `path_len` readable
/// octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_file_response_serve(
    runtime: Option<&crate::ffi::Runtime>,
    request: Option<&Message>,
    path: *const u8,
    path_len: usize,
) -> *mut Message {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `path` is null or points to `path_len`
        // readable octets, which outlive this call.
        let (Some(runtime), Some(message), Some(path)) = (runtime, request, unsafe { Slice::borrow_text(path, path_len) }) else {
            return std::ptr::null_mut();
        };

        let Some(method) = message.method else {
            return std::ptr::null_mut();
        };

        // Only the method and the fields are consulted.
        let mut request = crate::types::Request::new(method, message.target.clone().unwrap_or_default());
        request.headers = message.headers.clone();

        Response::boxed(Some(runtime.block_on(FileResponse::serve(&request, path))))
    })
}

/// [`RedirectResponse`]: a `307 Temporary Redirect` to `location`.
///
/// # Safety
///
/// `location` must either be null or point to `location_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_redirect_response(location: *const u8, location_len: usize) -> *mut Message {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `location` is null or points to
        // `location_len` readable octets, which outlive this call.
        Response::boxed(unsafe { Slice::borrow_text(location, location_len) }.map(RedirectResponse::new))
    })
}

/// Adds a `Set-Cookie` field, keeping any already on the message.
///
/// The cookie handle is borrowed, not consumed.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_set_cookie(
    message: Option<&mut Message>,
    cookie: Option<&SetCookie>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(message), Some(cookie)) = (message, cookie) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match cookie.build() {
            Ok(value) => {
                message.headers.append("set-cookie", value);
                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// Adds a `Set-Cookie` field that deletes the cookie.
///
/// The value is emptied and `Max-Age=0` replaces any lifetime, so the client
/// drops the cookie. The cookie handle is borrowed, not consumed.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_delete_cookie(
    message: Option<&mut Message>,
    cookie: Option<&SetCookie>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(message), Some(cookie)) = (message, cookie) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match cookie.clone().expired().build() {
            Ok(value) => {
                message.headers.append("set-cookie", value);
                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// The reason phrase a status code is conventionally sent with, borrowed from
/// the library.
///
/// A code the library has no phrase for reads as `Unknown`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_status_reason(status_code: u16) -> Slice {
    crate::ffi::Guard::run(move || Slice::text(crate::responses::Status::reason(status_code)))
}

/// The media type a path's extension names, borrowed from the library.
///
/// An extension the library does not know reads as
/// `application/octet-stream`.
///
/// # Safety
///
/// `path` must either be null or point to `path_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_content_type(path: *const u8, path_len: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `path` is null or points to `path_len`
        // readable octets, which outlive this call.
        match unsafe { Slice::borrow_text(path, path_len) } {
            Some(path) => Slice::text(FileResponse::content_type(path)),
            None => Slice::ABSENT,
        }
    })
}

/// The `426 Upgrade Required` a server answers with when it will not speak the
/// version a request came in on.
///
/// `request` is read, not consumed.
///
/// # Safety
///
/// `request` must either be null or be a handle that has not been freed, and
/// `protocol` must point to `protocol_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_response_upgrade_required(request: Option<&Message>, version: i32, protocol: *const u8, protocol_len: usize) -> *mut Message {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `protocol` is null or points to
        // `protocol_len` readable octets, which outlive this call.
        let (Some(request), Some(protocol)) = (request, unsafe { Slice::borrow_text(protocol, protocol_len) }) else {
            return std::ptr::null_mut();
        };

        Box::into_raw(Box::new(Message::upgrade_required(request, Version::of(version), protocol)))
    })
}

/// Reads a `Range` field value against a representation of `size` octets,
/// for as many as `max` ranges: [`ByteRange::parse_set`].
///
/// Returns `1` when it is satisfiable, writing each range as a first and a
/// last octet offset, both inclusive, into `ranges` (which must hold
/// `2 * max` numbers) and their number into `*count`; `2` when no range it
/// asks for exists (`416 Range Not Satisfiable`); and `0` when it is to be
/// ignored and the whole representation sent, which more than `max` ranges
/// are as well.
///
/// [`ByteRange::parse_set`]: crate::responses::ByteRange::parse_set
///
/// # Safety
///
/// `value` must point to `value_len` readable octets, `ranges` must point
/// to `2 * max` writable numbers, and `count` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_byte_ranges_parse(
    value: *const u8,
    value_len: usize,
    size: u64,
    max: usize,
    ranges: *mut u64,
    count: Option<&mut MaybeUninit<usize>>,
) -> i32 {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `value` is null or points to
        // `value_len` readable octets.
        let (Some(value), Some(count)) = (unsafe { Slice::borrow_text(value, value_len) }, count) else {
            return 0;
        };

        count.write(0);
        if ranges.is_null() || max == 0 {
            return 0;
        }

        match crate::responses::ByteRange::parse_set(value, size, max) {
            crate::responses::ByteRanges::Satisfiable(found) => {
                // Written number by number, and only as many as were found: a
                // slice over all `2 * max` would claim memory a caller with a
                // generous `max` never meant, and could overflow.
                for (index, (first, last)) in found.iter().take(max).enumerate() {
                    // SAFETY: the caller promises `ranges` points to `2 * max`
                    // writable numbers, and `index < max`, so both offsets are
                    // within them.
                    unsafe {
                        ranges.add(index * 2).write(*first);
                        ranges.add(index * 2 + 1).write(*last);
                    }
                }
                count.write(found.len().min(max));
                1
            }
            crate::responses::ByteRanges::Unsatisfiable => 2,
            crate::responses::ByteRanges::Ignored => 0,
        }
    })
}
