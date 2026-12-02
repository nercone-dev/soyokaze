//! The C ABI in `soyokaze::ffi`, verified against the contract its
//! documentation states rather than against what the current code happens to
//! do.
//!
//! The contract being checked here:
//!
//! - A fallible call returns [`Status::Ok`] or writes an error handle.
//! - A null handle is treated as absent and never dereferenced.
//! - Text out is [`Slice::ABSENT`] when the value was not there, and a non-null
//!   pointer with a length of zero when it was there and empty.
//! - A handle a call is documented as consuming is not freed by the caller.

use std::ffi::c_void;
use std::ptr;

use soyokaze::ffi::api::client::{
    soyokaze_client_free, soyokaze_client_send, soyokaze_client_get, soyokaze_client_new, ClientConfig,
};
use soyokaze::ffi::types::soyokaze_limits_default;
use soyokaze::ffi::errors::{
    soyokaze_error_free, soyokaze_error_message, soyokaze_error_status, soyokaze_status_message, ErrorHandle, Status,
};
use soyokaze::ffi::types::{
    soyokaze_message_append_header, soyokaze_message_body, soyokaze_message_body_len, soyokaze_message_free,
    soyokaze_message_header, soyokaze_message_header_count, soyokaze_message_header_name, soyokaze_message_header_value,
    soyokaze_message_set_header, soyokaze_message_is_request, soyokaze_message_is_response, soyokaze_message_method,
    soyokaze_message_remove_header, soyokaze_message_request, soyokaze_message_response, soyokaze_message_set_body_data,
    soyokaze_message_set_body_file, soyokaze_message_set_body_text, soyokaze_message_status_code, soyokaze_message_target,
    soyokaze_message_accepted, soyokaze_message_client, soyokaze_message_compress, soyokaze_message_is_compressed,
    soyokaze_message_compression, soyokaze_message_body_inline, soyokaze_message_decompress,
    soyokaze_message_set_compression, soyokaze_message_version, soyokaze_url_authority, soyokaze_url_free, soyokaze_url_host, soyokaze_url_parse,
    soyokaze_url_port, soyokaze_url_scheme, soyokaze_url_is_secure, soyokaze_url_target, Port, PortKind,
};
use soyokaze::ffi::api::server::{
    soyokaze_server_free, soyokaze_server_handle_close, soyokaze_server_handle_port, soyokaze_server_new,
    soyokaze_server_serve,
};
use soyokaze::ffi::responses::soyokaze_response_new;
use soyokaze::ffi::api::server::HandlerCallbacks;
use soyokaze::ffi::tls::{soyokaze_tls_config_default, TLSConfig};
use soyokaze::ffi::{
    soyokaze_buffer_free, soyokaze_runtime_free, soyokaze_runtime_new, soyokaze_version, Buffer, Runtime, Slice,
};
use soyokaze::ffi::codecs::compression::{
    soyokaze_compression_accepted_field, soyokaze_compression_coding, soyokaze_compression_count,
    soyokaze_compression_decode, soyokaze_compression_encode, soyokaze_compression_name, soyokaze_compression_parse,
};
use soyokaze::codecs::compression::Compression;
use soyokaze::types::{Message, Method, Version};

/// The pointer and length a call takes text as.
fn text(value: &str) -> (*const u8, usize) {
    (value.as_ptr(), value.len())
}

/// What a [`Slice`] points at, or `None` when it is absent.
fn read(slice: Slice) -> Option<&'static [u8]> {
    (!slice.is_absent()).then(|| unsafe { std::slice::from_raw_parts(slice.data, slice.len) })
}

/// What a [`Buffer`] holds, released as it is read.
fn take(buffer: Buffer) -> Vec<u8> {
    let octets = match buffer.data.is_null() {
        true => Vec::new(),
        false => unsafe { std::slice::from_raw_parts(buffer.data, buffer.len) }.to_vec(),
    };

    unsafe { soyokaze_buffer_free(buffer) };
    octets
}

#[test]
fn the_library_reports_its_own_version() {
    let version = read(soyokaze_version()).expect("the version is never absent");
    assert_eq!(version, env!("CARGO_PKG_VERSION").as_bytes());
}

#[test]
fn every_status_carries_a_description() {
    let statuses = [
        Status::Ok,
        Status::Closed,
        Status::Protocol,
        Status::Limit,
        Status::Stream,
        Status::Timeout,
        Status::TLS,
        Status::Version,
        Status::IO,
        Status::Invalid,
        Status::Runtime,
    ];

    for status in statuses {
        let message = read(soyokaze_status_message(status as i32)).expect("a status always describes itself");
        assert!(!message.is_empty(), "{status:?} described itself as nothing");
    }
}

#[test]
fn a_null_error_reads_as_invalid_rather_than_faulting() {
    use soyokaze::ffi::errors::{soyokaze_error_code, soyokaze_error_stream_id};

    assert_eq!(unsafe { soyokaze_error_status(ptr::null()) }, Status::Invalid);
    assert!(unsafe { soyokaze_error_message(ptr::null()) }.is_absent());
    assert_eq!(unsafe { soyokaze_error_stream_id(ptr::null()) }, -1);
    assert_eq!(unsafe { soyokaze_error_code(ptr::null()) }, -1);
    unsafe { soyokaze_error_free(ptr::null_mut()) };
}

#[test]
fn a_stream_failure_carries_the_stream_it_names_and_the_code_to_reset_it_by() {
    use soyokaze::ffi::errors::{soyokaze_error_code, soyokaze_error_stream_id, ErrorHandle};
    use soyokaze::types::StreamID;

    let failure = soyokaze::Error::stream(StreamID(9), 0x0105, "the peer sent a pseudo-header twice");

    let mut error = ptr::null_mut();
    assert_eq!(unsafe { ErrorHandle::report(&mut error, &failure) }, Status::Stream);
    assert!(!error.is_null());

    assert_eq!(unsafe { soyokaze_error_status(error) }, Status::Stream);
    assert_eq!(unsafe { soyokaze_error_stream_id(error) }, 9, "the stream that failed must cross as a number");
    assert_eq!(unsafe { soyokaze_error_code(error) }, 0x0105, "the code to reset it by must cross as a number");

    let message = read(unsafe { soyokaze_error_message(error) }).expect("a failure always describes itself");
    assert!(!message.is_empty());

    unsafe { soyokaze_error_free(error) };
}

#[test]
fn a_failure_that_names_no_stream_reads_as_absent_rather_than_zero() {
    use soyokaze::ffi::errors::{soyokaze_error_code, soyokaze_error_stream_id, ErrorHandle};

    for failure in [
        soyokaze::Error::Closed,
        soyokaze::Error::Protocol("bad".into()),
        soyokaze::Error::Limit("too much".into()),
        soyokaze::Error::Timeout("too slow".into()),
        soyokaze::Error::TLS("no handshake".into()),
        soyokaze::Error::Version("no version".into()),
        soyokaze::Error::IO(std::io::Error::other("broken")),
    ] {
        let mut error = ptr::null_mut();
        unsafe { ErrorHandle::report(&mut error, &failure) };

        assert_eq!(unsafe { soyokaze_error_stream_id(error) }, -1, "{failure:?} took the whole connection, not one stream");
        assert_eq!(unsafe { soyokaze_error_code(error) }, -1, "{failure:?} carries no stream error code");

        unsafe { soyokaze_error_free(error) };
    }

    // A failure the boundary itself raises has no stream behind it either.
    let mut error = ptr::null_mut();
    unsafe { ErrorHandle::raise(&mut error, Status::Invalid) };
    assert_eq!(unsafe { soyokaze_error_stream_id(error) }, -1);
    assert_eq!(unsafe { soyokaze_error_code(error) }, -1);
    unsafe { soyokaze_error_free(error) };
}

#[test]
fn a_url_is_taken_apart_into_the_pieces_a_request_needs() {
    let (data, len) = text("https://example.test:8443/a/b?q=1");
    let mut url = ptr::null_mut();

    assert_eq!(unsafe { soyokaze_url_parse(data, len, &mut url, ptr::null_mut()) }, Status::Ok);
    assert!(!url.is_null());

    assert_eq!(read(unsafe { soyokaze_url_scheme(url) }), Some(&b"https"[..]));
    assert_eq!(read(unsafe { soyokaze_url_host(url) }), Some(&b"example.test"[..]));
    assert_eq!(read(unsafe { soyokaze_url_target(url) }), Some(&b"/a/b?q=1"[..]));
    assert_eq!(unsafe { soyokaze_url_port(url) }, 8443);
    assert!(unsafe { soyokaze_url_is_secure(url) });
    assert_eq!(take(unsafe { soyokaze_url_authority(url) }), b"example.test:8443");

    unsafe { soyokaze_url_free(url) };
}

#[test]
fn a_url_that_will_not_parse_reports_rather_than_returning_a_handle() {
    let (data, len) = text("not a url");
    let mut url = ptr::null_mut();
    let mut error: *mut ErrorHandle = ptr::null_mut();

    let status = unsafe { soyokaze_url_parse(data, len, &mut url, &mut error) };

    assert_ne!(status, Status::Ok);
    assert!(url.is_null(), "a failed parse must not hand back a handle");
    assert!(!error.is_null(), "an error out parameter must be filled in");
    assert_eq!(unsafe { soyokaze_error_status(error) }, status);
    assert!(!read(unsafe { soyokaze_error_message(error) }).expect("an error always says something").is_empty());

    unsafe { soyokaze_error_free(error) };
}

#[test]
fn a_null_out_parameter_is_refused_rather_than_written_through() {
    let (data, len) = text("https://example.test/");
    assert_eq!(unsafe { soyokaze_url_parse(data, len, ptr::null_mut(), ptr::null_mut()) }, Status::Invalid);
}

#[test]
fn text_that_is_not_utf8_is_refused() {
    let invalid = [0xff, 0xfe];
    let mut url = ptr::null_mut();

    let status = unsafe { soyokaze_url_parse(invalid.as_ptr(), invalid.len(), &mut url, ptr::null_mut()) };

    assert_eq!(status, Status::Invalid);
    assert!(url.is_null());
}

#[test]
fn a_null_url_reads_as_absent_throughout() {
    assert!(unsafe { soyokaze_url_scheme(ptr::null()) }.is_absent());
    assert!(unsafe { soyokaze_url_host(ptr::null()) }.is_absent());
    assert!(unsafe { soyokaze_url_target(ptr::null()) }.is_absent());
    assert_eq!(unsafe { soyokaze_url_port(ptr::null()) }, 0);
    assert!(!unsafe { soyokaze_url_is_secure(ptr::null()) });
    assert!(take(unsafe { soyokaze_url_authority(ptr::null()) }).is_empty());
    unsafe { soyokaze_url_free(ptr::null_mut()) };
}

#[test]
fn a_request_and_a_response_each_carry_only_what_belongs_to_them() {
    let (data, len) = text("/index.html");
    let request = unsafe { soyokaze_message_request(Method::GET as i32, data, len, Version::V1_1 as i32) };
    assert!(!request.is_null());

    assert!(unsafe { soyokaze_message_is_request(request) });
    assert!(!unsafe { soyokaze_message_is_response(request) });
    assert_eq!(unsafe { soyokaze_message_method(request) }, Method::GET as i32);
    assert_eq!(unsafe { soyokaze_message_status_code(request) }, -1, "a request has no status code");
    assert_eq!(read(unsafe { soyokaze_message_target(request) }), Some(&b"/index.html"[..]));
    assert_eq!(unsafe { soyokaze_message_version(request) }, Version::V1_1);

    let response = soyokaze_message_response(404, Version::V2_0 as i32);
    assert!(unsafe { soyokaze_message_is_response(response) });
    assert!(!unsafe { soyokaze_message_is_request(response) });
    assert_eq!(unsafe { soyokaze_message_status_code(response) }, 404);
    assert_eq!(unsafe { soyokaze_message_method(response) }, -1, "a response has no method");
    assert!(unsafe { soyokaze_message_target(response) }.is_absent(), "a response has no target");

    unsafe { soyokaze_message_free(request) };
    unsafe { soyokaze_message_free(response) };
}

#[test]
fn a_target_that_is_not_utf8_yields_no_message() {
    let invalid = [0xff, 0xfe];
    let request = unsafe { soyokaze_message_request(Method::GET as i32, invalid.as_ptr(), invalid.len(), Version::V1_1 as i32) };
    assert!(request.is_null());
}

#[test]
fn appending_keeps_every_field_and_inserting_keeps_one() {
    let response = soyokaze_message_response(200, Version::V1_1 as i32);
    let (name, name_len) = text("set-cookie");

    for value in ["a=1", "b=2"] {
        let (value, value_len) = text(value);
        assert!(unsafe { soyokaze_message_append_header(response, name, name_len, value, value_len) });
    }

    assert_eq!(unsafe { soyokaze_message_header_count(response) }, 2, "appending must never fold fields together");
    assert_eq!(read(unsafe { soyokaze_message_header(response, name, name_len) }), Some(&b"a=1"[..]));

    let (replacement, replacement_len) = text("c=3");
    assert!(unsafe { soyokaze_message_set_header(response, name, name_len, replacement, replacement_len) });
    assert_eq!(unsafe { soyokaze_message_header_count(response) }, 1, "inserting must drop what was there");
    assert_eq!(read(unsafe { soyokaze_message_header(response, name, name_len) }), Some(&b"c=3"[..]));

    assert!(unsafe { soyokaze_message_remove_header(response, name, name_len) });
    assert!(!unsafe { soyokaze_message_remove_header(response, name, name_len) }, "removing twice finds nothing");
    assert_eq!(unsafe { soyokaze_message_header_count(response) }, 0);

    unsafe { soyokaze_message_free(response) };
}

#[test]
fn a_field_that_is_absent_is_told_apart_from_one_that_is_empty() {
    let response = soyokaze_message_response(200, Version::V1_1 as i32);
    let (name, name_len) = text("x-empty");
    let (value, value_len) = text("");

    assert!(unsafe { soyokaze_message_append_header(response, name, name_len, value, value_len) });

    let empty = unsafe { soyokaze_message_header(response, name, name_len) };
    assert!(!empty.is_absent(), "a field that is there and empty must not read as absent");
    assert_eq!(empty.len, 0);

    let (missing, missing_len) = text("x-missing");
    assert!(unsafe { soyokaze_message_header(response, missing, missing_len) }.is_absent());

    unsafe { soyokaze_message_free(response) };
}

#[test]
fn a_field_is_matched_without_regard_to_case() {
    let response = soyokaze_message_response(200, Version::V1_1 as i32);
    let (name, name_len) = text("Content-Type");
    let (value, value_len) = text("text/plain");
    assert!(unsafe { soyokaze_message_append_header(response, name, name_len, value, value_len) });

    for probe in ["content-type", "CONTENT-TYPE", "Content-Type"] {
        let (probe, probe_len) = text(probe);
        assert_eq!(read(unsafe { soyokaze_message_header(response, probe, probe_len) }), Some(&b"text/plain"[..]), "{probe:?}");
    }

    unsafe { soyokaze_message_free(response) };
}

#[test]
fn walking_past_the_last_field_reads_as_absent() {
    let response = soyokaze_message_response(200, Version::V1_1 as i32);
    let (name, name_len) = text("x-one");
    let (value, value_len) = text("1");
    assert!(unsafe { soyokaze_message_append_header(response, name, name_len, value, value_len) });

    assert_eq!(read(unsafe { soyokaze_message_header_name(response, 0) }), Some(&b"x-one"[..]));
    assert_eq!(read(unsafe { soyokaze_message_header_value(response, 0) }), Some(&b"1"[..]));
    assert!(unsafe { soyokaze_message_header_name(response, 1) }.is_absent());
    assert!(unsafe { soyokaze_message_header_value(response, 1) }.is_absent());

    unsafe { soyokaze_message_free(response) };
}

#[test]
fn a_null_message_is_refused_rather_than_dereferenced() {
    let (name, name_len) = text("x");
    let (value, value_len) = text("y");

    assert!(!unsafe { soyokaze_message_append_header(ptr::null_mut(), name, name_len, value, value_len) });
    assert!(!unsafe { soyokaze_message_set_header(ptr::null_mut(), name, name_len, value, value_len) });
    assert!(!unsafe { soyokaze_message_remove_header(ptr::null_mut(), name, name_len) });
    assert!(!unsafe { soyokaze_message_set_body_data(ptr::null_mut(), value, value_len) });
    assert_eq!(unsafe { soyokaze_message_header_count(ptr::null()) }, 0);
    assert_eq!(unsafe { soyokaze_message_method(ptr::null()) }, -1);
    assert_eq!(unsafe { soyokaze_message_status_code(ptr::null()) }, -1);
    assert_eq!(unsafe { soyokaze_message_body_len(ptr::null()) }, -1);
    assert!(unsafe { soyokaze_message_target(ptr::null()) }.is_absent());
    unsafe { soyokaze_message_free(ptr::null_mut()) };
}

#[test]
fn a_body_reads_back_whichever_way_it_was_set() {
    let runtime = soyokaze_runtime_new(1);
    assert!(!runtime.is_null());

    let message = soyokaze_message_response(200, Version::V1_1 as i32);
    let mut buffer = Buffer::EMPTY;

    assert_eq!(unsafe { soyokaze_message_body_len(message) }, -1, "a message with no body has no length");
    assert_eq!(unsafe { soyokaze_message_body(runtime, message, &mut buffer, ptr::null_mut()) }, Status::Ok);
    assert!(take(buffer).is_empty(), "a message with no body reads as nothing");

    let (data, len) = text("octets");
    assert!(unsafe { soyokaze_message_set_body_data(message, data, len) });
    assert_eq!(unsafe { soyokaze_message_body_len(message) }, 6);
    buffer = Buffer::EMPTY;
    assert_eq!(unsafe { soyokaze_message_body(runtime, message, &mut buffer, ptr::null_mut()) }, Status::Ok);
    assert_eq!(take(buffer), b"octets");

    let (value, value_len) = text("text");
    assert!(unsafe { soyokaze_message_set_body_text(message, value, value_len) });
    buffer = Buffer::EMPTY;
    assert_eq!(unsafe { soyokaze_message_body(runtime, message, &mut buffer, ptr::null_mut()) }, Status::Ok);
    assert_eq!(take(buffer), b"text");

    unsafe { soyokaze_message_free(message) };
    unsafe { soyokaze_runtime_free(runtime) };
}

#[test]
fn a_body_that_names_a_file_is_read_only_when_it_is_asked_for() {
    let runtime = soyokaze_runtime_new(1);
    let message = soyokaze_message_response(200, Version::V1_1 as i32);

    let (path, path_len) = text("tests/ffi.rs");
    assert!(unsafe { soyokaze_message_set_body_file(message, path, path_len) });
    assert_eq!(unsafe { soyokaze_message_body_len(message) }, -1, "a file body has no length until it is read");

    let mut buffer = Buffer::EMPTY;
    assert_eq!(unsafe { soyokaze_message_body(runtime, message, &mut buffer, ptr::null_mut()) }, Status::Ok);
    assert!(!take(buffer).is_empty());

    let (missing, missing_len) = text("tests/does-not-exist");
    assert!(unsafe { soyokaze_message_set_body_file(message, missing, missing_len) });

    let mut error: *mut ErrorHandle = ptr::null_mut();
    buffer = Buffer::EMPTY;
    assert_eq!(unsafe { soyokaze_message_body(runtime, message, &mut buffer, &mut error) }, Status::IO);
    assert!(!error.is_null());
    unsafe { soyokaze_error_free(error) };

    unsafe { soyokaze_message_free(message) };
    unsafe { soyokaze_runtime_free(runtime) };
}

#[test]
fn an_empty_buffer_may_be_freed() {
    unsafe { soyokaze_buffer_free(Buffer::EMPTY) };
}

#[test]
fn a_runtime_is_built_for_any_thread_count() {
    for workers in [0, 1, 4] {
        let runtime: *mut Runtime = soyokaze_runtime_new(workers);
        assert!(!runtime.is_null(), "{workers} workers");
        unsafe { soyokaze_runtime_free(runtime) };
    }

    unsafe { soyokaze_runtime_free(ptr::null_mut()) };
}

#[test]
fn a_client_takes_its_defaults_from_a_null_configuration() {
    let client = unsafe { soyokaze_client_new(ptr::null()) };
    assert!(!client.is_null());
    unsafe { soyokaze_client_free(client) };

    let version = Version::V2_0 as i32;
    let config = ClientConfig { versions: &version, version_count: 1, secure: false, cookies: false, hsts: false, ..ClientConfig::DEFAULT };
    let client = unsafe { soyokaze_client_new(&config) };
    assert!(!client.is_null());
    unsafe { soyokaze_client_free(client) };

    let bogus = 17;
    let config = ClientConfig { versions: &bogus, version_count: 1, ..ClientConfig::DEFAULT };
    assert!(unsafe { soyokaze_client_new(&config) }.is_null(), "a number that names no version is refused");

    unsafe { soyokaze_client_free(ptr::null_mut()) };
}

#[test]
fn a_tls_config_defaults_to_the_safe_lists() {
    let defaults = soyokaze_tls_config_default();

    assert!(defaults.ciphers.data.is_null(), "an absent list takes the crate's safe default list");
    assert!(defaults.groups.data.is_null());
    assert!(defaults.signature_algorithms.data.is_null());
    assert!(defaults.prefer_server_ciphers, "the server's suite order wins by default");
    assert!(defaults.session_tickets, "tickets are on unless turned off, as the crate documents");
    assert!(!defaults.early_data);
    assert!(!defaults.certificate_compression);
}

#[test]
fn a_tls_config_is_read_into_a_client_and_text_that_is_not_utf8_is_refused() {
    let (groups, groups_len) = text("X25519:P-256");
    let tls = TLSConfig { groups: Slice { data: groups, len: groups_len }, ..soyokaze_tls_config_default() };
    let config = ClientConfig { tls: &tls, ..ClientConfig::DEFAULT };

    let client = unsafe { soyokaze_client_new(&config) };
    assert!(!client.is_null(), "a UTF-8 list is taken as given");
    unsafe { soyokaze_client_free(client) };

    let bogus = [0xffu8, 0xfe];
    let tls = TLSConfig { ciphers: Slice { data: bogus.as_ptr(), len: bogus.len() }, ..soyokaze_tls_config_default() };
    let config = ClientConfig { tls: &tls, ..ClientConfig::DEFAULT };

    assert!(unsafe { soyokaze_client_new(&config) }.is_null(), "a list that is not UTF-8 is refused rather than mangled");
}

#[test]
fn a_call_without_a_runtime_is_refused() {
    let client = unsafe { soyokaze_client_new(ptr::null()) };
    let (url, url_len) = text("http://127.0.0.1:1/");
    let mut response = ptr::null_mut();

    let status = unsafe { soyokaze_client_get(ptr::null_mut(), client, url, url_len, &mut response, ptr::null_mut()) };

    assert_eq!(status, Status::Invalid);
    assert!(response.is_null());

    unsafe { soyokaze_client_free(client) };
}

/// Answers every request with its own target, so the round trip proves the
/// request reached the callback intact.
extern "C" fn echo(context: *mut c_void, request: *mut Message) -> *mut Message {
    let seen = unsafe { &*(context as *const std::sync::atomic::AtomicUsize) };
    seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);

    let target = read(unsafe { soyokaze_message_target(request) }).unwrap_or_default().to_vec();
    unsafe { soyokaze_message_free(request) };

    let response = unsafe { soyokaze_response_new(200, target.as_ptr(), target.len()) };
    let (name, name_len) = text("x-answered-by");
    let (value, value_len) = text("callback");
    unsafe { soyokaze_message_append_header(response, name, name_len, value, value_len) };

    response
}

/// The handler a test serves: `on_request`, with WebSockets accepted and
/// run by `on_websocket` when one is given.
fn handler(on_request: soyokaze::ffi::api::server::OnRequest, on_websocket: Option<soyokaze::ffi::api::server::OnWebSocket>, context: *mut c_void) -> HandlerCallbacks {
    HandlerCallbacks { context, on_request: Some(on_request), accept_websocket: on_websocket.map(|_| accept_every as soyokaze::ffi::api::server::AcceptWebSocket), on_websocket, websocket_any_origin: false }
}

/// Accepts every WebSocket upgrade.
extern "C" fn accept_every(_context: *mut c_void, _request: *const Message) -> bool {
    true
}

/// Answers nothing, which the library turns into a bare `500`.
extern "C" fn refuse(_context: *mut c_void, request: *mut Message) -> *mut Message {
    unsafe { soyokaze_message_free(request) };
    ptr::null_mut()
}

/// Serves `handler` on a kernel-chosen TCP port and hands back what to reach it
/// by, so a round trip can be written without naming a port.
fn serve(runtime: *mut Runtime, handler: soyokaze::ffi::api::server::OnRequest, context: *mut c_void) -> (*mut soyokaze::api::server::Server, *mut soyokaze::ffi::api::server::CountedServerHandle, String) {
    let server = unsafe { soyokaze_server_new(ptr::null()) };
    assert!(!server.is_null());

    let port = Port { kind: PortKind::TCP as i32, number: 0, path: ptr::null(), path_len: 0 };
    let mut handle = ptr::null_mut();
    let mut error: *mut ErrorHandle = ptr::null_mut();

    let status = unsafe { soyokaze_server_serve(runtime, server, &self::handler(handler, None, context), &port, 1, &mut handle, &mut error) };
    assert_eq!(status, Status::Ok, "the server did not bind");
    assert!(!handle.is_null());

    let bound = unsafe { soyokaze_server_handle_port(handle) };
    assert_ne!(bound, 0, "a port of zero must report the one the kernel chose");

    (server, handle, format!("http://127.0.0.1:{bound}"))
}

#[test]
fn a_request_crosses_to_the_callback_and_its_answer_crosses_back() {
    let runtime = soyokaze_runtime_new(0);
    let seen = std::sync::atomic::AtomicUsize::new(0);
    let (server, handle, origin) = serve(runtime, echo, &seen as *const _ as *mut c_void);

    let client = unsafe { soyokaze_client_new(ptr::null()) };
    let url = format!("{origin}/hello");
    let (url_data, url_len) = text(&url);

    let request = unsafe { soyokaze_message_request(Method::GET as i32, url_data, url_len, Version::V1_1 as i32) };
    let (name, name_len) = text("x-probe");
    let (value, value_len) = text("sent");
    assert!(unsafe { soyokaze_message_append_header(request, name, name_len, value, value_len) });

    let mut response = ptr::null_mut();
    let mut error: *mut ErrorHandle = ptr::null_mut();
    let status = unsafe { soyokaze_client_send(runtime, client, request, &mut response, &mut error) };

    assert_eq!(status, Status::Ok, "the exchange failed");
    assert!(!response.is_null());
    assert_eq!(unsafe { soyokaze_message_status_code(response) }, 200);
    assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1, "the callback ran once");

    let (answered, answered_len) = text("x-answered-by");
    assert_eq!(read(unsafe { soyokaze_message_header(response, answered, answered_len) }), Some(&b"callback"[..]));

    let mut buffer = Buffer::EMPTY;
    assert_eq!(unsafe { soyokaze_message_body(runtime, response, &mut buffer, ptr::null_mut()) }, Status::Ok);
    assert_eq!(take(buffer), b"/hello", "the target the callback saw is what the client asked for");

    unsafe { soyokaze_message_free(response) };
    unsafe { soyokaze_client_free(client) };
    assert_eq!(unsafe { soyokaze_server_handle_close(runtime, handle, 5.0) }, Status::Ok);
    unsafe { soyokaze_server_free(server) };
    unsafe { soyokaze_runtime_free(runtime) };
}

#[test]
fn a_callback_that_answers_nothing_yields_a_bare_failure() {
    let runtime = soyokaze_runtime_new(0);
    let (server, handle, origin) = serve(runtime, refuse, ptr::null_mut());

    let client = unsafe { soyokaze_client_new(ptr::null()) };
    let url = format!("{origin}/");
    let (url_data, url_len) = text(&url);

    let mut response = ptr::null_mut();
    let status = unsafe { soyokaze_client_get(runtime, client, url_data, url_len, &mut response, ptr::null_mut()) };

    assert_eq!(status, Status::Ok);
    assert_eq!(unsafe { soyokaze_message_status_code(response) }, 500, "a null answer is a bare 500");

    unsafe { soyokaze_message_free(response) };
    unsafe { soyokaze_client_free(client) };
    assert_eq!(unsafe { soyokaze_server_handle_close(runtime, handle, 5.0) }, Status::Ok);
    unsafe { soyokaze_server_free(server) };
    unsafe { soyokaze_runtime_free(runtime) };
}

#[test]
fn several_requests_go_over_one_server_in_turn() {
    let runtime = soyokaze_runtime_new(0);
    let seen = std::sync::atomic::AtomicUsize::new(0);
    let (server, handle, origin) = serve(runtime, echo, &seen as *const _ as *mut c_void);

    let client = unsafe { soyokaze_client_new(ptr::null()) };

    for index in 0..4 {
        let url = format!("{origin}/page/{index}");
        let (url_data, url_len) = text(&url);
        let mut response = ptr::null_mut();

        assert_eq!(
            unsafe { soyokaze_client_get(runtime, client, url_data, url_len, &mut response, ptr::null_mut()) },
            Status::Ok,
            "request {index}"
        );

        let mut buffer = Buffer::EMPTY;
        assert_eq!(unsafe { soyokaze_message_body(runtime, response, &mut buffer, ptr::null_mut()) }, Status::Ok);
        assert_eq!(take(buffer), format!("/page/{index}").as_bytes());

        unsafe { soyokaze_message_free(response) };
    }

    assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 4);

    unsafe { soyokaze_client_free(client) };
    assert_eq!(unsafe { soyokaze_server_handle_close(runtime, handle, 5.0) }, Status::Ok);
    unsafe { soyokaze_server_free(server) };
    unsafe { soyokaze_runtime_free(runtime) };
}

#[test]
fn a_port_that_names_nothing_usable_is_refused() {
    let runtime = soyokaze_runtime_new(1);
    let server = unsafe { soyokaze_server_new(ptr::null()) };

    let port = Port { kind: PortKind::UDS as i32, number: 0, path: ptr::null(), path_len: 0 };
    let mut handle = ptr::null_mut();

    let status = unsafe { soyokaze_server_serve(runtime, server, &handler(echo, None, ptr::null_mut()), &port, 1, &mut handle, ptr::null_mut()) };

    assert_eq!(status, Status::Invalid, "a Unix port with no path names nothing");
    assert!(handle.is_null());

    unsafe { soyokaze_server_free(server) };
    unsafe { soyokaze_runtime_free(runtime) };
}

#[test]
fn closing_a_null_handle_is_refused() {
    let runtime = soyokaze_runtime_new(1);
    assert_eq!(unsafe { soyokaze_server_handle_close(runtime, ptr::null_mut(), 0.0) }, Status::Invalid);
    assert_eq!(unsafe { soyokaze_server_handle_port(ptr::null()) }, 0);
    unsafe { soyokaze_server_free(ptr::null_mut()) };
    unsafe { soyokaze_runtime_free(runtime) };
}

#[test]
fn the_default_limits_cross_field_for_field() {
    let limits = soyokaze_limits_default();
    let reference = soyokaze::Limits::default();

    assert_eq!(limits.max_message_size, reference.max_message_size);
    assert_eq!(limits.max_header_count, reference.max_header_count);
    assert_eq!(limits.read_timeout, reference.read_timeout);
    assert_eq!(limits.websocket_max_fragments, reference.websocket_max_fragments);
    assert_eq!(limits.max_hsts_entries, reference.max_hsts_entries);
    assert_eq!(limits.parse(), reference, "the round trip through C loses nothing");
}

#[test]
fn trailers_mirror_headers_on_a_message() {
    use soyokaze::ffi::types::{
        soyokaze_message_append_trailer, soyokaze_message_set_trailer, soyokaze_message_remove_trailer,
        soyokaze_message_trailer, soyokaze_message_trailer_count, soyokaze_message_trailer_name,
        soyokaze_message_trailer_value,
    };

    let message = soyokaze_message_response(200, Version::V1_1 as i32);
    let (name, name_len) = text("checksum");

    for value in ["abc", "def"] {
        let (value, value_len) = text(value);
        assert!(unsafe { soyokaze_message_append_trailer(message, name, name_len, value, value_len) });
    }

    assert_eq!(unsafe { soyokaze_message_trailer_count(message) }, 2, "appending must never fold fields together");
    assert_eq!(read(unsafe { soyokaze_message_trailer(message, name, name_len) }), Some(&b"abc"[..]));
    assert_eq!(read(unsafe { soyokaze_message_trailer_name(message, 0) }), Some(&b"checksum"[..]));
    assert_eq!(read(unsafe { soyokaze_message_trailer_value(message, 1) }), Some(&b"def"[..]));

    let (replacement, replacement_len) = text("ghi");
    assert!(unsafe { soyokaze_message_set_trailer(message, name, name_len, replacement, replacement_len) });
    assert_eq!(unsafe { soyokaze_message_trailer_count(message) }, 1, "inserting must drop what was there");

    assert!(unsafe { soyokaze_message_remove_trailer(message, name, name_len) });
    assert!(!unsafe { soyokaze_message_remove_trailer(message, name, name_len) }, "removing twice finds nothing");

    unsafe { soyokaze_message_free(message) };
}

#[test]
fn the_connection_facts_read_as_absent_until_a_connection_sets_them() {
    use soyokaze::ffi::types::{
        soyokaze_message_connection_id, soyokaze_message_early_data, soyokaze_message_quic,
        soyokaze_message_quic_version, soyokaze_message_set_secure, soyokaze_message_set_stream_id,
        soyokaze_message_stream_id, soyokaze_message_tls, soyokaze_message_tls_cipher, soyokaze_message_tls_group,
        soyokaze_message_tls_version,
    };

    let message = soyokaze_message_response(200, Version::V2_0 as i32);

    assert_eq!(unsafe { soyokaze_message_stream_id(message) }, -1);
    assert!(unsafe { soyokaze_message_connection_id(message) }.is_absent());
    assert!(!unsafe { soyokaze_message_early_data(message) });
    assert!(!unsafe { soyokaze_message_tls(message) });
    assert_eq!(unsafe { soyokaze_message_tls_version(message) }, -1);
    assert_eq!(unsafe { soyokaze_message_tls_group(message) }, -1);
    assert_eq!(unsafe { soyokaze_message_tls_cipher(message) }, -1);
    assert!(!unsafe { soyokaze_message_quic(message) });
    assert_eq!(unsafe { soyokaze_message_quic_version(message) }, -1);

    assert!(unsafe { soyokaze_message_set_stream_id(message, 7) });
    assert_eq!(unsafe { soyokaze_message_stream_id(message) }, 7);
    assert!(unsafe { soyokaze_message_set_stream_id(message, -1) }, "a negative stream identifier clears");
    assert_eq!(unsafe { soyokaze_message_stream_id(message) }, -1);

    assert!(unsafe { soyokaze_message_set_secure(message, true) });
    assert!(unsafe { soyokaze::ffi::types::soyokaze_message_secure(message) });

    unsafe { soyokaze_message_free(message) };
}

#[test]
fn the_connection_facts_cross_as_the_wire_codes_the_handshake_settled() {
    use soyokaze::ffi::types::{
        soyokaze_message_early_data, soyokaze_message_quic, soyokaze_message_quic_version, soyokaze_message_secure,
        soyokaze_message_tls, soyokaze_message_tls_cipher, soyokaze_message_tls_group, soyokaze_message_tls_version,
    };
    use soyokaze::tls::{Security, TLSCipher, TLSGroup, TLSVersion};

    let security = Security {
        secure: true,
        early_data: true,
        tls: true,
        // TLS 1.3, TLS_AES_128_GCM_SHA256 and x25519, as RFC 8446 numbers them.
        tls_version: Some(TLSVersion(0x0304)),
        tls_cipher: Some(TLSCipher(0x1301)),
        tls_group: Some(TLSGroup(0x001d)),
        quic: false,
        quic_version: None,
    };

    let message = soyokaze_message_response(200, Version::V1_1 as i32);
    unsafe { (*message).security = security };

    assert!(unsafe { soyokaze_message_secure(message) });
    assert!(unsafe { soyokaze_message_early_data(message) });
    assert!(unsafe { soyokaze_message_tls(message) });
    assert_eq!(unsafe { soyokaze_message_tls_version(message) }, 0x0304);
    assert_eq!(unsafe { soyokaze_message_tls_cipher(message) }, 0x1301);
    assert_eq!(unsafe { soyokaze_message_tls_group(message) }, 0x001d);
    assert!(!unsafe { soyokaze_message_quic(message) });
    assert_eq!(unsafe { soyokaze_message_quic_version(message) }, -1);

    unsafe { soyokaze_message_free(message) };

    // A QUIC connection reports itself, and the TLS 1.3 that RFC 9001 makes
    // the only version it can be carrying.
    let message = soyokaze_message_response(200, Version::V3_0 as i32);
    unsafe { (*message).security = Security::quic(Some(1)) };

    assert!(unsafe { soyokaze_message_quic(message) });
    assert_eq!(unsafe { soyokaze_message_quic_version(message) }, 1);
    assert!(unsafe { soyokaze_message_tls(message) });
    assert_eq!(unsafe { soyokaze_message_tls_version(message) }, 0x0304);
    assert!(unsafe { soyokaze_message_secure(message) });

    unsafe { soyokaze_message_free(message) };
}

#[test]
fn closing_without_a_runtime_is_refused_and_leaves_the_handle_with_the_caller() {
    let runtime = soyokaze_runtime_new(1);
    let server = unsafe { soyokaze_server_new(ptr::null()) };
    let seen = std::sync::atomic::AtomicUsize::new(0);
    let context = &seen as *const _ as *mut c_void;

    let port = Port { kind: PortKind::TCP as i32, number: 0, path: ptr::null(), path_len: 0 };
    let mut handle = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_server_serve(runtime, server, &handler(echo, None, context), &port, 1, &mut handle, ptr::null_mut()) }, Status::Ok);
    let bound = unsafe { soyokaze_server_handle_port(handle) };

    // Without a runtime nothing can stop the server, so the handle must not
    // be freed: it is still the only way to reach it.
    assert_eq!(unsafe { soyokaze_server_handle_close(ptr::null(), handle, 0.0) }, Status::Invalid);
    assert_eq!(unsafe { soyokaze_server_handle_port(handle) }, bound, "the refused handle is still the caller's to use");
    assert!(std::net::TcpStream::connect(("127.0.0.1", bound)).is_ok(), "the server is still listening");

    assert_eq!(unsafe { soyokaze_server_handle_close(runtime, handle, 5.0) }, Status::Ok);
    unsafe { soyokaze_server_free(server) };
    unsafe { soyokaze_runtime_free(runtime) };
}

#[test]
fn binding_or_sharing_a_socket_with_nowhere_to_put_it_is_refused() {
    use soyokaze::ffi::api::server::{soyokaze_raw_socket_free, soyokaze_raw_socket_share, soyokaze_server_open};

    let server = unsafe { soyokaze_server_new(ptr::null()) };
    let port = Port { kind: PortKind::TCP as i32, number: 0, path: ptr::null(), path_len: 0 };

    let mut error: *mut ErrorHandle = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_server_open(server, &port, ptr::null_mut(), &mut error) }, Status::Invalid);
    assert_eq!(unsafe { soyokaze_error_status(error) }, Status::Invalid);
    unsafe { soyokaze_error_free(error) };

    let mut socket = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_server_open(server, &port, &mut socket, ptr::null_mut()) }, Status::Ok);
    assert!(!socket.is_null());
    assert_eq!(unsafe { soyokaze_raw_socket_share(socket, ptr::null_mut(), ptr::null_mut()) }, Status::Invalid);

    let mut shared = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_raw_socket_share(socket, &mut shared, ptr::null_mut()) }, Status::Ok);
    assert!(!shared.is_null());

    unsafe { soyokaze_raw_socket_free(shared) };
    unsafe { soyokaze_raw_socket_free(socket) };
    unsafe { soyokaze_server_free(server) };
}

#[test]
fn materialize_takes_the_runtime_first_and_reads_a_file_body_into_memory() {
    use soyokaze::ffi::types::soyokaze_message_materialize;

    let runtime = soyokaze_runtime_new(1);
    let message = soyokaze_message_response(200, Version::V1_1 as i32);
    let (path, path_len) = text("tests/ffi.rs");
    assert!(unsafe { soyokaze_message_set_body_file(message, path, path_len) });
    assert_eq!(unsafe { soyokaze_message_body_len(message) }, -1);

    assert_eq!(unsafe { soyokaze_message_materialize(runtime, message, ptr::null_mut()) }, Status::Ok);
    assert_eq!(unsafe { soyokaze_message_body_len(message) }, std::fs::metadata("tests/ffi.rs").unwrap().len() as i64);
    assert_eq!(unsafe { soyokaze_message_materialize(ptr::null(), message, ptr::null_mut()) }, Status::Invalid);

    unsafe { soyokaze_message_free(message) };
    unsafe { soyokaze_runtime_free(runtime) };
}

#[test]
fn a_body_arriving_from_a_peer_is_read_a_piece_at_a_time_and_ends_with_its_trailers() {
    use soyokaze::body::{BodyFeed, BodySignal};
    use soyokaze::ffi::types::soyokaze_message_next_body_piece;
    use soyokaze::types::{Body, BodyStream, Headers, Message, StreamID};

    let runtime = soyokaze_runtime_new(1);

    let (feed, incoming) = BodyFeed::channel(StreamID(1), BodySignal::new(), None);
    let mut response = Message::response(200, soyokaze::types::Version::V2_0);
    response.body = Some(Body::Stream(BodyStream::incoming(incoming)));
    let message: *mut Message = Box::into_raw(Box::new(response));

    feed.push(bytes::Bytes::from_static(b"first"));
    let producer = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(20));
        feed.push(bytes::Bytes::from_static(b"second"));
        feed.finish(Some(Headers::from([("x-checksum", "done")])));
    });

    let mut pieces = Vec::new();
    loop {
        let mut out = Buffer::EMPTY;
        let mut ended = false;
        assert_eq!(unsafe { soyokaze_message_next_body_piece(runtime, message, &mut out, &mut ended, ptr::null_mut()) }, Status::Ok);

        if ended {
            assert_eq!(out.len, 0, "the end carries no octets");
            break;
        }

        pieces.push(unsafe { std::slice::from_raw_parts(out.data, out.len) }.to_vec());
        unsafe { soyokaze_buffer_free(out) };
    }

    producer.join().expect("the producer panicked");
    assert_eq!(pieces, vec![b"first".to_vec(), b"second".to_vec()], "every piece, in order, as it arrived");

    let trailers = unsafe { &*message }.trailers.clone();
    assert_eq!(trailers.as_ref().and_then(|trailers| trailers.get("x-checksum")), Some("done"), "the trailer section comes with the end");

    let mut out = Buffer::EMPTY;
    let mut ended = false;
    assert_eq!(unsafe { soyokaze_message_next_body_piece(ptr::null(), message, &mut out, &mut ended, ptr::null_mut()) }, Status::Invalid);

    unsafe { soyokaze_message_free(message) };
    unsafe { soyokaze_runtime_free(runtime) };
}

#[test]
fn an_owned_handle_is_freed_exactly_once_whether_or_not_it_is_handed_over() {
    use soyokaze::ffi::Owned;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static DROPPED: AtomicUsize = AtomicUsize::new(0);
    struct Counted;
    impl Drop for Counted {
        fn drop(&mut self) {
            DROPPED.fetch_add(1, Ordering::SeqCst);
        }
    }

    // Dropped without being handed over — as a closure a shutting-down
    // runtime never ran drops what it carried — it is freed.
    drop(Owned::new(Counted));
    assert_eq!(DROPPED.load(Ordering::SeqCst), 1);

    // Handed over, it is not freed until the receiver frees it.
    let handle = Owned::new(Counted).into_raw();
    assert_eq!(DROPPED.load(Ordering::SeqCst), 1);
    unsafe { Owned::free(handle) };
    assert_eq!(DROPPED.load(Ordering::SeqCst), 2);

    // Taken back out, the value is the caller's, and dropping it is the one
    // free.
    let taken = unsafe { Owned::from_raw(Owned::new(Counted).into_raw()) }.take();
    assert_eq!(DROPPED.load(Ordering::SeqCst), 2);
    drop(taken);
    assert_eq!(DROPPED.load(Ordering::SeqCst), 3);

    assert!(unsafe { Owned::<Counted>::from_raw(ptr::null_mut()) }.take().is_none());
    unsafe { Owned::<Counted>::free(ptr::null_mut()) };
    assert_eq!(DROPPED.load(Ordering::SeqCst), 3);
}

/// Asserts that a `#[repr(C)]` struct has the size, alignment and field
/// offsets its `include/soyokaze.h` declaration has on a 64-bit target.
///
/// `tests/ffi.c` asserts the same numbers of the header's own declarations,
/// so between them the two sides are held to one layout: a field added,
/// moved, widened or renamed on one side alone fails one of the two.
macro_rules! layout {
    ($type:ty, $size:expr, $align:expr, { $($field:ident: $offset:expr),* $(,)? }) => {
        assert_eq!(std::mem::size_of::<$type>(), $size, concat!("the size of ", stringify!($type)));
        assert_eq!(std::mem::align_of::<$type>(), $align, concat!("the alignment of ", stringify!($type)));
        $(assert_eq!(std::mem::offset_of!($type, $field), $offset, concat!("the offset of ", stringify!($type), ".", stringify!($field)));)*
    };
}

#[test]
#[cfg(target_pointer_width = "64")]
fn every_struct_crossing_the_boundary_has_the_layout_the_header_declares() {
    layout!(soyokaze::ffi::Slice, 16, 8, { data: 0, len: 8 });
    layout!(soyokaze::ffi::Buffer, 24, 8, { data: 0, len: 8, capacity: 16 });
    layout!(soyokaze::ffi::types::Port, 24, 8, { kind: 0, number: 4, path: 8, path_len: 16 });
    layout!(soyokaze::ffi::types::Limits, 280, 8, { max_message_size: 0, max_message_body_size: 8, max_decompressed_body_size: 16, max_start_line_size: 24, max_headers_size: 32, max_header_count: 40, max_chunk_header_size: 44, read_chunk_size: 48, stream_chunk_size: 56, idle_capacity: 64, max_pending_handshakes: 72, handshake_timeout: 80, read_timeout: 88, write_timeout: 96, receive_timeout: 104, send_timeout: 112, inline_body_size: 120, max_concurrent_streams: 128, max_connection_buffer_size: 136, max_premature_resets: 144, max_encoder_table_size: 152, max_idle_frames: 160, h2_progress_octets: 168, h2_linger_timeout: 176, output_high_water: 184, max_requests_per_connection: 192, qpack_block_timeout: 200, qpack_feedback_delay: 208, qpack_feedback_timeout: 216, max_peer_uni_streams: 224, max_outstanding_sections: 228, max_blocked_streams: 232, tunnel_backlog: 236, command_backlog: 240, websocket_linger_timeout: 248, websocket_max_fragments: 256, max_cookies: 260, max_cookies_per_domain: 264, max_hsts_entries: 268, quic_ack_hold: 272 });
    layout!(soyokaze::ffi::api::gate::Rate, 16, 8, { period: 0, count: 8 });
    layout!(soyokaze::ffi::api::server::Rate, 16, 8, { period: 0, count: 8 });
    layout!(soyokaze::ffi::cookies::StoredCookie, 88, 8, { name: 0, value: 16, domain: 32, host_only: 48, path: 56, secure: 72, expires_in: 80 });
    layout!(soyokaze::ffi::hsts::HSTSPolicy, 16, 8, { max_age: 0, include_subdomains: 8, preload: 9 });
    layout!(soyokaze::ffi::tls::TLSConfig, 56, 8, { ciphers: 0, groups: 16, signature_algorithms: 32, prefer_server_ciphers: 48, session_tickets: 49, early_data: 50, certificate_compression: 51, minimum_version: 52 });
    layout!(soyokaze::ffi::tls::Security, 32, 8, { secure: 0, early_data: 1, tls: 2, tls_version: 4, tls_group: 8, tls_cipher: 12, quic: 16, quic_version: 24 });
    layout!(soyokaze::ffi::tls::ECHEntry, 32, 8, { host: 0, config_list: 16 });
    layout!(soyokaze::ffi::api::client::ClientLimits, 288, 8, { message: 0, connection_timeout: 280 });
    layout!(soyokaze::ffi::api::client::ClientConfig, 120, 8, { versions: 0, version_count: 8, limits: 16, secure: 24, cookies: 25, hsts: 26, roots: 32, root_count: 40, tls: 48, ech: 56, ech_count: 64, max_informational_responses: 72, request_timeout: 80, connection_attempt_delay: 88, max_redirects: 96, disable_pool: 100, pool_idle_per_origin: 104, pool_idle_total: 108, pool_idle_timeout: 112 });
    layout!(soyokaze::ffi::websocket::FrameHead, 24, 8, { fin: 0, opcode: 1, masked: 2, mask: 3, start: 8, length: 16 });
    layout!(soyokaze::ffi::websocket::WebSocketLimits, 56, 8, { max_message_size: 0, websocket_max_fragments: 8, websocket_linger_timeout: 16, read_timeout: 24, write_timeout: 32, read_chunk_size: 40, idle_capacity: 48 });
    layout!(soyokaze::ffi::api::server::HandlerCallbacks, 40, 8, { context: 0, on_request: 8, accept_websocket: 16, on_websocket: 24, websocket_any_origin: 32 });
    layout!(soyokaze::ffi::api::server::ServerLimits, 328, 8, { message: 0, backlog: 280, max_connections: 284, max_connections_per_ip: 288, max_connection_rate: 296, rate_count: 304, max_connection_history: 312, worker_stack_size: 320 });
    layout!(soyokaze::ffi::api::server::ServerConfig, 152, 8, { versions: 0, version_count: 8, limits: 16, identity: 24, certificate: 32, key: 48, tls: 64, ech: 72, hsts: 80, reuseport: 88, uds_mode: 92, address: 96, ipv6_prefix: 112, accept_backoff_initial: 120, accept_backoff_maximum: 128, ticket_rotation: 136, disable_quic_retry: 144 });
    layout!(soyokaze::ffi::versions::h1::H1Limits, 120, 8, { max_message_size: 0, max_message_body_size: 8, max_decompressed_body_size: 16, max_start_line_size: 24, max_headers_size: 32, max_header_count: 40, max_chunk_header_size: 44, inline_body_size: 48, max_concurrent_streams: 56, read_chunk_size: 64, stream_chunk_size: 72, idle_capacity: 80, read_timeout: 88, write_timeout: 96, receive_timeout: 104, send_timeout: 112 });
    layout!(soyokaze::ffi::versions::h2::H2Limits, 144, 8, { max_message_size: 0, max_message_body_size: 8, max_decompressed_body_size: 16, max_headers_size: 24, max_header_count: 32, max_concurrent_streams: 36, max_connection_buffer_size: 40, max_premature_resets: 48, max_idle_frames: 52, output_high_water: 56, max_encoder_table_size: 64, read_chunk_size: 72, stream_chunk_size: 80, idle_capacity: 88, read_timeout: 96, write_timeout: 104, receive_timeout: 112, send_timeout: 120, progress_octets: 128, linger_timeout: 136 });
    layout!(soyokaze::ffi::versions::h2::Header, 24, 8, { length: 0, kind: 4, flags: 8, stream_id: 16 });
    layout!(soyokaze::ffi::versions::h2::Parameter, 8, 4, { id: 0, value: 4 });
    layout!(soyokaze::ffi::versions::h2::H2Settings, 40, 8, { header_table_size: 0, enable_push: 4, max_concurrent_streams: 8, initial_window_size: 16, max_frame_size: 20, max_header_list_size: 24, enable_connect_protocol: 32 });
    layout!(soyokaze::ffi::versions::h3::H3Limits, 152, 8, { max_message_size: 0, max_message_body_size: 8, max_decompressed_body_size: 16, max_headers_size: 24, max_header_count: 32, max_concurrent_streams: 36, max_connection_buffer_size: 40, max_premature_resets: 48, max_requests_per_connection: 56, max_encoder_table_size: 64, qpack_block_timeout: 72, qpack_feedback_delay: 80, qpack_feedback_timeout: 88, max_peer_uni_streams: 96, max_outstanding_sections: 100, max_blocked_streams: 104, tunnel_backlog: 108, command_backlog: 112, stream_chunk_size: 120, idle_capacity: 128, receive_timeout: 136, send_timeout: 144 });
    layout!(soyokaze::ffi::versions::h3::Parameter, 16, 8, { id: 0, value: 8 });
    layout!(soyokaze::ffi::versions::h3::H3Settings, 32, 8, { qpack_max_table_capacity: 0, qpack_blocked_streams: 8, max_field_section_size: 16, enable_connect_protocol: 24 });
    layout!(soyokaze::ffi::codecs::huffman::Symbol, 8, 4, { code: 0, length: 4 });
    layout!(soyokaze::ffi::codecs::huffman::Transition, 4, 2, { next: 0, symbol: 2, flags: 3 });
    layout!(soyokaze::ffi::codecs::fields::Field, 32, 8, { name: 0, value: 16 });
}

#[test]
fn every_role_crosses_as_the_number_the_header_gives_it() {
    use soyokaze::types::Role;

    assert_eq!(Role::build(Role::UserAgent), 0);
    assert_eq!(Role::build(Role::Origin), 1);
    assert_eq!(Role::build(Role::Proxy), 2);
    assert_eq!(Role::build(Role::Gateway), 3);
    assert_eq!(Role::build(Role::Tunnel), 4, "a tunnel is neither a client nor a server, and must not read as one");

    let numbers: Vec<i32> = [Role::UserAgent, Role::Origin, Role::Proxy, Role::Gateway, Role::Tunnel]
        .into_iter()
        .map(Role::build)
        .collect();

    let mut distinct = numbers.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), numbers.len(), "no two roles may share a number");
}

#[test]
fn each_response_constructor_sets_its_content_type() {
    use soyokaze::ffi::responses::{
        soyokaze_file_response, soyokaze_html_response, soyokaze_json_response, soyokaze_markdown_response,
        soyokaze_plain_text_response, soyokaze_redirect_response,
    };

    let (content, content_len) = text("payload");
    let (kind, kind_len) = text("content-type");

    let cases: [(*mut Message, &[u8]); 4] = [
        (unsafe { soyokaze_plain_text_response(content, content_len) }, b"text/plain; charset=utf-8"),
        (unsafe { soyokaze_html_response(content, content_len) }, b"text/html; charset=utf-8"),
        (unsafe { soyokaze_markdown_response(content, content_len) }, b"text/markdown; charset=utf-8"),
        (unsafe { soyokaze_json_response(content, content_len) }, b"application/json"),
    ];

    for (response, expected) in cases {
        assert_eq!(unsafe { soyokaze_message_status_code(response) }, 200);
        assert_eq!(read(unsafe { soyokaze_message_header(response, kind, kind_len) }), Some(expected));
        unsafe { soyokaze_message_free(response) };
    }

    let (path, path_len) = text("style.css");
    let file = unsafe { soyokaze_file_response(path, path_len) };
    assert_eq!(read(unsafe { soyokaze_message_header(file, kind, kind_len) }), Some(&b"text/css"[..]));
    unsafe { soyokaze_message_free(file) };

    let (target, target_len) = text("/elsewhere");
    let redirect = unsafe { soyokaze_redirect_response(target, target_len) };
    assert_eq!(unsafe { soyokaze_message_status_code(redirect) }, 307);
    let (location, location_len) = text("location");
    assert_eq!(read(unsafe { soyokaze_message_header(redirect, location, location_len) }), Some(&b"/elsewhere"[..]));
    unsafe { soyokaze_message_free(redirect) };

    assert!(unsafe { soyokaze_plain_text_response(ptr::null(), 0) }.is_null(), "a null text is refused");
    let invalid = [0xffu8, 0xfe];
    assert!(unsafe { soyokaze_plain_text_response(invalid.as_ptr(), invalid.len()) }.is_null(), "text that is not UTF-8 is refused");
}

#[test]
fn a_cookie_field_parses_and_builds() {
    use soyokaze::ffi::cookies::{
        soyokaze_cookie_append, soyokaze_cookie_build, soyokaze_cookie_count, soyokaze_cookie_free,
        soyokaze_cookie_get, soyokaze_cookie_name, soyokaze_cookie_parse, soyokaze_cookie_value,
    };

    let (value, value_len) = text("a=1; b=\"quoted\"; malformed; a=repeated");
    let cookie = unsafe { soyokaze_cookie_parse(value, value_len) };
    assert!(!cookie.is_null());

    assert_eq!(unsafe { soyokaze_cookie_count(cookie) }, 2, "junk is skipped and the first repeat wins");
    assert_eq!(read(unsafe { soyokaze_cookie_name(cookie, 0) }), Some(&b"a"[..]));
    assert_eq!(read(unsafe { soyokaze_cookie_value(cookie, 1) }), Some(&b"quoted"[..]), "quotes unwrap");

    let (name, name_len) = text("a");
    assert_eq!(read(unsafe { soyokaze_cookie_get(cookie, name, name_len) }), Some(&b"1"[..]));

    let (extra, extra_len) = text("c");
    let (third, third_len) = text("3");
    assert!(unsafe { soyokaze_cookie_append(cookie, extra, extra_len, third, third_len) });
    assert_eq!(take(unsafe { soyokaze_cookie_build(cookie) }), b"a=1; b=quoted; c=3");

    unsafe { soyokaze_cookie_free(cookie) };
}

#[test]
fn a_setcookie_carries_every_attribute_across() {
    use soyokaze::ffi::cookies::{
        soyokaze_setcookie_build, soyokaze_setcookie_domain, soyokaze_setcookie_free, soyokaze_setcookie_httponly,
        soyokaze_setcookie_max_age, soyokaze_setcookie_name, soyokaze_setcookie_parse, soyokaze_setcookie_path,
        soyokaze_setcookie_samesite, soyokaze_setcookie_secure, soyokaze_setcookie_set_max_age,
        soyokaze_setcookie_set_samesite, soyokaze_setcookie_value,
    };

    let (value, value_len) = text("sid=abc; Max-Age=3600; Domain=.example.test; Path=/a; Secure; HttpOnly; SameSite=Lax");
    let mut cookie = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_setcookie_parse(value, value_len, &mut cookie, ptr::null_mut()) }, Status::Ok);

    assert_eq!(read(unsafe { soyokaze_setcookie_name(cookie) }), Some(&b"sid"[..]));
    assert_eq!(read(unsafe { soyokaze_setcookie_value(cookie) }), Some(&b"abc"[..]));

    let mut max_age = 0;
    assert!(unsafe { soyokaze_setcookie_max_age(cookie, &mut max_age) });
    assert_eq!(max_age, 3600);

    assert_eq!(read(unsafe { soyokaze_setcookie_domain(cookie) }), Some(&b".example.test"[..]));
    assert_eq!(read(unsafe { soyokaze_setcookie_path(cookie) }), Some(&b"/a"[..]));
    assert!(unsafe { soyokaze_setcookie_secure(cookie) });
    assert!(unsafe { soyokaze_setcookie_httponly(cookie) });
    assert_eq!(unsafe { soyokaze_setcookie_samesite(cookie) }, 1, "Lax is 1");

    assert!(unsafe { soyokaze_setcookie_set_max_age(cookie, false, 0) });
    assert!(!unsafe { soyokaze_setcookie_max_age(cookie, &mut max_age) }, "clearing leaves nothing to read");
    assert!(unsafe { soyokaze_setcookie_set_samesite(cookie, -1) });
    assert!(!unsafe { soyokaze_setcookie_set_samesite(cookie, 9) }, "a number that names nothing is refused");

    let mut built = Buffer::EMPTY;
    assert_eq!(unsafe { soyokaze_setcookie_build(cookie, &mut built, ptr::null_mut()) }, Status::Ok);
    assert_eq!(take(built), b"sid=abc; Domain=.example.test; Path=/a; Secure; HttpOnly");

    unsafe { soyokaze_setcookie_free(cookie) };
}

#[test]
fn a_setcookie_value_that_could_break_out_is_refused() {
    use soyokaze::ffi::cookies::{soyokaze_setcookie_build, soyokaze_setcookie_free, soyokaze_setcookie_new};

    let (name, name_len) = text("sid");
    let (value, value_len) = text("a;b");
    let cookie = unsafe { soyokaze_setcookie_new(name, name_len, value, value_len) };

    let mut built = Buffer::EMPTY;
    let mut error: *mut ErrorHandle = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_setcookie_build(cookie, &mut built, &mut error) }, Status::Invalid);
    assert!(!error.is_null());

    unsafe { soyokaze_error_free(error) };
    unsafe { soyokaze_setcookie_free(cookie) };
}

#[test]
fn a_jar_returns_matching_cookies_and_a_zero_age_deletes() {
    use soyokaze::ffi::cookies::{
        soyokaze_cookiejar_cookie, soyokaze_cookiejar_free, soyokaze_cookiejar_learn, soyokaze_cookiejar_new,
        soyokaze_cookiejar_prune,
    };

    let jar = unsafe { soyokaze_cookiejar_new(ptr::null()) };
    let (data, len) = text("https://example.test/a/b");
    let mut url = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_url_parse(data, len, &mut url, ptr::null_mut()) }, Status::Ok);

    let values = [Slice::text("sid=abc; Path=/a"), Slice::text("other=1; Domain=elsewhere.test")];
    assert!(unsafe { soyokaze_cookiejar_learn(jar, url, values.as_ptr(), values.len()) });

    assert_eq!(take(unsafe { soyokaze_cookiejar_cookie(jar, url) }), b"sid=abc", "a cookie for another domain must not be sent");

    let deletion = [Slice::text("sid=abc; Path=/a; Max-Age=0")];
    assert!(unsafe { soyokaze_cookiejar_learn(jar, url, deletion.as_ptr(), deletion.len()) });

    let nothing = unsafe { soyokaze_cookiejar_cookie(jar, url) };
    assert!(nothing.data.is_null(), "no match reads as absent, not empty");
    unsafe { soyokaze_buffer_free(nothing) };

    unsafe { soyokaze_cookiejar_prune(jar) };
    unsafe { soyokaze_url_free(url) };
    unsafe { soyokaze_cookiejar_free(jar) };
}

#[test]
fn an_hsts_policy_and_store_follow_rfc_6797() {
    use soyokaze::ffi::hsts::{
        soyokaze_hsts_policy_build, soyokaze_hsts_policy_parse, soyokaze_hsts_store_free, soyokaze_hsts_store_learn,
        soyokaze_hsts_store_new, soyokaze_hsts_store_prune, soyokaze_hsts_store_is_known_host, HSTSPolicy,
    };

    let (value, value_len) = text("max-age=31536000; includeSubDomains");
    let mut policy = HSTSPolicy { max_age: 0, include_subdomains: false, preload: false };
    assert!(unsafe { soyokaze_hsts_policy_parse(value, value_len, &mut policy) });
    assert_eq!(policy.max_age, 31536000);
    assert!(policy.include_subdomains && !policy.preload);

    assert_eq!(take(unsafe { soyokaze_hsts_policy_build(&policy) }), b"max-age=31536000; includeSubDomains");

    let (repeated, repeated_len) = text("max-age=1; max-age=2");
    assert!(!unsafe { soyokaze_hsts_policy_parse(repeated, repeated_len, &mut policy) }, "a repeated directive cannot be trusted");

    let store = unsafe { soyokaze_hsts_store_new(ptr::null()) };
    let (host, host_len) = text("example.test");
    let (sub, sub_len) = text("sub.example.test");

    assert!(unsafe { soyokaze_hsts_store_learn(store, host, host_len, value, value_len, true) });
    assert!(unsafe { soyokaze_hsts_store_is_known_host(store, host, host_len) });
    assert!(unsafe { soyokaze_hsts_store_is_known_host(store, sub, sub_len) }, "includeSubDomains covers children");

    let (plain, plain_len) = text("plain.test");
    assert!(unsafe { soyokaze_hsts_store_learn(store, plain, plain_len, value, value_len, false) });
    assert!(!unsafe { soyokaze_hsts_store_is_known_host(store, plain, plain_len) }, "a policy over plaintext is ignored");

    let (expiring, expiring_len) = text("max-age=1");
    let (brief, brief_len) = text("brief.test");
    assert!(unsafe { soyokaze_hsts_store_learn(store, brief, brief_len, expiring, expiring_len, true) });
    unsafe { soyokaze_hsts_store_prune(store) };
    assert!(unsafe { soyokaze_hsts_store_is_known_host(store, brief, brief_len) }, "an unexpired entry survives a prune");
    assert!(unsafe { soyokaze_hsts_store_is_known_host(store, host, host_len) });

    unsafe { soyokaze_hsts_store_free(store) };
}

#[test]
fn base64_sha1_and_huffman_match_their_rfcs() {
    use soyokaze::ffi::codecs::base64::{soyokaze_base64_decode, soyokaze_base64_encode};
    use soyokaze::ffi::codecs::huffman::{soyokaze_huffman_decode, soyokaze_huffman_encode};
    use soyokaze::ffi::helpers::sha1::soyokaze_sha1;

    let (data, data_len) = text("foobar");
    assert_eq!(take(unsafe { soyokaze_base64_encode(data, data_len) }), b"Zm9vYmFy");

    let (encoded, encoded_len) = text("Zm9vYmFy");
    let mut decoded = Buffer::EMPTY;
    assert!(unsafe { soyokaze_base64_decode(encoded, encoded_len, &mut decoded, std::ptr::null_mut(), std::ptr::null_mut()) });
    assert_eq!(take(decoded), b"foobar");

    let (bad, bad_len) = text("not base64!");
    let mut refused = Buffer::EMPTY;
    assert!(!unsafe { soyokaze_base64_decode(bad, bad_len, &mut refused, std::ptr::null_mut(), std::ptr::null_mut()) });

    let (abc, abc_len) = text("abc");
    let digest = take(unsafe { soyokaze_sha1(abc, abc_len) });
    assert_eq!(digest.len(), 20);
    assert_eq!(digest[..4], [0xa9, 0x99, 0x3e, 0x36], "RFC 3174's own vector");

    let (www, www_len) = text("www.example.com");
    let huffman = take(unsafe { soyokaze_huffman_encode(www, www_len) });
    assert_eq!(huffman, [0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff], "RFC 7541 appendix C");

    let mut back = Buffer::EMPTY;
    assert!(unsafe { soyokaze_huffman_decode(huffman.as_ptr(), huffman.len(), &mut back, std::ptr::null_mut()) });
    assert_eq!(take(back), b"www.example.com");

    let junk = [0xffu8; 5];
    let mut garbled = Buffer::EMPTY;
    assert!(!unsafe { soyokaze_huffman_decode(junk.as_ptr(), junk.len(), &mut garbled, std::ptr::null_mut()) });
}

#[test]
fn hpack_round_trips_a_section_through_its_dynamic_tables() {
    use soyokaze::ffi::codecs::fields::{
        soyokaze_fields_count, soyokaze_fields_free, soyokaze_fields_name, soyokaze_fields_value, Field,
    };
    use soyokaze::ffi::codecs::hpack::{
        soyokaze_hpack_decode, soyokaze_hpack_decoder_free, soyokaze_hpack_decoder_new, soyokaze_hpack_encode,
        soyokaze_hpack_encoder_free, soyokaze_hpack_encoder_new,
    };

    let encoder = soyokaze_hpack_encoder_new();
    let decoder = soyokaze_hpack_decoder_new();

    let fields = [
        Field { name: Slice::text(":method"), value: Slice::text("GET") },
        Field { name: Slice::text("x-custom"), value: Slice::text("value") },
    ];

    for round in 0..2 {
        let block = take(unsafe { soyokaze_hpack_encode(encoder, fields.as_ptr(), fields.len()) });

        let mut decoded = ptr::null_mut();
        assert_eq!(
            unsafe { soyokaze_hpack_decode(decoder, block.as_ptr(), block.len(), &mut decoded, ptr::null_mut()) },
            Status::Ok,
            "round {round} must decode, dynamic table and all",
        );

        assert_eq!(unsafe { soyokaze_fields_count(decoded) }, 2);
        assert_eq!(read(unsafe { soyokaze_fields_name(decoded, 1) }), Some(&b"x-custom"[..]));
        assert_eq!(read(unsafe { soyokaze_fields_value(decoded, 0) }), Some(&b"GET"[..]));
        unsafe { soyokaze_fields_free(decoded) };
    }

    let garbage = [0xffu8, 0xff, 0xff];
    let mut decoded = ptr::null_mut();
    let mut error: *mut ErrorHandle = ptr::null_mut();
    assert_eq!(
        unsafe { soyokaze_hpack_decode(decoder, garbage.as_ptr(), garbage.len(), &mut decoded, &mut error) },
        Status::Protocol,
    );
    unsafe { soyokaze_error_free(error) };

    unsafe { soyokaze_hpack_encoder_free(encoder) };
    unsafe { soyokaze_hpack_decoder_free(decoder) };
}

#[test]
fn qpack_round_trips_with_its_instruction_streams() {
    use soyokaze::ffi::codecs::fields::{soyokaze_fields_count, soyokaze_fields_free, Field};
    use soyokaze::ffi::codecs::qpack::{
        soyokaze_qpack_decode, soyokaze_qpack_decoder_free, soyokaze_qpack_decoder_new,
        soyokaze_qpack_decoder_on_encoder_instructions, soyokaze_qpack_decoder_set_max_capacity, soyokaze_qpack_encode,
        soyokaze_qpack_encoder_free, soyokaze_qpack_encoder_new, soyokaze_qpack_encoder_on_decoder_instructions,
        soyokaze_qpack_encoder_set_max_capacity,
    };

    let encoder = soyokaze_qpack_encoder_new();
    let decoder = soyokaze_qpack_decoder_new();

    assert!(unsafe { soyokaze_qpack_decoder_set_max_capacity(decoder, 4096) });

    let mut setup = Buffer::EMPTY;
    assert!(unsafe { soyokaze_qpack_encoder_set_max_capacity(encoder, 4096, &mut setup) });
    let setup = take(setup);
    assert!(!setup.is_empty(), "announcing capacity rides the encoder stream");

    let mut answer = Buffer::EMPTY;
    assert_eq!(
        unsafe { soyokaze_qpack_decoder_on_encoder_instructions(decoder, setup.as_ptr(), setup.len(), &mut answer, ptr::null_mut()) },
        Status::Ok,
    );
    assert!(take(answer).is_empty(), "a capacity change alone needs no answer");

    let fields = [Field { name: Slice::text("x-custom"), value: Slice::text("value") }];

    let mut block = Buffer::EMPTY;
    let mut instructions = Buffer::EMPTY;
    assert!(unsafe { soyokaze_qpack_encode(encoder, 0, fields.as_ptr(), fields.len(), &mut block, &mut instructions) });
    let block = take(block);
    let instructions = take(instructions);
    assert!(!instructions.is_empty(), "fresh fields are inserted into the dynamic table");

    let mut increment = Buffer::EMPTY;
    assert_eq!(
        unsafe {
            soyokaze_qpack_decoder_on_encoder_instructions(decoder, instructions.as_ptr(), instructions.len(), &mut increment, ptr::null_mut())
        },
        Status::Ok,
    );
    let increment = take(increment);
    assert!(!increment.is_empty(), "insertions are answered with an Insert Count Increment");
    assert_eq!(
        unsafe { soyokaze_qpack_encoder_on_decoder_instructions(encoder, increment.as_ptr(), increment.len(), ptr::null_mut()) },
        Status::Ok,
    );

    let mut decoded = ptr::null_mut();
    let mut ack = Buffer::EMPTY;
    assert_eq!(
        unsafe { soyokaze_qpack_decode(decoder, 0, block.as_ptr(), block.len(), &mut decoded, &mut ack, ptr::null_mut()) },
        Status::Ok,
    );
    assert_eq!(unsafe { soyokaze_fields_count(decoded) }, 1);
    unsafe { soyokaze_fields_free(decoded) };
    unsafe { soyokaze_buffer_free(ack) };

    unsafe { soyokaze_qpack_encoder_free(encoder) };
    unsafe { soyokaze_qpack_decoder_free(decoder) };
}

#[test]
fn ech_keys_publish_a_list_their_parser_reads_back() {
    use soyokaze::ffi::tls::{
        soyokaze_ech_config_list_count, soyokaze_ech_config_list_free, soyokaze_ech_config_list_parse,
        soyokaze_ech_config_maximum_name_length, soyokaze_ech_config_public_name, soyokaze_ech_config_version,
        soyokaze_ech_keys_config, soyokaze_ech_keys_config_list, soyokaze_ech_keys_free, soyokaze_ech_keys_generate,
        soyokaze_ech_keys_new, soyokaze_ech_keys_private_key,
    };

    let (name, name_len) = text("public.example");
    let mut keys = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_ech_keys_generate(name, name_len, 7, &mut keys, ptr::null_mut()) }, Status::Ok);

    let private = read(unsafe { soyokaze_ech_keys_private_key(keys) }).expect("the private key is there");
    assert_eq!(private.len(), 32, "an X25519 private key is 32 octets");

    let config = read(unsafe { soyokaze_ech_keys_config(keys) }).expect("the config is there").to_vec();
    let published = take(unsafe { soyokaze_ech_keys_config_list(keys) });

    let mut list = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_ech_config_list_parse(published.as_ptr(), published.len(), &mut list, ptr::null_mut()) }, Status::Ok);
    assert_eq!(unsafe { soyokaze_ech_config_list_count(list) }, 1);
    assert_eq!(unsafe { soyokaze_ech_config_version(list, 0) }, 0xfe0d);
    assert_eq!(read(unsafe { soyokaze_ech_config_public_name(list, 0) }), Some(&b"public.example"[..]));
    assert_eq!(unsafe { soyokaze_ech_config_maximum_name_length(list, 0) }, 64);
    assert_eq!(unsafe { soyokaze_ech_config_maximum_name_length(list, 1) }, -1, "past the end reads as absent");
    unsafe { soyokaze_ech_config_list_free(list) };

    let rebuilt = unsafe { soyokaze_ech_keys_new(config.as_ptr(), config.len(), private.as_ptr(), private.len()) };
    assert!(!rebuilt.is_null());
    assert_eq!(take(unsafe { soyokaze_ech_keys_config_list(rebuilt) }), published, "keys rebuild from their parts");
    unsafe { soyokaze_ech_keys_free(rebuilt) };

    unsafe { soyokaze_ech_keys_free(keys) };
}

#[test]
fn an_identity_is_built_from_blobs_and_a_bad_pkcs12_is_refused() {
    use soyokaze::ffi::tls::{soyokaze_identity_free, soyokaze_identity_from_pkcs12, soyokaze_identity_new};

    let chain = [Slice::text("not a certificate")];
    let (key, key_len) = text("not a key");
    let identity = unsafe { soyokaze_identity_new(chain.as_ptr(), chain.len(), key, key_len) };
    assert!(!identity.is_null(), "nothing is parsed until a server is built");
    unsafe { soyokaze_identity_free(identity) };

    let (junk, junk_len) = text("not an archive");
    let (passphrase, passphrase_len) = text("");
    let mut parsed = ptr::null_mut();
    let mut error: *mut ErrorHandle = ptr::null_mut();
    assert_eq!(
        unsafe { soyokaze_identity_from_pkcs12(junk, junk_len, passphrase, passphrase_len, &mut parsed, &mut error) },
        Status::TLS,
    );
    unsafe { soyokaze_error_free(error) };
}

#[test]
fn the_http_date_renders_the_imf_fixdate() {
    use soyokaze::ffi::finalizer::soyokaze_http_date;

    assert_eq!(take(soyokaze_http_date(784111777)), b"Sun, 06 Nov 1994 08:49:37 GMT");
    assert_eq!(take(soyokaze_http_date(0)).len(), 29);
}

#[test]
fn a_cluster_answers_and_reports_its_workers() {
    use soyokaze::ffi::api::cluster::{soyokaze_cluster_close, soyokaze_cluster_port, soyokaze_cluster_workers};
    use soyokaze::ffi::api::server::soyokaze_server_run;

    let seen = std::sync::atomic::AtomicUsize::new(0);
    let server = unsafe { soyokaze_server_new(ptr::null()) };
    let port = Port { kind: PortKind::TCP as i32, number: 0, path: ptr::null(), path_len: 0 };

    let mut cluster = ptr::null_mut();
    let status = unsafe {
        soyokaze_server_run(server, &handler(echo, None, &seen as *const _ as *mut c_void), &port, 1, 2, &mut cluster, ptr::null_mut())
    };
    assert_eq!(status, Status::Ok, "the cluster did not start");
    assert_eq!(unsafe { soyokaze_cluster_workers(cluster) }, 2);

    let bound = unsafe { soyokaze_cluster_port(cluster) };
    assert_ne!(bound, 0);

    let runtime = soyokaze_runtime_new(1);
    let client = unsafe { soyokaze_client_new(ptr::null()) };
    let url = format!("http://127.0.0.1:{bound}/clustered");
    let (url_data, url_len) = text(&url);

    let mut response = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_client_get(runtime, client, url_data, url_len, &mut response, ptr::null_mut()) }, Status::Ok);
    assert_eq!(unsafe { soyokaze_message_status_code(response) }, 200);
    assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1);

    unsafe { soyokaze_message_free(response) };
    unsafe { soyokaze_client_free(client) };
    unsafe { soyokaze_runtime_free(runtime) };
    unsafe { soyokaze_cluster_close(cluster, 5.0) };
    unsafe { soyokaze_server_free(server) };
}

/// Echoes one message back uppercased and closes, from the server side.
extern "C" fn uppercase(_context: *mut c_void, socket: *mut soyokaze::ffi::websocket::WebSocket, request: *mut Message) {
    let target = read(unsafe { soyokaze_message_target(request) }).unwrap_or_default().to_vec();
    unsafe { soyokaze_message_free(request) };
    assert_eq!(target, b"/chat", "the request that asked for the socket comes with it");

    use soyokaze::ffi::websocket::{
        soyokaze_websocket_close, soyokaze_websocket_free, soyokaze_websocket_receive_message,
        soyokaze_websocket_send_message,
    };

    let mut opcode = 0u8;
    let mut payload = Buffer::EMPTY;

    if unsafe { soyokaze_websocket_receive_message(socket, &mut opcode, &mut payload, ptr::null_mut()) } == Status::Ok {
        let upper = take(payload).to_ascii_uppercase();
        unsafe { soyokaze_websocket_send_message(socket, opcode, upper.as_ptr(), upper.len(), ptr::null_mut()) };
    }

    let (reason, reason_len) = text("done");
    unsafe { soyokaze_websocket_close(socket, 1000, reason, reason_len) };
    unsafe { soyokaze_websocket_free(socket) };
}

#[test]
fn a_websocket_crosses_from_the_client_to_the_server_callback_and_back() {
    use soyokaze::ffi::api::client::soyokaze_client_websocket;
    use soyokaze::ffi::websocket::{
        soyokaze_websocket_close, soyokaze_websocket_closing, soyokaze_websocket_free,
        soyokaze_websocket_receive_message, soyokaze_websocket_role, soyokaze_websocket_send_message,
    };

    let runtime = soyokaze_runtime_new(0);
    let server = unsafe { soyokaze_server_new(ptr::null()) };
    let port = Port { kind: PortKind::TCP as i32, number: 0, path: ptr::null(), path_len: 0 };

    let mut handle = ptr::null_mut();
    let status = unsafe {
        soyokaze_server_serve(runtime, server, &handler(echo, Some(uppercase), ptr::null_mut()), &port, 1, &mut handle, ptr::null_mut())
    };
    assert_eq!(status, Status::Ok);

    let bound = unsafe { soyokaze_server_handle_port(handle) };
    let client = unsafe { soyokaze_client_new(ptr::null()) };
    let url = format!("ws://127.0.0.1:{bound}/chat");
    let (url_data, url_len) = text(&url);

    let mut socket = ptr::null_mut();
    let mut error: *mut ErrorHandle = ptr::null_mut();
    assert_eq!(
        unsafe { soyokaze_client_websocket(runtime, client, url_data, url_len, &mut socket, &mut error) },
        Status::Ok,
        "the handshake failed",
    );

    assert_eq!(unsafe { soyokaze_websocket_role(socket) }, 0, "this end is the client");
    assert!(!unsafe { soyokaze_websocket_closing(socket) });

    let (hello, hello_len) = text("hello");
    assert_eq!(unsafe { soyokaze_websocket_send_message(socket, 0x1, hello, hello_len, ptr::null_mut()) }, Status::Ok);

    let mut opcode = 0u8;
    let mut payload = Buffer::EMPTY;
    assert_eq!(unsafe { soyokaze_websocket_receive_message(socket, &mut opcode, &mut payload, ptr::null_mut()) }, Status::Ok);
    assert_eq!(opcode, 0x1);
    assert_eq!(take(payload), b"HELLO");

    let mut close = Buffer::EMPTY;
    assert_eq!(unsafe { soyokaze_websocket_receive_message(socket, &mut opcode, &mut close, ptr::null_mut()) }, Status::Ok);
    assert_eq!(opcode, 0x8, "the server's close reaches the client");
    unsafe { soyokaze_buffer_free(close) };

    let (reason, reason_len) = text("");
    unsafe { soyokaze_websocket_close(socket, 1000, reason, reason_len) };
    unsafe { soyokaze_websocket_free(socket) };

    unsafe { soyokaze_client_free(client) };
    assert_eq!(unsafe { soyokaze_server_handle_close(runtime, handle, 5.0) }, Status::Ok);
    unsafe { soyokaze_server_free(server) };
    unsafe { soyokaze_runtime_free(runtime) };
}

#[test]
fn a_connection_exposes_the_raw_exchange() {
    use soyokaze::ffi::api::client::{
        soyokaze_client_connect, soyokaze_connection_id, soyokaze_connection_receive, soyokaze_connection_role,
        soyokaze_connection_send,
    };

    let runtime = soyokaze_runtime_new(0);
    let seen = std::sync::atomic::AtomicUsize::new(0);
    let (server, handle, _origin) = serve(runtime, echo, &seen as *const _ as *mut c_void);
    let bound = unsafe { soyokaze_server_handle_port(handle) };

    let config = ClientConfig { secure: false, ..ClientConfig::DEFAULT };
    let client = unsafe { soyokaze_client_new(&config) };

    let (host, host_len) = text("127.0.0.1");
    let port = Port { kind: PortKind::TCP as i32, number: bound, path: ptr::null(), path_len: 0 };
    let mut connection = ptr::null_mut();
    assert_eq!(
        unsafe { soyokaze_client_connect(runtime, client, host, host_len, &port, &mut connection, ptr::null_mut()) },
        Status::Ok,
    );

    assert_eq!(unsafe { soyokaze_connection_role(connection) }, 0, "this end is the client");
    assert!(!take(unsafe { soyokaze_connection_id(connection) }).is_empty());

    let (target, target_len) = text("/raw");
    let request = unsafe { soyokaze_message_request(Method::GET as i32, target, target_len, Version::V1_1 as i32) };
    let (name, name_len) = text("host");
    let (value, value_len) = text("127.0.0.1");
    assert!(unsafe { soyokaze_message_append_header(request, name, name_len, value, value_len) });

    assert_eq!(unsafe { soyokaze_connection_send(runtime, connection, request, ptr::null_mut()) }, Status::Ok);

    let mut response = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_connection_receive(runtime, connection, &mut response, ptr::null_mut()) }, Status::Ok);
    assert_eq!(unsafe { soyokaze_message_status_code(response) }, 200);

    let mut body = Buffer::EMPTY;
    assert_eq!(unsafe { soyokaze_message_body(runtime, response, &mut body, ptr::null_mut()) }, Status::Ok);
    assert_eq!(take(body), b"/raw");

    unsafe { soyokaze_message_free(response) };
    unsafe { soyokaze::ffi::api::client::soyokaze_connection_close(runtime, connection) };
    unsafe { soyokaze::ffi::api::client::soyokaze_connection_free(connection) };
    unsafe { soyokaze_client_free(client) };
    assert_eq!(unsafe { soyokaze_server_handle_close(runtime, handle, 5.0) }, Status::Ok);
    unsafe { soyokaze_server_free(server) };
    unsafe { soyokaze_runtime_free(runtime) };
}

/// The codings cross as their own codes, and `-1` stands for "no coding"
/// wherever one may be absent — the same sentinel every other enum uses.
#[test]
fn a_coding_crosses_as_its_code_and_its_token() {
    assert_eq!(soyokaze_compression_count(), Compression::CODINGS.len());

    for index in 0..soyokaze_compression_count() {
        let code = soyokaze_compression_coding(index);
        let token = read(soyokaze_compression_name(code)).expect("a coding always names itself");

        assert_eq!(code, Compression::CODINGS[index] as i32, "the codings must cross in preference order");
        assert_eq!(token, Compression::CODINGS[index].as_str().as_bytes());

        let (data, len) = text(Compression::CODINGS[index].as_str());
        assert_eq!(unsafe { soyokaze_compression_parse(data, len) }, code);
    }

    assert_eq!(soyokaze_compression_coding(Compression::CODINGS.len()), -1, "past the end names nothing");
    assert_eq!(read(soyokaze_compression_name(Compression::Auto as i32)), Some(&b""[..]), "Auto names nothing on the wire");

    let (data, len) = text("nonsense");
    assert_eq!(unsafe { soyokaze_compression_parse(data, len) }, -1);
    assert_eq!(unsafe { soyokaze_compression_parse(ptr::null(), 0) }, -1, "a null token names nothing");

    let advertised = read(soyokaze_compression_accepted_field()).expect("the advertised field is never absent");
    assert_eq!(advertised, Compression::ACCEPTED.as_bytes());
}

#[test]
fn compression_encodes_and_decodes_across_the_boundary() {
    let body = vec![b'a'; 4096];
    let mut coded = Buffer::EMPTY;

    let status = unsafe { soyokaze_compression_encode(Compression::Zstd as i32, body.as_ptr(), body.len(), &mut coded, ptr::null_mut()) };
    assert_eq!(status, Status::Ok);
    assert!(coded.len > 0 && coded.len < body.len());

    let mut plain = Buffer::EMPTY;
    let held = unsafe { std::slice::from_raw_parts(coded.data, coded.len) }.to_vec();

    let status = unsafe { soyokaze_compression_decode(Compression::Zstd as i32, held.as_ptr(), held.len(), 1 << 20, &mut plain, ptr::null_mut()) };
    assert_eq!(status, Status::Ok);
    assert_eq!(take(plain), body);

    take(coded);
}

#[test]
fn compression_reports_the_ceiling_and_the_unsettled_coding_as_failures() {
    let body = vec![0u8; 1024 * 1024];
    let mut coded = Buffer::EMPTY;

    unsafe { soyokaze_compression_encode(Compression::Gzip as i32, body.as_ptr(), body.len(), &mut coded, ptr::null_mut()) };
    let held = unsafe { std::slice::from_raw_parts(coded.data, coded.len) }.to_vec();
    take(coded);

    let mut error: *mut ErrorHandle = ptr::null_mut();
    let status = unsafe { soyokaze_compression_decode(Compression::Gzip as i32, held.as_ptr(), held.len(), 1024, ptr::null_mut(), &mut error) };

    assert_eq!(status, Status::Limit, "a body past the ceiling is a limit failure");
    assert!(!error.is_null(), "a failure writes a handle when one is asked for");
    unsafe { soyokaze_error_free(error) };

    let status = unsafe { soyokaze_compression_encode(Compression::Auto as i32, body.as_ptr(), body.len(), ptr::null_mut(), ptr::null_mut()) };
    assert_eq!(status, Status::Protocol, "Auto names no coding to code in");

    let status = unsafe { soyokaze_compression_encode(99, body.as_ptr(), body.len(), ptr::null_mut(), ptr::null_mut()) };
    assert_eq!(status, Status::Invalid, "a code that names no coding is refused");
}

#[test]
fn a_message_carries_its_coding_and_the_address_it_came_from() {
    let message = soyokaze_message_response(200, Version::V1_1 as i32);

    let client = unsafe { soyokaze_message_client(message) };
    assert!(client.data.is_null(), "a message the caller built has no access source");
    unsafe { soyokaze_buffer_free(client) };

    assert_eq!(unsafe { soyokaze_message_compression(message) }, -1);
    assert!(!unsafe { soyokaze_message_is_compressed(message) });
    assert_eq!(unsafe { soyokaze_message_accepted(message) }, -1);

    assert!(unsafe { soyokaze_message_set_compression(message, Compression::Brotli as i32) });
    assert_eq!(unsafe { soyokaze_message_compression(message) }, Compression::Brotli as i32);

    assert!(!unsafe { soyokaze_message_set_compression(message, 99) }, "a code that names no coding is refused");
    assert_eq!(unsafe { soyokaze_message_compression(message) }, Compression::Brotli as i32, "a refused code changes nothing");

    assert!(unsafe { soyokaze_message_set_compression(message, -1) }, "-1 clears the coding");
    assert_eq!(unsafe { soyokaze_message_compression(message) }, -1);

    let (name, name_len) = text("accept-encoding");
    let (value, value_len) = text("gzip");
    unsafe { soyokaze_message_append_header(message, name, name_len, value, value_len) };
    assert_eq!(unsafe { soyokaze_message_accepted(message) }, Compression::Gzip as i32);

    unsafe { soyokaze_message_free(message) };
}

#[test]
fn a_message_codes_and_uncodes_its_own_body() {
    let message = soyokaze_message_response(200, Version::V1_1 as i32);
    let body = vec![b'a'; 4096];

    unsafe { soyokaze_message_set_body_data(message, body.as_ptr(), body.len()) };
    assert!(unsafe { soyokaze_message_set_compression(message, Compression::Gzip as i32) });

    assert_eq!(unsafe { soyokaze_message_compress(message, -1, ptr::null_mut()) }, Status::Ok);
    assert!(unsafe { soyokaze_message_is_compressed(message) });
    assert!(unsafe { soyokaze_message_body_len(message) } < body.len() as i64);

    let mut error: *mut ErrorHandle = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_message_decompress(message, 16, &mut error) }, Status::Limit, "the ceiling holds across the boundary");
    assert!(!error.is_null());
    unsafe { soyokaze_error_free(error) };

    assert_eq!(unsafe { soyokaze_message_decompress(message, 1 << 20, ptr::null_mut()) }, Status::Ok);
    assert!(!unsafe { soyokaze_message_is_compressed(message) });
    assert_eq!(read(unsafe { soyokaze_message_body_inline(message) }), Some(&body[..]));

    unsafe { soyokaze_message_free(message) };
}

/// The wire ceiling counts what arrived; the decoded one counts what it becomes.
#[test]
fn the_default_limits_bound_a_decoded_body_separately() {
    let limits = soyokaze_limits_default();
    assert!(limits.max_decompressed_body_size > limits.max_message_body_size);
}

// ---------------------------------------------------------------- conformance

#[test]
fn a_number_that_names_no_enumeration_value_is_refused() {
    use soyokaze::ffi::types::{
        soyokaze_header_case_from_version, soyokaze_message_free, soyokaze_message_new, soyokaze_message_request,
        soyokaze_method_is_idempotent, soyokaze_method_name, soyokaze_method_is_safe, soyokaze_role_is_client,
        soyokaze_role_is_server, soyokaze_version_alpn, soyokaze_version_major, soyokaze_version_name,
    };

    // Every one of these was a Rust enum holding a value it has no variant for
    // — undefined behaviour, and in practice a crash — before the number was
    // read before it stood for anything.
    for code in [4i32, 7, 99, -1, i32::MAX, i32::MIN] {
        assert!(read(soyokaze_version_name(code)).is_none(), "version {code} names none");
        assert!(read(soyokaze_version_alpn(code)).is_none(), "version {code} negotiates under nothing");
        assert_eq!(soyokaze_version_major(code), 0, "version {code} has no major number");
    }

    for code in [9i32, 200, -1, i32::MAX] {
        assert!(read(soyokaze_method_name(code)).is_none(), "method {code} names none");
        assert!(!soyokaze_method_is_safe(code));
        assert!(!soyokaze_method_is_idempotent(code));
    }

    for code in [5i32, 99, -1, i32::MAX] {
        assert!(!soyokaze_role_is_client(code), "role {code} names none");
        assert!(!soyokaze_role_is_server(code));
    }

    for code in [11i32, 12, 1000, -5, i32::MAX] {
        assert!(read(soyokaze_status_message(code)).is_none(), "status {code} names none");
        assert!(unsafe { soyokaze::ffi::errors::soyokaze_error_new(code, ptr::null(), 0) }.is_null(), "and describes no failure");
    }

    // A version a message could not be framed in must not be stored in one.
    let message = soyokaze_message_new(0x7f);
    assert_eq!(unsafe { soyokaze_message_version(message) }, Version::V1_1, "an unreadable version reads as HTTP/1.1");
    unsafe { soyokaze_message_free(message) };

    let (target, target_len) = text("/");
    assert!(
        unsafe { soyokaze_message_request(99, target, target_len, Version::V1_1 as i32) }.is_null(),
        "a request cannot be built for a method that does not exist"
    );

    // Reading a casing off a version that names none still answers with one
    // every version accepts.
    let _ = soyokaze_header_case_from_version(99);
}

#[test]
fn a_port_whose_kind_names_nothing_carries_nothing() {
    use soyokaze::ffi::types::{soyokaze_port_carries, soyokaze_port_transport};

    let port = Port { kind: 99, number: 8080, path: ptr::null(), path_len: 0 };

    assert!(!unsafe { soyokaze_port_carries(&port, Version::V1_1 as i32) }, "a kind that names nothing carries nothing");
    let _ = unsafe { soyokaze_port_transport(&port) };
}

#[test]
fn an_empty_buffer_comes_back_with_a_null_pointer() {
    use soyokaze::ffi::codecs::huffman::soyokaze_huffman_encode;
    use soyokaze::ffi::codecs::qpack::{soyokaze_qpack_encoder_free, soyokaze_qpack_encoder_new, soyokaze_qpack_encoder_take_stream};

    let buffer = unsafe { soyokaze_huffman_encode(ptr::null(), 0) };
    assert!(buffer.data.is_null(), "a buffer holding nothing says so with a null pointer, as the header states");
    assert_eq!(buffer.len, 0);

    let encoder = soyokaze_qpack_encoder_new();
    let stream = unsafe { soyokaze_qpack_encoder_take_stream(encoder) };
    assert!(stream.data.is_null(), "an idle encoder stream holds nothing");
    unsafe { soyokaze_buffer_free(stream) };
    unsafe { soyokaze_qpack_encoder_free(encoder) };
}

#[test]
fn a_prefix_no_representation_uses_is_refused() {
    use soyokaze::ffi::codecs::fields::{
        soyokaze_string_decode, soyokaze_string_encode, soyokaze_string_encode_shorter, soyokaze_string_max_prefix_bits,
    };

    assert_eq!(soyokaze_string_max_prefix_bits(), 7);

    let (data, data_len) = text("hello");
    for prefix_bits in [8u8, 64, 255] {
        let encoded = unsafe { soyokaze_string_encode(data, data_len, prefix_bits, 0, true) };
        assert!(encoded.data.is_null(), "a prefix of {prefix_bits} leaves no room for the Huffman mark");

        let shorter = unsafe { soyokaze_string_encode_shorter(data, data_len, prefix_bits, 0) };
        assert!(shorter.data.is_null());

        let mut out = Buffer::EMPTY;
        let mut read_len = 0usize;
        let decoded = unsafe { soyokaze_string_decode(data, data_len, prefix_bits, &mut out, &mut read_len, ptr::null_mut()) };
        assert!(!decoded, "and names no representation to decode either");
    }
}

#[test]
fn asking_for_more_room_than_a_section_could_hold_is_not_an_allocation() {
    use soyokaze::ffi::types::{soyokaze_headers_free, soyokaze_headers_len, soyokaze_headers_with_capacity};

    let headers = soyokaze_headers_with_capacity(usize::MAX);
    assert!(!headers.is_null(), "room is an optimisation, so an outsized ask is taken as the ceiling");
    assert_eq!(unsafe { soyokaze_headers_len(headers) }, 0);
    unsafe { soyokaze_headers_free(headers) };
}

#[test]
fn a_word_read_past_the_end_reads_nothing() {
    use soyokaze::ffi::helpers::scan::soyokaze_scan_word_at;

    let data = b"abcdefghij";

    assert_ne!(unsafe { soyokaze_scan_word_at(data.as_ptr(), data.len(), 0) }, 0);
    assert_eq!(unsafe { soyokaze_scan_word_at(data.as_ptr(), data.len(), 3) }, 0, "no whole word remains at 3 of 10");
    assert_eq!(
        unsafe { soyokaze_scan_word_at(data.as_ptr(), data.len(), usize::MAX) },
        0,
        "an offset that would wrap past the length must not read through"
    );
}

#[test]
fn a_version_array_holding_a_number_that_names_no_version_is_refused_whole() {
    use soyokaze::ffi::types::{soyokaze_alpn_negotiated, soyokaze_alpn_select, soyokaze_alpn_wire, soyokaze_port_offers};
    use soyokaze::ffi::versions::quic::soyokaze_quic_handshake_negotiated;

    // The header promises that an enumeration value it does not name is
    // refused rather than acted on, and that holds for every entry of an
    // array as much as for a lone argument.
    let mixed: [i32; 3] = [1, 99, -1];
    let valid: [i32; 2] = [2, 1];

    assert!(take(unsafe { soyokaze_alpn_wire(mixed.as_ptr(), mixed.len()) }).is_empty());
    assert!(!take(unsafe { soyokaze_alpn_wire(valid.as_ptr(), valid.len()) }).is_empty(), "a valid list must still go out");

    let (client, client_len) = text("\x08http/1.1");
    assert!(unsafe { soyokaze_alpn_select(mixed.as_ptr(), mixed.len(), client, client_len) }.is_absent());

    let port = Port { kind: PortKind::TCP as i32, number: 80, path: ptr::null(), path_len: 0 };
    let mut out = [Version::V1_0; 3];
    assert_eq!(unsafe { soyokaze_port_offers(&port, mixed.as_ptr(), mixed.len(), out.as_mut_ptr()) }, 0);

    let (alpn, alpn_len) = text("http/1.1");
    let mut version = Version::V1_0;
    assert_eq!(unsafe { soyokaze_alpn_negotiated(alpn, alpn_len, mixed.as_ptr(), mixed.len(), &mut version, ptr::null_mut()) }, Status::Invalid);
    assert_eq!(unsafe { soyokaze_alpn_negotiated(alpn, alpn_len, valid.as_ptr(), valid.len(), &mut version, ptr::null_mut()) }, Status::Ok);
    assert_eq!(version, Version::V1_1);

    let (h3, h3_len) = text("h3");
    assert_eq!(unsafe { soyokaze_quic_handshake_negotiated(h3, h3_len, mixed.as_ptr(), mixed.len(), &mut version, ptr::null_mut()) }, Status::Invalid);
}

#[test]
fn a_frame_kind_that_names_no_kind_is_refused_rather_than_taken_for_one() {
    use soyokaze::ffi::versions::h2::{soyokaze_h2_frame_type_streamed, soyokaze_h2_header_encode, Header};
    use soyokaze::ffi::versions::h3::soyokaze_h3_stream_kind_code;

    assert_eq!(soyokaze_h2_frame_type_streamed(0x0), 1, "DATA must name a stream (RFC 9113 §6.1)");
    assert_eq!(soyokaze_h2_frame_type_streamed(0x4), 0, "SETTINGS must not (RFC 9113 §6.5)");
    assert_eq!(soyokaze_h2_frame_type_streamed(0x2a), -1);
    assert_eq!(soyokaze_h2_frame_type_streamed(-1), -1);
    assert_eq!(soyokaze_h2_frame_type_streamed(0x100), -1, "a number past a wire octet must not wrap onto a kind");

    let header = Header { length: 0, kind: 0x2a, flags: 0, stream_id: 1 };
    assert!(take(soyokaze_h2_header_encode(header)).is_empty());

    assert_eq!(soyokaze_h3_stream_kind_code(0x00), 0x00, "the control stream is type 0x00 (RFC 9114 §6.2.1)");
    assert_eq!(soyokaze_h3_stream_kind_code(0x04), -1, "a request stream announces nothing");
    assert_eq!(soyokaze_h3_stream_kind_code(0x2a), -1);
}

#[test]
fn an_http2_frame_longer_than_its_length_field_is_refused() {
    use soyokaze::ffi::versions::h2::{
        soyokaze_h2_frame_continuation, soyokaze_h2_frame_data, soyokaze_h2_frame_encode, soyokaze_h2_frame_free, soyokaze_h2_frame_goaway,
        soyokaze_h2_frame_headers, soyokaze_h2_frame_push_promise, soyokaze_h2_header_encode, Header,
    };

    // RFC 9113 §4.1: the length is a 24-bit unsigned integer. A longer
    // payload would have its length cut short and the rest read as frames.
    const MAXIMUM: usize = (1 << 24) - 1;
    let payload = vec![0u8; MAXIMUM + 1];

    let fits = unsafe { soyokaze_h2_frame_data(1, false, payload.as_ptr(), MAXIMUM) };
    assert!(!fits.is_null(), "a payload of exactly 2^24-1 octets fits");
    let encoded = take(unsafe { soyokaze_h2_frame_encode(fits) });
    assert_eq!(&encoded[..3], &[0xff, 0xff, 0xff]);
    assert_eq!(encoded.len(), 9 + MAXIMUM);
    unsafe { soyokaze_h2_frame_free(fits) };

    assert!(unsafe { soyokaze_h2_frame_data(1, false, payload.as_ptr(), MAXIMUM + 1) }.is_null());
    assert!(unsafe { soyokaze_h2_frame_headers(1, false, true, payload.as_ptr(), MAXIMUM + 1) }.is_null());
    assert!(unsafe { soyokaze_h2_frame_continuation(1, true, payload.as_ptr(), MAXIMUM + 1) }.is_null());
    assert!(unsafe { soyokaze_h2_frame_push_promise(1, 2, payload.as_ptr(), MAXIMUM - 3) }.is_null(), "the promised stream's four octets count");
    assert!(unsafe { soyokaze_h2_frame_goaway(0, 0, payload.as_ptr(), MAXIMUM - 7) }.is_null(), "the last stream and error code's eight octets count");

    let header = Header { length: MAXIMUM as u32 + 1, kind: 0, flags: 0, stream_id: 1 };
    assert!(take(soyokaze_h2_header_encode(header)).is_empty());
    let header = Header { length: MAXIMUM as u32, kind: 0, flags: 0, stream_id: 1 };
    assert_eq!(take(soyokaze_h2_header_encode(header)).len(), 9);
}

#[test]
fn a_settings_array_that_is_null_carries_nothing_whatever_its_count() {
    use soyokaze::ffi::api::gate::{soyokaze_gate_free, soyokaze_gate_new};
    use soyokaze::ffi::versions::h2::{soyokaze_h2_frame_free, soyokaze_h2_frame_parameter_count, soyokaze_h2_frame_settings};
    use soyokaze::ffi::versions::h3::{soyokaze_h3_frame_free, soyokaze_h3_frame_parameter_count, soyokaze_h3_frame_settings};

    let h2 = unsafe { soyokaze_h2_frame_settings(false, ptr::null(), usize::MAX) };
    assert!(!h2.is_null());
    assert_eq!(unsafe { soyokaze_h2_frame_parameter_count(h2) }, 0);
    unsafe { soyokaze_h2_frame_free(h2) };

    let h3 = unsafe { soyokaze_h3_frame_settings(ptr::null(), usize::MAX) };
    assert!(!h3.is_null());
    assert_eq!(unsafe { soyokaze_h3_frame_parameter_count(h3) }, 0);
    unsafe { soyokaze_h3_frame_free(h3) };

    let gate = unsafe { soyokaze_gate_new(0, 0, ptr::null(), usize::MAX, 16) };
    assert!(!gate.is_null());
    unsafe { soyokaze_gate_free(gate) };
}

#[test]
fn an_http3_number_past_the_variable_length_integer_is_refused() {
    use soyokaze::ffi::versions::h3::{
        soyokaze_h3_frame_cancel_push, soyokaze_h3_frame_free, soyokaze_h3_frame_goaway, soyokaze_h3_frame_max_push_id,
        soyokaze_h3_frame_push_promise, soyokaze_h3_frame_settings, Parameter,
    };
    use soyokaze::ffi::versions::quic::soyokaze_varint_encode;

    // RFC 9000 §16: a variable-length integer holds at most 2^62-1.
    const MAXIMUM: u64 = (1 << 62) - 1;

    assert_eq!(take(soyokaze_varint_encode(MAXIMUM)), vec![0xff; 8]);
    assert!(take(soyokaze_varint_encode(MAXIMUM + 1)).is_empty());
    assert!(take(soyokaze_varint_encode(u64::MAX)).is_empty());

    let fits = soyokaze_h3_frame_goaway(MAXIMUM);
    assert!(!fits.is_null());
    unsafe { soyokaze_h3_frame_free(fits) };

    assert!(soyokaze_h3_frame_goaway(MAXIMUM + 1).is_null());
    assert!(soyokaze_h3_frame_cancel_push(u64::MAX).is_null());
    assert!(soyokaze_h3_frame_max_push_id(u64::MAX).is_null());
    assert!(unsafe { soyokaze_h3_frame_push_promise(u64::MAX, ptr::null(), 0) }.is_null());

    let params = [Parameter { id: 0x6, value: 100 }, Parameter { id: 0x1, value: u64::MAX }];
    assert!(unsafe { soyokaze_h3_frame_settings(params.as_ptr(), params.len()) }.is_null());
    let params = [Parameter { id: u64::MAX, value: 0 }];
    assert!(unsafe { soyokaze_h3_frame_settings(params.as_ptr(), params.len()) }.is_null());
}

#[test]
fn a_queue_refused_for_a_null_entry_consumes_nothing() {
    use soyokaze::ffi::codecs::qpack::{
        soyokaze_qpack_decoder_free, soyokaze_qpack_decoder_instruction_encode, soyokaze_qpack_decoder_instruction_free,
        soyokaze_qpack_decoder_instruction_insert_count_increment, soyokaze_qpack_decoder_new, soyokaze_qpack_decoder_queue,
        soyokaze_qpack_encoder_free, soyokaze_qpack_encoder_instruction_duplicate, soyokaze_qpack_encoder_instruction_encode,
        soyokaze_qpack_encoder_instruction_free, soyokaze_qpack_encoder_new, soyokaze_qpack_encoder_queue,
    };

    // "Refused outright when any handle is null, and nothing is consumed
    // then": the handles before the null still belong to the caller, who
    // reads and frees them. Were any taken, both would touch freed memory.
    let encoder = soyokaze_qpack_encoder_new();
    let mut instructions = [soyokaze_qpack_encoder_instruction_duplicate(0), soyokaze_qpack_encoder_instruction_duplicate(1), ptr::null_mut()];
    assert!(!unsafe { soyokaze_qpack_encoder_queue(encoder, instructions.as_mut_ptr(), instructions.len()) });
    for &instruction in &instructions[..2] {
        assert!(!take(unsafe { soyokaze_qpack_encoder_instruction_encode(instruction) }).is_empty());
        unsafe { soyokaze_qpack_encoder_instruction_free(instruction) };
    }
    unsafe { soyokaze_qpack_encoder_free(encoder) };

    let decoder = soyokaze_qpack_decoder_new();
    let mut instructions = [soyokaze_qpack_decoder_instruction_insert_count_increment(1), ptr::null_mut()];
    assert!(!unsafe { soyokaze_qpack_decoder_queue(decoder, instructions.as_mut_ptr(), instructions.len()) });
    assert!(!take(unsafe { soyokaze_qpack_decoder_instruction_encode(instructions[0]) }).is_empty());
    unsafe { soyokaze_qpack_decoder_instruction_free(instructions[0]) };
    unsafe { soyokaze_qpack_decoder_free(decoder) };
}

#[test]
fn a_search_offset_past_the_data_starts_the_search_over() {
    use soyokaze::ffi::versions::h1::soyokaze_h1_field_block_end;

    let data = b"host: a\r\n\r\n";
    let (mut searched, mut fields_end, mut section_end) = (usize::MAX, 0, 0);
    assert!(unsafe { soyokaze_h1_field_block_end(data.as_ptr(), data.len(), &mut searched, &mut fields_end, &mut section_end) });
    assert_eq!((fields_end, section_end), (9, data.len()));

    let mut searched = data.len() + 1;
    assert!(unsafe { soyokaze_h1_field_block_end(data.as_ptr(), data.len(), &mut searched, &mut fields_end, &mut section_end) });
}

#[test]
fn a_server_without_a_request_callback_is_refused() {
    use soyokaze::ffi::api::server::soyokaze_server_run;

    let runtime = soyokaze_runtime_new(1);
    let server = unsafe { soyokaze_server_new(ptr::null()) };
    let port = Port { kind: PortKind::TCP as i32, number: 0, path: ptr::null(), path_len: 0 };

    let without = HandlerCallbacks { context: ptr::null_mut(), on_request: None, accept_websocket: None, on_websocket: None, websocket_any_origin: false };

    for callbacks in [ptr::null(), &without as *const HandlerCallbacks] {
        let mut handle = ptr::null_mut();
        assert_eq!(unsafe { soyokaze_server_serve(runtime, server, callbacks, &port, 1, &mut handle, ptr::null_mut()) }, Status::Invalid);
        assert!(handle.is_null());

        let mut cluster = ptr::null_mut();
        assert_eq!(unsafe { soyokaze_server_run(server, callbacks, &port, 1, 1, &mut cluster, ptr::null_mut()) }, Status::Invalid);
        assert!(cluster.is_null());
    }

    unsafe { soyokaze_server_free(server) };
    unsafe { soyokaze_runtime_free(runtime) };
}

#[test]
fn a_lowercase_append_refuses_a_name_with_uppercase_in_it() {
    use soyokaze::ffi::types::{soyokaze_headers_append_lowercase, soyokaze_headers_free, soyokaze_headers_len, soyokaze_headers_new};
    use soyokaze::ffi::helpers::scan::soyokaze_scan_holds_less;

    let headers = soyokaze_headers_new();
    let (value, value_len) = text("1");
    let (lower, lower_len) = text("x-count");
    let (upper, upper_len) = text("X-Count");
    assert!(unsafe { soyokaze_headers_append_lowercase(headers, lower, lower_len, value, value_len) });
    assert!(!unsafe { soyokaze_headers_append_lowercase(headers, upper, upper_len, value, value_len) });
    assert_eq!(unsafe { soyokaze_headers_len(headers) }, 1);
    unsafe { soyokaze_headers_free(headers) };

    assert_eq!(soyokaze_scan_holds_less(0, 0x81), 0, "a bound the trick cannot answer marks nothing");
    assert_ne!(soyokaze_scan_holds_less(0, 0x80), 0);
}

#[test]
fn an_interrupt_makes_a_waiting_receive_give_up() {
    use soyokaze::ffi::api::client::{
        soyokaze_client_connect, soyokaze_connection_close, soyokaze_connection_free, soyokaze_connection_interrupt,
        soyokaze_connection_receive, ConnectionHandle,
    };

    // A peer that accepts and then says nothing, so a receive waits.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let bound = listener.local_addr().unwrap().port();
    let peer = std::thread::spawn(move || listener.accept().map(|(stream, _)| stream));

    let runtime = soyokaze_runtime_new(1);
    let config = ClientConfig { secure: false, ..ClientConfig::DEFAULT };
    let client = unsafe { soyokaze_client_new(&config) };

    let (host, host_len) = text("127.0.0.1");
    let port = Port { kind: PortKind::TCP as i32, number: bound, path: ptr::null(), path_len: 0 };
    let mut connection: *mut ConnectionHandle = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_client_connect(runtime, client, host, host_len, &port, &mut connection, ptr::null_mut()) }, Status::Ok);
    let _held = peer.join().unwrap().unwrap();

    struct Shared(*mut Runtime, *mut ConnectionHandle);
    unsafe impl Send for Shared {}
    let shared = Shared(runtime, connection);

    let receiving = std::thread::spawn(move || {
        let shared = shared;
        let mut out = ptr::null_mut();
        let began = std::time::Instant::now();
        let status = unsafe { soyokaze_connection_receive(shared.0, shared.1, &mut out, ptr::null_mut()) };
        (status, began.elapsed())
    });

    std::thread::sleep(std::time::Duration::from_millis(200));
    unsafe { soyokaze_connection_interrupt(connection) };

    let (status, waited) = receiving.join().unwrap();
    assert_eq!(status, Status::Closed, "an interrupted receive reports the connection closed");
    assert!(waited < std::time::Duration::from_secs(5), "the receive must give up when interrupted, not when it times out");

    let mut out = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_connection_receive(runtime, connection, &mut out, ptr::null_mut()) }, Status::Closed, "an interrupt stays raised");

    unsafe { soyokaze_connection_interrupt(ptr::null()) };
    unsafe { soyokaze_connection_close(runtime, connection) };
    unsafe { soyokaze_connection_free(connection) };
    unsafe { soyokaze_client_free(client) };
    unsafe { soyokaze_runtime_free(runtime) };
}

#[test]
fn no_callback_is_counted_once_its_server_has_closed() {
    use soyokaze::ffi::api::server::soyokaze_server_callbacks_in_flight;

    let runtime = soyokaze_runtime_new(0);
    let seen = std::sync::atomic::AtomicUsize::new(0);
    let (server, handle, origin) = serve(runtime, echo, &seen as *const _ as *mut c_void);

    let client = unsafe { soyokaze_client_new(&ClientConfig { secure: false, ..ClientConfig::DEFAULT }) };
    let url = format!("{origin}/count");
    let mut response = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_client_get(runtime, client, url.as_ptr(), url.len(), &mut response, ptr::null_mut()) }, Status::Ok);
    unsafe { soyokaze_message_free(response) };

    unsafe { soyokaze_client_free(client) };
    assert_eq!(unsafe { soyokaze_server_handle_close(runtime, handle, -1.0) }, Status::Ok);
    unsafe { soyokaze_server_free(server) };

    // Other tests run servers alongside this one, so the count is only
    // known to settle, not to be zero at any given instant.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while soyokaze_server_callbacks_in_flight() != 0 {
        assert!(std::time::Instant::now() < deadline, "a callback stayed counted after every server closed");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    unsafe { soyokaze_runtime_free(runtime) };
}

/// Answers once `context`, an `AtomicBool`, is raised.
extern "C" fn held(context: *mut c_void, request: *mut Message) -> *mut Message {
    let release = unsafe { &*(context as *const std::sync::atomic::AtomicBool) };
    while !release.load(std::sync::atomic::Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }

    unsafe { soyokaze_message_free(request) };
    unsafe { soyokaze_response_new(200, ptr::null(), 0) }
}

/// Each server counts its own callbacks, and the count outlives the handle:
/// a server closed under a deadline while its callback still runs reads one
/// until the callback returns, while a second, idle server reads zero the
/// whole time — so its callbacks could be let go at once.
#[test]
fn callbacks_are_counted_per_server_past_the_close() {
    use soyokaze::ffi::api::server::{soyokaze_callback_count_free, soyokaze_callback_count_in_flight, soyokaze_server_handle_callbacks};

    let runtime = soyokaze_runtime_new(0);
    let release = Box::leak(Box::new(std::sync::atomic::AtomicBool::new(false)));
    let (busy_server, busy, origin) = serve(runtime, held, release as *const _ as *mut c_void);
    let seen = std::sync::atomic::AtomicUsize::new(0);
    let (idle_server, idle, _) = serve(runtime, echo, &seen as *const _ as *mut c_void);

    let busy_count = unsafe { soyokaze_server_handle_callbacks(busy) };
    let idle_count = unsafe { soyokaze_server_handle_callbacks(idle) };
    assert!(!busy_count.is_null() && !idle_count.is_null());

    let address = origin.trim_start_matches("http://").to_owned();
    let request = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect(address).expect("no connection");
        stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").expect("the request did not go out");
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer);
    });

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while unsafe { soyokaze_callback_count_in_flight(busy_count) } == 0 {
        assert!(std::time::Instant::now() < deadline, "the callback was never counted");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }

    assert_eq!(unsafe { soyokaze_server_handle_close(runtime, busy, 0.1) }, Status::Ok);
    assert_eq!(unsafe { soyokaze_callback_count_in_flight(busy_count) }, 1, "a callback still running after a close under a deadline is still counted");
    assert_eq!(unsafe { soyokaze_callback_count_in_flight(idle_count) }, 0, "another server's callbacks are not this one's");

    release.store(true, std::sync::atomic::Ordering::SeqCst);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while unsafe { soyokaze_callback_count_in_flight(busy_count) } != 0 {
        assert!(std::time::Instant::now() < deadline, "the callback stayed counted after it returned");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }

    let _ = request.join();
    unsafe { soyokaze_callback_count_free(busy_count) };
    unsafe { soyokaze_callback_count_free(idle_count) };
    unsafe { soyokaze_callback_count_in_flight(ptr::null()) };
    assert_eq!(unsafe { soyokaze_server_handle_close(runtime, idle, 1.0) }, Status::Ok);
    unsafe { soyokaze_server_free(busy_server) };
    unsafe { soyokaze_server_free(idle_server) };
    unsafe { soyokaze_runtime_free(runtime) };
}

/// The configuration defaults the C side starts from are the core's, and the
/// fields added later read zero as their default, so a zeroed struct still
/// builds the default server and client.
#[test]
fn newer_config_fields_read_zero_as_their_default() {
    use soyokaze::ffi::api::server::{soyokaze_server_config_default, ServerConfig};

    let server = soyokaze_server_config_default();
    assert_eq!(server.uds_mode, soyokaze::ServerConfig::UDS_MODE);
    let built = unsafe { server.build() }.expect("the default must build");
    let core = soyokaze::ServerConfig::default();
    assert_eq!(built.config.address, core.address);
    assert_eq!(built.config.ipv6_prefix, core.ipv6_prefix);
    assert_eq!(built.config.accept_backoff, core.accept_backoff);
    assert_eq!(built.config.ticket_rotation, core.ticket_rotation);
    assert_eq!(built.config.quic_retry, core.quic_retry, "zero must keep QUIC address validation on");

    let address = "127.0.0.1";
    let tuned = ServerConfig {
        address: soyokaze::ffi::Slice { data: address.as_ptr(), len: address.len() },
        ipv6_prefix: 48,
        accept_backoff_initial: 0.5,
        accept_backoff_maximum: 2.0,
        ticket_rotation: 60.0,
        disable_quic_retry: true,
        ..ServerConfig::DEFAULT
    };
    let built = unsafe { tuned.build() }.expect("a tuned config must build");
    assert_eq!(built.config.address, std::net::IpAddr::from([127, 0, 0, 1]));
    assert_eq!(built.config.ipv6_prefix, 48);
    assert_eq!(built.config.accept_backoff, soyokaze::api::server::AcceptBackoff { initial: 0.5, maximum: 2.0 });
    assert_eq!(built.tickets.rotation(), std::time::Duration::from_secs(60));
    assert!(!built.config.quic_retry);

    let bad = "not an address";
    assert!(unsafe { ServerConfig { address: soyokaze::ffi::Slice { data: bad.as_ptr(), len: bad.len() }, ..ServerConfig::DEFAULT }.build() }.is_none());
    assert!(unsafe { ServerConfig { ipv6_prefix: 129, ..ServerConfig::DEFAULT }.build() }.is_none());

    let client = soyokaze::ffi::api::client::soyokaze_client_config_default();
    assert_eq!(client.max_informational_responses, soyokaze::ClientConfig::MAX_INFORMATIONAL_RESPONSES);
    let zeroed = ClientConfig { max_informational_responses: 0, connection_attempt_delay: 0.0, request_timeout: 2.5, ..ClientConfig::DEFAULT };
    let built = unsafe { zeroed.build() }.expect("a zeroed config must build");
    assert_eq!(built.config.max_informational_responses, soyokaze::ClientConfig::MAX_INFORMATIONAL_RESPONSES);
    assert_eq!(built.config.connection_attempt_delay, soyokaze::ClientConfig::CONNECTION_ATTEMPT_DELAY);
    assert_eq!(built.config.request_timeout, 2.5);

    // Fields added after a release take their default at zero; the pool's
    // own zero (keep forever) is reached through infinity.
    let pooled = ClientConfig { max_redirects: 0, disable_pool: false, pool_idle_per_origin: 0, pool_idle_total: 0, pool_idle_timeout: 0.0, ..ClientConfig::DEFAULT };
    let built = unsafe { pooled.build() }.expect("a zeroed config must build");
    assert_eq!(built.config.pool, soyokaze::api::pool::PoolLimits::default());
    assert_eq!(built.config.max_redirects, 0);

    let tuned = ClientConfig { max_redirects: 4, pool_idle_per_origin: 2, pool_idle_total: 3, pool_idle_timeout: f64::INFINITY, ..ClientConfig::DEFAULT };
    let built = unsafe { tuned.build() }.expect("a tuned config must build");
    assert_eq!(built.config.max_redirects, 4);
    assert_eq!(built.config.pool, soyokaze::api::pool::PoolLimits { per_origin: 2, total: 3, idle_timeout: 0.0 });

    let off = unsafe { ClientConfig { disable_pool: true, ..ClientConfig::DEFAULT }.build() }.expect("a config without a pool must build");
    assert!(!off.pool.enabled());

    let mut tls = soyokaze_tls_config_default();
    assert_eq!(tls.minimum_version, 0x0303);
    tls.minimum_version = 0;
    assert_eq!(unsafe { tls.parse() }.expect("parses").minimum_version, soyokaze::tls::TLSVersion::V1_2);
    tls.minimum_version = 0x0304;
    assert_eq!(unsafe { tls.parse() }.expect("parses").minimum_version, soyokaze::tls::TLSVersion::V1_3);
}

mod streaming {
    //! A body a C caller feeds a piece at a time, and the file server.

    use super::*;
    use soyokaze::ffi::types::{
        soyokaze_body_sender_abort, soyokaze_body_sender_free, soyokaze_body_sender_send, soyokaze_message_body_kind,
        soyokaze_message_set_body_channel, BodyKind,
    };
    use soyokaze::ffi::responses::soyokaze_file_response_serve;
    use soyokaze::types::Body;

    /// The message a handle stands for, taken back from the C side.
    fn adopt(message: *mut Message) -> Message {
        *unsafe { Box::from_raw(message) }
    }

    #[test]
    fn pieces_fed_from_another_thread_make_up_the_body() {
        let response = unsafe { soyokaze_response_new(200, ptr::null(), 0) };
        let sender = unsafe { soyokaze_message_set_body_channel(response, 2, -1) };
        assert!(!sender.is_null());
        assert_eq!(unsafe { soyokaze_message_body_kind(response) }, BodyKind::Stream);
        assert_eq!(unsafe { soyokaze_message_body_len(response) }, -1, "a stream of unknown length has none to report");

        let address = sender as usize;
        let producer = std::thread::spawn(move || {
            let sender = address as *mut soyokaze::types::BodySender;
            for piece in [&b"one "[..], b"two ", b"three"] {
                let status = unsafe { soyokaze_body_sender_send(sender, piece.as_ptr(), piece.len(), ptr::null_mut()) };
                assert_eq!(status, Status::Ok);
            }
            unsafe { soyokaze_body_sender_free(sender) };
        });

        let message = adopt(response);
        let runtime = tokio::runtime::Builder::new_current_thread().build().expect("no runtime");
        let body = runtime.block_on(message.body.expect("the body went missing").into_bytes()).expect("the stream did not read");
        producer.join().expect("the producer panicked");

        assert_eq!(&body[..], b"one two three");
    }

    #[test]
    fn an_aborted_body_fails_rather_than_ending() {
        let response = unsafe { soyokaze_response_new(200, ptr::null(), 0) };
        let sender = unsafe { soyokaze_message_set_body_channel(response, 1, -1) };

        let address = sender as usize;
        let producer = std::thread::spawn(move || {
            let sender = address as *mut soyokaze::types::BodySender;
            let piece = b"partial";
            assert_eq!(unsafe { soyokaze_body_sender_send(sender, piece.as_ptr(), piece.len(), ptr::null_mut()) }, Status::Ok);
            let (reason, reason_len) = text("the producer failed");
            unsafe { soyokaze_body_sender_abort(sender, reason, reason_len) };
        });

        let message = adopt(response);
        let runtime = tokio::runtime::Builder::new_current_thread().build().expect("no runtime");
        let read = runtime.block_on(message.body.expect("the body went missing").into_bytes());
        producer.join().expect("the producer panicked");

        assert!(read.is_err(), "an aborted body must not read as complete");
    }

    #[test]
    fn a_stream_nobody_reads_reports_closed() {
        let response = unsafe { soyokaze_response_new(200, ptr::null(), 0) };
        let sender = unsafe { soyokaze_message_set_body_channel(response, 1, -1) };
        unsafe { soyokaze_message_free(response) };

        let mut error: *mut ErrorHandle = ptr::null_mut();
        let piece = b"lost";
        let status = unsafe { soyokaze_body_sender_send(sender, piece.as_ptr(), piece.len(), &mut error) };
        assert_eq!(status, Status::Closed, "a producer must learn that nothing will read what it sends");
        unsafe { soyokaze_error_free(error) };
        unsafe { soyokaze_body_sender_free(sender) };
    }

    #[test]
    fn null_handles_are_refused() {
        assert!(unsafe { soyokaze_message_set_body_channel(ptr::null_mut(), 1, -1) }.is_null());
        assert_eq!(unsafe { soyokaze_body_sender_send(ptr::null(), ptr::null(), 0, ptr::null_mut()) }, Status::Invalid);
        unsafe { soyokaze_body_sender_free(ptr::null_mut()) };
        unsafe { soyokaze_body_sender_abort(ptr::null_mut(), ptr::null(), 0) };
    }

    #[test]
    fn the_file_server_answers_a_range() {
        let path = std::env::temp_dir().join(format!("soyokaze-ffi-serve-{}", std::process::id()));
        std::fs::write(&path, b"0123456789").expect("the fixture did not write");
        let path_text = path.to_string_lossy().into_owned();

        let runtime = soyokaze_runtime_new(1);
        let (target, target_len) = text("/file");
        let request = unsafe { soyokaze_message_request(Method::GET as i32, target, target_len, Version::V1_1 as i32) };
        let (name, name_len) = text("range");
        let (value, value_len) = text("bytes=2-4");
        assert!(unsafe { soyokaze_message_append_header(request, name, name_len, value, value_len) });

        let (file, file_len) = text(&path_text);
        let response = unsafe { soyokaze_file_response_serve(runtime, request, file, file_len) };
        assert!(!response.is_null());

        let response = adopt(response);
        assert_eq!(response.status_code, Some(206));
        assert_eq!(response.headers.get("content-range"), Some("bytes 2-4/10"));
        assert!(matches!(response.body, Some(Body::Stream(_))), "the file must be streamed, not read in");

        assert!(unsafe { soyokaze_file_response_serve(runtime, ptr::null(), file, file_len) }.is_null());

        unsafe { soyokaze_message_free(request) };
        unsafe { soyokaze_runtime_free(runtime) };
        let _ = std::fs::remove_file(&path);
    }
}

#[test]
fn a_c_handler_refuses_foreign_origins_unless_it_takes_the_decision() {
    use soyokaze::ffi::api::server::{CallbackHandler, CallbackCount};

    let count = CallbackCount::new();
    let limits = soyokaze::websocket::WebSocketLimits::default();

    let mut callbacks = handler(echo, None, ptr::null_mut());
    let guarded = unsafe { CallbackHandler::of(&callbacks, limits, &count) }.expect("the callbacks are usable");
    assert_eq!(guarded.limits.origins, Some(soyokaze::websocket::Origins::SAME_ORIGIN), "zero keeps the same-origin default");

    callbacks.websocket_any_origin = true;
    let open = unsafe { CallbackHandler::of(&callbacks, limits, &count) }.expect("the callbacks are usable");
    assert_eq!(open.limits.origins, None, "the handler takes the origin decision itself");
}

#[test]
fn the_c_same_origin_check_reads_the_request_and_its_transport() {
    use soyokaze::ffi::websocket::soyokaze_websocket_same_origin;

    let key = soyokaze::websocket::Upgrade::nonce().expect("no randomness was available");
    let mut request = soyokaze::websocket::Upgrade::request("example.test", "/chat", &key, Version::V1_1);
    request.headers.append("origin", "http://example.test");

    assert!(unsafe { soyokaze_websocket_same_origin(&request) });

    request.security.secure = true;
    assert!(!unsafe { soyokaze_websocket_same_origin(&request) }, "over TLS the page must be https");

    assert!(!unsafe { soyokaze_websocket_same_origin(ptr::null()) });
}

#[test]
fn the_c_defaults_bound_connections_and_requests() {
    let limits = soyokaze::ffi::api::server::soyokaze_server_limits_default();
    assert_eq!(limits.max_connections, soyokaze::ServerLimits::MAX_CONNECTIONS);
    assert_eq!(limits.max_connections_per_ip, soyokaze::ServerLimits::MAX_CONNECTIONS_PER_IP);

    let client = soyokaze::ffi::api::client::soyokaze_client_config_default();
    assert_eq!(client.request_timeout, soyokaze::ClientConfig::REQUEST_TIMEOUT);
}

/// `quic_ack_hold` was added after a release, so a zero in the C struct takes
/// the default, and "send at once" is said with a negative value — and comes
/// back that way.
#[test]
fn the_acknowledgement_hold_crosses_with_zero_as_its_default() {
    let mut limits = soyokaze_limits_default();
    assert_eq!(limits.quic_ack_hold, soyokaze::Limits::default().quic_ack_hold);

    limits.quic_ack_hold = 0.0;
    assert_eq!(limits.parse().quic_ack_hold, soyokaze::Limits::default().quic_ack_hold, "zero takes the default");

    limits.quic_ack_hold = -1.0;
    assert_eq!(limits.parse().quic_ack_hold, 0.0, "a negative value sends at once");
    assert!(soyokaze::ffi::types::Limits::build(&limits.parse()).quic_ack_hold < 0.0, "and is said the same way going back");

    limits.quic_ack_hold = 0.003;
    assert_eq!(limits.parse().quic_ack_hold, 0.003);
}
