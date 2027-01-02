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

/// The changed calls, declared as C sees them: raw pointers throughout.
#[allow(dead_code, unused_imports, improper_ctypes, clippy::all)]
mod c {
    pub use soyokaze::ffi::*;
    pub mod types {
        use bytes::Bytes;
        use soyokaze::errors::Error;
        use soyokaze::ffi::errors::{ErrorHandle, Status};
        pub use soyokaze::ffi::types::*;
        use soyokaze::ffi::{Buffer, Runtime, Slice};
        use soyokaze::types::{Body, BodySender, BodyStream, Message, Method, Role, URL, Version};
        unsafe extern "C" {
            pub fn soyokaze_alpn_negotiated(
                alpn: *const u8,
                alpn_len: usize,
                versions: *const i32,
                count: usize,
                out: *mut Version,
                error: *mut *mut ErrorHandle,
            ) -> Status;
            pub fn soyokaze_body_sender_send(sender: *const BodySender, data: *const u8, data_len: usize, error: *mut *mut ErrorHandle) -> Status;
            pub fn soyokaze_body_sender_set_trailers(sender: *const BodySender, trailers: *const Headers, error: *mut *mut ErrorHandle) -> Status;
            pub fn soyokaze_headers_absent(headers: *const Headers, name: *const u8, name_len: usize) -> bool;
            pub fn soyokaze_headers_append(headers: *mut Headers, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool;
            pub fn soyokaze_headers_append_lowercase(headers: *mut Headers, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool;
            pub fn soyokaze_headers_contains(headers: *const Headers, name: *const u8, name_len: usize) -> bool;
            pub fn soyokaze_headers_get(headers: *const Headers, name: *const u8, name_len: usize) -> Slice;
            pub fn soyokaze_headers_get_all(headers: *const Headers, name: *const u8, name_len: usize, index: usize) -> Slice;
            pub fn soyokaze_headers_get_all_count(headers: *const Headers, name: *const u8, name_len: usize) -> usize;
            pub fn soyokaze_headers_get_all_bytes(headers: *const Headers, name: *const u8, name_len: usize, index: usize) -> Slice;
            pub fn soyokaze_headers_get_all_bytes_count(headers: *const Headers, name: *const u8, name_len: usize) -> usize;
            pub fn soyokaze_headers_get_bytes(headers: *const Headers, name: *const u8, name_len: usize) -> Slice;
            pub fn soyokaze_headers_is_empty(headers: *const Headers) -> bool;
            pub fn soyokaze_headers_len(headers: *const Headers) -> usize;
            pub fn soyokaze_headers_name(headers: *const Headers, index: usize) -> Slice;
            pub fn soyokaze_headers_prepend(headers: *mut Headers, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool;
            pub fn soyokaze_headers_remove(headers: *mut Headers, name: *const u8, name_len: usize) -> bool;
            pub fn soyokaze_headers_set(headers: *mut Headers, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool;
            pub fn soyokaze_headers_value(headers: *const Headers, index: usize) -> Slice;
            pub fn soyokaze_message_accepted(message: *const Message) -> i32;
            pub fn soyokaze_message_append_header(message: *mut Message, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool;
            pub fn soyokaze_message_append_trailer(message: *mut Message, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool;
            pub fn soyokaze_message_body(runtime: *const Runtime, message: *const Message, out: *mut Buffer, error: *mut *mut ErrorHandle) -> Status;
            pub fn soyokaze_message_body_inline(message: *const Message) -> Slice;
            pub fn soyokaze_message_body_is_empty(message: *const Message) -> bool;
            pub fn soyokaze_message_body_kind(message: *const Message) -> BodyKind;
            pub fn soyokaze_message_body_len(message: *const Message) -> i64;
            pub fn soyokaze_message_body_path(message: *const Message) -> Slice;
            pub fn soyokaze_message_clear_body(message: *mut Message) -> bool;
            pub fn soyokaze_message_client(message: *const Message) -> Buffer;
            pub fn soyokaze_message_compress(message: *mut Message, accepted: i32, error: *mut *mut ErrorHandle) -> Status;
            pub fn soyokaze_message_compress_with(
                message: *mut Message,
                accepted: i32,
                settings: *const crate::c::codecs::compression::EncoderSettings,
                error: *mut *mut ErrorHandle,
            ) -> Status;
            pub fn soyokaze_message_compression(message: *const Message) -> i32;
            pub fn soyokaze_message_connection_id(message: *const Message) -> Slice;
            pub fn soyokaze_message_decompress(message: *mut Message, max: u64, error: *mut *mut ErrorHandle) -> Status;
            pub fn soyokaze_message_early_data(message: *const Message) -> bool;
            pub fn soyokaze_message_header(message: *const Message, name: *const u8, name_len: usize) -> Slice;
            pub fn soyokaze_message_header_bytes(message: *const Message, name: *const u8, name_len: usize) -> Slice;
            pub fn soyokaze_message_header_count(message: *const Message) -> usize;
            pub fn soyokaze_message_trailer_bytes(message: *const Message, name: *const u8, name_len: usize) -> Slice;
            pub fn soyokaze_message_header_name(message: *const Message, index: usize) -> Slice;
            pub fn soyokaze_message_header_value(message: *const Message, index: usize) -> Slice;
            pub fn soyokaze_message_headers(message: *mut Message) -> *mut Headers;
            pub fn soyokaze_message_is_compressed(message: *const Message) -> bool;
            pub fn soyokaze_message_is_informational(message: *const Message) -> bool;
            pub fn soyokaze_message_is_request(message: *const Message) -> bool;
            pub fn soyokaze_message_is_response(message: *const Message) -> bool;
            pub fn soyokaze_message_materialize(runtime: *const Runtime, message: *mut Message, error: *mut *mut ErrorHandle) -> Status;
            pub fn soyokaze_message_method(message: *const Message) -> i32;
            pub fn soyokaze_message_method_name(message: *const Message) -> Slice;
            pub fn soyokaze_message_set_method_name(message: *mut Message, name: *const u8, name_len: usize) -> bool;
            pub fn soyokaze_request_new_named(method: *const u8, method_len: usize, target: *const u8, target_len: usize) -> *mut Message;
            pub fn soyokaze_method_parse(name: *const u8, name_len: usize) -> i32;
            pub fn soyokaze_message_next_body_piece(
                runtime: *const Runtime,
                message: *mut Message,
                out: *mut Buffer,
                ended: *mut bool,
                error: *mut *mut ErrorHandle,
            ) -> Status;
            pub fn soyokaze_message_opens_tunnel(message: *const Message, method: i32) -> bool;
            pub fn soyokaze_message_quic(message: *const Message) -> bool;
            pub fn soyokaze_message_quic_version(message: *const Message) -> i64;
            pub fn soyokaze_message_remove_header(message: *mut Message, name: *const u8, name_len: usize) -> bool;
            pub fn soyokaze_message_remove_trailer(message: *mut Message, name: *const u8, name_len: usize) -> bool;
            pub fn soyokaze_message_secure(message: *const Message) -> bool;
            pub fn soyokaze_message_set_body_channel(message: *mut Message, capacity: usize, length: i64) -> *mut BodySender;
            pub fn soyokaze_message_set_body_data(message: *mut Message, data: *const u8, data_len: usize) -> bool;
            pub fn soyokaze_message_set_body_file(message: *mut Message, path: *const u8, path_len: usize) -> bool;
            pub fn soyokaze_message_set_body_text(message: *mut Message, text: *const u8, text_len: usize) -> bool;
            pub fn soyokaze_message_set_compression(message: *mut Message, compression: i32) -> bool;
            pub fn soyokaze_message_set_connection_id(message: *mut Message, id: *const u8, id_len: usize) -> bool;
            pub fn soyokaze_message_set_header(message: *mut Message, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool;
            pub fn soyokaze_message_set_method(message: *mut Message, method: i32) -> bool;
            pub fn soyokaze_message_set_secure(message: *mut Message, secure: bool) -> bool;
            pub fn soyokaze_message_set_status_code(message: *mut Message, status_code: i32) -> bool;
            pub fn soyokaze_message_set_stream_id(message: *mut Message, stream_id: i64) -> bool;
            pub fn soyokaze_message_set_target(message: *mut Message, target: *const u8, target_len: usize) -> bool;
            pub fn soyokaze_message_set_trailer(message: *mut Message, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool;
            pub fn soyokaze_message_set_version(message: *mut Message, version: i32) -> bool;
            pub fn soyokaze_message_status_code(message: *const Message) -> i32;
            pub fn soyokaze_message_stream_id(message: *const Message) -> i64;
            pub fn soyokaze_message_target(message: *const Message) -> Slice;
            pub fn soyokaze_message_tls(message: *const Message) -> bool;
            pub fn soyokaze_message_tls_cipher(message: *const Message) -> i32;
            pub fn soyokaze_message_tls_group(message: *const Message) -> i32;
            pub fn soyokaze_message_tls_version(message: *const Message) -> i32;
            pub fn soyokaze_message_trailer(message: *const Message, name: *const u8, name_len: usize) -> Slice;
            pub fn soyokaze_message_trailer_count(message: *const Message) -> usize;
            pub fn soyokaze_message_trailer_name(message: *const Message, index: usize) -> Slice;
            pub fn soyokaze_message_trailer_value(message: *const Message, index: usize) -> Slice;
            pub fn soyokaze_message_trailers(message: *mut Message) -> *mut Headers;
            pub fn soyokaze_message_version(message: *const Message) -> Version;
            pub fn soyokaze_port_carries(port: *const Port, version: i32) -> bool;
            pub fn soyokaze_port_offers(port: *const Port, versions: *const i32, count: usize, out: *mut Version) -> usize;
            pub fn soyokaze_port_transport(port: *const Port) -> TransportKind;
            pub fn soyokaze_url_authority(url: *const URL) -> Buffer;
            pub fn soyokaze_url_host(url: *const URL) -> Slice;
            pub fn soyokaze_url_is_secure(url: *const URL) -> bool;
            pub fn soyokaze_url_parse(url: *const u8, url_len: usize, out: *mut *mut URL, error: *mut *mut ErrorHandle) -> Status;
            pub fn soyokaze_url_port(url: *const URL) -> u16;
            pub fn soyokaze_url_scheme(url: *const URL) -> Slice;
            pub fn soyokaze_url_target(url: *const URL) -> Slice;
        }
    }
    pub mod cookies {
        use soyokaze::cookies::{Cookie, CookieJar, SetCookie};
        pub use soyokaze::ffi::cookies::*;
        use soyokaze::ffi::errors::{ErrorHandle, Status};
        use soyokaze::ffi::types::Limits;
        use soyokaze::ffi::{Buffer, Slice};
        use soyokaze::types::URL;
        unsafe extern "C" {
            pub fn soyokaze_cookie_append(cookie: *mut Cookie, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool;
            pub fn soyokaze_cookie_build(cookie: *const Cookie) -> Buffer;
            pub fn soyokaze_cookie_count(cookie: *const Cookie) -> usize;
            pub fn soyokaze_cookie_get(cookie: *const Cookie, name: *const u8, name_len: usize) -> Slice;
            pub fn soyokaze_cookie_parse_bytes(value: *const u8, value_len: usize) -> *mut Cookie;
            pub fn soyokaze_cookie_name(cookie: *const Cookie, index: usize) -> Slice;
            pub fn soyokaze_cookie_value(cookie: *const Cookie, index: usize) -> Slice;
            pub fn soyokaze_cookiejar_cookie(jar: *const CookieJar, url: *const URL) -> Buffer;
            pub fn soyokaze_cookiejar_count(jar: *const CookieJar) -> usize;
            pub fn soyokaze_cookiejar_entry(jar: *const CookieJar, index: usize, out: *mut StoredCookie, storage: *mut Buffer) -> bool;
            pub fn soyokaze_cookiejar_is_public_suffix(jar: *const CookieJar, domain: *const u8, domain_len: usize) -> bool;
            pub fn soyokaze_cookiejar_learn(jar: *const CookieJar, url: *const URL, values: *const Slice, value_count: usize) -> bool;
            pub fn soyokaze_cookiejar_max_cookies(jar: *const CookieJar) -> u32;
            pub fn soyokaze_cookiejar_max_cookies_per_domain(jar: *const CookieJar) -> u16;
            pub fn soyokaze_cookiejar_new(limits: *const Limits) -> *mut CookieJar;
            pub fn soyokaze_cookiejar_prune(jar: *const CookieJar);
            pub fn soyokaze_cookiejar_set_public_suffixes(jar: *const CookieJar, text: *const u8, text_len: usize) -> bool;
            pub fn soyokaze_setcookie_age(text: *const u8, text_len: usize, out: *mut i64) -> bool;
            pub fn soyokaze_setcookie_build(cookie: *const SetCookie, out: *mut Buffer, error: *mut *mut ErrorHandle) -> Status;
            pub fn soyokaze_setcookie_domain(cookie: *const SetCookie) -> Slice;
            pub fn soyokaze_setcookie_expires(cookie: *const SetCookie) -> Slice;
            pub fn soyokaze_setcookie_httponly(cookie: *const SetCookie) -> bool;
            pub fn soyokaze_setcookie_max_age(cookie: *const SetCookie, out: *mut i64) -> bool;
            pub fn soyokaze_setcookie_name(cookie: *const SetCookie) -> Slice;
            pub fn soyokaze_setcookie_parse(value: *const u8, value_len: usize, out: *mut *mut SetCookie, error: *mut *mut ErrorHandle) -> Status;
            pub fn soyokaze_setcookie_path(cookie: *const SetCookie) -> Slice;
            pub fn soyokaze_setcookie_samesite(cookie: *const SetCookie) -> i32;
            pub fn soyokaze_setcookie_secure(cookie: *const SetCookie) -> bool;
            pub fn soyokaze_setcookie_set_domain(cookie: *mut SetCookie, value: *const u8, value_len: usize) -> bool;
            pub fn soyokaze_setcookie_set_expires(cookie: *mut SetCookie, value: *const u8, value_len: usize) -> bool;
            pub fn soyokaze_setcookie_set_httponly(cookie: *mut SetCookie, http_only: bool) -> bool;
            pub fn soyokaze_setcookie_set_max_age(cookie: *mut SetCookie, present: bool, max_age: i64) -> bool;
            pub fn soyokaze_setcookie_set_path(cookie: *mut SetCookie, value: *const u8, value_len: usize) -> bool;
            pub fn soyokaze_setcookie_set_samesite(cookie: *mut SetCookie, same_site: i32) -> bool;
            pub fn soyokaze_setcookie_set_secure(cookie: *mut SetCookie, secure: bool) -> bool;
            pub fn soyokaze_setcookie_set_value(cookie: *mut SetCookie, value: *const u8, value_len: usize) -> bool;
            pub fn soyokaze_setcookie_value(cookie: *const SetCookie) -> Slice;
        }
    }
    pub mod finalizer {
        pub use soyokaze::ffi::finalizer::*;
        use soyokaze::ffi::{Buffer, Slice};
        use soyokaze::types::Message;
        unsafe extern "C" {
            pub fn soyokaze_date_cache_now(cache: *const DateCache) -> Buffer;
            pub fn soyokaze_message_finalize_request(message: *mut Message, authority: *const u8, authority_len: usize) -> bool;
            pub fn soyokaze_message_finalize_response(message: *mut Message, cache: *const DateCache, hsts: *const soyokaze::ffi::hsts::HSTSPolicy) -> bool;
            pub fn soyokaze_request_finalizer_authority(finalizer: *const RequestFinalizer) -> Slice;
            pub fn soyokaze_request_finalizer_finalize(finalizer: *const RequestFinalizer, role: i32, message: *mut Message) -> bool;
            pub fn soyokaze_request_finalizer_finalize_with(
                finalizer: *const RequestFinalizer,
                role: i32,
                content_codings: bool,
                message: *mut Message,
            ) -> bool;
            pub fn soyokaze_response_finalizer_finalize(finalizer: *const ResponseFinalizer, role: i32, secure: bool, message: *mut Message) -> bool;
            pub fn soyokaze_response_finalizer_new(hsts: *const soyokaze::ffi::hsts::HSTSPolicy) -> *mut ResponseFinalizer;
        }
    }
    pub mod hsts {
        pub use soyokaze::ffi::hsts::*;
        use soyokaze::ffi::types::Limits;
        use soyokaze::ffi::{Buffer, Slice};
        use soyokaze::hsts::HSTSStore;
        use std::time::Instant;
        unsafe extern "C" {
            pub fn soyokaze_hsts_policy_build(policy: *const HSTSPolicy) -> Buffer;
            pub fn soyokaze_hsts_policy_parse(value: *const u8, value_len: usize, out: *mut HSTSPolicy) -> bool;
            pub fn soyokaze_hsts_store_is_known_host(store: *const HSTSStore, host: *const u8, host_len: usize) -> bool;
            pub fn soyokaze_hsts_store_learn(
                store: *const HSTSStore,
                host: *const u8,
                host_len: usize,
                header: *const u8,
                header_len: usize,
                secure: bool,
            ) -> bool;
            pub fn soyokaze_hsts_store_len(store: *const HSTSStore) -> usize;
            pub fn soyokaze_hsts_store_max_entries(store: *const HSTSStore) -> u32;
            pub fn soyokaze_hsts_store_new(limits: *const Limits) -> *mut HSTSStore;
            pub fn soyokaze_hsts_store_prune(store: *const HSTSStore);
        }
    }
    pub mod responses {
        use bytes::Bytes;
        use soyokaze::cookies::SetCookie;
        use soyokaze::ffi::Slice;
        use soyokaze::ffi::errors::{ErrorHandle, Status};
        pub use soyokaze::ffi::responses::*;
        use soyokaze::responses::{FileResponse, HTMLResponse, JSONResponse, MarkdownResponse, PlainTextResponse, RedirectResponse};
        use soyokaze::types::{Body, Message, Response, Version};
        unsafe extern "C" {
            pub fn soyokaze_file_response_serve(
                runtime: *const soyokaze::ffi::Runtime,
                request: *const Message,
                path: *const u8,
                path_len: usize,
            ) -> *mut Message;
            pub fn soyokaze_message_delete_cookie(message: *mut Message, cookie: *const SetCookie, error: *mut *mut ErrorHandle) -> Status;
            pub fn soyokaze_message_set_cookie(message: *mut Message, cookie: *const SetCookie, error: *mut *mut ErrorHandle) -> Status;
            pub fn soyokaze_response_upgrade_required(request: *const Message, version: i32, protocol: *const u8, protocol_len: usize) -> *mut Message;
        }
    }
    pub mod websocket {
        use soyokaze::ffi::errors::{ErrorHandle, Status};
        pub use soyokaze::ffi::websocket::*;
        use soyokaze::ffi::{Buffer, Interrupt, Slice};
        use soyokaze::types::{ConnectionID, Role};
        use soyokaze::versions::connection::Transport;
        use soyokaze::websocket::{CloseCode, Frame, Opcode, WebSocketConnection, WebSocketReader, WebSocketWriter};
        unsafe extern "C" {
            pub fn soyokaze_websocket_forbidden(request: *const soyokaze::types::Message, version: i32) -> *mut soyokaze::types::Message;
            pub fn soyokaze_websocket_frame_decode(
                data: *const u8,
                data_len: usize,
                out: *mut FrameHead,
                payload: *mut Buffer,
                read: *mut usize,
                error: *mut *mut ErrorHandle,
            ) -> Status;
            pub fn soyokaze_websocket_frame_head(data: *const u8, data_len: usize, out: *mut FrameHead, error: *mut *mut ErrorHandle) -> Status;
            pub fn soyokaze_websocket_limits_of(limits: *const soyokaze::ffi::types::Limits) -> WebSocketLimits;
            pub fn soyokaze_websocket_origin_allowed(
                request: *const soyokaze::types::Message,
                origins: *const Slice,
                origin_count: usize,
                absent: bool,
            ) -> bool;
            pub fn soyokaze_websocket_receive(
                socket: *mut WebSocket,
                fin: *mut bool,
                opcode: *mut u8,
                out: *mut Buffer,
                error: *mut *mut ErrorHandle,
            ) -> Status;
            pub fn soyokaze_websocket_receive_message(socket: *mut WebSocket, opcode: *mut u8, out: *mut Buffer, error: *mut *mut ErrorHandle) -> Status;
            pub fn soyokaze_websocket_refusal(request: *const soyokaze::types::Message, version: i32) -> *mut soyokaze::types::Message;
            pub fn soyokaze_websocket_requested(request: *const soyokaze::types::Message) -> bool;
            pub fn soyokaze_websocket_same_origin(request: *const soyokaze::types::Message) -> bool;
            pub fn soyokaze_websocket_send(
                socket: *mut WebSocket,
                fin: bool,
                opcode: u8,
                payload: *const u8,
                payload_len: usize,
                error: *mut *mut ErrorHandle,
            ) -> Status;
            pub fn soyokaze_websocket_send_message(
                socket: *mut WebSocket,
                opcode: u8,
                payload: *const u8,
                payload_len: usize,
                error: *mut *mut ErrorHandle,
            ) -> Status;
            pub fn soyokaze_websocket_token_present(
                headers: *const soyokaze::types::Headers,
                name: *const u8,
                name_len: usize,
                token: *const u8,
                token_len: usize,
            ) -> bool;
            pub fn soyokaze_websocket_verify(request: *const soyokaze::types::Message, error: *mut *mut ErrorHandle) -> Status;
            pub fn soyokaze_websocket_verify_connect_request(request: *const soyokaze::types::Message, error: *mut *mut ErrorHandle) -> Status;
            pub fn soyokaze_websocket_verify_connect_response(response: *const soyokaze::types::Message, error: *mut *mut ErrorHandle) -> Status;
            pub fn soyokaze_websocket_verify_upgrade_request(
                request: *const soyokaze::types::Message,
                key: *mut Buffer,
                error: *mut *mut ErrorHandle,
            ) -> Status;
            pub fn soyokaze_websocket_verify_upgrade_response(
                response: *const soyokaze::types::Message,
                key: *const u8,
                key_len: usize,
                error: *mut *mut ErrorHandle,
            ) -> Status;
        }
    }
    pub mod errors {
        use soyokaze::errors::Error;
        use soyokaze::ffi::Slice;
        pub use soyokaze::ffi::errors::*;
        unsafe extern "C" {
            pub fn soyokaze_error_code(error: *const ErrorHandle) -> i64;
            pub fn soyokaze_error_message(error: *const ErrorHandle) -> Slice;
            pub fn soyokaze_error_reason(error: *const ErrorHandle) -> Slice;
            pub fn soyokaze_error_status(error: *const ErrorHandle) -> Status;
            pub fn soyokaze_error_stream_id(error: *const ErrorHandle) -> i64;
        }
    }
    pub mod tls {
        use soyokaze::ffi::errors::{ErrorHandle, Status};
        pub use soyokaze::ffi::tls::*;
        use soyokaze::ffi::{Buffer, Slice};
        use soyokaze::tls::{ECHConfigList, ECHKeys, Identity};
        unsafe extern "C" {
            pub fn soyokaze_ech_config_list_count(list: *const ECHConfigList) -> usize;
            pub fn soyokaze_ech_config_list_parse(data: *const u8, data_len: usize, out: *mut *mut ECHConfigList, error: *mut *mut ErrorHandle) -> Status;
            pub fn soyokaze_ech_config_maximum_name_length(list: *const ECHConfigList, index: usize) -> i32;
            pub fn soyokaze_ech_config_public_name(list: *const ECHConfigList, index: usize) -> Slice;
            pub fn soyokaze_ech_config_version(list: *const ECHConfigList, index: usize) -> u16;
            pub fn soyokaze_ech_keys_config(keys: *const ECHKeys) -> Slice;
            pub fn soyokaze_ech_keys_config_list(keys: *const ECHKeys) -> Buffer;
            pub fn soyokaze_ech_keys_generate(
                public_name: *const u8,
                public_name_len: usize,
                config_id: u8,
                out: *mut *mut ECHKeys,
                error: *mut *mut ErrorHandle,
            ) -> Status;
            pub fn soyokaze_ech_keys_private_key(keys: *const ECHKeys) -> Slice;
            pub fn soyokaze_identity_certificate(identity: *const Identity, index: usize) -> Buffer;
            pub fn soyokaze_identity_certificate_count(identity: *const Identity) -> isize;
            pub fn soyokaze_identity_from_pkcs12(
                data: *const u8,
                data_len: usize,
                passphrase: *const u8,
                passphrase_len: usize,
                out: *mut *mut Identity,
                error: *mut *mut ErrorHandle,
            ) -> Status;
            pub fn soyokaze_identity_private_key(identity: *const Identity) -> Buffer;
            pub fn soyokaze_message_security(message: *const soyokaze::types::Message) -> Security;
            pub fn soyokaze_security_apply(security: *const Security, message: *mut soyokaze::types::Message) -> bool;
        }
    }
    pub mod codecs {
        pub use soyokaze::ffi::codecs::*;
        pub mod huffman {
            pub use soyokaze::ffi::codecs::huffman::*;
            use soyokaze::ffi::{Buffer, Slice};
            unsafe extern "C" {
                pub fn soyokaze_huffman_decode(data: *const u8, data_len: usize, out: *mut Buffer, error: *mut DecodeError) -> bool;
            }
        }
        pub mod compression {
            use soyokaze::codecs::compression::{Coding, Compression};
            pub use soyokaze::ffi::codecs::compression::*;
            use soyokaze::ffi::errors::{ErrorHandle, Status};
            use soyokaze::ffi::{Buffer, Slice};
            use soyokaze::types::Headers;
            unsafe extern "C" {
                pub fn soyokaze_compression_accepted(headers: *const Headers) -> i32;
                pub fn soyokaze_compression_applied(headers: *const Headers) -> i32;
                pub fn soyokaze_compression_decode(
                    compression: i32,
                    data: *const u8,
                    data_len: usize,
                    max: u64,
                    out: *mut Buffer,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_compression_encode(
                    compression: i32,
                    data: *const u8,
                    data_len: usize,
                    out: *mut Buffer,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_compression_encode_with(
                    compression: i32,
                    data: *const u8,
                    data_len: usize,
                    settings: *const EncoderSettings,
                    out: *mut Buffer,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_compression_encoded(headers: *const Headers) -> bool;
            }
        }
        pub mod base64 {
            pub use soyokaze::ffi::codecs::base64::*;
            use soyokaze::ffi::{Buffer, Slice};
            unsafe extern "C" {
                pub fn soyokaze_base64_decode(text: *const u8, text_len: usize, out: *mut Buffer, error: *mut DecodeError, detail: *mut u64) -> bool;
                pub fn soyokaze_base64_sextets(group: *const u8, group_len: usize, out: *mut u32, error: *mut DecodeError, detail: *mut u64) -> bool;
            }
        }
        pub mod hpack {
            use soyokaze::codecs::hpack::{Decoder, DynamicTable, Encoder, StaticTable};
            use soyokaze::ffi::codecs::fields::{Field, Fields};
            pub use soyokaze::ffi::codecs::hpack::*;
            use soyokaze::ffi::errors::{ErrorHandle, Status};
            use soyokaze::ffi::{Buffer, Slice};
            unsafe extern "C" {
                pub fn soyokaze_hpack_decode(
                    decoder: *mut Decoder,
                    block: *const u8,
                    block_len: usize,
                    out: *mut *mut Fields,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_hpack_decoder_resolve(decoder: *const Decoder, index: u64, name: *mut Slice, value: *mut Slice) -> bool;
                pub fn soyokaze_hpack_decoder_set_max_capacity(decoder: *mut Decoder, max_capacity: usize) -> bool;
                pub fn soyokaze_hpack_decoder_set_max_decoded_size(decoder: *mut Decoder, max_size: usize) -> bool;
                pub fn soyokaze_hpack_decoder_table(decoder: *const Decoder) -> *const DynamicTable;
                pub fn soyokaze_hpack_encode(encoder: *mut Encoder, fields: *const Field, field_count: usize) -> Buffer;
                pub fn soyokaze_hpack_encode_field(encoder: *mut Encoder, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> Buffer;
                pub fn soyokaze_hpack_encode_fields(encoder: *mut Encoder, fields: *const Fields) -> Buffer;
                pub fn soyokaze_hpack_encoder_capacity_limit(encoder: *const Encoder) -> usize;
                pub fn soyokaze_hpack_encoder_max_capacity(encoder: *const Encoder) -> usize;
                pub fn soyokaze_hpack_encoder_reference(
                    encoder: *const Encoder,
                    name: *const u8,
                    name_len: usize,
                    value: *const u8,
                    value_len: usize,
                    out: *mut usize,
                    exact: *mut bool,
                ) -> bool;
                pub fn soyokaze_hpack_encoder_set_capacity_limit(encoder: *mut Encoder, capacity_limit: usize) -> bool;
                pub fn soyokaze_hpack_encoder_set_max_capacity(encoder: *mut Encoder, max_capacity: usize) -> bool;
                pub fn soyokaze_hpack_encoder_table(encoder: *const Encoder) -> *const DynamicTable;
                pub fn soyokaze_hpack_static_find(
                    name: *const u8,
                    name_len: usize,
                    value: *const u8,
                    value_len: usize,
                    out: *mut usize,
                    exact: *mut bool,
                ) -> bool;
                pub fn soyokaze_hpack_table_capacity(table: *const DynamicTable) -> usize;
                pub fn soyokaze_hpack_table_find(
                    table: *const DynamicTable,
                    name: *const u8,
                    name_len: usize,
                    value: *const u8,
                    value_len: usize,
                    out: *mut usize,
                    exact: *mut bool,
                ) -> bool;
                pub fn soyokaze_hpack_table_is_empty(table: *const DynamicTable) -> bool;
                pub fn soyokaze_hpack_table_len(table: *const DynamicTable) -> usize;
                pub fn soyokaze_hpack_table_name(table: *const DynamicTable, index: usize) -> Slice;
                pub fn soyokaze_hpack_table_size(table: *const DynamicTable) -> usize;
                pub fn soyokaze_hpack_table_value(table: *const DynamicTable, index: usize) -> Slice;
            }
        }
        pub mod fields {
            use soyokaze::codecs::fields::{HeaderField, StaticIndex};
            pub use soyokaze::ffi::codecs::fields::*;
            use soyokaze::ffi::{Buffer, Slice};
            unsafe extern "C" {
                pub fn soyokaze_fields_append(fields: *mut Fields, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool;
                pub fn soyokaze_fields_count(fields: *const Fields) -> usize;
                pub fn soyokaze_fields_name(fields: *const Fields, index: usize) -> Slice;
                pub fn soyokaze_fields_never_indexed(fields: *const Fields, index: usize) -> bool;
                pub fn soyokaze_fields_set_never_indexed(fields: *mut Fields, index: usize, never_indexed: bool) -> bool;
                pub fn soyokaze_fields_value(fields: *const Fields, index: usize) -> Slice;
                pub fn soyokaze_integer_decode(data: *const u8, data_len: usize, prefix_bits: u8, out: *mut u64, read: *mut usize, error: *mut Error) -> bool;
                pub fn soyokaze_static_index_lookup(
                    index: *const Index,
                    name: *const u8,
                    name_len: usize,
                    value: *const u8,
                    value_len: usize,
                    name_index: *mut i64,
                    exact: *mut i64,
                ) -> bool;
                pub fn soyokaze_string_decode(data: *const u8, data_len: usize, prefix_bits: u8, out: *mut Buffer, read: *mut usize, error: *mut Error)
                -> bool;
            }
        }
        pub mod qpack {
            use soyokaze::codecs::fields::HeaderField;
            use soyokaze::codecs::qpack::{Decoder, DecoderInstruction, DynamicTable, Encoder, EncoderInstruction, Prefix, StaticTable};
            use soyokaze::errors::Error;
            use soyokaze::ffi::codecs::fields::{Field, Fields};
            pub use soyokaze::ffi::codecs::qpack::*;
            use soyokaze::ffi::errors::{ErrorHandle, Status};
            use soyokaze::ffi::{Buffer, Slice};
            unsafe extern "C" {
                pub fn soyokaze_qpack_decode(
                    decoder: *mut Decoder,
                    stream_id: u64,
                    block: *const u8,
                    block_len: usize,
                    out: *mut *mut Fields,
                    instructions: *mut Buffer,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_qpack_decoder_blocked(decoder: *const Decoder) -> usize;
                pub fn soyokaze_qpack_decoder_cancel(decoder: *mut Decoder, stream_id: u64) -> bool;
                pub fn soyokaze_qpack_decoder_instruction_decode(
                    data: *const u8,
                    data_len: usize,
                    out: *mut *mut DecoderInstruction,
                    read: *mut usize,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_qpack_decoder_instruction_encode(instruction: *const DecoderInstruction) -> Buffer;
                pub fn soyokaze_qpack_decoder_instruction_increment(instruction: *const DecoderInstruction) -> u64;
                pub fn soyokaze_qpack_decoder_instruction_kind(instruction: *const DecoderInstruction) -> DecoderInstructionKind;
                pub fn soyokaze_qpack_decoder_instruction_stream_id(instruction: *const DecoderInstruction) -> u64;
                pub fn soyokaze_qpack_decoder_on_encoder_instruction(
                    decoder: *mut Decoder,
                    instruction: *mut EncoderInstruction,
                    out: *mut *mut DecoderInstruction,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_qpack_decoder_on_encoder_instructions(
                    decoder: *mut Decoder,
                    data: *const u8,
                    data_len: usize,
                    instructions: *mut Buffer,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_qpack_decoder_queue(decoder: *mut Decoder, instructions: *mut *mut DecoderInstruction, count: usize) -> bool;
                pub fn soyokaze_qpack_decoder_reclaim_stream(decoder: *mut Decoder, buffer: Buffer) -> bool;
                pub fn soyokaze_qpack_decoder_resolve(
                    decoder: *const Decoder,
                    from_static: bool,
                    base: u64,
                    index: u64,
                    name: *mut Buffer,
                    value: *mut Buffer,
                ) -> bool;
                pub fn soyokaze_qpack_decoder_resolve_name(decoder: *const Decoder, from_static: bool, base: u64, index: u64) -> Buffer;
                pub fn soyokaze_qpack_decoder_set_idle_capacity(decoder: *mut Decoder, idle_capacity: usize) -> bool;
                pub fn soyokaze_qpack_decoder_set_max_blocked_streams(decoder: *mut Decoder, max_streams: usize) -> bool;
                pub fn soyokaze_qpack_decoder_set_max_capacity(decoder: *mut Decoder, max_capacity: usize) -> bool;
                pub fn soyokaze_qpack_decoder_set_max_decoded_size(decoder: *mut Decoder, max_size: usize) -> bool;
                pub fn soyokaze_qpack_decoder_set_max_instruction_size(decoder: *mut Decoder, max_size: usize) -> bool;
                pub fn soyokaze_qpack_decoder_stream(decoder: *const Decoder) -> Slice;
                pub fn soyokaze_qpack_decoder_table(decoder: *const Decoder) -> *const DynamicTable;
                pub fn soyokaze_qpack_decoder_take_stream(decoder: *mut Decoder) -> Buffer;
                pub fn soyokaze_qpack_decoder_unblocked(decoder: *const Decoder) -> Buffer;
                pub fn soyokaze_qpack_encode(
                    encoder: *mut Encoder,
                    stream_id: u64,
                    fields: *const Field,
                    field_count: usize,
                    block: *mut Buffer,
                    instructions: *mut Buffer,
                ) -> bool;
                pub fn soyokaze_qpack_encode_fields(
                    encoder: *mut Encoder,
                    stream_id: u64,
                    fields: *const Fields,
                    block: *mut Buffer,
                    instructions: *mut Buffer,
                ) -> bool;
                pub fn soyokaze_qpack_encoder_cancel(encoder: *mut Encoder, stream_id: u64) -> bool;
                pub fn soyokaze_qpack_encoder_capacity_limit(encoder: *const Encoder) -> usize;
                pub fn soyokaze_qpack_encoder_instruction_capacity(instruction: *const EncoderInstruction) -> usize;
                pub fn soyokaze_qpack_encoder_instruction_decode(
                    data: *const u8,
                    data_len: usize,
                    out: *mut *mut EncoderInstruction,
                    read: *mut usize,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_qpack_encoder_instruction_encode(instruction: *const EncoderInstruction) -> Buffer;
                pub fn soyokaze_qpack_encoder_instruction_from_static(instruction: *const EncoderInstruction) -> bool;
                pub fn soyokaze_qpack_encoder_instruction_index(instruction: *const EncoderInstruction) -> u64;
                pub fn soyokaze_qpack_encoder_instruction_kind(instruction: *const EncoderInstruction) -> EncoderInstructionKind;
                pub fn soyokaze_qpack_encoder_instruction_name(instruction: *const EncoderInstruction) -> Slice;
                pub fn soyokaze_qpack_encoder_instruction_value(instruction: *const EncoderInstruction) -> Slice;
                pub fn soyokaze_qpack_encoder_known_received_count(encoder: *const Encoder) -> u64;
                pub fn soyokaze_qpack_encoder_max_capacity(encoder: *const Encoder) -> usize;
                pub fn soyokaze_qpack_encoder_on_decoder_instruction(encoder: *mut Encoder, instruction: *mut DecoderInstruction) -> bool;
                pub fn soyokaze_qpack_encoder_on_decoder_instructions(
                    encoder: *mut Encoder,
                    data: *const u8,
                    data_len: usize,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_qpack_encoder_outstanding(encoder: *const Encoder) -> usize;
                pub fn soyokaze_qpack_encoder_queue(encoder: *mut Encoder, instructions: *mut *mut EncoderInstruction, count: usize) -> bool;
                pub fn soyokaze_qpack_encoder_reclaim_stream(encoder: *mut Encoder, buffer: Buffer) -> bool;
                pub fn soyokaze_qpack_encoder_reference(
                    encoder: *const Encoder,
                    name: *const u8,
                    name_len: usize,
                    value: *const u8,
                    value_len: usize,
                    from_static: *mut bool,
                    out: *mut u64,
                    exact: *mut bool,
                ) -> bool;
                pub fn soyokaze_qpack_encoder_set_capacity_limit(encoder: *mut Encoder, capacity_limit: usize, instructions: *mut Buffer) -> bool;
                pub fn soyokaze_qpack_encoder_set_idle_capacity(encoder: *mut Encoder, idle_capacity: usize) -> bool;
                pub fn soyokaze_qpack_encoder_set_max_capacity(encoder: *mut Encoder, max_capacity: usize, instructions: *mut Buffer) -> bool;
                pub fn soyokaze_qpack_encoder_set_max_instruction_size(encoder: *mut Encoder, max_size: usize) -> bool;
                pub fn soyokaze_qpack_encoder_set_max_outstanding_sections(encoder: *mut Encoder, max_sections: usize) -> bool;
                pub fn soyokaze_qpack_encoder_stream(encoder: *const Encoder) -> Slice;
                pub fn soyokaze_qpack_encoder_table(encoder: *const Encoder) -> *const DynamicTable;
                pub fn soyokaze_qpack_encoder_take_stream(encoder: *mut Encoder) -> Buffer;
                pub fn soyokaze_qpack_prefix_decode_insert_count(encoded: u64, inserted: u64, max_capacity: usize, out: *mut u64) -> bool;
                pub fn soyokaze_qpack_static_find(
                    name: *const u8,
                    name_len: usize,
                    value: *const u8,
                    value_len: usize,
                    out: *mut u64,
                    exact: *mut bool,
                ) -> bool;
                pub fn soyokaze_qpack_table_capacity(table: *const DynamicTable) -> usize;
                pub fn soyokaze_qpack_table_find(
                    table: *const DynamicTable,
                    name: *const u8,
                    name_len: usize,
                    value: *const u8,
                    value_len: usize,
                    out: *mut u64,
                    exact: *mut bool,
                ) -> bool;
                pub fn soyokaze_qpack_table_fits(table: *const DynamicTable, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool;
                pub fn soyokaze_qpack_table_indexed(table: *const DynamicTable, base: u64, index: u64) -> i64;
                pub fn soyokaze_qpack_table_inserted_count(table: *const DynamicTable) -> u64;
                pub fn soyokaze_qpack_table_is_empty(table: *const DynamicTable) -> bool;
                pub fn soyokaze_qpack_table_len(table: *const DynamicTable) -> usize;
                pub fn soyokaze_qpack_table_name(table: *const DynamicTable, absolute_index: u64) -> Slice;
                pub fn soyokaze_qpack_table_post_base(table: *const DynamicTable, base: u64, index: u64) -> i64;
                pub fn soyokaze_qpack_table_probe(
                    table: *const DynamicTable,
                    name: *const u8,
                    name_len: usize,
                    value: *const u8,
                    value_len: usize,
                    below: u64,
                    out: *mut u64,
                    exact: *mut bool,
                    blocked: *mut bool,
                ) -> bool;
                pub fn soyokaze_qpack_table_relative(table: *const DynamicTable, index: u64) -> i64;
                pub fn soyokaze_qpack_table_size(table: *const DynamicTable) -> usize;
                pub fn soyokaze_qpack_table_value(table: *const DynamicTable, absolute_index: u64) -> Slice;
            }
        }
    }
    pub mod versions {
        pub use soyokaze::ffi::versions::*;
        pub mod h3 {
            use bytes::Bytes;
            use soyokaze::ffi::errors::{ErrorHandle, Status};
            pub use soyokaze::ffi::versions::h3::*;
            use soyokaze::ffi::{Buffer, Slice};
            use soyokaze::versions::h3::frames::{Code, Frame, FrameType, Settings, StreamKind};
            unsafe extern "C" {
                pub fn soyokaze_h3_frame_bytes(frame: *const Frame) -> Slice;
                pub fn soyokaze_h3_frame_decode(
                    data: *const u8,
                    data_len: usize,
                    out: *mut *mut Frame,
                    read: *mut usize,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_h3_frame_encode(frame: *const Frame) -> Buffer;
                pub fn soyokaze_h3_frame_id(frame: *const Frame) -> i64;
                pub fn soyokaze_h3_frame_kind(frame: *const Frame) -> FrameKind;
                pub fn soyokaze_h3_frame_parameter(frame: *const Frame, index: usize) -> Parameter;
                pub fn soyokaze_h3_frame_parameter_count(frame: *const Frame) -> usize;
                pub fn soyokaze_h3_frame_payload(frame: *const Frame) -> Buffer;
                pub fn soyokaze_h3_frame_payload_len(frame: *const Frame) -> usize;
                pub fn soyokaze_h3_limits_of(limits: *const soyokaze::ffi::types::Limits) -> H3Limits;
                pub fn soyokaze_h3_settings_apply(settings: *mut H3Settings, id: u64, value: u64, error: *mut *mut ErrorHandle) -> Status;
                pub fn soyokaze_h3_settings_parameter(settings: *const H3Settings, index: usize) -> Parameter;
                pub fn soyokaze_h3_settings_parameter_count(settings: *const H3Settings) -> usize;
            }
        }
        pub mod quic {
            use soyokaze::ffi::errors::{ErrorHandle, Status};
            pub use soyokaze::ffi::versions::quic::*;
            use soyokaze::ffi::{Buffer, Slice};
            use soyokaze::types::{Role, Version};
            use soyokaze::versions::quic::{QUICStreamID, Varint};
            unsafe extern "C" {
                pub fn soyokaze_quic_handshake_negotiated(
                    alpn: *const u8,
                    alpn_len: usize,
                    versions: *const i32,
                    count: usize,
                    out: *mut Version,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_varint_decode(data: *const u8, data_len: usize, out: *mut u64, read: *mut usize) -> bool;
                pub fn soyokaze_varint_only(
                    payload: *const u8,
                    payload_len: usize,
                    name: *const u8,
                    name_len: usize,
                    out: *mut u64,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
            }
        }
        pub mod h2 {
            use bytes::Bytes;
            use soyokaze::ffi::errors::{ErrorHandle, Status};
            pub use soyokaze::ffi::versions::h2::*;
            use soyokaze::ffi::{Buffer, Slice};
            use soyokaze::types::StreamID;
            use soyokaze::versions::h2::frames::{Code, Flag, Frame, FrameHeader, FrameType, Settings};
            unsafe extern "C" {
                pub fn soyokaze_h2_frame_bytes(frame: *const Frame) -> Slice;
                pub fn soyokaze_h2_frame_decode(
                    data: *const u8,
                    data_len: usize,
                    max_frame_size: u32,
                    out: *mut *mut Frame,
                    read: *mut usize,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_h2_frame_encode(frame: *const Frame) -> Buffer;
                pub fn soyokaze_h2_frame_error_code(frame: *const Frame) -> i64;
                pub fn soyokaze_h2_frame_exclusive(frame: *const Frame) -> bool;
                pub fn soyokaze_h2_frame_flags(frame: *const Frame) -> u8;
                pub fn soyokaze_h2_frame_increment(frame: *const Frame) -> i64;
                pub fn soyokaze_h2_frame_kind(frame: *const Frame) -> Kind;
                pub fn soyokaze_h2_frame_other_stream_id(frame: *const Frame) -> i64;
                pub fn soyokaze_h2_frame_parameter(frame: *const Frame, index: usize) -> Parameter;
                pub fn soyokaze_h2_frame_parameter_count(frame: *const Frame) -> usize;
                pub fn soyokaze_h2_frame_payload(frame: *const Frame) -> Buffer;
                pub fn soyokaze_h2_frame_stream_id(frame: *const Frame) -> u64;
                pub fn soyokaze_h2_frame_weight(frame: *const Frame) -> i32;
                pub fn soyokaze_h2_header_decode(data: *const u8, data_len: usize, out: *mut Header, length: *mut u32) -> bool;
                pub fn soyokaze_h2_limits_of(limits: *const soyokaze::ffi::types::Limits) -> H2Limits;
                pub fn soyokaze_h2_settings_apply(
                    settings: *mut H2Settings,
                    id: u16,
                    value: u32,
                    window_delta: *mut i64,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_h2_settings_parameter(settings: *const H2Settings, index: usize) -> Parameter;
                pub fn soyokaze_h2_settings_parameter_count(settings: *const H2Settings) -> usize;
            }
        }
        pub mod h1 {
            use soyokaze::ffi::errors::{ErrorHandle, Status};
            use soyokaze::ffi::types::HeaderCase;
            pub use soyokaze::ffi::versions::h1::*;
            use soyokaze::ffi::{Buffer, Slice};
            use soyokaze::types::{Headers, Message, Method, Version};
            use soyokaze::versions::h1::{BodyLength, Chunk, Field, Number, Octets, Persistence, StartLine};
            unsafe extern "C" {
                pub fn soyokaze_h1_body_length(
                    message: *const Message,
                    method: i32,
                    kind: *mut BodyKind,
                    length: *mut u64,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_h1_chunk_decode(
                    data: *const u8,
                    data_len: usize,
                    start: *mut usize,
                    end: *mut usize,
                    read: *mut usize,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_h1_chunk_parse_size(
                    data: *const u8,
                    data_len: usize,
                    size: *mut usize,
                    read: *mut usize,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_h1_content_length(value: *const u8, value_len: usize, out: *mut u64, error: *mut *mut ErrorHandle) -> Status;
                pub fn soyokaze_h1_field_encode_all(headers: *const Headers, header_case: i32) -> Buffer;
                pub fn soyokaze_h1_field_parse(line: *const u8, line_len: usize, name: *mut Buffer, value: *mut Buffer, error: *mut *mut ErrorHandle)
                -> Status;
                pub fn soyokaze_h1_field_parse_block(
                    block: *const u8,
                    block_len: usize,
                    max_count: usize,
                    out: *mut *mut Headers,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_h1_field_size(headers: *const Headers) -> u64;
                pub fn soyokaze_h1_keep_alive(headers: *const Headers, version: i32) -> bool;
                pub fn soyokaze_h1_limits_of(limits: *const soyokaze::ffi::types::Limits) -> H1Limits;
                pub fn soyokaze_h1_start_line_encode(message: *const Message) -> Buffer;
                pub fn soyokaze_h1_start_line_parse(line: *const u8, line_len: usize, out: *mut *mut Message, error: *mut *mut ErrorHandle) -> Status;
                pub fn soyokaze_h1_version_parse(text: *const u8, text_len: usize, out: *mut Version, error: *mut *mut ErrorHandle) -> Status;
            }
        }
        pub mod common {
            use soyokaze::ffi::codecs::fields::Fields as FieldSection;
            use soyokaze::ffi::errors::{ErrorHandle, Status};
            pub use soyokaze::ffi::versions::common::*;
            use soyokaze::ffi::{Buffer as Octets, Slice};
            use soyokaze::types::{Message, Version};
            use soyokaze::versions::common::{Buffer, Fields};
            unsafe extern "C" {
                pub fn soyokaze_fields_of_message(message: *const Message, out: *mut *mut FieldSection, error: *mut *mut ErrorHandle) -> Status;
                pub fn soyokaze_fields_to_message(fields: *const FieldSection, version: i32, out: *mut *mut Message, error: *mut *mut ErrorHandle) -> Status;
                pub fn soyokaze_read_buffer_bytes(buffer: *const Buffer) -> Slice;
                pub fn soyokaze_read_buffer_capacity(buffer: *const Buffer) -> usize;
                pub fn soyokaze_read_buffer_chunk_size(buffer: *const Buffer) -> usize;
                pub fn soyokaze_read_buffer_consume(buffer: *mut Buffer, count: usize) -> bool;
                pub fn soyokaze_read_buffer_eof(buffer: *const Buffer) -> bool;
                pub fn soyokaze_read_buffer_extend(buffer: *mut Buffer, data: *const u8, data_len: usize) -> bool;
                pub fn soyokaze_read_buffer_is_empty(buffer: *const Buffer) -> bool;
                pub fn soyokaze_read_buffer_len(buffer: *const Buffer) -> usize;
                pub fn soyokaze_read_buffer_reclaim(buffer: *mut Buffer, idle_capacity: usize) -> bool;
                pub fn soyokaze_read_buffer_set_chunk_size(buffer: *mut Buffer, chunk_size: usize) -> bool;
                pub fn soyokaze_read_buffer_take(buffer: *mut Buffer, count: usize) -> Octets;
            }
        }
    }
    pub mod api {
        pub use soyokaze::ffi::api::*;
        pub mod client {
            use soyokaze::api::client::Client;
            pub use soyokaze::ffi::api::client::*;
            use soyokaze::ffi::errors::{ErrorHandle, Status};
            use soyokaze::ffi::tls::{ECHEntry, TLSConfig};
            use soyokaze::ffi::types::Limits;
            use soyokaze::ffi::types::Port;
            use soyokaze::ffi::websocket::WebSocket;
            use soyokaze::ffi::{Buffer, Interrupt, Owned, Runtime, Slice};
            use soyokaze::types::{Message, Method, Request, Role, URL, Version};
            use soyokaze::versions::connection::{AnyConnection, Connection};
            unsafe extern "C" {
                pub fn soyokaze_client_apply_hsts(client: *const Client, url: *mut URL) -> bool;
                pub fn soyokaze_client_authority(client: *const Client, host: *const u8, host_len: usize, target: *const Port) -> Buffer;
                pub fn soyokaze_client_connect(
                    runtime: *const Runtime,
                    client: *const Client,
                    host: *const u8,
                    host_len: usize,
                    port: *const Port,
                    out: *mut *mut ConnectionHandle,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_client_ech(client: *const Client, host: *const u8, host_len: usize) -> Slice;
                pub fn soyokaze_client_get(
                    runtime: *const Runtime,
                    client: *const Client,
                    url: *const u8,
                    url_len: usize,
                    out: *mut *mut Message,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_client_id(client: *const Client, host: *const u8, host_len: usize, target: *const Port) -> Buffer;
                pub fn soyokaze_client_jar(client: *const Client) -> *const soyokaze::cookies::CookieJar;
                pub fn soyokaze_client_new(config: *const ClientConfig) -> *mut Client;
                pub fn soyokaze_message_set_interim_callback(message: *mut Message, callback: Option<InterimCallback>, context: *mut std::ffi::c_void) -> bool;
                pub fn soyokaze_client_only_quic(client: *const Client) -> bool;
                pub fn soyokaze_client_open(
                    runtime: *const Runtime,
                    client: *const Client,
                    url: *const URL,
                    out: *mut *mut ConnectionHandle,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_client_prior_version(client: *const Client, out: *mut Version, error: *mut *mut ErrorHandle) -> Status;
                pub fn soyokaze_client_request(
                    runtime: *const Runtime,
                    client: *const Client,
                    connection: *mut ConnectionHandle,
                    request: *mut Message,
                    out: *mut *mut Message,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_client_request_finalizer(
                    client: *const Client,
                    authority: *const u8,
                    authority_len: usize,
                ) -> *mut soyokaze::finalizer::RequestFinalizer;
                pub fn soyokaze_client_send(
                    runtime: *const Runtime,
                    client: *const Client,
                    request: *mut Message,
                    out: *mut *mut Message,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_client_store(client: *const Client) -> *const soyokaze::hsts::HSTSStore;
                pub fn soyokaze_client_version_at(client: *const Client, index: usize) -> i32;
                pub fn soyokaze_client_version_count(client: *const Client) -> usize;
                pub fn soyokaze_client_websocket(
                    runtime: *const Runtime,
                    client: *const Client,
                    url: *const u8,
                    url_len: usize,
                    out: *mut *mut WebSocket,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_connection_close(runtime: *const Runtime, connection: *mut ConnectionHandle);
                pub fn soyokaze_connection_open_websocket(
                    runtime: *const Runtime,
                    connection: *mut ConnectionHandle,
                    authority: *const u8,
                    authority_len: usize,
                    target: *const u8,
                    target_len: usize,
                    limits: *const soyokaze::ffi::types::Limits,
                    out: *mut *mut WebSocket,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_connection_receive(
                    runtime: *const Runtime,
                    connection: *mut ConnectionHandle,
                    out: *mut *mut Message,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_connection_send(
                    runtime: *const Runtime,
                    connection: *mut ConnectionHandle,
                    message: *mut Message,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
            }
        }
        pub mod server {
            use soyokaze::api::cluster::Cluster;
            use soyokaze::api::server::{Handler, Server, ServerHandle};
            pub use soyokaze::ffi::api::server::*;
            use soyokaze::ffi::errors::{ErrorHandle, Status};
            use soyokaze::ffi::hsts::HSTSPolicy;
            use soyokaze::ffi::tls::TLSConfig;
            use soyokaze::ffi::types::Limits;
            use soyokaze::ffi::types::Port;
            use soyokaze::ffi::websocket::WebSocket;
            use soyokaze::ffi::{Owned, SendPtr};
            use soyokaze::ffi::{Runtime, Slice};
            use soyokaze::tls::{ECHKeys, Identity};
            use soyokaze::types::{Message, Request, Response, Version};
            unsafe extern "C" {
                pub fn soyokaze_callback_count_in_flight(count: *const CallbackCount) -> usize;
                pub fn soyokaze_callback_count_seal(count: *const CallbackCount);
                pub fn soyokaze_raw_socket_address(socket: *const RawSocket) -> soyokaze::ffi::Buffer;
                pub fn soyokaze_raw_socket_descriptor(socket: *const RawSocket) -> i32;
                pub fn soyokaze_raw_socket_from_descriptor(transport: i32, descriptor: i32, out: *mut *mut RawSocket, error: *mut *mut ErrorHandle) -> Status;
                pub fn soyokaze_server_adopt(
                    runtime: *const Runtime,
                    server: *const Server,
                    handler: *const HandlerCallbacks,
                    sockets: *const *const RawSocket,
                    socket_count: usize,
                    out: *mut *mut CountedServerHandle,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_raw_socket_port(socket: *const RawSocket) -> u16;
                pub fn soyokaze_raw_socket_share(socket: *const RawSocket, out: *mut *mut RawSocket, error: *mut *mut ErrorHandle) -> Status;
                pub fn soyokaze_server_handle_address_at(handle: *const CountedServerHandle, index: usize) -> soyokaze::ffi::Buffer;
                pub fn soyokaze_server_handle_address_count(handle: *const CountedServerHandle) -> usize;
                pub fn soyokaze_server_handle_callbacks(handle: *const CountedServerHandle) -> *mut CallbackCount;
                pub fn soyokaze_server_handle_close(runtime: *const Runtime, handle: *mut CountedServerHandle, timeout: f64) -> Status;
                pub fn soyokaze_server_handle_port(handle: *const CountedServerHandle) -> u16;
                pub fn soyokaze_server_handle_port_at(handle: *const CountedServerHandle, index: usize) -> u16;
                pub fn soyokaze_server_limits_gate(limits: *const ServerLimits) -> *mut soyokaze::ffi::api::gate::GateHandle;
                pub fn soyokaze_server_new(config: *const ServerConfig) -> *mut Server;
                pub fn soyokaze_server_open(server: *const Server, target: *const Port, out: *mut *mut RawSocket, error: *mut *mut ErrorHandle) -> Status;
                pub fn soyokaze_server_reuseport(server: *const Server) -> bool;
                pub fn soyokaze_server_run(
                    server: *const Server,
                    handler: *const HandlerCallbacks,
                    ports: *const Port,
                    port_count: usize,
                    workers: u32,
                    out: *mut *mut soyokaze::ffi::api::cluster::CountedCluster,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_server_serve(
                    runtime: *const Runtime,
                    server: *const Server,
                    handler: *const HandlerCallbacks,
                    ports: *const Port,
                    port_count: usize,
                    out: *mut *mut CountedServerHandle,
                    error: *mut *mut ErrorHandle,
                ) -> Status;
                pub fn soyokaze_server_uds_mode(server: *const Server) -> u32;
                pub fn soyokaze_server_version_at(server: *const Server, index: usize) -> i32;
                pub fn soyokaze_server_version_count(server: *const Server) -> usize;
            }
        }
        pub mod gate {
            use soyokaze::api::gate::{Gate, Permit};
            use soyokaze::ffi::Slice;
            pub use soyokaze::ffi::api::gate::*;
            use std::net::IpAddr;
            use std::sync::Arc;
            unsafe extern "C" {
                pub fn soyokaze_gate_admit(gate: *const GateHandle, ip: *const u8, ip_len: usize) -> *mut PermitHandle;
                pub fn soyokaze_gate_count(gate: *const GateHandle) -> u32;
                pub fn soyokaze_gate_count_for(gate: *const GateHandle, ip: *const u8, ip_len: usize) -> u32;
                pub fn soyokaze_gate_max_connection_history(gate: *const GateHandle) -> usize;
                pub fn soyokaze_gate_max_connections(gate: *const GateHandle) -> u32;
                pub fn soyokaze_gate_max_connections_per_ip(gate: *const GateHandle) -> u32;
                pub fn soyokaze_gate_rate(gate: *const GateHandle, index: usize) -> Rate;
                pub fn soyokaze_gate_rate_count(gate: *const GateHandle) -> usize;
                pub fn soyokaze_gate_sweep(gate: *const GateHandle);
                pub fn soyokaze_gate_window(gate: *const GateHandle) -> f64;
                pub fn soyokaze_permit_address(permit: *const PermitHandle) -> soyokaze::ffi::Buffer;
                pub fn soyokaze_permit_gate(permit: *const PermitHandle) -> *mut GateHandle;
            }
        }
        pub mod cluster {
            pub use soyokaze::ffi::api::cluster::*;
            use soyokaze::ffi::api::server::CallbackCount;
            unsafe extern "C" {
                pub fn soyokaze_cluster_address_at(cluster: *const CountedCluster, index: usize) -> soyokaze::ffi::Buffer;
                pub fn soyokaze_cluster_address_count(cluster: *const CountedCluster) -> usize;
                pub fn soyokaze_cluster_callbacks(cluster: *const CountedCluster) -> *mut CallbackCount;
                pub fn soyokaze_cluster_port(cluster: *const CountedCluster) -> u16;
                pub fn soyokaze_cluster_port_at(cluster: *const CountedCluster, index: usize) -> u16;
                pub fn soyokaze_cluster_workers(cluster: *const CountedCluster) -> u32;
            }
        }
    }
    pub mod helpers {
        pub use soyokaze::ffi::helpers::*;
        pub mod sha1 {
            pub use soyokaze::ffi::helpers::sha1::*;
            use soyokaze::ffi::{Buffer, Slice};
            unsafe extern "C" {
                pub fn soyokaze_sha1_compress(hash: *mut SHA1, block: *const u8, block_len: usize) -> bool;
                pub fn soyokaze_sha1_finish(hash: *mut SHA1, out: *mut Buffer) -> bool;
                pub fn soyokaze_sha1_update(hash: *mut SHA1, data: *const u8, data_len: usize) -> bool;
            }
        }
        pub mod octets {
            pub use soyokaze::ffi::helpers::octets::*;
            use soyokaze::ffi::{Buffer, Slice};
            unsafe extern "C" {
                pub fn soyokaze_octets_bytes(octets: *const Octets) -> Slice;
                pub fn soyokaze_octets_compare(octets: *const Octets, other: *const Octets) -> i32;
                pub fn soyokaze_octets_equals(octets: *const Octets, other: *const Octets) -> bool;
                pub fn soyokaze_octets_is_inline(octets: *const Octets) -> bool;
                pub fn soyokaze_octets_len(octets: *const Octets) -> usize;
                pub fn soyokaze_octets_to_str(octets: *const Octets) -> Slice;
            }
        }
        pub mod text {
            pub use soyokaze::ffi::helpers::text::*;
            use soyokaze::ffi::{Buffer, Slice};
            unsafe extern "C" {
                pub fn soyokaze_text_bytes(text: *const Text) -> Slice;
                pub fn soyokaze_text_compare(text: *const Text, other: *const Text) -> i32;
                pub fn soyokaze_text_equals(text: *const Text, other: *const Text) -> bool;
                pub fn soyokaze_text_is_empty(text: *const Text) -> bool;
                pub fn soyokaze_text_is_inline(text: *const Text) -> bool;
                pub fn soyokaze_text_len(text: *const Text) -> usize;
                pub fn soyokaze_text_make_ascii_lowercase(text: *mut Text) -> bool;
            }
        }
    }
}

use std::ffi::c_void;
use std::ptr;

use crate::c::api::client::{
    ClientConfig, soyokaze_client_free, soyokaze_client_get, soyokaze_client_new, soyokaze_client_send, soyokaze_message_set_interim_callback,
};
use crate::c::api::server::HandlerCallbacks;
use crate::c::api::server::{soyokaze_server_free, soyokaze_server_handle_close, soyokaze_server_handle_port, soyokaze_server_new, soyokaze_server_serve};
use crate::c::codecs::compression::{
    soyokaze_compression_accepted_field, soyokaze_compression_coding, soyokaze_compression_count, soyokaze_compression_decode, soyokaze_compression_encode,
    soyokaze_compression_name, soyokaze_compression_parse,
};
use crate::c::errors::{ErrorHandle, Status, soyokaze_error_free, soyokaze_error_message, soyokaze_error_status, soyokaze_status_message};
use crate::c::responses::soyokaze_response_new;
use crate::c::tls::{TLSConfig, soyokaze_tls_config_default};
use crate::c::types::soyokaze_limits_default;
use crate::c::types::{
    Port, PortKind, soyokaze_message_accepted, soyokaze_message_append_header, soyokaze_message_body, soyokaze_message_body_inline, soyokaze_message_body_len,
    soyokaze_message_client, soyokaze_message_compress, soyokaze_message_compress_with, soyokaze_message_compression, soyokaze_message_decompress,
    soyokaze_message_free, soyokaze_message_header, soyokaze_message_header_count, soyokaze_message_header_name, soyokaze_message_header_value,
    soyokaze_message_is_compressed, soyokaze_message_is_request, soyokaze_message_is_response, soyokaze_message_method, soyokaze_message_remove_header,
    soyokaze_message_request, soyokaze_message_response, soyokaze_message_set_body_data, soyokaze_message_set_body_file, soyokaze_message_set_body_text,
    soyokaze_message_set_compression, soyokaze_message_set_header, soyokaze_message_status_code, soyokaze_message_target, soyokaze_message_version,
    soyokaze_url_authority, soyokaze_url_free, soyokaze_url_host, soyokaze_url_is_secure, soyokaze_url_parse, soyokaze_url_port, soyokaze_url_scheme,
    soyokaze_url_target,
};
use crate::c::{Buffer, Runtime, Slice, soyokaze_buffer_free, soyokaze_runtime_free, soyokaze_runtime_new, soyokaze_version};
use soyokaze::codecs::compression::Compression;
use soyokaze::types::{Message, Method, Role, Version};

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
        Status::Panic,
    ];

    for status in statuses {
        let message = read(soyokaze_status_message(status as i32)).expect("a status always describes itself");
        assert!(!message.is_empty(), "{status:?} described itself as nothing");
    }
}

#[test]
fn a_null_error_reads_as_invalid_rather_than_faulting() {
    use crate::c::errors::{soyokaze_error_code, soyokaze_error_stream_id};

    assert_eq!(unsafe { soyokaze_error_status(ptr::null()) }, Status::Invalid);
    assert!(unsafe { soyokaze_error_message(ptr::null()) }.is_absent());
    assert_eq!(unsafe { soyokaze_error_stream_id(ptr::null()) }, -1);
    assert_eq!(unsafe { soyokaze_error_code(ptr::null()) }, -1);
    unsafe { soyokaze_error_free(ptr::null_mut()) };
}

#[test]
fn a_stream_failure_carries_the_stream_it_names_and_the_code_to_reset_it_by() {
    use crate::c::errors::{ErrorHandle, soyokaze_error_code, soyokaze_error_stream_id};
    use soyokaze::types::StreamID;

    let failure = soyokaze::Error::stream(StreamID(9), 0x0105, "the peer sent a pseudo-header twice");

    let mut slot = std::mem::MaybeUninit::uninit();
    assert_eq!(ErrorHandle::fail(Some(&mut slot), &failure), Status::Stream);
    // SAFETY: `fail` writes the handle whenever it is given somewhere to.
    let error = unsafe { slot.assume_init() };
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
    use crate::c::errors::{ErrorHandle, soyokaze_error_code, soyokaze_error_stream_id};

    for failure in [
        soyokaze::Error::Closed,
        soyokaze::Error::Protocol("bad".into()),
        soyokaze::Error::Limit("too much".into()),
        soyokaze::Error::Timeout("too slow".into()),
        soyokaze::Error::TLS("no handshake".into()),
        soyokaze::Error::Version("no version".into()),
        soyokaze::Error::IO(std::io::Error::other("broken")),
    ] {
        let mut slot = std::mem::MaybeUninit::uninit();
        ErrorHandle::fail(Some(&mut slot), &failure);
        // SAFETY: `fail` writes the handle whenever it is given somewhere to.
        let error = unsafe { slot.assume_init() };

        assert_eq!(unsafe { soyokaze_error_stream_id(error) }, -1, "{failure:?} took the whole connection, not one stream");
        assert_eq!(unsafe { soyokaze_error_code(error) }, -1, "{failure:?} carries no stream error code");

        unsafe { soyokaze_error_free(error) };
    }

    // A failure the boundary itself raises has no stream behind it either.
    let mut slot = std::mem::MaybeUninit::uninit();
    ErrorHandle::refuse(Some(&mut slot), Status::Invalid);
    // SAFETY: `refuse` writes the handle whenever it is given somewhere to.
    let error = unsafe { slot.assume_init() };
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
    let request = unsafe { soyokaze_message_request(Method::GET.code(), data, len, Version::V1_1 as i32) };
    assert!(!request.is_null());

    assert!(unsafe { soyokaze_message_is_request(request) });
    assert!(!unsafe { soyokaze_message_is_response(request) });
    assert_eq!(unsafe { soyokaze_message_method(request) }, Method::GET.code());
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
    let request = unsafe { soyokaze_message_request(Method::GET.code(), invalid.as_ptr(), invalid.len(), Version::V1_1 as i32) };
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

    for role in [Role::UserAgent, Role::Proxy, Role::Origin] {
        let client = unsafe { soyokaze_client_new(&ClientConfig { role: role as i32, ..ClientConfig::DEFAULT }) };
        assert!(!client.is_null(), "{role:?} names a role, which is checked when a connection opens");
        unsafe { soyokaze_client_free(client) };
    }
    assert!(unsafe { soyokaze_client_new(&ClientConfig { role: 9, ..ClientConfig::DEFAULT }) }.is_null(), "a number that names no role is refused");

    unsafe { soyokaze_client_free(ptr::null_mut()) };
}

extern "C" fn record_interim(context: *mut c_void, response: *const Message) {
    // SAFETY: the test hands over a live `Mutex<Vec<u16>>` as the context,
    // and the response is borrowed for the call.
    let (seen, response) = unsafe { (&*(context as *const std::sync::Mutex<Vec<u16>>), &*response) };
    seen.lock().expect("poisoned").push(response.status_code.unwrap_or(0));
}

/// The C hook is handed each interim response as an `Interim` hook would
/// be (RFC 9110 §15.2), and a null callback takes it off again.
#[test]
fn an_interim_callback_is_handed_each_interim_response() {
    let seen: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
    let message = Box::into_raw(Box::new(Message::request(Method::GET, "/", Version::V1_1)));
    assert!(unsafe { soyokaze_message_set_interim_callback(message, Some(record_interim), &seen as *const _ as *mut c_void) });

    let interim = unsafe { (*message).interim.clone() }.expect("no interim delivery was set");
    interim.post(soyokaze::Response::new(103)).expect("refused");
    assert!(interim.post(soyokaze::Response::new(200)).is_err(), "a final status is not interim");
    assert_eq!(*seen.lock().expect("poisoned"), vec![103]);

    assert!(unsafe { soyokaze_message_set_interim_callback(message, None, ptr::null_mut()) });
    assert!(unsafe { (*message).interim.is_none() });
    assert!(!unsafe { soyokaze_message_set_interim_callback(ptr::null_mut(), None, ptr::null_mut()) });
    unsafe { soyokaze_message_free(message) };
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
fn handler(on_request: crate::c::api::server::OnRequest, on_websocket: Option<crate::c::api::server::OnWebSocket>, context: *mut c_void) -> HandlerCallbacks {
    HandlerCallbacks {
        context,
        on_request: Some(on_request),
        accept_websocket: on_websocket.map(|_| accept_every as crate::c::api::server::AcceptWebSocket),
        on_websocket,
        websocket_any_origin: false,
        on_connection: None,
        accept_udp_proxy: None,
        on_udp_proxy: None,
        udp_proxy_template: crate::c::Slice::ABSENT,
    }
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
fn serve(
    runtime: *mut Runtime,
    handler: crate::c::api::server::OnRequest,
    context: *mut c_void,
) -> (*mut soyokaze::api::server::Server, *mut crate::c::api::server::CountedServerHandle, String) {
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

    let request = unsafe { soyokaze_message_request(Method::GET.code(), url_data, url_len, Version::V1_1 as i32) };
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

        assert_eq!(unsafe { soyokaze_client_get(runtime, client, url_data, url_len, &mut response, ptr::null_mut()) }, Status::Ok, "request {index}");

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

/// A null array is the empty array whatever its count says, and a server
/// that would listen on no port at all is refused rather than started.
#[test]
fn a_null_port_array_is_empty_and_an_empty_one_is_refused() {
    use crate::c::api::server::soyokaze_server_run;

    let runtime = soyokaze_runtime_new(1);
    let server = unsafe { soyokaze_server_new(ptr::null()) };
    let seen = std::sync::atomic::AtomicUsize::new(0);
    let callbacks = handler(echo, None, &seen as *const _ as *mut c_void);

    for count in [0, 3] {
        let mut handle = ptr::null_mut();
        let status = unsafe { soyokaze_server_serve(runtime, server, &callbacks, ptr::null(), count, &mut handle, ptr::null_mut()) };
        assert_eq!(status, Status::Invalid, "serving on no port, count {count}");
        assert!(handle.is_null());

        let mut cluster = ptr::null_mut();
        let status = unsafe { soyokaze_server_run(server, &callbacks, ptr::null(), count, 1, &mut cluster, ptr::null_mut()) };
        assert_eq!(status, Status::Invalid, "running on no port, count {count}");
        assert!(cluster.is_null());
    }

    unsafe { soyokaze_server_free(server) };
    unsafe { soyokaze_runtime_free(runtime) };
}

/// A jar told of no `Set-Cookie` values through a null array learns nothing
/// and still accepts the call.
#[test]
fn a_null_set_cookie_array_teaches_a_jar_nothing() {
    use crate::c::cookies::{soyokaze_cookiejar_count, soyokaze_cookiejar_free, soyokaze_cookiejar_learn, soyokaze_cookiejar_new};
    use crate::c::types::{soyokaze_url_free, soyokaze_url_parse};

    let jar = unsafe { soyokaze_cookiejar_new(ptr::null()) };
    let (data, len) = text("https://example.test/");
    let mut url = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_url_parse(data, len, &mut url, ptr::null_mut()) }, Status::Ok);

    assert!(unsafe { soyokaze_cookiejar_learn(jar, url, ptr::null(), 4) });
    assert_eq!(unsafe { soyokaze_cookiejar_count(jar) }, 0);

    unsafe { soyokaze_url_free(url) };
    unsafe { soyokaze_cookiejar_free(jar) };
}

/// An entry read with nowhere to keep its text is only tested for: the
/// entry is left as it was rather than pointed into text already freed.
#[test]
fn a_jar_entry_with_no_storage_writes_nothing() {
    use crate::c::cookies::{StoredCookie, soyokaze_cookiejar_entry, soyokaze_cookiejar_free, soyokaze_cookiejar_learn, soyokaze_cookiejar_new};
    use crate::c::types::{soyokaze_url_free, soyokaze_url_parse};

    let jar = unsafe { soyokaze_cookiejar_new(ptr::null()) };
    let (data, len) = text("https://example.test/");
    let mut url = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_url_parse(data, len, &mut url, ptr::null_mut()) }, Status::Ok);

    let value = b"sid=abc";
    let values = [Slice { data: value.as_ptr(), len: value.len() }];
    assert!(unsafe { soyokaze_cookiejar_learn(jar, url, values.as_ptr(), values.len()) });

    let untouched = StoredCookie {
        name: Slice::ABSENT,
        value: Slice::ABSENT,
        domain: Slice::ABSENT,
        host_only: false,
        path: Slice::ABSENT,
        secure: false,
        expires_in: 7.0,
    };
    let mut entry = untouched;
    assert!(unsafe { soyokaze_cookiejar_entry(jar, 0, &mut entry, ptr::null_mut()) }, "the cookie is there");
    assert!(entry.name.is_absent() && entry.expires_in == 7.0, "nothing was written through `out`");

    let mut storage = Buffer::EMPTY;
    assert!(unsafe { soyokaze_cookiejar_entry(jar, 0, &mut entry, &mut storage) });
    assert_eq!(read(entry.name), Some(&b"sid"[..]));
    assert_eq!(read(entry.value), Some(&b"abc"[..]));
    unsafe { soyokaze_buffer_free(storage) };

    unsafe { soyokaze_url_free(url) };
    unsafe { soyokaze_cookiejar_free(jar) };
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
    use crate::c::types::{
        soyokaze_message_append_trailer, soyokaze_message_remove_trailer, soyokaze_message_set_trailer, soyokaze_message_trailer,
        soyokaze_message_trailer_count, soyokaze_message_trailer_name, soyokaze_message_trailer_value,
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
    use crate::c::types::{
        soyokaze_message_connection_id, soyokaze_message_early_data, soyokaze_message_quic, soyokaze_message_quic_version, soyokaze_message_set_secure,
        soyokaze_message_set_stream_id, soyokaze_message_stream_id, soyokaze_message_tls, soyokaze_message_tls_cipher, soyokaze_message_tls_group,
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
    assert!(unsafe { crate::c::types::soyokaze_message_secure(message) });

    unsafe { soyokaze_message_free(message) };
}

#[test]
fn the_connection_facts_cross_as_the_wire_codes_the_handshake_settled() {
    use crate::c::types::{
        soyokaze_message_early_data, soyokaze_message_quic, soyokaze_message_quic_version, soyokaze_message_secure, soyokaze_message_tls,
        soyokaze_message_tls_cipher, soyokaze_message_tls_group, soyokaze_message_tls_version,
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
        peer_certificate: None,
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
    use crate::c::api::server::{soyokaze_raw_socket_free, soyokaze_raw_socket_share, soyokaze_server_open};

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

/// A socket opened by one caller and handed over by its descriptor is served
/// by another; the descriptor stays its owner's, and what does not fit is
/// refused before anything is taken.
#[test]
fn a_socket_handed_over_by_descriptor_is_adopted() {
    use crate::c::api::server::{
        soyokaze_raw_socket_descriptor, soyokaze_raw_socket_free, soyokaze_raw_socket_from_descriptor, soyokaze_server_adopt, soyokaze_server_open,
    };

    let runtime = soyokaze_runtime_new(1);
    let server = unsafe { soyokaze_server_new(ptr::null()) };
    let port = Port { kind: PortKind::TCP as i32, number: 0, path: ptr::null(), path_len: 0 };

    let mut opened = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_server_open(server, &port, &mut opened, ptr::null_mut()) }, Status::Ok);
    let descriptor = unsafe { soyokaze_raw_socket_descriptor(opened) };

    let mut adopted = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_raw_socket_from_descriptor(0, descriptor, ptr::null_mut(), ptr::null_mut()) }, Status::Invalid, "a null out is refused");
    assert_eq!(
        unsafe { soyokaze_raw_socket_from_descriptor(7, descriptor, &mut adopted, ptr::null_mut()) },
        Status::Invalid,
        "an unknown transport is refused"
    );
    assert_eq!(unsafe { soyokaze_raw_socket_from_descriptor(0, -1, &mut adopted, ptr::null_mut()) }, Status::Invalid, "a negative descriptor is refused");
    assert_eq!(unsafe { soyokaze_raw_socket_from_descriptor(1, descriptor, &mut adopted, ptr::null_mut()) }, Status::Invalid, "a TCP socket carries no QUIC");
    assert!(adopted.is_null());

    assert_eq!(unsafe { soyokaze_raw_socket_from_descriptor(0, descriptor, &mut adopted, ptr::null_mut()) }, Status::Ok);
    assert!(!adopted.is_null());
    // The descriptor was duplicated, so the opener's handle may go.
    unsafe { soyokaze_raw_socket_free(opened) };

    let seen = std::sync::atomic::AtomicUsize::new(0);
    let callbacks = handler(echo, None, &seen as *const _ as *mut c_void);
    let mut handle = ptr::null_mut();
    let none: [*const crate::c::api::server::RawSocket; 0] = [];
    assert_eq!(
        unsafe { soyokaze_server_adopt(runtime, server, &callbacks, none.as_ptr(), 0, &mut handle, ptr::null_mut()) },
        Status::Invalid,
        "no socket is refused"
    );
    let nulls = [ptr::null::<crate::c::api::server::RawSocket>()];
    assert_eq!(
        unsafe { soyokaze_server_adopt(runtime, server, &callbacks, nulls.as_ptr(), 1, &mut handle, ptr::null_mut()) },
        Status::Invalid,
        "a null socket is refused"
    );
    assert!(handle.is_null());

    let sockets = [adopted.cast_const()];
    assert_eq!(unsafe { soyokaze_server_adopt(runtime, server, &callbacks, sockets.as_ptr(), 1, &mut handle, ptr::null_mut()) }, Status::Ok);
    // Borrowed: the server holds a duplicate of its own.
    unsafe { soyokaze_raw_socket_free(adopted) };

    let bound = unsafe { soyokaze_server_handle_port(handle) };
    assert_ne!(bound, 0);
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", bound)).expect("the adopted socket refused a connection");
    std::io::Write::write_all(&mut stream, b"GET /adopted HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("the request did not go out");
    let mut response = Vec::new();
    std::io::Read::read_to_end(&mut stream, &mut response).expect("no response");
    assert!(response.starts_with(b"HTTP/1.1 200"), "{:?}", String::from_utf8_lossy(&response));
    assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1, "the callback answered the request");

    assert_eq!(unsafe { soyokaze_server_handle_close(runtime, handle, 5.0) }, Status::Ok);
    unsafe { soyokaze_server_free(server) };
    unsafe { soyokaze_runtime_free(runtime) };
}

#[test]
fn materialize_takes_the_runtime_first_and_reads_a_file_body_into_memory() {
    use crate::c::types::soyokaze_message_materialize;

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
    use crate::c::types::soyokaze_message_next_body_piece;
    use soyokaze::body::{BodyFeed, BodySignal};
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
    use crate::c::Owned;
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
    layout!(crate::c::Slice, 16, 8, { data: 0, len: 8 });
    layout!(crate::c::Buffer, 24, 8, { data: 0, len: 8, capacity: 16 });
    layout!(crate::c::types::Port, 24, 8, { kind: 0, number: 4, path: 8, path_len: 16 });
    layout!(crate::c::types::Limits, 376, 8, { max_message_size: 0, max_message_body_size: 8, max_decompressed_body_size: 16, max_start_line_size: 24, max_headers_size: 32, max_header_count: 40, max_chunk_header_size: 44, read_chunk_size: 48, stream_chunk_size: 56, idle_capacity: 64, max_pending_handshakes: 72, handshake_timeout: 80, read_timeout: 88, write_timeout: 96, receive_timeout: 104, send_timeout: 112, inline_body_size: 120, max_concurrent_streams: 128, max_connection_buffer_size: 136, max_premature_resets: 144, max_encoder_table_size: 152, max_idle_frames: 160, h2_progress_octets: 168, h2_linger_timeout: 176, output_high_water: 184, max_requests_per_connection: 192, qpack_block_timeout: 200, qpack_feedback_delay: 208, qpack_feedback_timeout: 216, max_peer_uni_streams: 224, max_outstanding_sections: 228, max_blocked_streams: 232, tunnel_backlog: 236, command_backlog: 240, websocket_linger_timeout: 248, websocket_max_fragments: 256, max_cookies: 260, max_cookies_per_domain: 264, max_hsts_entries: 268, quic_ack_hold: 272, min_body_rate: 280, body_rate_grace: 288, zstd_level: 296, brotli_quality: 300, brotli_window: 304, deflate_level: 308, keepalive_interval: 312, keepalive_timeout: 320, h2_fair_share: 328, max_queued_datagrams: 332, max_datagram_size: 336, max_capsule_size: 344, websocket_deflate: 352, websocket_deflate_no_context_takeover: 353, h2_initial_window_size: 356, h2_max_send_frame_size: 360, disable_grease: 364, disable_content_codings: 365, h1_linger_timeout: 368 });
    layout!(crate::c::api::gate::Rate, 16, 8, { period: 0, count: 8 });
    layout!(crate::c::api::server::Rate, 16, 8, { period: 0, count: 8 });
    layout!(crate::c::cookies::StoredCookie, 88, 8, { name: 0, value: 16, domain: 32, host_only: 48, path: 56, secure: 72, expires_in: 80 });
    layout!(crate::c::hsts::HSTSPolicy, 16, 8, { max_age: 0, include_subdomains: 8, preload: 9 });
    layout!(crate::c::tls::TLSConfig, 56, 8, { ciphers: 0, groups: 16, signature_algorithms: 32, prefer_server_ciphers: 48, session_tickets: 49, early_data: 50, certificate_compression: 51, minimum_version: 52 });
    layout!(crate::c::tls::Security, 32, 8, { secure: 0, early_data: 1, tls: 2, tls_version: 4, tls_group: 8, tls_cipher: 12, quic: 16, quic_version: 24 });
    layout!(crate::c::tls::ECHEntry, 32, 8, { host: 0, config_list: 16 });
    layout!(crate::c::api::client::ClientLimits, 384, 8, { message: 0, connection_timeout: 376 });
    layout!(crate::c::api::client::ClientConfig, 320, 8, { versions: 0, version_count: 8, limits: 16, secure: 24, cookies: 25, hsts: 26, roots: 32, root_count: 40, tls: 48, ech: 56, ech_count: 64, max_informational_responses: 72, request_timeout: 80, connection_attempt_delay: 88, max_redirects: 96, disable_pool: 100, pool_idle_per_origin: 104, pool_idle_total: 108, pool_idle_timeout: 112, total_timeout: 120, identity: 128, unix_sockets: 136, unix_socket_count: 144, proxy: 152, no_proxy: 168, proxy_from_environment: 184, resolver: 192, resolver_context: 200, max_tls_sessions: 208, disable_tls_resumption: 212, disable_alt_svc: 213, max_retries: 216, retry_non_idempotent: 220, retry_statuses: 224, retry_status_count: 232, retry_backoff: 240, retry_max_backoff: 248, retry_max_retry_after: 256, credentials: 264, credential_count: 272, basic_over_plaintext: 280, expect_timeout: 288, redirect_policy: 296, redirect_context: 304, role: 312 });
    layout!(crate::c::api::client::OriginPath, 32, 8, { origin: 0, path: 16 });
    layout!(crate::c::api::client::OriginCredentials, 48, 8, { origin: 0, username: 16, password: 32 });
    layout!(crate::c::api::client::RequestOptions, 16, 8, { timeout: 0, total_timeout: 8 });
    layout!(crate::c::websocket::FrameHead, 24, 8, { fin: 0, opcode: 1, masked: 2, mask: 3, start: 8, length: 16 });
    layout!(crate::c::websocket::WebSocketLimits, 64, 8, { max_message_size: 0, websocket_max_fragments: 8, websocket_linger_timeout: 16, read_timeout: 24, write_timeout: 32, read_chunk_size: 40, idle_capacity: 48, websocket_deflate: 56, websocket_deflate_no_context_takeover: 57, deflate_level: 60 });
    layout!(crate::c::api::server::HandlerCallbacks, 80, 8, { context: 0, on_request: 8, accept_websocket: 16, on_websocket: 24, websocket_any_origin: 32, on_connection: 40, accept_udp_proxy: 48, on_udp_proxy: 56, udp_proxy_template: 64 });
    layout!(crate::c::api::server::ServerLimits, 432, 8, { message: 0, backlog: 376, max_connections: 380, max_connections_per_ip: 384, max_connection_rate: 392, rate_count: 400, max_connection_history: 408, worker_stack_size: 416, max_pending_handshakes_per_ip: 424 });
    layout!(crate::c::api::server::ServerConfig, 232, 8, { versions: 0, version_count: 8, limits: 16, identity: 24, certificate: 32, key: 48, tls: 64, ech: 72, hsts: 80, reuseport: 88, uds_mode: 92, address: 96, ipv6_prefix: 112, accept_backoff_initial: 120, accept_backoff_maximum: 128, ticket_rotation: 136, disable_quic_retry: 144, shutdown_timeout: 152, client_auth_roots: 160, client_auth_root_count: 168, client_auth_required: 176, server_names: 184, server_name_count: 192, proxy_protocol: 200, observer: 208, omit_server_header: 224 });
    layout!(crate::c::api::server::Observer, 16, 8, { context: 0, on_event: 8 });
    layout!(crate::c::api::server::NamedIdentity, 24, 8, { name: 0, identity: 16 });
    layout!(crate::c::api::server::ServerEvent, 144, 8, { kind: 0, connection_id: 8, client: 24, version: 40, stream_id: 48, method: 56, target: 64, status_code: 80, request_bytes: 88, response_bytes: 96, duration: 104, error: 112, method_name: 128 });
    layout!(crate::c::proxyprotocol::ProxyProtocol, 32, 8, { sources: 0, timeout: 8, max_size: 16, disable_v1: 24, disable_v2: 25 });
    layout!(crate::c::multipart::MultipartLimits, 24, 8, { max_parts: 0, max_header_size: 4, max_part_size: 8, max_size: 16 });
    layout!(crate::c::multipart::MultipartEventOut, 40, 8, { kind: 0, headers: 8, data: 16 });
    layout!(crate::c::versions::h1::H1Limits, 168, 8, { max_message_size: 0, max_message_body_size: 8, max_decompressed_body_size: 16, max_start_line_size: 24, max_headers_size: 32, max_header_count: 40, max_chunk_header_size: 44, inline_body_size: 48, max_concurrent_streams: 56, read_chunk_size: 64, stream_chunk_size: 72, idle_capacity: 80, read_timeout: 88, write_timeout: 96, receive_timeout: 104, send_timeout: 112, min_body_rate: 120, body_rate_grace: 128, zstd_level: 136, brotli_quality: 140, brotli_window: 144, deflate_level: 148, content_codings: 152, linger_timeout: 160 });
    layout!(crate::c::versions::h2::H2Limits, 224, 8, { max_message_size: 0, max_message_body_size: 8, max_decompressed_body_size: 16, max_headers_size: 24, max_header_count: 32, max_concurrent_streams: 36, max_connection_buffer_size: 40, max_premature_resets: 48, max_idle_frames: 52, output_high_water: 56, max_encoder_table_size: 64, read_chunk_size: 72, stream_chunk_size: 80, idle_capacity: 88, read_timeout: 96, write_timeout: 104, receive_timeout: 112, send_timeout: 120, progress_octets: 128, linger_timeout: 136, min_body_rate: 144, body_rate_grace: 152, zstd_level: 160, brotli_quality: 164, brotli_window: 168, deflate_level: 172, keepalive_interval: 176, keepalive_timeout: 184, fair_share: 192, initial_window_size: 196, max_send_frame_size: 200, max_requests_per_connection: 208, content_codings: 216 });
    layout!(crate::c::versions::h2::Header, 24, 8, { length: 0, kind: 4, flags: 8, stream_id: 16 });
    layout!(crate::c::versions::h2::Parameter, 8, 4, { id: 0, value: 4 });
    layout!(crate::c::versions::h2::H2Settings, 40, 8, { header_table_size: 0, enable_push: 4, max_concurrent_streams: 8, initial_window_size: 16, max_frame_size: 20, max_header_list_size: 24, enable_connect_protocol: 32, no_rfc7540_priorities: 33 });
    layout!(crate::c::versions::h3::H3Limits, 216, 8, { max_message_size: 0, max_message_body_size: 8, max_decompressed_body_size: 16, max_headers_size: 24, max_header_count: 32, max_concurrent_streams: 36, max_connection_buffer_size: 40, max_premature_resets: 48, max_requests_per_connection: 56, max_encoder_table_size: 64, qpack_block_timeout: 72, qpack_feedback_delay: 80, qpack_feedback_timeout: 88, max_peer_uni_streams: 96, max_outstanding_sections: 100, max_blocked_streams: 104, tunnel_backlog: 108, command_backlog: 112, stream_chunk_size: 120, idle_capacity: 128, receive_timeout: 136, send_timeout: 144, min_body_rate: 152, body_rate_grace: 160, zstd_level: 168, brotli_quality: 172, brotli_window: 176, deflate_level: 180, keepalive_interval: 184, keepalive_timeout: 192, max_datagram_size: 200, max_queued_datagrams: 208, grease: 212, content_codings: 213 });
    layout!(crate::c::versions::h3::Parameter, 16, 8, { id: 0, value: 8 });
    layout!(crate::c::versions::h3::H3Settings, 32, 8, { qpack_max_table_capacity: 0, qpack_blocked_streams: 8, max_field_section_size: 16, enable_connect_protocol: 24, h3_datagram: 25 });
    layout!(crate::c::priority::Priority, 2, 1, { urgency: 0, incremental: 1 });
    layout!(crate::c::codecs::huffman::Symbol, 8, 4, { code: 0, length: 4 });
    layout!(crate::c::codecs::compression::EncoderSettings, 16, 4, { zstd_level: 0, brotli_quality: 4, brotli_window: 8, deflate_level: 12 });
    layout!(crate::c::codecs::fields::Field, 32, 8, { name: 0, value: 16 });
}

#[test]
fn every_role_crosses_as_the_number_the_header_gives_it() {
    use soyokaze::types::Role;

    assert_eq!(Role::build(Role::UserAgent), 0);
    assert_eq!(Role::build(Role::Origin), 1);
    assert_eq!(Role::build(Role::Proxy), 2);
    assert_eq!(Role::build(Role::Gateway), 3);
    assert_eq!(Role::build(Role::Tunnel), 4, "a tunnel is neither a client nor a server, and must not read as one");

    let numbers: Vec<i32> = [Role::UserAgent, Role::Origin, Role::Proxy, Role::Gateway, Role::Tunnel].into_iter().map(Role::build).collect();

    let mut distinct = numbers.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), numbers.len(), "no two roles may share a number");
}

#[test]
fn each_response_constructor_sets_its_content_type() {
    use crate::c::responses::{
        soyokaze_file_response, soyokaze_html_response, soyokaze_json_response, soyokaze_markdown_response, soyokaze_plain_text_response,
        soyokaze_redirect_response,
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
    use crate::c::cookies::{
        soyokaze_cookie_append, soyokaze_cookie_build, soyokaze_cookie_count, soyokaze_cookie_free, soyokaze_cookie_get, soyokaze_cookie_name,
        soyokaze_cookie_parse, soyokaze_cookie_value,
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
    use crate::c::cookies::{
        soyokaze_setcookie_build, soyokaze_setcookie_domain, soyokaze_setcookie_free, soyokaze_setcookie_httponly, soyokaze_setcookie_max_age,
        soyokaze_setcookie_name, soyokaze_setcookie_parse, soyokaze_setcookie_path, soyokaze_setcookie_samesite, soyokaze_setcookie_secure,
        soyokaze_setcookie_set_max_age, soyokaze_setcookie_set_samesite, soyokaze_setcookie_value,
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
    use crate::c::cookies::{soyokaze_setcookie_build, soyokaze_setcookie_free, soyokaze_setcookie_new};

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
    use crate::c::cookies::{soyokaze_cookiejar_cookie, soyokaze_cookiejar_free, soyokaze_cookiejar_learn, soyokaze_cookiejar_new, soyokaze_cookiejar_prune};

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
    use crate::c::hsts::{
        HSTSPolicy, soyokaze_hsts_policy_build, soyokaze_hsts_policy_parse, soyokaze_hsts_store_free, soyokaze_hsts_store_is_known_host,
        soyokaze_hsts_store_learn, soyokaze_hsts_store_new, soyokaze_hsts_store_prune,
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
    use crate::c::codecs::base64::{soyokaze_base64_decode, soyokaze_base64_encode};
    use crate::c::codecs::huffman::{soyokaze_huffman_decode, soyokaze_huffman_encode};
    use crate::c::helpers::sha1::soyokaze_sha1;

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
    use crate::c::codecs::fields::{Field, soyokaze_fields_count, soyokaze_fields_free, soyokaze_fields_name, soyokaze_fields_value};
    use crate::c::codecs::hpack::{
        soyokaze_hpack_decode, soyokaze_hpack_decoder_free, soyokaze_hpack_decoder_new, soyokaze_hpack_encode, soyokaze_hpack_encoder_free,
        soyokaze_hpack_encoder_new,
    };

    let encoder = soyokaze_hpack_encoder_new();
    let decoder = soyokaze_hpack_decoder_new();

    let fields = [Field { name: Slice::text(":method"), value: Slice::text("GET") }, Field { name: Slice::text("x-custom"), value: Slice::text("value") }];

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
    assert_eq!(unsafe { soyokaze_hpack_decode(decoder, garbage.as_ptr(), garbage.len(), &mut decoded, &mut error) }, Status::Protocol,);
    unsafe { soyokaze_error_free(error) };

    unsafe { soyokaze_hpack_encoder_free(encoder) };
    unsafe { soyokaze_hpack_decoder_free(decoder) };
}

#[test]
fn qpack_round_trips_with_its_instruction_streams() {
    use crate::c::codecs::fields::{Field, soyokaze_fields_count, soyokaze_fields_free};
    use crate::c::codecs::qpack::{
        soyokaze_qpack_decode, soyokaze_qpack_decoder_free, soyokaze_qpack_decoder_new, soyokaze_qpack_decoder_on_encoder_instructions,
        soyokaze_qpack_decoder_set_max_capacity, soyokaze_qpack_encode, soyokaze_qpack_encoder_free, soyokaze_qpack_encoder_new,
        soyokaze_qpack_encoder_on_decoder_instructions, soyokaze_qpack_encoder_set_max_capacity,
    };

    let encoder = soyokaze_qpack_encoder_new();
    let decoder = soyokaze_qpack_decoder_new();

    assert!(unsafe { soyokaze_qpack_decoder_set_max_capacity(decoder, 4096) });

    let mut setup = Buffer::EMPTY;
    assert!(unsafe { soyokaze_qpack_encoder_set_max_capacity(encoder, 4096, &mut setup) });
    let setup = take(setup);
    assert!(!setup.is_empty(), "announcing capacity rides the encoder stream");

    let mut answer = Buffer::EMPTY;
    assert_eq!(unsafe { soyokaze_qpack_decoder_on_encoder_instructions(decoder, setup.as_ptr(), setup.len(), &mut answer, ptr::null_mut()) }, Status::Ok,);
    assert!(take(answer).is_empty(), "a capacity change alone needs no answer");

    let fields = [Field { name: Slice::text("x-custom"), value: Slice::text("value") }];

    // One pointer for both outputs would lose the block; it is refused before
    // the encoder takes anything in, so the encode below still inserts.
    let mut shared = Buffer::EMPTY;
    let shared: *mut Buffer = &mut shared;
    assert!(!unsafe { soyokaze_qpack_encode(encoder, 0, fields.as_ptr(), fields.len(), shared, shared) }, "one pointer for both outputs was taken");

    let mut block = Buffer::EMPTY;
    let mut instructions = Buffer::EMPTY;
    assert!(unsafe { soyokaze_qpack_encode(encoder, 0, fields.as_ptr(), fields.len(), &mut block, &mut instructions) });
    let block = take(block);
    let instructions = take(instructions);
    assert!(!instructions.is_empty(), "fresh fields are inserted into the dynamic table");

    let mut increment = Buffer::EMPTY;
    assert_eq!(
        unsafe { soyokaze_qpack_decoder_on_encoder_instructions(decoder, instructions.as_ptr(), instructions.len(), &mut increment, ptr::null_mut()) },
        Status::Ok,
    );
    let increment = take(increment);
    assert!(!increment.is_empty(), "insertions are answered with an Insert Count Increment");
    assert_eq!(unsafe { soyokaze_qpack_encoder_on_decoder_instructions(encoder, increment.as_ptr(), increment.len(), ptr::null_mut()) }, Status::Ok,);

    let mut decoded = ptr::null_mut();
    let mut ack = Buffer::EMPTY;
    assert_eq!(unsafe { soyokaze_qpack_decode(decoder, 0, block.as_ptr(), block.len(), &mut decoded, &mut ack, ptr::null_mut()) }, Status::Ok,);
    assert_eq!(unsafe { soyokaze_fields_count(decoded) }, 1);
    unsafe { soyokaze_fields_free(decoded) };
    unsafe { soyokaze_buffer_free(ack) };

    unsafe { soyokaze_qpack_encoder_free(encoder) };
    unsafe { soyokaze_qpack_decoder_free(decoder) };
}

#[test]
fn ech_keys_publish_a_list_their_parser_reads_back() {
    use crate::c::tls::{
        soyokaze_ech_config_list_count, soyokaze_ech_config_list_free, soyokaze_ech_config_list_parse, soyokaze_ech_config_maximum_name_length,
        soyokaze_ech_config_public_name, soyokaze_ech_config_version, soyokaze_ech_keys_config, soyokaze_ech_keys_config_list, soyokaze_ech_keys_free,
        soyokaze_ech_keys_generate, soyokaze_ech_keys_new, soyokaze_ech_keys_private_key,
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
    use crate::c::tls::{soyokaze_identity_free, soyokaze_identity_from_pkcs12, soyokaze_identity_new};

    let chain = [Slice::text("not a certificate")];
    let (key, key_len) = text("not a key");
    let identity = unsafe { soyokaze_identity_new(chain.as_ptr(), chain.len(), key, key_len) };
    assert!(!identity.is_null(), "nothing is parsed until a server is built");
    unsafe { soyokaze_identity_free(identity) };

    let (junk, junk_len) = text("not an archive");
    let (passphrase, passphrase_len) = text("");
    let mut parsed = ptr::null_mut();
    let mut error: *mut ErrorHandle = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_identity_from_pkcs12(junk, junk_len, passphrase, passphrase_len, &mut parsed, &mut error) }, Status::TLS,);
    unsafe { soyokaze_error_free(error) };
}

#[test]
fn the_http_date_renders_the_imf_fixdate() {
    use crate::c::finalizer::soyokaze_http_date;

    assert_eq!(take(soyokaze_http_date(784111777)), b"Sun, 06 Nov 1994 08:49:37 GMT");
    assert_eq!(take(soyokaze_http_date(0)).len(), 29);
}

#[test]
fn a_cluster_answers_and_reports_its_workers() {
    use crate::c::api::cluster::{soyokaze_cluster_close, soyokaze_cluster_port, soyokaze_cluster_workers};
    use crate::c::api::server::soyokaze_server_run;

    let seen = std::sync::atomic::AtomicUsize::new(0);
    let server = unsafe { soyokaze_server_new(ptr::null()) };
    let port = Port { kind: PortKind::TCP as i32, number: 0, path: ptr::null(), path_len: 0 };

    let mut cluster = ptr::null_mut();
    let status = unsafe { soyokaze_server_run(server, &handler(echo, None, &seen as *const _ as *mut c_void), &port, 1, 2, &mut cluster, ptr::null_mut()) };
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
extern "C" fn uppercase(_context: *mut c_void, socket: *mut crate::c::websocket::WebSocket, request: *mut Message) {
    let target = read(unsafe { soyokaze_message_target(request) }).unwrap_or_default().to_vec();
    unsafe { soyokaze_message_free(request) };
    assert_eq!(target, b"/chat", "the request that asked for the socket comes with it");

    use crate::c::websocket::{soyokaze_websocket_close, soyokaze_websocket_free, soyokaze_websocket_receive_message, soyokaze_websocket_send_message};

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
    use crate::c::api::client::soyokaze_client_websocket;
    use crate::c::websocket::{
        soyokaze_websocket_close, soyokaze_websocket_closing, soyokaze_websocket_free, soyokaze_websocket_receive_message, soyokaze_websocket_role,
        soyokaze_websocket_send_message,
    };

    let runtime = soyokaze_runtime_new(0);
    let server = unsafe { soyokaze_server_new(ptr::null()) };
    let port = Port { kind: PortKind::TCP as i32, number: 0, path: ptr::null(), path_len: 0 };

    let mut handle = ptr::null_mut();
    let status = unsafe { soyokaze_server_serve(runtime, server, &handler(echo, Some(uppercase), ptr::null_mut()), &port, 1, &mut handle, ptr::null_mut()) };
    assert_eq!(status, Status::Ok);

    let bound = unsafe { soyokaze_server_handle_port(handle) };
    let client = unsafe { soyokaze_client_new(ptr::null()) };
    let url = format!("ws://127.0.0.1:{bound}/chat");
    let (url_data, url_len) = text(&url);

    let mut socket = ptr::null_mut();
    let mut error: *mut ErrorHandle = ptr::null_mut();
    assert_eq!(unsafe { soyokaze_client_websocket(runtime, client, url_data, url_len, &mut socket, &mut error) }, Status::Ok, "the handshake failed",);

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
    use crate::c::api::client::{
        soyokaze_client_connect, soyokaze_connection_id, soyokaze_connection_receive, soyokaze_connection_role, soyokaze_connection_send,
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
    assert_eq!(unsafe { soyokaze_client_connect(runtime, client, host, host_len, &port, &mut connection, ptr::null_mut()) }, Status::Ok,);

    assert_eq!(unsafe { soyokaze_connection_role(connection) }, 0, "this end is the client");
    assert!(!take(unsafe { soyokaze_connection_id(connection) }).is_empty());

    let (target, target_len) = text("/raw");
    let request = unsafe { soyokaze_message_request(Method::GET.code(), target, target_len, Version::V1_1 as i32) };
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
    unsafe { crate::c::api::client::soyokaze_connection_close(runtime, connection) };
    unsafe { crate::c::api::client::soyokaze_connection_free(connection) };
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

/// The wire ceiling counts what arrived; the decoded one counts what it
/// becomes, and is never tighter: a body that may arrive plain may arrive
/// coded too.
#[test]
fn the_default_limits_bound_a_decoded_body_separately() {
    let limits = soyokaze_limits_default();
    assert!(limits.max_decompressed_body_size >= limits.max_message_body_size);
}

// ---------------------------------------------------------------- conformance

#[test]
fn a_number_that_names_no_enumeration_value_is_refused() {
    use crate::c::types::{
        soyokaze_header_case_from_version, soyokaze_message_free, soyokaze_message_new, soyokaze_message_request, soyokaze_method_is_idempotent,
        soyokaze_method_is_safe, soyokaze_method_name, soyokaze_role_is_client, soyokaze_role_is_server, soyokaze_version_alpn, soyokaze_version_major,
        soyokaze_version_name,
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

    for code in [12i32, 13, 1000, -5, i32::MAX] {
        assert!(read(soyokaze_status_message(code)).is_none(), "status {code} names none");
        assert!(unsafe { crate::c::errors::soyokaze_error_new(code, ptr::null(), 0) }.is_null(), "and describes no failure");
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
    use crate::c::types::{soyokaze_port_carries, soyokaze_port_transport};

    let port = Port { kind: 99, number: 8080, path: ptr::null(), path_len: 0 };

    assert!(!unsafe { soyokaze_port_carries(&port, Version::V1_1 as i32) }, "a kind that names nothing carries nothing");
    let _ = unsafe { soyokaze_port_transport(&port) };
}

#[test]
fn an_empty_buffer_comes_back_with_a_null_pointer() {
    use crate::c::codecs::huffman::soyokaze_huffman_encode;
    use crate::c::codecs::qpack::{soyokaze_qpack_encoder_free, soyokaze_qpack_encoder_new, soyokaze_qpack_encoder_take_stream};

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
    use crate::c::codecs::fields::{soyokaze_string_decode, soyokaze_string_encode, soyokaze_string_encode_shorter, soyokaze_string_max_prefix_bits};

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
    use crate::c::types::{soyokaze_headers_free, soyokaze_headers_len, soyokaze_headers_with_capacity};

    let headers = soyokaze_headers_with_capacity(usize::MAX);
    assert!(!headers.is_null(), "room is an optimisation, so an outsized ask is taken as the ceiling");
    assert_eq!(unsafe { soyokaze_headers_len(headers) }, 0);
    unsafe { soyokaze_headers_free(headers) };
}

#[test]
fn a_word_read_past_the_end_reads_nothing() {
    use crate::c::helpers::scan::soyokaze_scan_word_at;

    let data = b"abcdefghij";

    assert_ne!(unsafe { soyokaze_scan_word_at(data.as_ptr(), data.len(), 0) }, 0);
    assert_eq!(unsafe { soyokaze_scan_word_at(data.as_ptr(), data.len(), 3) }, 0, "no whole word remains at 3 of 10");
    assert_eq!(unsafe { soyokaze_scan_word_at(data.as_ptr(), data.len(), usize::MAX) }, 0, "an offset that would wrap past the length must not read through");
}

#[test]
fn a_version_array_holding_a_number_that_names_no_version_is_refused_whole() {
    use crate::c::types::{soyokaze_alpn_negotiated, soyokaze_alpn_select, soyokaze_alpn_wire, soyokaze_port_offers};
    use crate::c::versions::quic::soyokaze_quic_handshake_negotiated;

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
    use crate::c::versions::h2::{Header, soyokaze_h2_frame_type_streamed, soyokaze_h2_header_encode};
    use crate::c::versions::h3::soyokaze_h3_stream_kind_code;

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
    use crate::c::versions::h2::{
        Header, soyokaze_h2_frame_continuation, soyokaze_h2_frame_data, soyokaze_h2_frame_encode, soyokaze_h2_frame_free, soyokaze_h2_frame_goaway,
        soyokaze_h2_frame_headers, soyokaze_h2_frame_push_promise, soyokaze_h2_header_encode,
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
    use crate::c::api::gate::{soyokaze_gate_free, soyokaze_gate_new};
    use crate::c::versions::h2::{soyokaze_h2_frame_free, soyokaze_h2_frame_parameter_count, soyokaze_h2_frame_settings};
    use crate::c::versions::h3::{soyokaze_h3_frame_free, soyokaze_h3_frame_parameter_count, soyokaze_h3_frame_settings};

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
    use crate::c::versions::h3::{
        Parameter, soyokaze_h3_frame_cancel_push, soyokaze_h3_frame_free, soyokaze_h3_frame_goaway, soyokaze_h3_frame_max_push_id,
        soyokaze_h3_frame_push_promise, soyokaze_h3_frame_settings,
    };
    use crate::c::versions::quic::soyokaze_varint_encode;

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
    use crate::c::codecs::qpack::{
        soyokaze_qpack_decoder_free, soyokaze_qpack_decoder_instruction_encode, soyokaze_qpack_decoder_instruction_free,
        soyokaze_qpack_decoder_instruction_insert_count_increment, soyokaze_qpack_decoder_new, soyokaze_qpack_decoder_queue, soyokaze_qpack_encoder_free,
        soyokaze_qpack_encoder_instruction_duplicate, soyokaze_qpack_encoder_instruction_encode, soyokaze_qpack_encoder_instruction_free,
        soyokaze_qpack_encoder_new, soyokaze_qpack_encoder_queue,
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
    use crate::c::versions::h1::soyokaze_h1_field_block_end;

    let data = b"host: a\r\n\r\n";
    let (mut searched, mut fields_end, mut section_end) = (usize::MAX, 0, 0);
    assert!(unsafe { soyokaze_h1_field_block_end(data.as_ptr(), data.len(), &mut searched, &mut fields_end, &mut section_end) });
    assert_eq!((fields_end, section_end), (9, data.len()));

    let mut searched = data.len() + 1;
    assert!(unsafe { soyokaze_h1_field_block_end(data.as_ptr(), data.len(), &mut searched, &mut fields_end, &mut section_end) });
}

#[test]
fn a_server_without_a_request_callback_is_refused() {
    use crate::c::api::server::soyokaze_server_run;

    let runtime = soyokaze_runtime_new(1);
    let server = unsafe { soyokaze_server_new(ptr::null()) };
    let port = Port { kind: PortKind::TCP as i32, number: 0, path: ptr::null(), path_len: 0 };

    let without = HandlerCallbacks {
        context: ptr::null_mut(),
        on_request: None,
        accept_websocket: None,
        on_websocket: None,
        websocket_any_origin: false,
        on_connection: None,
        accept_udp_proxy: None,
        on_udp_proxy: None,
        udp_proxy_template: crate::c::Slice::ABSENT,
    };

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
    use crate::c::helpers::scan::soyokaze_scan_holds_less;
    use crate::c::types::{soyokaze_headers_append_lowercase, soyokaze_headers_free, soyokaze_headers_len, soyokaze_headers_new};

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
    use crate::c::api::client::{
        ConnectionHandle, soyokaze_client_connect, soyokaze_connection_close, soyokaze_connection_free, soyokaze_connection_interrupt,
        soyokaze_connection_receive,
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
    use crate::c::api::server::soyokaze_server_callbacks_in_flight;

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
    use crate::c::api::server::{soyokaze_callback_count_free, soyokaze_callback_count_in_flight, soyokaze_server_handle_callbacks};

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
    use crate::c::api::server::{ServerConfig, soyokaze_server_config_default};

    let server = soyokaze_server_config_default();
    assert_eq!(server.uds_mode, soyokaze::ServerConfig::UDS_MODE);
    let built = unsafe { server.build() }.expect("the default must build");
    let core = soyokaze::ServerConfig::default();
    assert_eq!(built.config.address, core.address);
    assert_eq!(built.config.ipv6_prefix, core.ipv6_prefix);
    assert_eq!(built.config.accept_backoff, core.accept_backoff);
    assert_eq!(built.config.ticket_rotation, core.ticket_rotation);
    assert_eq!(built.config.quic_retry, core.quic_retry, "zero must keep QUIC address validation on");
    assert_eq!(built.config.server_header, core.server_header, "zero must keep the Server field");

    let address = "127.0.0.1";
    let tuned = ServerConfig {
        address: crate::c::Slice { data: address.as_ptr(), len: address.len() },
        ipv6_prefix: 48,
        accept_backoff_initial: 0.5,
        accept_backoff_maximum: 2.0,
        ticket_rotation: 60.0,
        disable_quic_retry: true,
        omit_server_header: true,
        ..ServerConfig::DEFAULT
    };
    let built = unsafe { tuned.build() }.expect("a tuned config must build");
    assert_eq!(built.config.address, std::net::IpAddr::from([127, 0, 0, 1]));
    assert_eq!(built.config.ipv6_prefix, 48);
    assert_eq!(built.config.accept_backoff, soyokaze::api::server::AcceptBackoff { initial: 0.5, maximum: 2.0 });
    assert_eq!(built.tickets.rotation(), std::time::Duration::from_secs(60));
    assert!(!built.config.quic_retry);
    assert!(!built.config.server_header);

    let bad = "not an address";
    assert!(unsafe { ServerConfig { address: crate::c::Slice { data: bad.as_ptr(), len: bad.len() }, ..ServerConfig::DEFAULT }.build() }.is_none());
    assert!(unsafe { ServerConfig { ipv6_prefix: 129, ..ServerConfig::DEFAULT }.build() }.is_none());

    let client = crate::c::api::client::soyokaze_client_config_default();
    assert_eq!(client.max_informational_responses, soyokaze::ClientConfig::MAX_INFORMATIONAL_RESPONSES);
    let zeroed = ClientConfig { max_informational_responses: 0, connection_attempt_delay: 0.0, request_timeout: 2.5, ..ClientConfig::DEFAULT };
    let built = unsafe { zeroed.build() }.expect("a zeroed config must build");
    assert_eq!(built.config.max_informational_responses, soyokaze::ClientConfig::MAX_INFORMATIONAL_RESPONSES);
    assert_eq!(built.config.connection_attempt_delay, soyokaze::ClientConfig::CONNECTION_ATTEMPT_DELAY);
    assert_eq!(built.config.request_timeout, 2.5);

    // Fields added after a release take their default at zero; the pool's
    // own zero (keep forever) is reached through infinity.
    let pooled =
        ClientConfig { max_redirects: 0, disable_pool: false, pool_idle_per_origin: 0, pool_idle_total: 0, pool_idle_timeout: 0.0, ..ClientConfig::DEFAULT };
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
    use crate::c::responses::soyokaze_file_response_serve;
    use crate::c::types::{
        BodyKind, soyokaze_body_sender_abort, soyokaze_body_sender_free, soyokaze_body_sender_send, soyokaze_body_sender_set_trailers,
        soyokaze_message_body_kind, soyokaze_message_set_body_channel,
    };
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
    fn a_trailer_section_set_through_the_sender_ends_the_body() {
        let response = unsafe { soyokaze_response_new(200, ptr::null(), 0) };
        let sender = unsafe { soyokaze_message_set_body_channel(response, 2, -1) };

        let refused = soyokaze::types::Headers::from_iter([("content-length", "1")]);
        assert_eq!(
            unsafe { soyokaze_body_sender_set_trailers(sender, &refused, ptr::null_mut()) },
            Status::Invalid,
            "RFC 9110 §6.5.1: a framing field may not trail"
        );
        assert_eq!(unsafe { soyokaze_body_sender_set_trailers(sender, ptr::null(), ptr::null_mut()) }, Status::Invalid);

        let trailers = soyokaze::types::Headers::from_iter([("x-checksum", "1")]);
        assert_eq!(unsafe { soyokaze_body_sender_set_trailers(sender, &trailers, ptr::null_mut()) }, Status::Ok);
        let piece = b"body";
        let address = sender as usize;
        let producer = std::thread::spawn(move || {
            let sender = address as *mut soyokaze::types::BodySender;
            assert_eq!(unsafe { soyokaze_body_sender_send(sender, piece.as_ptr(), piece.len(), ptr::null_mut()) }, Status::Ok);
            unsafe { soyokaze_body_sender_free(sender) };
        });

        let message = adopt(response);
        let Some(Body::Stream(stream)) = message.body else { panic!("the body is not a stream") };
        let runtime = tokio::runtime::Builder::new_current_thread().build().expect("no runtime");
        let mut reader = soyokaze::types::BodyReader::new(stream, 1024).expect("no reader");
        let (body, trailers) = runtime.block_on(async {
            let mut body = Vec::new();
            while let soyokaze::types::Piece::Data(data) = reader.next(true).await.expect("the stream did not read") {
                body.extend_from_slice(&data);
            }
            (body, reader.trailers())
        });
        producer.join().expect("the producer panicked");

        assert_eq!(body, b"body");
        assert_eq!(trailers.and_then(|trailers| trailers.get("x-checksum").map(str::to_owned)).as_deref(), Some("1"));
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
        let request = unsafe { soyokaze_message_request(Method::GET.code(), target, target_len, Version::V1_1 as i32) };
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
    use crate::c::api::server::{CallbackCount, CallbackHandler};

    let count = CallbackCount::new();
    let limits = soyokaze::types::Limits::default();

    let mut callbacks = handler(echo, None, ptr::null_mut());
    let guarded = unsafe { CallbackHandler::of(&callbacks, limits, &count) }.expect("the callbacks are usable");
    assert_eq!(guarded.limits.origins, Some(soyokaze::websocket::Origins::SAME_ORIGIN), "zero keeps the same-origin default");

    callbacks.websocket_any_origin = true;
    let open = unsafe { CallbackHandler::of(&callbacks, limits, &count) }.expect("the callbacks are usable");
    assert_eq!(open.limits.origins, None, "the handler takes the origin decision itself");
}

#[test]
fn the_c_same_origin_check_reads_the_request_and_its_transport() {
    use crate::c::websocket::soyokaze_websocket_same_origin;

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
    let limits = crate::c::api::server::soyokaze_server_limits_default();
    assert_eq!(limits.max_connections, soyokaze::ServerLimits::MAX_CONNECTIONS);
    assert_eq!(limits.max_connections_per_ip, soyokaze::ServerLimits::MAX_CONNECTIONS_PER_IP);

    let client = crate::c::api::client::soyokaze_client_config_default();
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
    assert!(crate::c::types::Limits::build(&limits.parse()).quic_ack_hold < 0.0, "and is said the same way going back");

    limits.quic_ack_hold = 0.003;
    assert_eq!(limits.parse().quic_ack_hold, 0.003);
}

/// `uint64_t` and `size_t` are one C type on LP64 platforms, so a caller may
/// pass one pointer for both outputs of these decoders; the call stays sound,
/// and the octet count, written last, is what remains.
#[test]
#[cfg(target_pointer_width = "64")]
fn a_decoder_given_one_pointer_for_both_outputs_keeps_the_count() {
    use crate::c::codecs::fields::{Error, soyokaze_integer_decode};
    use crate::c::versions::quic::soyokaze_varint_decode;

    // RFC 9000 §16 / Appendix A.1: 0x7bbd is 15293 in two octets.
    let mut shared: u64 = 0;
    let pointer: *mut u64 = &mut shared;
    assert!(unsafe { soyokaze_varint_decode([0x7b, 0xbd].as_ptr(), 2, pointer, pointer.cast()) });
    assert_eq!(shared, 2);

    // RFC 7541 C.1.2: 1337 with a five-bit prefix takes three octets.
    let mut shared: u64 = 0;
    let pointer: *mut u64 = &mut shared;
    let mut status = Error::Ok;
    assert!(unsafe { soyokaze_integer_decode([0x1f, 0x9a, 0x0a].as_ptr(), 3, 5, pointer, pointer.cast(), &mut status) });
    assert_eq!(shared, 3);
}

// ------------------------------------------------------------------- panics

/// A panic unwinding into C is undefined behaviour, and Rust aborts the
/// process instead, host and all. The boundary answers a panic as it would an
/// absent argument; a call that reports a status says `Panic`, with the
/// message, through its `error`.
#[test]
fn a_panic_is_answered_rather_than_carried_across_the_boundary() {
    use soyokaze::ffi::Guard;

    let mut slot = std::mem::MaybeUninit::uninit();
    let status = Guard::status(Some(&mut slot), |_| panic!("a bug the caller should hear about"));
    assert_eq!(status, Status::Panic);

    // SAFETY: a failing status always writes the handle when given somewhere to.
    let error = unsafe { slot.assume_init() };
    assert_eq!(unsafe { soyokaze_error_status(error) }, Status::Panic);
    let message = read(unsafe { soyokaze_error_message(error) }).expect("a panic says what it was");
    assert!(std::str::from_utf8(message).unwrap().contains("a bug the caller should hear about"));
    unsafe { soyokaze_error_free(error) };

    assert_eq!(Guard::status(None, |_| panic!("nobody asked for the message")), Status::Panic);
    assert!(!Guard::run(|| -> bool { panic!("a boolean answers false") }));
    assert!(Guard::run(|| -> *mut Message { panic!("a handle answers null") }).is_null());
    assert!(Guard::run(|| -> Slice { panic!("a slice answers absent") }).is_absent());
    assert_eq!(Guard::run(|| -> i32 { panic!("a code answers -1") }), -1);
}

/// A blocking call cannot wait on a thread that is already driving
/// asynchronous work. It is the caller's mistake, reported as `Runtime`,
/// rather than a panic of the library's.
#[test]
fn a_blocking_call_made_inside_a_runtime_is_refused_with_the_runtime_status() {
    let runtime = soyokaze_runtime_new(1);
    assert!(!runtime.is_null());

    let (target, length) = text("/");
    let message = unsafe { soyokaze_message_request(Method::GET.code(), target, length, Version::V1_1 as i32) };
    assert!(!message.is_null());

    let outer = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let (status, error) = outer.block_on(async {
        let mut error: *mut ErrorHandle = ptr::null_mut();
        let status = unsafe { crate::c::types::soyokaze_message_materialize(runtime, message, &mut error) };
        (status, error as usize)
    });
    let error = error as *mut ErrorHandle;

    assert_eq!(status, Status::Runtime);
    assert!(!error.is_null(), "the refusal says why");
    assert_eq!(unsafe { soyokaze_error_status(error) }, Status::Runtime);
    unsafe { soyokaze_error_free(error) };

    // The handles the refused call was given are untouched and still usable.
    let mut error: *mut ErrorHandle = ptr::null_mut();
    assert_eq!(unsafe { crate::c::types::soyokaze_message_materialize(runtime, message, &mut error) }, Status::Ok);

    unsafe { soyokaze_message_free(message) };
    unsafe { soyokaze_runtime_free(runtime) };
}

/// Freeing a runtime where waiting is impossible — inside another runtime,
/// as a callback would — shuts it down without waiting instead of panicking.
#[test]
fn a_runtime_freed_inside_a_runtime_is_shut_down_rather_than_aborting() {
    let runtime = soyokaze_runtime_new(1) as usize;
    assert_ne!(runtime, 0);

    let outer = tokio::runtime::Builder::new_multi_thread().worker_threads(1).build().unwrap();
    outer.block_on(async move {
        tokio::spawn(async move { unsafe { soyokaze_runtime_free(runtime as *mut Runtime) } }).await.expect("freeing must not panic");
    });
}

/// The C rule for a number Rust can set to zero, as `include/soyokaze.h`
/// states it: zero takes the documented default, a negative value stands for
/// the Rust zero, and a value written back out reads the same way again.
#[test]
fn a_c_number_takes_its_default_at_zero_and_the_rust_zero_below_it() {
    let defaults = soyokaze::Limits::default();

    let mut limits = soyokaze_limits_default();
    limits.read_timeout = 0.0;
    limits.handshake_timeout = -1.0;
    let parsed = limits.parse();
    assert_eq!(parsed.read_timeout, defaults.read_timeout, "zero takes the default");
    assert_eq!(parsed.handshake_timeout, 0.0, "a negative value is the Rust zero (no bound)");
    let back = crate::c::types::Limits::build(&parsed);
    assert!(back.handshake_timeout < 0.0, "the Rust zero goes back out negative");
    assert_eq!(back.parse().handshake_timeout, 0.0);
    assert_eq!(back.parse().read_timeout, defaults.read_timeout);

    let client = ClientConfig { request_timeout: -1.0, total_timeout: 12.0, connection_attempt_delay: -1.0, ..ClientConfig::DEFAULT };
    let built = unsafe { client.build() }.expect("the config must build");
    assert_eq!(built.config.request_timeout, 0.0);
    assert_eq!(built.config.total_timeout, 12.0);
    assert_eq!(built.config.connection_attempt_delay, 0.0);
    let zeroed = unsafe { ClientConfig { total_timeout: 0.0, ..ClientConfig::DEFAULT }.build() }.expect("the config must build");
    assert_eq!(zeroed.config.total_timeout, soyokaze::ClientConfig::default().total_timeout);

    let server = unsafe { crate::c::api::server::ServerConfig { shutdown_timeout: 0.0, ..crate::c::api::server::ServerConfig::DEFAULT }.build() }
        .expect("the config must build");
    assert_eq!(server.config.shutdown_timeout, soyokaze::api::server::ServerConfig::SHUTDOWN_TIMEOUT);
    let forever = unsafe { crate::c::api::server::ServerConfig { shutdown_timeout: -1.0, ..crate::c::api::server::ServerConfig::DEFAULT }.build() }
        .expect("the config must build");
    assert_eq!(forever.config.shutdown_timeout, 0.0);

    // A per-request option or a close timeout has a Rust `None` (the
    // configured value) as well as a zero (no bound).
    let options = crate::c::api::client::soyokaze_request_options_default();
    assert_eq!(options.parse(), soyokaze::RequestOptions::default());
    let options = crate::c::api::client::RequestOptions { timeout: -1.0, total_timeout: 4.0 };
    assert_eq!(options.parse(), soyokaze::RequestOptions { timeout: Some(0.0), total_timeout: Some(4.0) });
}

/// A ServerConfig that names no address listens on this machine only.
#[test]
fn a_c_server_config_listens_on_loopback_by_default() {
    let built = unsafe { crate::c::api::server::ServerConfig::DEFAULT.build() }.expect("the default config must build");
    assert!(built.config.address.is_loopback());
}

#[test]
fn a_header_value_carrying_obs_text_is_kept_and_read_back_as_its_octets() {
    // RFC 9110 §5.5: obs-text is allowed in a field value and kept opaque; a
    // string view has nothing to show for it, while the octets come back as
    // they went in.
    use crate::c::types::{
        soyokaze_headers_append, soyokaze_headers_free, soyokaze_headers_get, soyokaze_headers_get_all_bytes, soyokaze_headers_get_all_bytes_count,
        soyokaze_headers_get_all_count, soyokaze_headers_get_bytes, soyokaze_headers_new, soyokaze_headers_value, soyokaze_message_header_bytes,
    };

    let headers = soyokaze_headers_new();
    let (name, name_len) = text("x-opaque");
    let first: &[u8] = b"caf\xe9";
    let second: &[u8] = b"caf\xe8";
    assert!(unsafe { soyokaze_headers_append(headers, name, name_len, first.as_ptr(), first.len()) });
    assert!(unsafe { soyokaze_headers_append(headers, name, name_len, second.as_ptr(), second.len()) });

    assert!(unsafe { soyokaze_headers_get(headers, name, name_len) }.is_absent(), "a value that is not UTF-8 has no string view");
    assert_eq!(unsafe { soyokaze_headers_get_all_count(headers, name, name_len) }, 0);
    assert_eq!(read(unsafe { soyokaze_headers_get_bytes(headers, name, name_len) }), Some(first));
    assert_eq!(unsafe { soyokaze_headers_get_all_bytes_count(headers, name, name_len) }, 2);
    assert_eq!(read(unsafe { soyokaze_headers_get_all_bytes(headers, name, name_len, 1) }), Some(second));
    assert_eq!(read(unsafe { soyokaze_headers_value(headers, 0) }), Some(first));
    unsafe { soyokaze_headers_free(headers) };

    let (target, target_len) = text("/");
    let request = unsafe { soyokaze_message_request(Method::GET.code(), target, target_len, Version::V1_1 as i32) };
    assert!(unsafe { soyokaze_message_append_header(request, name, name_len, first.as_ptr(), first.len()) });
    assert!(unsafe { soyokaze_message_header(request, name, name_len) }.is_absent());
    assert_eq!(read(unsafe { soyokaze_message_header_bytes(request, name, name_len) }), Some(first));
    unsafe { soyokaze_message_free(request) };
}

#[test]
fn a_field_line_carrying_cr_lf_or_nul_is_refused_from_c_while_obs_text_is_written() {
    // RFC 9110 §5.5: CR, LF and NUL are never valid in a field value; obs-text
    // is, and goes out as the octets it is.
    use crate::c::types::HeaderCase;
    use crate::c::versions::h1::soyokaze_h1_field_encode;

    let (name, name_len) = text("x-opaque");
    for value in [&b"a\rb"[..], b"a\nb", b"a\0b", b"\xff\r\n"] {
        let line = take(unsafe { soyokaze_h1_field_encode(name, name_len, value.as_ptr(), value.len(), HeaderCase::Lower as i32) });
        assert!(line.is_empty(), "{value:?} was written");
    }

    let value: &[u8] = b"caf\xe9";
    let line = take(unsafe { soyokaze_h1_field_encode(name, name_len, value.as_ptr(), value.len(), HeaderCase::Lower as i32) });
    assert_eq!(line, b"x-opaque: caf\xe9\r\n");
}

#[test]
fn octets_from_c_keep_any_octets_and_tell_distinct_ones_apart() {
    use crate::c::helpers::octets::{
        soyokaze_octets_bytes, soyokaze_octets_compare, soyokaze_octets_equals, soyokaze_octets_free, soyokaze_octets_from_slice, soyokaze_octets_inline,
        soyokaze_octets_is_inline, soyokaze_octets_len, soyokaze_octets_to_str,
    };

    let long = vec![0xffu8; soyokaze_octets_inline() + 1];
    let cases: [&[u8]; 4] = [b"\xe9", b"\xe8", b"plain", &long];
    let handles: Vec<_> = cases.iter().map(|case| unsafe { soyokaze_octets_from_slice(case.as_ptr(), case.len()) }).collect();

    for (case, &handle) in cases.iter().zip(&handles) {
        assert_eq!(read(unsafe { soyokaze_octets_bytes(handle) }), Some(*case));
        assert_eq!(unsafe { soyokaze_octets_len(handle) }, case.len());
        assert_eq!(unsafe { soyokaze_octets_is_inline(handle) }, case.len() <= soyokaze_octets_inline());
        assert_eq!(read(unsafe { soyokaze_octets_to_str(handle) }), std::str::from_utf8(case).ok().map(str::as_bytes));
    }
    assert!(!unsafe { soyokaze_octets_equals(handles[0], handles[1]) }, "octets one apart compared equal");
    assert_eq!(unsafe { soyokaze_octets_compare(handles[1], handles[0]) }, -1);
    assert!(unsafe { soyokaze_octets_equals(ptr::null(), ptr::null()) });

    for handle in handles {
        unsafe { soyokaze_octets_free(handle) };
    }
}

/// Answers with the octets of the request's `x-opaque` field copied into the
/// response's, so a round trip shows both directions keep them.
extern "C" fn reflect_opaque(_context: *mut c_void, request: *mut Message) -> *mut Message {
    use crate::c::types::soyokaze_message_header_bytes;

    let (name, name_len) = text("x-opaque");
    let value = read(unsafe { soyokaze_message_header_bytes(request, name, name_len) }).unwrap_or_default().to_vec();
    unsafe { soyokaze_message_free(request) };

    let response = unsafe { soyokaze_response_new(200, ptr::null(), 0) };
    unsafe { soyokaze_message_append_header(response, name, name_len, value.as_ptr(), value.len()) };
    response
}

#[test]
fn an_obs_text_value_crosses_a_c_client_and_server_octet_for_octet() {
    // RFC 9110 §5.5: obs-text is opaque, so the octets the client sends are the
    // octets the handler reads, and the ones it answers are the ones that come back.
    use crate::c::types::soyokaze_message_header_bytes;

    let runtime = soyokaze_runtime_new(0);
    let (server, handle, origin) = serve(runtime, reflect_opaque, ptr::null_mut());
    let client = unsafe { soyokaze_client_new(ptr::null()) };
    let (name, name_len) = text("x-opaque");

    for value in [&b"caf\xe9"[..], b"caf\xe8", b"\x80\xff \xfe\t\xa0"] {
        let url = format!("{origin}/");
        let (url_data, url_len) = text(&url);
        let request = unsafe { soyokaze_message_request(Method::GET.code(), url_data, url_len, Version::V1_1 as i32) };
        assert!(unsafe { soyokaze_message_append_header(request, name, name_len, value.as_ptr(), value.len()) });

        let mut response = ptr::null_mut();
        let status = unsafe { soyokaze_client_send(runtime, client, request, &mut response, ptr::null_mut()) };
        assert_eq!(status, Status::Ok, "the exchange failed");

        assert_eq!(read(unsafe { soyokaze_message_header_bytes(response, name, name_len) }), Some(value));
        assert!(unsafe { soyokaze_message_header(response, name, name_len) }.is_absent());
        unsafe { soyokaze_message_free(response) };
    }

    unsafe { soyokaze_client_free(client) };
    assert_eq!(unsafe { soyokaze_server_handle_close(runtime, handle, 5.0) }, Status::Ok);
    unsafe { soyokaze_server_free(server) };
    unsafe { soyokaze_runtime_free(runtime) };
}

#[test]
fn the_encoder_settings_cross_with_zero_taking_the_default() {
    use crate::c::codecs::compression::{EncoderSettings, soyokaze_encoder_settings_compact, soyokaze_encoder_settings_default};
    use soyokaze::codecs::compression::EncoderSettings as Settings;

    let defaults = soyokaze_encoder_settings_default();
    assert_eq!(defaults.parse_with(&Settings::default()), Settings::default());
    assert_eq!(soyokaze_encoder_settings_compact().parse_with(&Settings::default()), Settings::compact());

    let zeroed = EncoderSettings { zstd_level: 0, brotli_quality: 0, brotli_window: 0, deflate_level: 0 };
    assert_eq!(zeroed.parse_with(&Settings::default()), Settings::default(), "zero takes the default, as in every configuration struct");

    let negative = EncoderSettings { zstd_level: -3, brotli_quality: -1, brotli_window: 18, deflate_level: -1 };
    let parsed = negative.parse_with(&Settings::default());
    assert_eq!(
        (parsed.zstd_level, parsed.brotli_quality, parsed.brotli_window, parsed.deflate_level),
        (-3, 0, 18, 0),
        "a negative quality or level is the Rust zero; a negative zstd level is itself"
    );
    assert_eq!(EncoderSettings::build(&parsed).parse_with(&Settings::default()), parsed, "the round trip through C loses nothing");
}

#[test]
fn compression_encodes_with_settings_across_the_boundary() {
    use crate::c::codecs::compression::{EncoderSettings, soyokaze_compression_encode_with};

    let body: Vec<u8> = (0..64 * 1024u32).map(|index| (index % 251) as u8).collect();

    for coding in [Compression::Zstd, Compression::Brotli, Compression::Gzip, Compression::Deflate] {
        let settings = EncoderSettings { zstd_level: 1, brotli_quality: 1, brotli_window: 16, deflate_level: -1 };
        let mut coded = Buffer::EMPTY;
        let status = unsafe { soyokaze_compression_encode_with(coding as i32, body.as_ptr(), body.len(), &settings, &mut coded, ptr::null_mut()) };
        assert_eq!(status, Status::Ok, "{coding} encodes with settings");

        let held = take(coded);
        let mut plain = Buffer::EMPTY;
        let status = unsafe { soyokaze_compression_decode(coding as i32, held.as_ptr(), held.len(), 1 << 20, &mut plain, ptr::null_mut()) };
        assert_eq!(status, Status::Ok, "{coding} coded with settings decodes");
        assert_eq!(take(plain), body);

        let mut defaulted = Buffer::EMPTY;
        let mut plain = Buffer::EMPTY;
        unsafe { soyokaze_compression_encode_with(coding as i32, body.as_ptr(), body.len(), ptr::null(), &mut defaulted, ptr::null_mut()) };
        unsafe { soyokaze_compression_encode(coding as i32, body.as_ptr(), body.len(), &mut plain, ptr::null_mut()) };
        assert_eq!(take(defaulted), take(plain), "null settings are the defaults {coding} encodes with");
    }

    let status =
        unsafe { soyokaze_compression_encode_with(Compression::Auto as i32, body.as_ptr(), body.len(), ptr::null(), ptr::null_mut(), ptr::null_mut()) };
    assert_eq!(status, Status::Protocol, "Auto names no coding to code in");
}

#[test]
fn the_compact_limits_cross_field_for_field() {
    use crate::c::api::client::soyokaze_client_limits_compact;
    use crate::c::api::server::soyokaze_server_limits_compact;
    use crate::c::types::soyokaze_limits_compact;

    assert_eq!(soyokaze_limits_compact().parse(), soyokaze::Limits::compact());
    assert_eq!(soyokaze_client_limits_compact().parse().message, soyokaze::ClientLimits::compact().message);

    let server = soyokaze_server_limits_compact();
    let reference = soyokaze::ServerLimits::compact();
    assert_eq!(server.message.parse(), reference.message);
    assert_eq!(
        (server.backlog, server.max_connections, server.max_connections_per_ip),
        (reference.backlog, reference.max_connections, reference.max_connections_per_ip)
    );

    let mut zero_level = soyokaze::Limits { deflate_level: 0, brotli_quality: 0, ..soyokaze::Limits::default() };
    zero_level.zstd_level = -5;
    assert_eq!(crate::c::types::Limits::build(&zero_level).parse(), zero_level, "a level of zero crosses as itself, not as the default");
}

#[test]
fn a_message_compresses_with_settings_across_the_boundary() {
    use crate::c::codecs::compression::EncoderSettings;

    let message = soyokaze_message_response(200, Version::V1_1 as i32);
    let body = vec![b'a'; 4096];
    assert!(unsafe { soyokaze_message_set_body_data(message, body.as_ptr(), body.len()) });
    assert!(unsafe { soyokaze_message_set_compression(message, Compression::Brotli as i32) });

    let settings = EncoderSettings { zstd_level: 0, brotli_quality: 1, brotli_window: 10, deflate_level: 0 };
    let status = unsafe { soyokaze_message_compress_with(message, -1, &settings, ptr::null_mut()) };
    assert_eq!(status, Status::Ok);
    assert_eq!(unsafe { soyokaze_message_compression(message) }, Compression::Brotli as i32);

    let status = unsafe { soyokaze_message_compress_with(ptr::null_mut(), -1, ptr::null(), ptr::null_mut()) };
    assert_eq!(status, Status::Invalid, "a null message is refused");

    unsafe { soyokaze_message_free(message) };
}

/// The hashes, authentication, proxies, Alt-Svc, server-sent events and the
/// built-in Public Suffix List, declared and driven as C sees them.
#[allow(improper_ctypes)]
mod parsers {
    use std::ffi::c_void;
    use std::ptr;

    use soyokaze::altsvc::{AltService, AltSvc, AltSvcCache};
    use soyokaze::auth::{Challenge, Credentials, Digest};
    use soyokaze::ffi::altsvc::AltSvcLimits;
    use soyokaze::ffi::errors::{ErrorHandle, Status};
    use soyokaze::ffi::sse::EventLimits;
    use soyokaze::ffi::{Buffer, Slice};
    use soyokaze::proxy::{NoProxy, Proxy, ProxyEnvironment};
    use soyokaze::sse::{Event, EventStream};

    use super::{read, take, text};

    unsafe extern "C" {
        fn soyokaze_md5(data: *const u8, data_len: usize) -> Buffer;
        fn soyokaze_sha256(data: *const u8, data_len: usize) -> Buffer;
        fn soyokaze_challenges_parse(value: *const u8, value_len: usize) -> *mut c_void;
        fn soyokaze_challenges_count(list: *const c_void) -> usize;
        fn soyokaze_challenges_get(list: *const c_void, index: usize) -> *mut Challenge;
        fn soyokaze_challenges_free(list: *mut c_void);
        fn soyokaze_challenge_free(challenge: *mut Challenge);
        fn soyokaze_challenge_scheme(challenge: *const Challenge) -> Slice;
        fn soyokaze_challenge_token68(challenge: *const Challenge) -> Slice;
        fn soyokaze_challenge_preferred(challenges: *const *const Challenge, count: usize, index: *mut usize) -> bool;
        fn soyokaze_credentials_new(username: *const u8, username_len: usize, password: *const u8, password_len: usize) -> *mut Credentials;
        fn soyokaze_credentials_free(credentials: *mut Credentials);
        fn soyokaze_credentials_basic(credentials: *const Credentials, out: *mut Buffer, error: *mut *mut ErrorHandle) -> Status;
        fn soyokaze_digest_from_challenge(challenge: *const Challenge, out: *mut *mut Digest, error: *mut *mut ErrorHandle) -> Status;
        fn soyokaze_digest_algorithm(digest: *const Digest) -> i32;
        fn soyokaze_digest_algorithm_name(algorithm: i32) -> Slice;
        fn soyokaze_digest_cnonce(out: *mut Buffer, error: *mut *mut ErrorHandle) -> Status;
        fn soyokaze_proxy_parse(url: *const u8, url_len: usize, out: *mut *mut Proxy, error: *mut *mut ErrorHandle) -> Status;
        fn soyokaze_proxy_free(proxy: *mut Proxy);
        fn soyokaze_proxy_host(proxy: *const Proxy) -> Slice;
        fn soyokaze_proxy_authorization(proxy: *const Proxy) -> Buffer;
        fn soyokaze_proxy_environment_new(http: *const Proxy, https: *const Proxy, all: *const Proxy, no_proxy: *const NoProxy) -> *mut ProxyEnvironment;
        fn soyokaze_proxy_environment_free(environment: *mut ProxyEnvironment);
        fn soyokaze_proxy_environment_select(
            environment: *const ProxyEnvironment,
            scheme: *const u8,
            scheme_len: usize,
            host: *const u8,
            host_len: usize,
            port: u16,
        ) -> *const Proxy;
        fn soyokaze_proxy_environment_from_lookup(
            lookup: Option<unsafe extern "C" fn(*mut c_void, *const u8, usize, *mut Slice) -> bool>,
            context: *mut c_void,
            out: *mut *mut ProxyEnvironment,
            error: *mut *mut ErrorHandle,
        ) -> Status;
        fn soyokaze_altsvc_parse(value: *const u8, value_len: usize, out: *mut *mut AltSvc, error: *mut *mut ErrorHandle) -> Status;
        fn soyokaze_altsvc_free(field: *mut AltSvc);
        fn soyokaze_altsvc_count(field: *const AltSvc) -> usize;
        fn soyokaze_altsvc_get(field: *const AltSvc, index: usize) -> *const AltService;
        fn soyokaze_altsvc_new_services(services: *const *const AltService, count: usize) -> *mut AltSvc;
        fn soyokaze_alt_service_port(service: *const AltService) -> u16;
        fn soyokaze_alt_service_alt_used(service: *const AltService, origin_host: *const u8, origin_host_len: usize) -> Buffer;
        fn soyokaze_request_finalizer_with_alt_used(finalizer: *mut soyokaze::finalizer::RequestFinalizer, value: *const u8, value_len: usize) -> bool;
        fn soyokaze_request_finalizer_alt_used(finalizer: *const soyokaze::finalizer::RequestFinalizer) -> Slice;
        fn soyokaze_altsvc_cache_new(limits: *const AltSvcLimits) -> *mut AltSvcCache;
        fn soyokaze_altsvc_cache_free(cache: *mut AltSvcCache);
        fn soyokaze_altsvc_cache_learn(cache: *const AltSvcCache, origin: *const u8, origin_len: usize, field: *const AltSvc) -> bool;
        fn soyokaze_altsvc_cache_len(cache: *const AltSvcCache) -> usize;
        fn soyokaze_altsvc_limits_default() -> AltSvcLimits;
        fn soyokaze_event_stream_new(limits: *const EventLimits) -> *mut EventStream;
        fn soyokaze_event_stream_free(stream: *mut EventStream);
        fn soyokaze_event_stream_push(stream: *mut EventStream, data: *const u8, data_len: usize, error: *mut *mut ErrorHandle) -> Status;
        fn soyokaze_event_stream_next_event(stream: *mut EventStream, out: *mut *mut Event, error: *mut *mut ErrorHandle) -> Status;
        fn soyokaze_event_free(event: *mut Event);
        fn soyokaze_event_data(event: *const Event) -> Slice;
        fn soyokaze_bundled_suffixes_public_suffix(domain: *const u8, domain_len: usize) -> Slice;
    }

    fn hex(octets: &[u8]) -> String {
        octets.iter().map(|octet| format!("{octet:02x}")).collect()
    }

    #[test]
    fn md5_and_sha256_match_their_specifications() {
        let (abc, abc_len) = text("abc");
        // RFC 1321 §A.5; FIPS 180-4's "abc" example.
        assert_eq!(hex(&take(unsafe { soyokaze_md5(abc, abc_len) })), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hex(&take(unsafe { soyokaze_sha256(abc, abc_len) })), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(hex(&take(unsafe { soyokaze_md5(ptr::null(), 0) })), "d41d8cd98f00b204e9800998ecf8427e", "a null input is the empty one");
    }

    #[test]
    fn a_null_handle_reads_as_absent_throughout_authentication() {
        assert_eq!(unsafe { soyokaze_challenges_count(ptr::null()) }, 0);
        assert!(unsafe { soyokaze_challenges_get(ptr::null(), 0) }.is_null());
        assert!(read(unsafe { soyokaze_challenge_scheme(ptr::null()) }).is_none());
        assert_eq!(unsafe { soyokaze_digest_algorithm(ptr::null()) }, -1);
        assert!(read(unsafe { soyokaze_digest_algorithm_name(4) }).is_none(), "a number past the named algorithms names none");
        assert!(read(unsafe { soyokaze_digest_algorithm_name(-1) }).is_none());

        let mut out = Buffer::EMPTY;
        assert_eq!(unsafe { soyokaze_credentials_basic(ptr::null(), &mut out, ptr::null_mut()) }, Status::Invalid);
        assert_eq!(unsafe { soyokaze_digest_cnonce(ptr::null_mut(), ptr::null_mut()) }, Status::Invalid, "a null out parameter is refused");

        let not_utf8 = [0xffu8, 0xfe];
        assert!(unsafe { soyokaze_challenges_parse(not_utf8.as_ptr(), not_utf8.len()) }.is_null());
        assert!(unsafe { soyokaze_credentials_new(not_utf8.as_ptr(), not_utf8.len(), ptr::null(), 0) }.is_null());
    }

    #[test]
    fn a_challenge_outlives_the_list_it_was_copied_from() {
        // RFC 9110 §11.2: a token68 challenge, then a parameter one.
        let (value, value_len) = text("Negotiate abc==, Basic realm=\"x\"");
        let list = unsafe { soyokaze_challenges_parse(value, value_len) };
        assert_eq!(unsafe { soyokaze_challenges_count(list) }, 2);
        let negotiate = unsafe { soyokaze_challenges_get(list, 0) };
        let basic = unsafe { soyokaze_challenges_get(list, 1) };
        unsafe { soyokaze_challenges_free(list) };

        assert_eq!(read(unsafe { soyokaze_challenge_token68(negotiate) }), Some(&b"abc=="[..]));
        assert_eq!(read(unsafe { soyokaze_challenge_scheme(basic) }), Some(&b"basic"[..]));

        // Only Basic is answerable here.
        let offered = [negotiate as *const Challenge, basic as *const Challenge];
        let mut index = usize::MAX;
        assert!(unsafe { soyokaze_challenge_preferred(offered.as_ptr(), offered.len(), &mut index) });
        assert_eq!(index, 1);
        let with_null = [basic as *const Challenge, ptr::null()];
        assert!(!unsafe { soyokaze_challenge_preferred(with_null.as_ptr(), with_null.len(), &mut index) }, "a null entry is refused");

        let mut digest = ptr::null_mut();
        assert_eq!(unsafe { soyokaze_digest_from_challenge(basic, &mut digest, ptr::null_mut()) }, Status::Invalid);
        assert!(digest.is_null());

        unsafe { soyokaze_challenge_free(negotiate) };
        unsafe { soyokaze_challenge_free(basic) };
    }

    #[test]
    fn credentials_answer_basic_as_rfc_7617_writes_it() {
        let ((user, user_len), (password, password_len)) = (text("Aladdin"), text("open sesame"));
        let credentials = unsafe { soyokaze_credentials_new(user, user_len, password, password_len) };
        let mut out = Buffer::EMPTY;
        assert_eq!(unsafe { soyokaze_credentials_basic(credentials, &mut out, ptr::null_mut()) }, Status::Ok);
        assert_eq!(take(out), b"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
        unsafe { soyokaze_credentials_free(credentials) };
    }

    unsafe extern "C" fn lookup(context: *mut c_void, name: *const u8, name_len: usize, value: *mut Slice) -> bool {
        let pairs = unsafe { &*(context as *const Vec<(&str, &str)>) };
        let name = unsafe { std::slice::from_raw_parts(name, name_len) };
        match pairs.iter().find(|(held, _)| held.as_bytes() == name) {
            Some((_, found)) => {
                unsafe { value.write(Slice::text(found)) };
                true
            }
            None => false,
        }
    }

    #[test]
    fn a_proxy_environment_is_read_through_a_callers_lookup() {
        // httpoxy (CVE-2016-5385): `HTTP_PROXY` is never read.
        let pairs: Vec<(&str, &str)> = vec![("HTTP_PROXY", "http://attacker.example"), ("all_proxy", "socks5h://all.example"), ("NO_PROXY", "direct.example")];
        let mut environment = ptr::null_mut();
        let context = &pairs as *const Vec<(&str, &str)> as *mut c_void;
        assert_eq!(unsafe { soyokaze_proxy_environment_from_lookup(Some(lookup), context, &mut environment, ptr::null_mut()) }, Status::Ok);

        let ((scheme, scheme_len), (host, host_len)) = (text("http"), text("www.example"));
        let chosen = unsafe { soyokaze_proxy_environment_select(environment, scheme, scheme_len, host, host_len, 80) };
        assert_eq!(read(unsafe { soyokaze_proxy_host(chosen) }), Some(&b"all.example"[..]), "http falls back to all_proxy");
        let (direct, direct_len) = text("direct.example");
        assert!(unsafe { soyokaze_proxy_environment_select(environment, scheme, scheme_len, direct, direct_len, 80) }.is_null());
        unsafe { soyokaze_proxy_environment_free(environment) };

        assert_eq!(unsafe { soyokaze_proxy_environment_from_lookup(None, ptr::null_mut(), &mut environment, ptr::null_mut()) }, Status::Invalid);

        let empty = unsafe { soyokaze_proxy_environment_new(ptr::null(), ptr::null(), ptr::null(), ptr::null()) };
        assert!(unsafe { soyokaze_proxy_environment_select(empty, scheme, scheme_len, host, host_len, 80) }.is_null(), "no proxy set goes direct");
        unsafe { soyokaze_proxy_environment_free(empty) };
    }

    #[test]
    fn a_proxy_without_credentials_has_no_authorization() {
        let (url, url_len) = text("http://proxy.example");
        let mut proxy = ptr::null_mut();
        assert_eq!(unsafe { soyokaze_proxy_parse(url, url_len, &mut proxy, ptr::null_mut()) }, Status::Ok);
        let authorization = unsafe { soyokaze_proxy_authorization(proxy) };
        assert!(authorization.data.is_null(), "absent rather than empty");
        unsafe { soyokaze_proxy_free(proxy) };
    }

    /// RFC 7838 §5: `Alt-Used = uri-host [ ":" port ]`, naming the
    /// alternative; an empty alt-authority host is the origin's (§3).
    #[test]
    fn alt_used_names_the_alternative_and_a_finalizer_sends_it() {
        use soyokaze::ffi::altsvc::{soyokaze_alt_service_free, soyokaze_alt_service_parse};
        use soyokaze::ffi::finalizer::{soyokaze_request_finalizer_free, soyokaze_request_finalizer_new};

        let (origin, origin_len) = text("example.com");
        for (member, expected) in
            [("h3=\":8443\"", "example.com:8443"), ("h3=\"alt.example:443\"", "alt.example:443"), ("h3=\"[2001:db8::1]:443\"", "[2001:db8::1]:443")]
        {
            let (member, member_len) = text(member);
            let service = unsafe { soyokaze_alt_service_parse(member, member_len) };
            assert!(!service.is_null());
            assert_eq!(take(unsafe { soyokaze_alt_service_alt_used(service, origin, origin_len) }), expected.as_bytes());
            unsafe { soyokaze_alt_service_free(service) };
        }
        assert!(take(unsafe { soyokaze_alt_service_alt_used(ptr::null(), origin, origin_len) }).is_empty());

        let finalizer = unsafe { soyokaze_request_finalizer_new(ptr::null(), 0) };
        assert!(read(unsafe { soyokaze_request_finalizer_alt_used(finalizer) }).is_none(), "none until one is set");
        let (value, value_len) = text("alt.example:443");
        assert!(unsafe { soyokaze_request_finalizer_with_alt_used(finalizer, value, value_len) });
        assert_eq!(read(unsafe { soyokaze_request_finalizer_alt_used(finalizer) }), Some(&b"alt.example:443"[..]));
        assert!(unsafe { soyokaze_request_finalizer_with_alt_used(finalizer, ptr::null(), 0) }, "a null value takes it away");
        assert!(read(unsafe { soyokaze_request_finalizer_alt_used(finalizer) }).is_none());
        assert!(!unsafe { soyokaze_request_finalizer_with_alt_used(ptr::null_mut(), value, value_len) });
        unsafe { soyokaze_request_finalizer_free(finalizer) };
    }

    #[test]
    fn an_alt_svc_field_is_rebuilt_from_its_alternatives_and_learned() {
        let (value, value_len) = text("h3=\":443\"; ma=60, h2=\"alt.example:8443\"");
        let mut field = ptr::null_mut();
        assert_eq!(unsafe { soyokaze_altsvc_parse(value, value_len, &mut field, ptr::null_mut()) }, Status::Ok);
        let services = [unsafe { soyokaze_altsvc_get(field, 1) }, unsafe { soyokaze_altsvc_get(field, 0) }];
        let rebuilt = unsafe { soyokaze_altsvc_new_services(services.as_ptr(), services.len()) };
        unsafe { soyokaze_altsvc_free(field) };

        assert_eq!(unsafe { soyokaze_altsvc_count(rebuilt) }, 2);
        assert_eq!(unsafe { soyokaze_alt_service_port(soyokaze_altsvc_get(rebuilt, 0)) }, 8443, "the order given is kept");
        assert!(unsafe { soyokaze_altsvc_new_services(ptr::null(), 0) }.is_null(), "a field names at least one alternative");

        let limits = unsafe { soyokaze_altsvc_limits_default() };
        let cache = unsafe { soyokaze_altsvc_cache_new(&limits) };
        let (origin, origin_len) = text("https://example.com:443");
        assert!(unsafe { soyokaze_altsvc_cache_learn(cache, origin, origin_len, rebuilt) });
        assert!(!unsafe { soyokaze_altsvc_cache_learn(cache, origin, origin_len, ptr::null()) });
        assert_eq!(unsafe { soyokaze_altsvc_cache_len(cache) }, 1);
        unsafe { soyokaze_altsvc_cache_free(cache) };
        unsafe { soyokaze_altsvc_free(rebuilt) };
    }

    #[test]
    fn an_event_stream_hands_events_over_as_their_blank_line_arrives() {
        let stream = unsafe { soyokaze_event_stream_new(ptr::null()) };
        let mut event = ptr::null_mut();
        // HTML §9.2.6: the data lines are joined with a line feed.
        let (first, first_len) = text("data: YHOO\ndata: +2\n");
        assert_eq!(unsafe { soyokaze_event_stream_push(stream, first, first_len, ptr::null_mut()) }, Status::Ok);
        assert_eq!(unsafe { soyokaze_event_stream_next_event(stream, &mut event, ptr::null_mut()) }, Status::Ok);
        assert!(event.is_null(), "no blank line yet");
        let (rest, rest_len) = text("data: 10\n\n");
        assert_eq!(unsafe { soyokaze_event_stream_push(stream, rest, rest_len, ptr::null_mut()) }, Status::Ok);
        assert_eq!(unsafe { soyokaze_event_stream_next_event(stream, &mut event, ptr::null_mut()) }, Status::Ok);
        assert_eq!(read(unsafe { soyokaze_event_data(event) }), Some(&b"YHOO\n+2\n10"[..]));
        unsafe { soyokaze_event_free(event) };
        unsafe { soyokaze_event_stream_free(stream) };

        assert_eq!(unsafe { soyokaze_event_stream_push(ptr::null_mut(), first, first_len, ptr::null_mut()) }, Status::Invalid);
    }

    #[test]
    fn a_public_suffix_is_borrowed_from_the_domain_given() {
        let domain = "www.example.co.uk";
        let suffix = unsafe { soyokaze_bundled_suffixes_public_suffix(domain.as_ptr(), domain.len()) };
        assert_eq!(read(suffix), Some(&b"co.uk"[..]));
        assert_eq!(suffix.data, domain[domain.len() - 5..].as_ptr(), "the slice points into the caller's own octets");
    }
}

// ------------------------------------------------------- extension methods

/// RFC 9110 §9.1: any token is a method. The C codes keep their values,
/// `SOYOKAZE_METHOD_OTHER` (9) stands for any other token, and the name
/// crosses by itself.
#[test]
fn an_extension_method_crosses_by_name() {
    use crate::c::types::{
        soyokaze_message_free, soyokaze_message_method, soyokaze_message_method_name, soyokaze_message_response, soyokaze_message_set_method,
        soyokaze_message_set_method_name, soyokaze_method_is_idempotent, soyokaze_method_is_safe, soyokaze_method_name, soyokaze_method_parse,
        soyokaze_request_new_named,
    };

    const OTHER: i32 = 9;
    assert_eq!(soyokaze::Method::OTHER_CODE, OTHER, "the header's SOYOKAZE_METHOD_OTHER");
    assert_eq!(soyokaze::ExtensionMethod::CAPACITY, 32, "the header's SOYOKAZE_METHOD_CAPACITY");

    let parse = |name: &str| unsafe { soyokaze_method_parse(name.as_ptr(), name.len()) };
    assert_eq!(parse("GET"), Method::GET.code(), "the nine keep their values");
    assert_eq!(parse("PATCH"), 8);
    assert_eq!(parse("PROPFIND"), OTHER);
    assert_eq!(parse("get"), OTHER, "a method is case-sensitive");
    assert_eq!(parse("G T"), -1, "not a token");
    assert_eq!(parse(""), -1);
    assert_eq!(parse(&"M".repeat(33)), -1, "past the capacity");
    assert_eq!(unsafe { soyokaze_method_parse(ptr::null(), 0) }, -1);

    assert!(read(soyokaze_method_name(OTHER)).is_none(), "the code alone names no method");
    assert!(!soyokaze_method_is_safe(OTHER) && !soyokaze_method_is_idempotent(OTHER), "RFC 9110 §9.2");

    let (method, method_len) = text("PROPFIND");
    let (target, target_len) = text("https://example.test/dav/");
    let request = unsafe { soyokaze_request_new_named(method, method_len, target, target_len) };
    assert!(!request.is_null());
    assert_eq!(unsafe { soyokaze_message_method(request) }, OTHER);
    assert_eq!(read(unsafe { soyokaze_message_method_name(request) }), Some(&b"PROPFIND"[..]));

    // A standard name takes its own value, by either call.
    let (get, get_len) = text("GET");
    assert!(unsafe { soyokaze_message_set_method_name(request, get, get_len) });
    assert_eq!(unsafe { soyokaze_message_method(request) }, Method::GET.code());
    assert_eq!(read(unsafe { soyokaze_message_method_name(request) }), Some(&b"GET"[..]));

    // OTHER names nothing to set, and a name that is no token is refused;
    // either leaves the method as it was.
    assert!(!unsafe { soyokaze_message_set_method(request, OTHER) });
    let (bad, bad_len) = text("G T");
    assert!(!unsafe { soyokaze_message_set_method_name(request, bad, bad_len) });
    assert_eq!(unsafe { soyokaze_message_method(request) }, Method::GET.code());

    // NULL clears, as a negative code does.
    assert!(unsafe { soyokaze_message_set_method_name(request, ptr::null(), 0) });
    assert_eq!(unsafe { soyokaze_message_method(request) }, -1);
    unsafe { soyokaze_message_free(request) };

    let (bad, bad_len) = text("NOT A TOKEN");
    assert!(unsafe { soyokaze_request_new_named(bad, bad_len, target, target_len) }.is_null());

    let response = soyokaze_message_response(200, 1);
    assert!(read(unsafe { soyokaze_message_method_name(response) }).is_none(), "a response has no method");
    unsafe { soyokaze_message_free(response) };
}

/// `disable_content_codings` is the Rust `content_codings` inverted, zero
/// keeping the default, and reaches each version's view of the limits.
#[test]
fn content_codings_cross_inverted_and_reach_every_version() {
    use crate::c::finalizer::{soyokaze_request_finalizer_finalize_with, soyokaze_request_finalizer_free, soyokaze_request_finalizer_new};
    use crate::c::types::{soyokaze_message_free, soyokaze_message_header, soyokaze_message_request};

    let mut limits = soyokaze_limits_default();
    assert!(!limits.disable_content_codings, "zero is the default");
    assert!(limits.parse().content_codings);

    limits.disable_content_codings = true;
    let parsed = limits.parse();
    assert!(!parsed.content_codings);
    assert!(soyokaze::ffi::types::Limits::build(&parsed).disable_content_codings, "the round trip keeps it");
    assert!(!soyokaze::ffi::versions::h1::H1Limits::build(&parsed.into()).content_codings);
    assert!(!soyokaze::ffi::versions::h2::H2Limits::build(&parsed.into()).content_codings);
    assert!(!soyokaze::ffi::versions::h3::H3Limits::build(&parsed.into()).content_codings);

    let (authority, authority_len) = text("example.test");
    let finalizer = unsafe { soyokaze_request_finalizer_new(authority, authority_len) };
    let (target, target_len) = text("/");
    let (name, name_len) = text("accept-encoding");
    for (content_codings, expected) in [(true, Some(Compression::ACCEPTED.as_bytes())), (false, None)] {
        let message = unsafe { soyokaze_message_request(Method::GET.code(), target, target_len, 1) };
        assert!(unsafe { soyokaze_request_finalizer_finalize_with(finalizer, 0, content_codings, message) });
        assert_eq!(read(unsafe { soyokaze_message_header(message, name, name_len) }), expected, "content_codings {content_codings}");
        unsafe { soyokaze_message_free(message) };
    }
    unsafe { soyokaze_request_finalizer_free(finalizer) };
}

/// What a call may find when another thread, another callback or the end of
/// its input gets in the way.
mod boundaries {
    use super::{echo, handler, refuse, text};
    use crate::c::api::client::{
        ClientConfig, ConnectionHandle, Interrupter, soyokaze_client_connect, soyokaze_client_free, soyokaze_client_new, soyokaze_connection_interrupt,
        soyokaze_connection_open_websocket,
    };
    use crate::c::api::cluster::soyokaze_cluster_close;
    use crate::c::api::server::{
        HandlerCallbacks, Observer, ServerConfig, ServerEvent, soyokaze_callback_count_free, soyokaze_callback_count_in_flight, soyokaze_server_free,
        soyokaze_server_handle_callbacks, soyokaze_server_handle_close, soyokaze_server_handle_port, soyokaze_server_new, soyokaze_server_serve,
    };
    use crate::c::codecs::fields::Field;
    use crate::c::errors::{ErrorHandle, Status};
    use crate::c::types::{Port, PortKind};
    use crate::c::{Buffer, CallbackSlots, Runtime, Slice, soyokaze_buffer_free, soyokaze_runtime_free, soyokaze_runtime_new};
    use soyokaze::api::server::Server;
    use soyokaze::types::Message;
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    #[allow(improper_ctypes)]
    unsafe extern "C" {
        fn soyokaze_runtime_new_with(workers: u32, blocking_threads: u32) -> *mut Runtime;
        fn soyokaze_server_run_with(
            server: *const Server,
            handler: *const HandlerCallbacks,
            ports: *const Port,
            port_count: usize,
            workers: u32,
            blocking_threads: u32,
            out: *mut *mut soyokaze::ffi::api::cluster::CountedCluster,
            error: *mut *mut ErrorHandle,
        ) -> Status;
        fn soyokaze_connection_interrupter(connection: *const ConnectionHandle) -> *mut Interrupter;
        fn soyokaze_interrupter_raise(interrupter: *const Interrupter);
        fn soyokaze_interrupter_free(interrupter: *mut Interrupter);
        fn soyokaze_capsule_decode(
            data: *const u8,
            data_len: usize,
            max_capsule_size: u64,
            kind: *mut u64,
            value: *mut Slice,
            read: *mut usize,
            error: *mut *mut ErrorHandle,
        ) -> Status;
        fn soyokaze_message_fields(message: *const Message, trailers: bool, out: *mut Field, capacity: usize) -> usize;
    }

    const LOOPBACK: Port = Port { kind: PortKind::TCP as i32, number: 0, path: ptr::null(), path_len: 0 };

    /// Waits, for as long as a slow machine could need, until `true`.
    fn until(what: &str, done: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// The handshake consumes the connection, and must keep its handle until
    /// it returns: an interrupt reads the flag in it. An interrupter works
    /// before, during and after.
    #[test]
    fn a_waiting_handshake_gives_up_when_interrupted() {
        struct Shared(*mut Runtime, *mut ConnectionHandle);
        unsafe impl Send for Shared {}

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let bound = listener.local_addr().unwrap().port();
        let runtime = soyokaze_runtime_new(1);
        let client = unsafe { soyokaze_client_new(&ClientConfig { secure: false, ..ClientConfig::DEFAULT }) };
        let (host, host_len) = text("127.0.0.1");
        let port = Port { number: bound, ..LOOPBACK };

        for apart in [false, true] {
            let mut connection: *mut ConnectionHandle = ptr::null_mut();
            assert_eq!(unsafe { soyokaze_client_connect(runtime, client, host, host_len, &port, &mut connection, ptr::null_mut()) }, Status::Ok);
            let (_peer, _) = listener.accept().unwrap();
            let interrupter = unsafe { soyokaze_connection_interrupter(connection) };

            let shared = Shared(runtime, connection);
            let opening = std::thread::spawn(move || {
                let shared = shared;
                let (target, target_len) = text("/");
                let mut socket = ptr::null_mut();
                let began = Instant::now();
                let status = unsafe {
                    soyokaze_connection_open_websocket(shared.0, shared.1, target, target_len, target, target_len, ptr::null(), &mut socket, ptr::null_mut())
                };
                (status, began.elapsed())
            });

            std::thread::sleep(Duration::from_millis(200));
            match apart {
                true => unsafe { soyokaze_interrupter_raise(interrupter) },
                false => unsafe { soyokaze_connection_interrupt(connection) },
            }

            let (status, waited) = opening.join().unwrap();
            assert_eq!(status, Status::Closed);
            assert!(waited < Duration::from_secs(5), "the handshake must give up when interrupted, not when it times out");

            // The handle is gone; the interrupter is not.
            unsafe { soyokaze_interrupter_raise(interrupter) };
            unsafe { soyokaze_interrupter_free(interrupter) };
        }

        assert!(unsafe { soyokaze_connection_interrupter(ptr::null()) }.is_null());
        unsafe { soyokaze_interrupter_raise(ptr::null()) };
        unsafe { soyokaze_client_free(client) };
        unsafe { soyokaze_runtime_free(runtime) };
    }

    /// Where the observer of the test below stands.
    #[derive(Default)]
    struct Watched {
        entered: AtomicBool,
        leave: AtomicBool,
        closed: AtomicBool,
        late: AtomicUsize,
    }

    extern "C" fn watch(context: *mut c_void, event: *const ServerEvent) {
        let watched = unsafe { &*(context as *const Watched) };
        watched.late.fetch_add(watched.closed.load(Ordering::SeqCst) as usize, Ordering::SeqCst);
        if unsafe { (*event).kind } == 3 {
            watched.entered.store(true, Ordering::SeqCst);
            while !watched.leave.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    extern "C" fn note(context: *mut c_void, request: *mut Message) -> *mut Message {
        let watched = unsafe { &*(context as *const Watched) };
        watched.late.fetch_add(watched.closed.load(Ordering::SeqCst) as usize, Ordering::SeqCst);
        refuse(context, request)
    }

    /// A close under a deadline gives up on a connection that is between two
    /// callbacks. The one it is in counts until it returns; the next must
    /// never come, since the caller frees what it calls into at zero.
    #[test]
    fn no_callback_starts_once_a_close_has_returned() {
        for version in [soyokaze::Version::V1_1, soyokaze::Version::V2_0] {
            let watched = Watched::default();
            let context = &watched as *const _ as *mut c_void;
            let runtime = soyokaze_runtime_new(4);
            let config = ServerConfig { observer: Observer { context, on_event: Some(watch) }, ..ServerConfig::DEFAULT };
            let server = unsafe { soyokaze_server_new(&config) };
            let mut handle = ptr::null_mut();
            assert_eq!(
                unsafe { soyokaze_server_serve(runtime, server, &handler(note, None, context), &LOOPBACK, 1, &mut handle, ptr::null_mut()) },
                Status::Ok
            );
            let url = format!("http://127.0.0.1:{}/", unsafe { soyokaze_server_handle_port(handle) });
            let count = unsafe { soyokaze_server_handle_callbacks(handle) };

            let asking = std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                let client = soyokaze::Client::new(soyokaze::ClientConfig { secure: false, versions: vec![version], ..Default::default() });
                let _ = runtime.block_on(client.get(&url).send());
            });
            until("the observer was never told of the request", || watched.entered.load(Ordering::SeqCst));

            let began = Instant::now();
            assert_eq!(unsafe { soyokaze_server_handle_close(runtime, handle, 0.1) }, Status::Ok);
            watched.closed.store(true, Ordering::SeqCst);
            assert!(began.elapsed() < Duration::from_secs(5), "a callback that does not return must not hold the close");
            assert_eq!(unsafe { soyokaze_callback_count_in_flight(count) }, 1, "the observer is still being called, and must be counted");

            watched.leave.store(true, Ordering::SeqCst);
            until("the count never fell", || unsafe { soyokaze_callback_count_in_flight(count) } == 0);
            std::thread::sleep(Duration::from_millis(200));
            assert_eq!(watched.late.load(Ordering::SeqCst), 0, "a callback started after the close returned");

            asking.join().unwrap();
            unsafe { soyokaze_callback_count_free(count) };
            unsafe { soyokaze_server_free(server) };
            unsafe { soyokaze_runtime_free(runtime) };
        }
    }

    /// What a binding whose interpreter is ending asks for: the server runs
    /// on, and calls nothing.
    #[test]
    fn a_sealed_count_lets_no_callback_start() {
        use crate::c::api::server::soyokaze_callback_count_seal;
        use std::sync::mpsc::RecvTimeoutError;

        let gate = Gate { inside: AtomicUsize::new(0), most: AtomicUsize::new(0), open: AtomicBool::new(false) };
        let runtime = soyokaze_runtime_new(2);
        let server = unsafe { soyokaze_server_new(ptr::null()) };
        let mut handle = ptr::null_mut();
        let handler = handler(wait_at, None, &gate as *const _ as *mut c_void);
        assert_eq!(unsafe { soyokaze_server_serve(runtime, server, &handler, &LOOPBACK, 1, &mut handle, ptr::null_mut()) }, Status::Ok);
        let port = unsafe { soyokaze_server_handle_port(handle) };
        let count = unsafe { soyokaze_server_handle_callbacks(handle) };

        let running = ask(port, 1);
        until("no callback ran", || gate.inside.load(Ordering::SeqCst) == 1);
        unsafe { soyokaze_callback_count_seal(count) };
        assert_eq!(unsafe { soyokaze_callback_count_in_flight(count) }, 1, "one already running is not stopped, and is still counted");

        let (sent, answered) = std::sync::mpsc::channel();
        let asking = std::thread::spawn(move || {
            for answer in ask(port, 1) {
                let _ = sent.send(answer.join().unwrap());
            }
        });
        match answered.recv_timeout(Duration::from_secs(10)) {
            Ok(answer) => assert!(answer.starts_with(b"HTTP/1.1 500"), "answered as though the callback had failed"),
            Err(RecvTimeoutError::Timeout) => panic!("a request after the seal waits for a callback"),
            Err(failure) => panic!("{failure}"),
        }
        asking.join().unwrap();
        assert_eq!(gate.most.load(Ordering::SeqCst), 1, "no callback starts after the seal");

        gate.open.store(true, Ordering::SeqCst);
        until("the count never fell", || unsafe { soyokaze_callback_count_in_flight(count) } == 0);
        for answer in running {
            answer.join().unwrap();
        }
        unsafe { soyokaze_callback_count_seal(ptr::null()) };
        assert_eq!(unsafe { soyokaze_server_handle_close(runtime, handle, 5.0) }, Status::Ok);
        unsafe { soyokaze_callback_count_free(count) };
        unsafe { soyokaze_server_free(server) };
        unsafe { soyokaze_runtime_free(runtime) };
    }

    /// Entered and left by the callback below.
    struct Gate {
        inside: AtomicUsize,
        most: AtomicUsize,
        open: AtomicBool,
    }

    extern "C" fn wait_at(context: *mut c_void, request: *mut Message) -> *mut Message {
        let gate = unsafe { &*(context as *const Gate) };
        gate.most.fetch_max(gate.inside.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
        while !gate.open.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        gate.inside.fetch_sub(1, Ordering::SeqCst);
        refuse(context, request)
    }

    /// Sends `count` requests to `port`, each on a connection of its own.
    fn ask(port: u16, count: usize) -> Vec<std::thread::JoinHandle<Vec<u8>>> {
        (0..count)
            .map(|_| {
                std::thread::spawn(move || {
                    use std::io::{Read, Write};
                    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
                    stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").unwrap();
                    let mut answer = Vec::new();
                    let _ = stream.read_to_end(&mut answer);
                    answer
                })
            })
            .collect()
    }

    /// Callbacks past the runtime's slots wait their turn, and a thread is
    /// left for what is not a callback.
    #[test]
    fn callbacks_leave_a_thread_for_files() {
        let path = std::env::temp_dir().join(format!("soyokaze-ffi-slots-{}", std::process::id()));
        std::fs::write(&path, b"from a file").unwrap();

        let gate = Gate { inside: AtomicUsize::new(0), most: AtomicUsize::new(0), open: AtomicBool::new(false) };
        let runtime = unsafe { soyokaze_runtime_new_with(2, 4) };
        let server = unsafe { soyokaze_server_new(ptr::null()) };
        let mut handle = ptr::null_mut();
        assert_eq!(
            unsafe {
                soyokaze_server_serve(runtime, server, &handler(wait_at, None, &gate as *const _ as *mut c_void), &LOOPBACK, 1, &mut handle, ptr::null_mut())
            },
            Status::Ok
        );
        let asking = ask(unsafe { soyokaze_server_handle_port(handle) }, 6);

        until("three of four threads take callbacks", || gate.inside.load(Ordering::SeqCst) == 3);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(gate.most.load(Ordering::SeqCst), 3);

        let name = path.to_string_lossy();
        let (data, len) = text(&name);
        let response = unsafe { crate::c::responses::soyokaze_file_response(data, len) };
        let shared = (runtime as usize, response as usize);
        let (sent, read) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut body = Buffer::EMPTY;
            let status = unsafe { crate::c::types::soyokaze_message_body(shared.0 as *mut Runtime, shared.1 as *mut Message, &mut body, ptr::null_mut()) };
            let _ = sent.send((status, body.len));
            unsafe { soyokaze_buffer_free(body) };
        });
        assert_eq!(read.recv_timeout(Duration::from_secs(5)).expect("a file must be read while every slot is taken"), (Status::Ok, 11));

        gate.open.store(true, Ordering::SeqCst);
        for answer in asking {
            assert!(answer.join().unwrap().starts_with(b"HTTP/1.1 500"), "every request is answered in its turn");
        }
        assert_eq!(gate.most.load(Ordering::SeqCst), 3);

        unsafe { crate::c::types::soyokaze_message_free(response) };
        assert_eq!(unsafe { soyokaze_server_handle_close(runtime, handle, 5.0) }, Status::Ok);
        unsafe { soyokaze_server_free(server) };
        unsafe { soyokaze_runtime_free(runtime) };
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_ceiling_of_blocking_threads_reads_zero_as_its_default() {
        assert_eq!(CallbackSlots::threads(0), 512);
        assert_eq!(CallbackSlots::threads(1), 2, "a callback and the file it waits for need a thread each");
        assert_eq!(CallbackSlots::threads(100), 100);
        for (threads, limit) in [(512, 448), (8, 7), (4, 3), (2, 1), (1, 1)] {
            assert_eq!(CallbackSlots::new(threads).limit(), limit);
        }
    }

    /// Each worker of a cluster has threads, and so slots, of its own, and a
    /// close does not wait past its deadline for a callback that stays.
    #[test]
    fn a_clusters_close_keeps_its_deadline() {
        let gate = Box::leak(Box::new(Gate { inside: AtomicUsize::new(0), most: AtomicUsize::new(0), open: AtomicBool::new(false) }));
        let server = unsafe { soyokaze_server_new(ptr::null()) };
        let mut cluster = ptr::null_mut();
        assert_eq!(
            unsafe {
                soyokaze_server_run_with(server, &handler(wait_at, None, gate as *const _ as *mut c_void), &LOOPBACK, 1, 1, 2, &mut cluster, ptr::null_mut())
            },
            Status::Ok
        );
        let count = unsafe { crate::c::api::cluster::soyokaze_cluster_callbacks(cluster) };
        let asking = ask(unsafe { crate::c::api::cluster::soyokaze_cluster_port(cluster) }, 2);

        until("no callback ran", || gate.inside.load(Ordering::SeqCst) == 1);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(gate.most.load(Ordering::SeqCst), 1, "one of two threads is kept from callbacks");

        let began = Instant::now();
        unsafe { soyokaze_cluster_close(cluster, 0.2) };
        assert!(began.elapsed() < Duration::from_secs(5));
        assert_eq!(unsafe { soyokaze_callback_count_in_flight(count) }, 1, "the callback still runs, and the count must say so");

        gate.open.store(true, Ordering::SeqCst);
        until("the count never fell", || unsafe { soyokaze_callback_count_in_flight(count) } == 0);
        for answer in asking {
            let _ = answer.join();
        }
        unsafe { soyokaze_callback_count_free(count) };
        unsafe { soyokaze_server_free(server) };
    }

    /// A worker that fails to start leaves no callback of the others behind,
    /// since the caller gets no count to watch.
    #[test]
    fn a_cluster_that_does_not_start_reports_why() {
        let seen = AtomicUsize::new(0);
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server = unsafe { soyokaze_server_new(ptr::null()) };
        let mut cluster = ptr::null_mut();
        let port = Port { number: taken.local_addr().unwrap().port(), ..LOOPBACK };
        assert_eq!(
            unsafe { soyokaze_server_run_with(server, &handler(echo, None, &seen as *const _ as *mut c_void), &port, 1, 1, 0, &mut cluster, ptr::null_mut()) },
            Status::IO
        );
        assert!(cluster.is_null());
        unsafe { soyokaze_server_free(server) };
    }

    /// A callback's thread carries a runtime's context but may wait, so a
    /// piece may be sent from it; a thread driving the runtime may not.
    #[test]
    fn a_body_is_fed_from_a_blocking_thread_and_refused_on_an_asynchronous_one() {
        use crate::c::types::{soyokaze_body_sender_free, soyokaze_body_sender_send, soyokaze_message_free, soyokaze_message_set_body_channel};

        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).build().unwrap();
        let send = |sender: usize| unsafe { soyokaze_body_sender_send(sender as *const soyokaze::types::BodySender, b"piece".as_ptr(), 5, ptr::null_mut()) };

        let message = unsafe { crate::c::responses::soyokaze_response_new(200, ptr::null(), 0) };
        // A length of ten: a refused piece must not count against it.
        let sender = unsafe { soyokaze_message_set_body_channel(message, 4, 10) } as usize;

        assert_eq!(runtime.block_on(async move { tokio::spawn(async move { send(sender) }).await }).unwrap(), Status::Runtime);
        for _ in 0..2 {
            assert_eq!(runtime.block_on(runtime.spawn_blocking(move || send(sender))).unwrap(), Status::Ok);
        }
        assert_eq!(send(sender), Status::Limit);

        unsafe { soyokaze_body_sender_free(sender as *mut soyokaze::types::BodySender) };
        unsafe { soyokaze_message_free(message) };
    }

    /// Input that merely ends early is no failure, so there is no handle, and
    /// a caller whose pointer was never initialised must not be left with it.
    #[test]
    fn a_decoder_short_of_octets_writes_no_error() {
        let stale = 0x4141 as *mut ErrorHandle;
        let mut errors = [stale; 5];
        let (mut read, mut frame, mut third) = (0usize, ptr::null_mut(), ptr::null_mut());
        let mut head = std::mem::MaybeUninit::uninit();

        let statuses = unsafe {
            [
                crate::c::websocket::soyokaze_websocket_frame_head([0x81].as_ptr(), 1, head.as_mut_ptr(), &mut errors[0]),
                crate::c::websocket::soyokaze_websocket_frame_decode([0x81].as_ptr(), 1, head.as_mut_ptr(), ptr::null_mut(), &mut read, &mut errors[1]),
                crate::c::versions::h1::soyokaze_h1_chunk_parse_size(b"1".as_ptr(), 1, ptr::null_mut(), ptr::null_mut(), &mut errors[2]),
                crate::c::versions::h2::soyokaze_h2_frame_decode([0].as_ptr(), 1, 16_384, &mut frame, &mut read, &mut errors[3]),
                crate::c::versions::h3::soyokaze_h3_frame_decode([0].as_ptr(), 1, &mut third, &mut read, &mut errors[4]),
            ]
        };
        assert_eq!(statuses, [Status::Closed; 5]);
        assert!(errors.iter().all(|error| error.is_null()), "{errors:?}");
        unsafe { crate::c::errors::soyokaze_error_free(errors[0]) };
    }

    /// RFC 9113 §4.1 and RFC 9114 §9: a frame of an unknown type is discarded.
    /// The one after it is still found, one cut short is asked for again
    /// without its header's octets being taken, and one too long is refused
    /// from its header alone.
    #[test]
    fn frames_are_walked_one_at_a_time() {
        use crate::c::versions::h2::{soyokaze_h2_frame_decode, soyokaze_h2_frame_free};
        use crate::c::versions::h3::{soyokaze_h3_frame_decode, soyokaze_h3_frame_free};

        let unknown = [0, 0, 2, 0xee, 0, 0, 0, 0, 0, 9, 9];
        let ping = [0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        let stream = [&unknown[..], &unknown, &ping, &ping].concat();
        let decode = |data: &[u8], max: u32| {
            let (mut frame, mut read) = (ptr::null_mut(), usize::MAX);
            let status = unsafe { soyokaze_h2_frame_decode(data.as_ptr(), data.len(), max, &mut frame, &mut read, ptr::null_mut()) };
            let found = !frame.is_null();
            unsafe { soyokaze_h2_frame_free(frame) };
            (status, found, read)
        };
        assert_eq!(decode(&stream, 16_384), (Status::Ok, true, 39), "two unknown frames and a PING");
        assert_eq!(decode(&stream[39..], 16_384), (Status::Ok, true, 17));
        assert_eq!(decode(&stream[..30], 16_384), (Status::Closed, false, 22), "the unknown frames are skipped, the PING is not all there");
        assert_eq!(decode(&unknown, 16_384), (Status::Closed, false, 11));
        assert_eq!(decode(&ping[..9], 4), (Status::Limit, false, 0), "RFC 9113 §4.2: refused before its payload arrives");

        // Type 0x21 is reserved to be unknown (RFC 9114 §7.2.8), 0 is DATA.
        let stream = [0x21, 1, 9, 0x21, 0, 0, 3, b'a', b'b', b'c', 0, 1, b'd'];
        let decode = |data: &[u8]| {
            let (mut frame, mut read) = (ptr::null_mut(), usize::MAX);
            let status = unsafe { soyokaze_h3_frame_decode(data.as_ptr(), data.len(), &mut frame, &mut read, ptr::null_mut()) };
            let found = !frame.is_null();
            unsafe { soyokaze_h3_frame_free(frame) };
            (status, found, read)
        };
        assert_eq!(decode(&stream), (Status::Ok, true, 10));
        assert_eq!(decode(&stream[10..]), (Status::Ok, true, 3));
        assert_eq!(decode(&stream[..9]), (Status::Closed, false, 5));
    }

    /// Walking a run of frames costs what the run is long, not its square.
    #[test]
    fn walking_many_frames_does_not_copy_what_is_left_each_time() {
        use crate::c::versions::h2::{soyokaze_h2_frame_decode, soyokaze_h2_frame_free};

        // 4 MiB of empty DATA frames and as much of empty capsules: copying
        // the rest at each would move about a terabyte.
        let frames = [0u8, 0, 0, 0, 0, 0, 0, 0, 1].repeat(4 * 1024 * 1024 / 9);
        let began = Instant::now();
        let mut at = 0;
        while at < frames.len() {
            let (mut frame, mut read) = (ptr::null_mut(), 0);
            assert_eq!(
                unsafe { soyokaze_h2_frame_decode(frames[at..].as_ptr(), frames.len() - at, 16_384, &mut frame, &mut read, ptr::null_mut()) },
                Status::Ok
            );
            unsafe { soyokaze_h2_frame_free(frame) };
            at += read;
        }

        let capsules = vec![0u8; 1024 * 1024];
        let mut at = 0;
        while at < capsules.len() {
            let (mut kind, mut value, mut read) = (0, Slice::ABSENT, 0);
            assert_eq!(
                unsafe { soyokaze_capsule_decode(capsules[at..].as_ptr(), capsules.len() - at, 100, &mut kind, &mut value, &mut read, ptr::null_mut()) },
                Status::Ok
            );
            assert_eq!((kind, value.len, read), (0, 0, 2));
            at += read;
        }
        assert!(began.elapsed() < Duration::from_secs(20));
    }

    /// The whole section in one call: more room than fields, less, and none.
    #[test]
    fn a_messages_fields_are_listed_in_one_call() {
        let mut message = Message::response(200, soyokaze::Version::V1_1);
        message.headers.append("X-One", "1");
        message.headers.append("x-two", &b"\xe9"[..]);
        message.headers.append("x-one", "");
        message.trailers.get_or_insert_default().append("x-sum", "9");

        let list = |trailers: bool, capacity: usize| {
            let mut out = vec![Field { name: Slice::ABSENT, value: Slice::ABSENT }; capacity];
            let count = unsafe { soyokaze_message_fields(&message, trailers, out.as_mut_ptr(), capacity) };
            let read = |slice: Slice| (!slice.is_absent()).then(|| unsafe { std::slice::from_raw_parts(slice.data, slice.len) }.to_vec());
            (count, out.into_iter().map(|field| (read(field.name), read(field.value))).collect::<Vec<_>>())
        };
        let entry = |name: &[u8], value: &[u8]| (Some(name.to_vec()), Some(value.to_vec()));

        assert_eq!(list(false, 4), (3, vec![entry(b"x-one", b"1"), entry(b"x-two", b"\xe9"), entry(b"x-one", b""), (None, None)]));
        assert_eq!(list(false, 1), (3, vec![entry(b"x-one", b"1")]));
        assert_eq!(list(true, 1), (1, vec![entry(b"x-sum", b"9")]));
        assert_eq!(unsafe { soyokaze_message_fields(&message, false, ptr::null_mut(), 9) }, 3);
        assert_eq!(unsafe { soyokaze_message_fields(ptr::null(), false, ptr::null_mut(), 0) }, 0);
        assert_eq!(unsafe { soyokaze_message_fields(&Message::new(soyokaze::Version::V2_0), true, ptr::null_mut(), 0) }, 0);
    }

    /// A payload goes out in the allocation it came in, unless that is much
    /// larger than it.
    #[test]
    fn a_buffer_keeps_its_octets_allocation_but_not_a_larger_ones() {
        let octets = bytes::Bytes::from(vec![7u8; 4096]);
        let at = octets.as_ptr();
        let buffer = Buffer::of(octets);
        assert_eq!((buffer.data.cast_const(), buffer.len), (at, 4096), "handed over without a copy");
        unsafe { soyokaze_buffer_free(buffer) };

        let mut read = bytes::BytesMut::from(&[7u8; 65_536][..]);
        let small = read.split_to(10).freeze();
        drop(read);
        let buffer = Buffer::of(small);
        assert_eq!(buffer.len, 10);
        assert!(buffer.capacity < 1024, "ten octets must not hold {}", buffer.capacity);
        unsafe { soyokaze_buffer_free(buffer) };
        assert!(Buffer::of(bytes::Bytes::new()).data.is_null());
    }
}

/// Half an identity was meant to serve TLS: refused, not served in plaintext.
#[test]
fn a_certificate_or_a_key_alone_is_refused() {
    use crate::c::api::server::{ServerConfig, soyokaze_server_free, soyokaze_server_new};

    let half = Slice::text("half");
    for (certificate, key, accepted) in [(half, Slice::ABSENT, false), (Slice::ABSENT, half, false), (half, half, true), (Slice::ABSENT, Slice::ABSENT, true)] {
        let server = unsafe { soyokaze_server_new(&ServerConfig { certificate, key, ..ServerConfig::DEFAULT }) };
        assert_eq!(!server.is_null(), accepted);
        unsafe { soyokaze_server_free(server) };
    }
}

/// As any other text in the configuration: a list passed over would send to
/// the proxy what it was to skip.
#[test]
fn a_no_proxy_list_that_is_not_utf_8_is_refused() {
    use crate::c::api::client::{ClientConfig, soyokaze_client_free, soyokaze_client_new};

    for (list, accepted) in [(&b"internal.test"[..], true), (&b""[..], true), (&b"internal.test,\xff"[..], false)] {
        let no_proxy = Slice { data: list.as_ptr(), len: list.len() };
        let client = unsafe { soyokaze_client_new(&ClientConfig { no_proxy, ..ClientConfig::DEFAULT }) };
        assert_eq!(!client.is_null(), accepted, "{list:?}");
        unsafe { soyokaze_client_free(client) };
    }
}

#[test]
fn a_bit_past_the_last_is_zero() {
    for (index, expected) in [(0, 1), (31, 1 << 31), (32, 0), (u32::MAX, 0)] {
        assert_eq!(soyokaze::types::Headers::bit(true, index), expected);
        assert_eq!(soyokaze::types::Headers::bit(false, index), 0);
    }
}

#[test]
fn a_prepended_field_comes_before_every_other() {
    use crate::c::types::{soyokaze_headers_append, soyokaze_headers_free, soyokaze_headers_name, soyokaze_headers_new, soyokaze_headers_prepend};

    let headers = soyokaze_headers_new();
    let ((accept, accept_len), (host, host_len), (value, value_len)) = (text("accept"), text("Host"), text("x"));
    assert!(unsafe { soyokaze_headers_append(headers, accept, accept_len, value, value_len) });
    assert!(unsafe { soyokaze_headers_prepend(headers, host, host_len, value, value_len) });
    assert_eq!(read(unsafe { soyokaze_headers_name(headers, 0) }), Some(&b"host"[..]));
    assert!(!unsafe { soyokaze_headers_prepend(headers, ptr::null(), 0, value, value_len) });
    assert!(!unsafe { soyokaze_headers_prepend(ptr::null_mut(), host, host_len, value, value_len) });
    unsafe { soyokaze_headers_free(headers) };
}

#[test]
fn a_cookie_that_is_not_utf_8_leaves_the_others() {
    use crate::c::cookies::{soyokaze_cookie_build, soyokaze_cookie_free, soyokaze_cookie_parse, soyokaze_cookie_parse_bytes};

    let value = b"a=1; b=\xff; c=3";
    assert!(unsafe { soyokaze_cookie_parse(value.as_ptr(), value.len()) }.is_null());
    let cookie = unsafe { soyokaze_cookie_parse_bytes(value.as_ptr(), value.len()) };
    assert_eq!(take(unsafe { soyokaze_cookie_build(cookie) }), b"a=1; c=3");
    unsafe { soyokaze_cookie_free(cookie) };
    assert!(unsafe { soyokaze_cookie_parse_bytes(ptr::null(), 0) }.is_null());
}
