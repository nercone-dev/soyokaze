use soyokaze::codecs::fields::{Entry, Error, HeaderField, Integer, Mark, StaticIndex, StringLiteral};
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
            pub fn soyokaze_headers_absent(headers: *const Headers, name: *const u8, name_len: usize) -> bool;
            pub fn soyokaze_headers_append(headers: *mut Headers, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool;
            pub fn soyokaze_headers_append_lowercase(headers: *mut Headers, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool;
            pub fn soyokaze_headers_contains(headers: *const Headers, name: *const u8, name_len: usize) -> bool;
            pub fn soyokaze_headers_get(headers: *const Headers, name: *const u8, name_len: usize) -> Slice;
            pub fn soyokaze_headers_get_all(headers: *const Headers, name: *const u8, name_len: usize, index: usize) -> Slice;
            pub fn soyokaze_headers_get_all_count(headers: *const Headers, name: *const u8, name_len: usize) -> usize;
            pub fn soyokaze_headers_is_empty(headers: *const Headers) -> bool;
            pub fn soyokaze_headers_len(headers: *const Headers) -> usize;
            pub fn soyokaze_headers_name(headers: *const Headers, index: usize) -> Slice;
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
            pub fn soyokaze_message_compression(message: *const Message) -> i32;
            pub fn soyokaze_message_connection_id(message: *const Message) -> Slice;
            pub fn soyokaze_message_decompress(message: *mut Message, max: u64, error: *mut *mut ErrorHandle) -> Status;
            pub fn soyokaze_message_early_data(message: *const Message) -> bool;
            pub fn soyokaze_message_header(message: *const Message, name: *const u8, name_len: usize) -> Slice;
            pub fn soyokaze_message_header_count(message: *const Message) -> usize;
            pub fn soyokaze_message_header_name(message: *const Message, index: usize) -> Slice;
            pub fn soyokaze_message_header_value(message: *const Message, index: usize) -> Slice;
            pub fn soyokaze_message_headers(message: *mut Message) -> *mut Headers;
            pub fn soyokaze_message_is_compressed(message: *const Message) -> bool;
            pub fn soyokaze_message_is_informational(message: *const Message) -> bool;
            pub fn soyokaze_message_is_request(message: *const Message) -> bool;
            pub fn soyokaze_message_is_response(message: *const Message) -> bool;
            pub fn soyokaze_message_materialize(runtime: *const Runtime, message: *mut Message, error: *mut *mut ErrorHandle) -> Status;
            pub fn soyokaze_message_method(message: *const Message) -> i32;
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
                pub fn soyokaze_raw_socket_address(socket: *const RawSocket) -> soyokaze::ffi::Buffer;
                pub fn soyokaze_raw_socket_descriptor(socket: *const RawSocket) -> i32;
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
                pub fn soyokaze_cluster_callbacks(cluster: *const CountedCluster) -> *const CallbackCount;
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

use soyokaze::codecs::{hpack, qpack};

fn field(name: &str, value: &str) -> HeaderField {
    HeaderField::new(name, value)
}

#[test]
fn encodes_the_specification_integers() {
    let mut out = Vec::new();
    Integer::encode(&mut out, 10, 5, 0);
    assert_eq!(out, [10]);

    let mut out = Vec::new();
    Integer::encode(&mut out, 1337, 5, 0);
    assert_eq!(out, [31, 154, 10]);

    let mut out = Vec::new();
    Integer::encode(&mut out, 42, 8, 0);
    assert_eq!(out, [42]);
}

#[test]
fn decodes_the_specification_integers() {
    assert_eq!(Integer::decode(&[10], 5), Ok((1, 10)));
    assert_eq!(Integer::decode(&[31, 154, 10], 5), Ok((3, 1337)));
    assert_eq!(Integer::decode(&[42], 8), Ok((1, 42)));
}

#[test]
fn keeps_the_flag_bits_above_the_prefix() {
    let mut out = Vec::new();
    Integer::encode(&mut out, 2, 6, 0x40);
    assert_eq!(out, [0x42]);
    assert_eq!(Integer::decode(&out, 6), Ok((1, 2)));
}

#[test]
fn round_trips_integers_at_every_prefix() {
    let values = [0, 1, 2, 14, 15, 16, 30, 31, 32, 127, 128, 255, 256, 16_383, 1 << 32, u64::MAX];

    for prefix_bits in 1..=8u8 {
        for value in values {
            let mut out = Vec::new();
            Integer::encode(&mut out, value, prefix_bits, 0);
            assert_eq!(Integer::decode(&out, prefix_bits), Ok((out.len(), value)), "{value} at {prefix_bits}");
        }
    }
}

#[test]
fn reports_a_truncated_integer() {
    assert_eq!(Integer::decode(&[], 5), Err(Error::Incomplete));
    assert_eq!(Integer::decode(&[31, 154], 5), Err(Error::Incomplete));
}

#[test]
fn refuses_an_integer_that_does_not_fit() {
    let overflowing = [0xff, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f];
    assert_eq!(Integer::decode(&overflowing, 8), Err(Error::IntegerOverflow));
}

/// RFC 7541 §5.1: an integer too large for the decoder must be refused, not
/// read as some other number. Nine continuation octets carry 63 bits, so the
/// tenth may add one more and no further; a second bit there would be shifted
/// out of a 64-bit value and lost.
#[test]
fn refuses_an_integer_whose_last_octet_would_lose_bits() {
    let mut dropping = vec![0x7f];
    dropping.extend_from_slice(&[0x80; 9]);
    dropping.push(0x02);
    assert_eq!(Integer::decode(&dropping, 7), Err(Error::IntegerOverflow), "the bit above the 64th was dropped silently");

    let mut largest = Vec::new();
    Integer::encode(&mut largest, u64::MAX, 7, 0);
    assert_eq!(Integer::decode(&largest, 7), Ok((largest.len(), u64::MAX)), "the largest value must still decode");
}

#[test]
fn round_trips_strings_both_ways() {
    for value in [&b""[..], b"a", b"custom-key", b"www.example.com", &[0xff, 0x00, 0x80]] {
        for huffman in [false, true] {
            let mut out = Vec::new();
            StringLiteral::encode(&mut out, value, 7, 0x00, huffman);

            assert_eq!(out.first().is_some_and(|first| first & 0x80 != 0), huffman);
            assert_eq!(StringLiteral::decode(&out, 7), Ok((out.len(), value.to_vec())));
        }
    }
}

#[test]
fn moves_the_huffman_mark_with_the_prefix() {
    for prefix_bits in [3, 4, 5, 6, 7u8] {
        for huffman in [false, true] {
            let mut out = Vec::new();
            StringLiteral::encode(&mut out, b"www.example.com", prefix_bits, 0x00, huffman);

            assert_eq!(out.first().is_some_and(|first| first & 1 << prefix_bits != 0), huffman);
            assert_eq!(StringLiteral::decode(&out, prefix_bits), Ok((out.len(), b"www.example.com".to_vec())));
        }
    }
}

#[test]
fn reports_a_string_that_ends_early() {
    assert_eq!(StringLiteral::decode(&[0x05, b'a', b'b'], 7), Err(Error::Incomplete));
    assert_eq!(StringLiteral::decode(&[], 7), Err(Error::Incomplete));
}

#[test]
fn refuses_a_string_whose_length_cannot_be_addressed() {
    let huge = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
    assert!(matches!(StringLiteral::decode(&huge, 7), Err(Error::Incomplete | Error::IntegerOverflow)));
}

#[test]
fn prefers_huffman_only_when_it_helps() {
    assert!(StringLiteral::prefers_huffman(b"www.example.com"));
    assert!(!StringLiteral::prefers_huffman(&[0xc0; 8]));
}

#[test]
fn every_sensitive_name_is_recognised() {
    // Recognised by length and first octet rather than by walking the list, so
    // the two are checked against each other over names near the list as well
    // as the list itself.
    let corpus: Vec<String> = HeaderField::SENSITIVE
        .iter()
        .flat_map(|name| {
            let name = name.to_string();
            [name.clone(), name[..name.len() - 1].to_string(), format!("{name}x"), format!("x{}", &name[1..])]
        })
        .chain(["".into(), "accept".into(), "cookies".into(), "content-type".into()])
        .collect();

    for name in &corpus {
        assert_eq!(field(name, "value").sensitive(), HeaderField::SENSITIVE.contains(&name.as_str()), "{name:?} is not classified as the list says");
    }
}

#[test]
fn a_field_costs_its_octets_plus_the_overhead() {
    assert_eq!(field("name", "value").size(), 4 + 5 + HeaderField::OVERHEAD);
    assert_eq!(field("", "").size(), HeaderField::OVERHEAD);
}

#[test]
fn errors_describe_themselves() {
    assert_eq!(Error::IntegerOverflow.to_string(), "integer representation overflowed");
    assert_eq!(Error::Incomplete.to_string(), "representation ends before the input does");
}

// ---------------------------------------------------------------- conformance

#[test]
fn a_field_name_is_a_non_empty_token() {
    for name in ["content-length", "x-custom", "a!#$%&'*+-.^_`|~9"] {
        assert!(HeaderField::is_name(name), "{name:?} is a token");
    }

    for name in ["", "bad name", "a:b", "a\r\nb", "a\0b", "a(b", "a@b", "a\u{7f}b"] {
        assert!(!HeaderField::is_name(name), "RFC 9110 5.6.2: {name:?} is not a token, so it is not a field name");
    }

    assert!(HeaderField::is_lowercase_name("x-custom"));
    assert!(!HeaderField::is_lowercase_name("X-Custom"), "RFC 9113 8.2.1 and RFC 9114 4.2 want a lowercase name");
}

#[test]
fn a_field_value_carries_no_control_octet_and_no_surrounding_space() {
    for value in ["", "plain", "a\tb", "a b", "caf\u{e9}"] {
        assert!(HeaderField::is_value(value), "{value:?} is a field value");
    }

    for value in ["a\r\nb", "a\rb", "a\nb", "a\0b", "a\u{7f}b", " leading", "trailing ", "\ttab", "tab\t"] {
        assert!(!HeaderField::is_value(value), "RFC 9110 5.5: {value:?} is not a field value");
    }
}

#[test]
fn a_field_value_may_carry_obs_text_whether_or_not_it_is_utf_8() {
    // RFC 9110 §5.5: field-vchar = VCHAR / obs-text, obs-text = %x80-FF.
    for value in [&b"caf\xe9"[..], b"\x80", b"\xff", b"a\xfe\xffb", b"caf\xc3\xa9"] {
        assert!(HeaderField::is_value(value), "RFC 9110 5.5: {value:02x?} is a field value");
    }

    // CR, LF and NUL are never allowed, with obs-text around them or not.
    for value in [&b"\xff\r\n\xff"[..], b"\xff\r", b"\n\xff", b"\xff\x00"] {
        assert!(!HeaderField::is_value(value), "RFC 9110 5.5: {value:02x?} is not a field value");
    }
}

#[test]
fn a_string_literal_value_decodes_to_the_octets_that_were_sent() {
    // RFC 7541 §5.2: a string literal is any octets, Huffman coded or not;
    // every octet value has a code (§B), so obs-text survives either way.
    let every: Vec<u8> = (0..=255u8).collect();

    for value in [&b"caf\xe9"[..], b"\xff", b"\xfe", &every] {
        for huffman in [false, true] {
            let mut out = Vec::new();
            StringLiteral::encode(&mut out, value, 7, 0x00, huffman);

            let (consumed, decoded) = StringLiteral::decode_octets(&out, 7).expect("a literal did not decode");
            assert_eq!(consumed, out.len());
            assert_eq!(decoded.as_bytes(), value, "huffman {huffman}: the octets changed");
        }
    }
}

#[test]
fn a_string_literal_name_that_is_not_utf_8_is_refused_rather_than_altered() {
    // A name is a token (RFC 9110 §5.1); octets that are not even UTF-8 are
    // refused, since replacing them would change the size a table charges.
    let mut out = Vec::new();
    StringLiteral::encode(&mut out, b"x-\xff", 7, 0x00, false);

    assert_eq!(StringLiteral::decode_text(&out, 7).map(|(_, text)| text), Err(Error::Name));
    assert_eq!(StringLiteral::decode_octets(&out, 7).map(|(_, octets)| octets.into_vec()), Ok(b"x-\xff".to_vec()));
}

#[test]
fn a_string_literal_leaves_room_for_its_huffman_mark() {
    let max = StringLiteral::MAX_PREFIX_BITS;
    assert_eq!(max, 7, "the mark sits just above the prefix, so eight bits would push it out of the octet");

    for prefix_bits in [0u8, 1, 7] {
        assert_eq!(StringLiteral::huffman_mark(prefix_bits), 1 << prefix_bits);
    }

    for prefix_bits in [8u8, 63, 200, 255] {
        assert_eq!(
            StringLiteral::huffman_mark(prefix_bits),
            1 << max,
            "a prefix wider than {max} is read as {max} rather than shifting the mark out of the octet"
        );
    }
}

#[test]
fn a_prefix_no_representation_uses_never_takes_the_process_with_it() {
    let mut out = Vec::new();
    StringLiteral::encode(&mut out, b"hello", 8, 0x00, true);
    assert!(!out.is_empty(), "an over-wide prefix must be read as the widest one, not overflow a shift");

    let mut scratch = Vec::new();
    for prefix_bits in [8u8, 64, 255] {
        let _ = StringLiteral::decode_into(&out, prefix_bits, &mut scratch);
        let _ = StringLiteral::decode_into(&[0x05, b'a'], prefix_bits, &mut scratch);
    }
}

#[test]
fn the_token_table_marks_lowercase_tokens() {
    // RFC 9110 §5.6.2 gives the token characters; RFC 9113 §8.2.1 and RFC 9114
    // §4.2 add that a field name carries no uppercase letter. The table holds
    // both answers, and the second must be exactly the first without A-Z.
    for value in 0..=255u8 {
        let token = value.is_ascii_alphanumeric()
            || matches!(value, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~');

        let marks = HeaderField::TOKENS[value as usize];
        assert_eq!(marks & HeaderField::TOKEN != 0, token, "{value:#04x} is marked wrongly as a token");
        assert_eq!(marks & HeaderField::LOWERCASE != 0, token && !value.is_ascii_uppercase(), "{value:#04x} is marked wrongly as a lowercase token");
    }
}

#[test]
fn a_lowercase_name_is_a_token_carrying_no_capital() {
    for value in 0..=255u8 {
        let token = HeaderField::TOKENS[value as usize] & HeaderField::TOKEN != 0;

        for length in 1..=20usize {
            for at in 0..length {
                let mut name = vec![b'a'; length];
                name[at] = value;
                let name = String::from_utf8_lossy(&name).into_owned();

                assert_eq!(HeaderField::is_name(&name), token, "{name:?} is not classified as a token");
                assert_eq!(HeaderField::is_lowercase_name(&name), token && !value.is_ascii_uppercase(), "{name:?} is not classified as a lowercase token");
            }
        }
    }

    assert!(!HeaderField::is_name(""), "an empty name is not a token");
    assert!(!HeaderField::is_lowercase_name(""), "an empty name is not a lowercase token");
}

#[test]
fn a_mark_stands_for_exactly_its_name() {
    let names = [
        "",
        "a",
        "b",
        "te",
        "host",
        "accept",
        "accept-encoding",
        "content-type",
        "content-length",
        "strict-transport-security",
        "x-a-rather-long-header-field-name-indeed",
        "ab",
        "ba",
        "abc",
        "acb",
    ];

    for left in names {
        assert_eq!(Mark::of(left), Mark::of(left), "the same name marks differently twice");

        for right in names {
            if left != right {
                assert_ne!(Mark::of(left), Mark::of(right), "{left:?} and {right:?} share a mark");
            }
        }
    }
}

#[test]
fn an_entry_confirms_a_mark_against_the_name_itself() {
    let entry = Entry::of(field("content-type", "text/html"));

    assert!(entry.named(Mark::of("content-type"), &field("content-type", "text/plain")));
    assert!(entry.valued(&field("anything", "text/html")));
    assert!(!entry.valued(&field("content-type", "text/plain")));

    // A mark that matched but a name that did not must not be taken for a hit,
    // whatever the mark says.
    assert!(!entry.named(Mark::of("content-type"), &field("content-length", "10")));
}

#[test]
fn the_static_index_finds_every_entry_it_was_built_from() {
    for (entries, base) in [(hpack::StaticTable::entries().as_slice(), 1usize), (qpack::StaticTable::entries().as_slice(), 0)] {
        let index = StaticIndex::new(entries, base);

        for (offset, entry) in entries.iter().enumerate() {
            let (named, exact) = index.lookup(&entry.name, &entry.value);

            let first = entries.iter().position(|other| other.name == entry.name).expect("the name is in the table");
            assert_eq!(named, Some(base + first), "{:?} does not resolve to its lowest index", entry.name);
            assert_eq!(exact, Some(base + offset), "{:?}: {:?} does not resolve to its own index", entry.name, entry.value);
        }

        assert_eq!(index.lookup("x-not-in-any-static-table", b"?"), (None, None));
    }
}

/// The C entry points carry the never-indexed mark both ways: a decoded field
/// reports it, and a section built by hand and marked goes out never-indexed
/// (RFC 7541 §6.2.3, RFC 9204 §4.5.4).
#[test]
fn the_never_indexed_mark_crosses_the_c_interface() {
    use crate::c::codecs::fields::{
        soyokaze_fields_append, soyokaze_fields_count, soyokaze_fields_free, soyokaze_fields_never_indexed, soyokaze_fields_new,
        soyokaze_fields_set_never_indexed,
    };
    use crate::c::codecs::hpack::{soyokaze_hpack_encode_fields, soyokaze_hpack_encoder_free, soyokaze_hpack_encoder_new};
    use crate::c::codecs::qpack::{soyokaze_qpack_encode_fields, soyokaze_qpack_encoder_free, soyokaze_qpack_encoder_new};
    use crate::c::{Buffer, soyokaze_buffer_free};

    let fields = soyokaze_fields_new();
    for (name, value) in [("x-secret", "v"), ("x-plain", "w")] {
        assert!(unsafe { soyokaze_fields_append(fields, name.as_ptr(), name.len(), value.as_ptr(), value.len()) });
    }
    assert!(unsafe { soyokaze_fields_set_never_indexed(fields, 0, true) });
    assert!(!unsafe { soyokaze_fields_set_never_indexed(fields, 2, true) }, "an index past the end was accepted");
    assert!(unsafe { soyokaze_fields_never_indexed(fields, 0) } && !unsafe { soyokaze_fields_never_indexed(fields, 1) });
    assert_eq!(unsafe { soyokaze_fields_count(fields) }, 2);

    let encoder = soyokaze_hpack_encoder_new();
    let block = unsafe { soyokaze_hpack_encode_fields(encoder, fields) };
    let octets = unsafe { std::slice::from_raw_parts(block.data, block.len) }.to_vec();
    unsafe { soyokaze_buffer_free(block) };
    unsafe { soyokaze_hpack_encoder_free(encoder) };

    let decoded = hpack::Decoder::new().decode(&octets).expect("the block did not decode");
    assert_eq!(decoded, vec![field("x-secret", "v").with_never_indexed(true), field("x-plain", "w")]);

    let encoder = soyokaze_qpack_encoder_new();
    let (mut block, mut instructions) = (Buffer::EMPTY, Buffer::EMPTY);
    assert!(unsafe { soyokaze_qpack_encode_fields(encoder, 0, fields, &mut block, &mut instructions) });
    let octets = unsafe { std::slice::from_raw_parts(block.data, block.len) }.to_vec();
    unsafe { soyokaze_buffer_free(block) };
    unsafe { soyokaze_buffer_free(instructions) };
    unsafe { soyokaze_qpack_encoder_free(encoder) };

    let (decoded, _) = qpack::Decoder::new().decode(0, &octets).expect("the section did not decode");
    assert_eq!(decoded[0], field("x-secret", "v").with_never_indexed(true));

    unsafe { soyokaze_fields_free(fields) };
}

/// RFC 7541 §5.1: the prefix of an integer is between one and eight bits.
#[test]
fn an_integer_prefix_is_one_to_eight_bits() {
    assert_eq!(Integer::PREFIX_BITS, 1..=8);

    for prefix_bits in 0..=u8::MAX {
        assert_eq!(Integer::valid_prefix(prefix_bits), (1..=8).contains(&prefix_bits), "{prefix_bits}");
    }
}

#[test]
#[should_panic]
fn an_integer_is_not_written_with_an_empty_prefix() {
    Integer::encode(&mut Vec::new(), 1, 0, 0x00);
}

#[test]
#[should_panic]
fn an_integer_is_not_written_with_a_prefix_wider_than_an_octet() {
    // A nine-bit prefix would put a value of 300 partly past the octet.
    Integer::encode(&mut Vec::new(), 300, 9, 0x00);
}

#[test]
#[should_panic]
fn an_integer_is_not_read_with_a_prefix_wider_than_an_octet() {
    let _ = Integer::decode(&[0xff, 0x01], 9);
}

#[test]
fn an_integer_prefix_no_representation_uses_is_refused_across_the_c_interface() {
    use crate::c::codecs::fields::Error as Status;
    use crate::c::codecs::fields::{soyokaze_integer_decode, soyokaze_integer_encode};

    for prefix_bits in [0u8, 9, 255] {
        let encoded = soyokaze_integer_encode(5, prefix_bits, 0x00);
        assert_eq!(encoded.len, 0, "prefix {prefix_bits} encoded");

        let mut status = Status::Ok;
        let decoded = unsafe { soyokaze_integer_decode([0x05u8].as_ptr(), 1, prefix_bits, std::ptr::null_mut(), std::ptr::null_mut(), &mut status) };
        assert!(!decoded, "prefix {prefix_bits} decoded");
        assert_eq!(status, Status::Invalid);
    }

    for prefix_bits in [0u8, 8] {
        let encoded = unsafe { crate::c::codecs::fields::soyokaze_string_encode(b"a".as_ptr(), 1, prefix_bits, 0x00, false) };
        assert_eq!(encoded.len, 0, "a string with prefix {prefix_bits} encoded");
    }
}

/// A class mask naming two classes asks for their union: each octet has to be
/// in one or the other, not all of them in one shared class.
#[test]
fn a_class_mask_of_several_bits_is_their_union() {
    use soyokaze::helpers::scan::Scan;

    const DIGIT: u8 = 1 << 0;
    const LETTER: u8 = 1 << 1;

    let mut table = [0u8; 256];
    for octet in b'0'..=b'9' {
        table[octet as usize] = DIGIT;
    }
    for octet in b'a'..=b'z' {
        table[octet as usize] = LETTER;
    }

    // Short and long, so both the word-wide loop and the tail are walked.
    for text in [&b"a1"[..], b"abc123def456ghi789"] {
        assert!(Scan::all_in_class(text, &table, DIGIT | LETTER), "{text:?}");
        assert!(!Scan::all_in_class(text, &table, DIGIT), "{text:?}");
        assert!(!Scan::all_in_class(text, &table, LETTER), "{text:?}");
    }

    for text in [&b"a-1"[..], b"abc123def456ghi78-"] {
        assert!(!Scan::all_in_class(text, &table, DIGIT | LETTER), "{text:?}");
    }

    assert!(!Scan::all_in_class(b"a", &table, 0), "an empty mask names no class");
    assert!(Scan::all_in_class(b"", &table, 0), "an empty text is all of anything");
}
