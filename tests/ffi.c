/*
 * The C half of the FFI tests.
 *
 * `tests/ffi.rs` drives the same surface from Rust, which is what `cargo test`
 * runs. This one links against the shared library through `include/soyokaze.h`
 * the way a C caller does, so it is what proves the header and the library
 * agree — a declaration that has drifted from the Rust side shows up here and
 * nowhere else.
 *
 *   cc -I include tests/ffi.c -L target/debug -lsoyokaze -o ffi-test
 *
 * The release dylib does not work on the macOS 27 toolchain; see the soyokaze.h
 * section of README.md for the reason and for the static library invocation.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "soyokaze.h"

#define LIT(s) ((const uint8_t *)(s)), (strlen(s))

static const char *BODY = "hello from the callback";

static soyokaze_message_t *on_request(void *context, soyokaze_message_t *request) {
    int *seen = (int *)context;

    assert(soyokaze_message_is_request(request));
    assert(soyokaze_message_target(request).data != NULL);

    /* The field the client sent has to survive the crossing. */
    soyokaze_slice_t probe = soyokaze_message_header(request, LIT("x-probe"));
    if (probe.data != NULL && probe.len == 5 && memcmp(probe.data, "value", 5) == 0) {
        *seen = 1;
    }

    soyokaze_message_free(request);

    soyokaze_message_t *response = soyokaze_response_new(200, LIT(BODY));
    soyokaze_message_append_header(response, LIT("content-type"), LIT("text/plain"));
    return response;
}

static void check_url(void) {
    soyokaze_url_t *url = NULL;
    assert(soyokaze_url_parse(LIT("https://example.test:8443/a/b?q=1"), &url, NULL) == SOYOKAZE_OK);

    assert(soyokaze_url_port(url) == 8443);
    assert(soyokaze_url_is_secure(url));

    soyokaze_slice_t host = soyokaze_url_host(url);
    assert(host.len == 12 && memcmp(host.data, "example.test", 12) == 0);

    soyokaze_buffer_t authority = soyokaze_url_authority(url);
    assert(authority.len == 17 && memcmp(authority.data, "example.test:8443", 17) == 0);
    soyokaze_buffer_free(authority);
    soyokaze_url_free(url);

    /* A URL that will not parse reports rather than handing back a handle. */
    soyokaze_url_t *bad = NULL;
    soyokaze_error_t *error = NULL;
    assert(soyokaze_url_parse(LIT("not a url"), &bad, &error) != SOYOKAZE_OK);
    assert(bad == NULL);
    assert(error != NULL);
    assert(soyokaze_error_message(error).data != NULL);

    /* A failure that took the whole connection names no stream. */
    assert(soyokaze_error_stream_id(error) == -1);
    assert(soyokaze_error_code(error) == -1);
    soyokaze_error_free(error);
}

static void check_null_handles(void) {
    assert(soyokaze_error_status(NULL) == SOYOKAZE_INVALID);
    assert(soyokaze_error_message(NULL).data == NULL);
    assert(soyokaze_error_stream_id(NULL) == -1);
    assert(soyokaze_error_code(NULL) == -1);
    assert(soyokaze_connection_role(NULL) == SOYOKAZE_ROLE_USER_AGENT);
    assert(soyokaze_websocket_role(NULL) == SOYOKAZE_ROLE_USER_AGENT);
    assert(soyokaze_url_host(NULL).data == NULL);
    assert(soyokaze_url_port(NULL) == 0);
    assert(soyokaze_message_method(NULL) == -1);
    assert(soyokaze_message_status_code(NULL) == -1);
    assert(soyokaze_message_body_len(NULL) == -1);
    assert(soyokaze_message_header_count(NULL) == 0);
    assert(soyokaze_server_handle_port(NULL) == 0);

    soyokaze_error_free(NULL);
    soyokaze_url_free(NULL);
    soyokaze_message_free(NULL);
    soyokaze_client_free(NULL);
    soyokaze_server_free(NULL);
    soyokaze_runtime_free(NULL);
}

/* The struct layouts, exercised through the C compiler's own offsets — a
 * field order that drifted from the Rust side shows up here and nowhere
 * else. */
static void check_layouts(void) {
    soyokaze_limits_t limits = soyokaze_limits_default();
    assert(limits.max_header_count == 100);
    assert(limits.read_timeout == 30.0);
    assert(limits.max_hsts_entries == 4096);
    assert(limits.qpack_feedback_delay == 0.002);
    assert(limits.qpack_feedback_timeout == 0.1);
    assert(limits.quic_ack_hold == 0.001);
    /* A coded body is small on the wire and large once decoded, so its ceiling
     * has to be the roomier of the two. */
    assert(limits.max_decompressed_body_size > limits.max_message_body_size);

    soyokaze_client_limits_t client_limits = soyokaze_client_limits_default();
    assert(client_limits.connection_timeout == 10.0);
    assert(client_limits.message.max_header_count == 100);

    soyokaze_server_limits_t server_limits = soyokaze_server_limits_default();
    assert(server_limits.max_connections == 4096);
    assert(server_limits.max_connections_per_ip == 256);
    assert(server_limits.max_connection_history == 1024);

    soyokaze_hsts_policy_t policy;
    assert(soyokaze_hsts_policy_parse(LIT("max-age=60; preload"), &policy));
    assert(policy.max_age == 60 && policy.preload && !policy.include_subdomains);

    soyokaze_buffer_t built = soyokaze_hsts_policy_build(&policy);
    assert(built.len == strlen("max-age=60; preload"));
    soyokaze_buffer_free(built);
}

/* Every struct that crosses the boundary, held to the size, alignment and
 * field offsets `tests/ffi.rs` asserts of the Rust side on a 64-bit target —
 * so a field added, moved, widened or renamed on one side alone fails one of
 * the two. Checked when this file compiles. */
#if UINTPTR_MAX == UINT64_MAX
#define LAYOUT(type, size, align) \
    _Static_assert(sizeof(type) == (size) && _Alignof(type) == (align), "the size or alignment of " #type " differs from the Rust side")
#define OFFSET(type, field, offset) \
    _Static_assert(offsetof(type, field) == (offset), "the offset of " #type "." #field " differs from the Rust side")

LAYOUT(soyokaze_slice_t, 16, 8);
OFFSET(soyokaze_slice_t, data, 0);
OFFSET(soyokaze_slice_t, len, 8);
LAYOUT(soyokaze_buffer_t, 24, 8);
OFFSET(soyokaze_buffer_t, data, 0);
OFFSET(soyokaze_buffer_t, len, 8);
OFFSET(soyokaze_buffer_t, capacity, 16);
LAYOUT(soyokaze_port_t, 24, 8);
OFFSET(soyokaze_port_t, kind, 0);
OFFSET(soyokaze_port_t, number, 4);
OFFSET(soyokaze_port_t, path, 8);
OFFSET(soyokaze_port_t, path_len, 16);
LAYOUT(soyokaze_limits_t, 280, 8);
OFFSET(soyokaze_limits_t, max_message_size, 0);
OFFSET(soyokaze_limits_t, max_message_body_size, 8);
OFFSET(soyokaze_limits_t, max_decompressed_body_size, 16);
OFFSET(soyokaze_limits_t, max_start_line_size, 24);
OFFSET(soyokaze_limits_t, max_headers_size, 32);
OFFSET(soyokaze_limits_t, max_header_count, 40);
OFFSET(soyokaze_limits_t, max_chunk_header_size, 44);
OFFSET(soyokaze_limits_t, read_chunk_size, 48);
OFFSET(soyokaze_limits_t, stream_chunk_size, 56);
OFFSET(soyokaze_limits_t, idle_capacity, 64);
OFFSET(soyokaze_limits_t, max_pending_handshakes, 72);
OFFSET(soyokaze_limits_t, handshake_timeout, 80);
OFFSET(soyokaze_limits_t, read_timeout, 88);
OFFSET(soyokaze_limits_t, write_timeout, 96);
OFFSET(soyokaze_limits_t, receive_timeout, 104);
OFFSET(soyokaze_limits_t, send_timeout, 112);
OFFSET(soyokaze_limits_t, inline_body_size, 120);
OFFSET(soyokaze_limits_t, max_concurrent_streams, 128);
OFFSET(soyokaze_limits_t, max_connection_buffer_size, 136);
OFFSET(soyokaze_limits_t, max_premature_resets, 144);
OFFSET(soyokaze_limits_t, max_encoder_table_size, 152);
OFFSET(soyokaze_limits_t, max_idle_frames, 160);
OFFSET(soyokaze_limits_t, h2_progress_octets, 168);
OFFSET(soyokaze_limits_t, h2_linger_timeout, 176);
OFFSET(soyokaze_limits_t, output_high_water, 184);
OFFSET(soyokaze_limits_t, max_requests_per_connection, 192);
OFFSET(soyokaze_limits_t, qpack_block_timeout, 200);
OFFSET(soyokaze_limits_t, qpack_feedback_delay, 208);
OFFSET(soyokaze_limits_t, qpack_feedback_timeout, 216);
OFFSET(soyokaze_limits_t, max_peer_uni_streams, 224);
OFFSET(soyokaze_limits_t, max_outstanding_sections, 228);
OFFSET(soyokaze_limits_t, max_blocked_streams, 232);
OFFSET(soyokaze_limits_t, tunnel_backlog, 236);
OFFSET(soyokaze_limits_t, command_backlog, 240);
OFFSET(soyokaze_limits_t, websocket_linger_timeout, 248);
OFFSET(soyokaze_limits_t, websocket_max_fragments, 256);
OFFSET(soyokaze_limits_t, max_cookies, 260);
OFFSET(soyokaze_limits_t, max_cookies_per_domain, 264);
OFFSET(soyokaze_limits_t, max_hsts_entries, 268);
OFFSET(soyokaze_limits_t, quic_ack_hold, 272);
LAYOUT(soyokaze_rate_t, 16, 8);
OFFSET(soyokaze_rate_t, period, 0);
OFFSET(soyokaze_rate_t, count, 8);
LAYOUT(soyokaze_stored_cookie_t, 88, 8);
OFFSET(soyokaze_stored_cookie_t, name, 0);
OFFSET(soyokaze_stored_cookie_t, value, 16);
OFFSET(soyokaze_stored_cookie_t, domain, 32);
OFFSET(soyokaze_stored_cookie_t, host_only, 48);
OFFSET(soyokaze_stored_cookie_t, path, 56);
OFFSET(soyokaze_stored_cookie_t, secure, 72);
OFFSET(soyokaze_stored_cookie_t, expires_in, 80);
LAYOUT(soyokaze_hsts_policy_t, 16, 8);
OFFSET(soyokaze_hsts_policy_t, max_age, 0);
OFFSET(soyokaze_hsts_policy_t, include_subdomains, 8);
OFFSET(soyokaze_hsts_policy_t, preload, 9);
LAYOUT(soyokaze_tls_config_t, 56, 8);
OFFSET(soyokaze_tls_config_t, ciphers, 0);
OFFSET(soyokaze_tls_config_t, groups, 16);
OFFSET(soyokaze_tls_config_t, signature_algorithms, 32);
OFFSET(soyokaze_tls_config_t, prefer_server_ciphers, 48);
OFFSET(soyokaze_tls_config_t, session_tickets, 49);
OFFSET(soyokaze_tls_config_t, early_data, 50);
OFFSET(soyokaze_tls_config_t, certificate_compression, 51);
OFFSET(soyokaze_tls_config_t, minimum_version, 52);
LAYOUT(soyokaze_security_t, 32, 8);
OFFSET(soyokaze_security_t, secure, 0);
OFFSET(soyokaze_security_t, early_data, 1);
OFFSET(soyokaze_security_t, tls, 2);
OFFSET(soyokaze_security_t, tls_version, 4);
OFFSET(soyokaze_security_t, tls_group, 8);
OFFSET(soyokaze_security_t, tls_cipher, 12);
OFFSET(soyokaze_security_t, quic, 16);
OFFSET(soyokaze_security_t, quic_version, 24);
LAYOUT(soyokaze_ech_entry_t, 32, 8);
OFFSET(soyokaze_ech_entry_t, host, 0);
OFFSET(soyokaze_ech_entry_t, config_list, 16);
LAYOUT(soyokaze_client_limits_t, 288, 8);
OFFSET(soyokaze_client_limits_t, message, 0);
OFFSET(soyokaze_client_limits_t, connection_timeout, 280);
LAYOUT(soyokaze_client_config_t, 120, 8);
OFFSET(soyokaze_client_config_t, versions, 0);
OFFSET(soyokaze_client_config_t, version_count, 8);
OFFSET(soyokaze_client_config_t, limits, 16);
OFFSET(soyokaze_client_config_t, secure, 24);
OFFSET(soyokaze_client_config_t, cookies, 25);
OFFSET(soyokaze_client_config_t, hsts, 26);
OFFSET(soyokaze_client_config_t, roots, 32);
OFFSET(soyokaze_client_config_t, root_count, 40);
OFFSET(soyokaze_client_config_t, tls, 48);
OFFSET(soyokaze_client_config_t, ech, 56);
OFFSET(soyokaze_client_config_t, ech_count, 64);
OFFSET(soyokaze_client_config_t, max_informational_responses, 72);
OFFSET(soyokaze_client_config_t, request_timeout, 80);
OFFSET(soyokaze_client_config_t, connection_attempt_delay, 88);
OFFSET(soyokaze_client_config_t, max_redirects, 96);
OFFSET(soyokaze_client_config_t, disable_pool, 100);
OFFSET(soyokaze_client_config_t, pool_idle_per_origin, 104);
OFFSET(soyokaze_client_config_t, pool_idle_total, 108);
OFFSET(soyokaze_client_config_t, pool_idle_timeout, 112);
LAYOUT(soyokaze_websocket_frame_head_t, 24, 8);
OFFSET(soyokaze_websocket_frame_head_t, fin, 0);
OFFSET(soyokaze_websocket_frame_head_t, opcode, 1);
OFFSET(soyokaze_websocket_frame_head_t, masked, 2);
OFFSET(soyokaze_websocket_frame_head_t, mask, 3);
OFFSET(soyokaze_websocket_frame_head_t, start, 8);
OFFSET(soyokaze_websocket_frame_head_t, length, 16);
LAYOUT(soyokaze_websocket_limits_t, 56, 8);
OFFSET(soyokaze_websocket_limits_t, max_message_size, 0);
OFFSET(soyokaze_websocket_limits_t, websocket_max_fragments, 8);
OFFSET(soyokaze_websocket_limits_t, websocket_linger_timeout, 16);
OFFSET(soyokaze_websocket_limits_t, read_timeout, 24);
OFFSET(soyokaze_websocket_limits_t, write_timeout, 32);
OFFSET(soyokaze_websocket_limits_t, read_chunk_size, 40);
OFFSET(soyokaze_websocket_limits_t, idle_capacity, 48);
LAYOUT(soyokaze_handler_t, 40, 8);
OFFSET(soyokaze_handler_t, context, 0);
OFFSET(soyokaze_handler_t, on_request, 8);
OFFSET(soyokaze_handler_t, accept_websocket, 16);
OFFSET(soyokaze_handler_t, on_websocket, 24);
OFFSET(soyokaze_handler_t, websocket_any_origin, 32);
LAYOUT(soyokaze_server_limits_t, 328, 8);
OFFSET(soyokaze_server_limits_t, message, 0);
OFFSET(soyokaze_server_limits_t, backlog, 280);
OFFSET(soyokaze_server_limits_t, max_connections, 284);
OFFSET(soyokaze_server_limits_t, max_connections_per_ip, 288);
OFFSET(soyokaze_server_limits_t, max_connection_rate, 296);
OFFSET(soyokaze_server_limits_t, rate_count, 304);
OFFSET(soyokaze_server_limits_t, max_connection_history, 312);
OFFSET(soyokaze_server_limits_t, worker_stack_size, 320);
LAYOUT(soyokaze_server_config_t, 152, 8);
OFFSET(soyokaze_server_config_t, versions, 0);
OFFSET(soyokaze_server_config_t, version_count, 8);
OFFSET(soyokaze_server_config_t, limits, 16);
OFFSET(soyokaze_server_config_t, identity, 24);
OFFSET(soyokaze_server_config_t, certificate, 32);
OFFSET(soyokaze_server_config_t, key, 48);
OFFSET(soyokaze_server_config_t, tls, 64);
OFFSET(soyokaze_server_config_t, ech, 72);
OFFSET(soyokaze_server_config_t, hsts, 80);
OFFSET(soyokaze_server_config_t, reuseport, 88);
OFFSET(soyokaze_server_config_t, uds_mode, 92);
OFFSET(soyokaze_server_config_t, address, 96);
OFFSET(soyokaze_server_config_t, ipv6_prefix, 112);
OFFSET(soyokaze_server_config_t, accept_backoff_initial, 120);
OFFSET(soyokaze_server_config_t, accept_backoff_maximum, 128);
OFFSET(soyokaze_server_config_t, ticket_rotation, 136);
OFFSET(soyokaze_server_config_t, disable_quic_retry, 144);
LAYOUT(soyokaze_h1_limits_t, 120, 8);
OFFSET(soyokaze_h1_limits_t, max_message_size, 0);
OFFSET(soyokaze_h1_limits_t, max_message_body_size, 8);
OFFSET(soyokaze_h1_limits_t, max_decompressed_body_size, 16);
OFFSET(soyokaze_h1_limits_t, max_start_line_size, 24);
OFFSET(soyokaze_h1_limits_t, max_headers_size, 32);
OFFSET(soyokaze_h1_limits_t, max_header_count, 40);
OFFSET(soyokaze_h1_limits_t, max_chunk_header_size, 44);
OFFSET(soyokaze_h1_limits_t, inline_body_size, 48);
OFFSET(soyokaze_h1_limits_t, max_concurrent_streams, 56);
OFFSET(soyokaze_h1_limits_t, read_chunk_size, 64);
OFFSET(soyokaze_h1_limits_t, stream_chunk_size, 72);
OFFSET(soyokaze_h1_limits_t, idle_capacity, 80);
OFFSET(soyokaze_h1_limits_t, read_timeout, 88);
OFFSET(soyokaze_h1_limits_t, write_timeout, 96);
OFFSET(soyokaze_h1_limits_t, receive_timeout, 104);
OFFSET(soyokaze_h1_limits_t, send_timeout, 112);
LAYOUT(soyokaze_h2_limits_t, 144, 8);
OFFSET(soyokaze_h2_limits_t, max_message_size, 0);
OFFSET(soyokaze_h2_limits_t, max_message_body_size, 8);
OFFSET(soyokaze_h2_limits_t, max_decompressed_body_size, 16);
OFFSET(soyokaze_h2_limits_t, max_headers_size, 24);
OFFSET(soyokaze_h2_limits_t, max_header_count, 32);
OFFSET(soyokaze_h2_limits_t, max_concurrent_streams, 36);
OFFSET(soyokaze_h2_limits_t, max_connection_buffer_size, 40);
OFFSET(soyokaze_h2_limits_t, max_premature_resets, 48);
OFFSET(soyokaze_h2_limits_t, max_idle_frames, 52);
OFFSET(soyokaze_h2_limits_t, output_high_water, 56);
OFFSET(soyokaze_h2_limits_t, max_encoder_table_size, 64);
OFFSET(soyokaze_h2_limits_t, read_chunk_size, 72);
OFFSET(soyokaze_h2_limits_t, stream_chunk_size, 80);
OFFSET(soyokaze_h2_limits_t, idle_capacity, 88);
OFFSET(soyokaze_h2_limits_t, read_timeout, 96);
OFFSET(soyokaze_h2_limits_t, write_timeout, 104);
OFFSET(soyokaze_h2_limits_t, receive_timeout, 112);
OFFSET(soyokaze_h2_limits_t, send_timeout, 120);
OFFSET(soyokaze_h2_limits_t, progress_octets, 128);
OFFSET(soyokaze_h2_limits_t, linger_timeout, 136);
LAYOUT(soyokaze_h2_frame_header_t, 24, 8);
OFFSET(soyokaze_h2_frame_header_t, length, 0);
OFFSET(soyokaze_h2_frame_header_t, kind, 4);
OFFSET(soyokaze_h2_frame_header_t, flags, 8);
OFFSET(soyokaze_h2_frame_header_t, stream_id, 16);
LAYOUT(soyokaze_h2_parameter_t, 8, 4);
OFFSET(soyokaze_h2_parameter_t, id, 0);
OFFSET(soyokaze_h2_parameter_t, value, 4);
LAYOUT(soyokaze_h2_settings_t, 40, 8);
OFFSET(soyokaze_h2_settings_t, header_table_size, 0);
OFFSET(soyokaze_h2_settings_t, enable_push, 4);
OFFSET(soyokaze_h2_settings_t, max_concurrent_streams, 8);
OFFSET(soyokaze_h2_settings_t, initial_window_size, 16);
OFFSET(soyokaze_h2_settings_t, max_frame_size, 20);
OFFSET(soyokaze_h2_settings_t, max_header_list_size, 24);
OFFSET(soyokaze_h2_settings_t, enable_connect_protocol, 32);
LAYOUT(soyokaze_h3_limits_t, 152, 8);
OFFSET(soyokaze_h3_limits_t, max_message_size, 0);
OFFSET(soyokaze_h3_limits_t, max_message_body_size, 8);
OFFSET(soyokaze_h3_limits_t, max_decompressed_body_size, 16);
OFFSET(soyokaze_h3_limits_t, max_headers_size, 24);
OFFSET(soyokaze_h3_limits_t, max_header_count, 32);
OFFSET(soyokaze_h3_limits_t, max_concurrent_streams, 36);
OFFSET(soyokaze_h3_limits_t, max_connection_buffer_size, 40);
OFFSET(soyokaze_h3_limits_t, max_premature_resets, 48);
OFFSET(soyokaze_h3_limits_t, max_requests_per_connection, 56);
OFFSET(soyokaze_h3_limits_t, max_encoder_table_size, 64);
OFFSET(soyokaze_h3_limits_t, qpack_block_timeout, 72);
OFFSET(soyokaze_h3_limits_t, qpack_feedback_delay, 80);
OFFSET(soyokaze_h3_limits_t, qpack_feedback_timeout, 88);
OFFSET(soyokaze_h3_limits_t, max_peer_uni_streams, 96);
OFFSET(soyokaze_h3_limits_t, max_outstanding_sections, 100);
OFFSET(soyokaze_h3_limits_t, max_blocked_streams, 104);
OFFSET(soyokaze_h3_limits_t, tunnel_backlog, 108);
OFFSET(soyokaze_h3_limits_t, command_backlog, 112);
OFFSET(soyokaze_h3_limits_t, stream_chunk_size, 120);
OFFSET(soyokaze_h3_limits_t, idle_capacity, 128);
OFFSET(soyokaze_h3_limits_t, receive_timeout, 136);
OFFSET(soyokaze_h3_limits_t, send_timeout, 144);
LAYOUT(soyokaze_h3_parameter_t, 16, 8);
OFFSET(soyokaze_h3_parameter_t, id, 0);
OFFSET(soyokaze_h3_parameter_t, value, 8);
LAYOUT(soyokaze_h3_settings_t, 32, 8);
OFFSET(soyokaze_h3_settings_t, qpack_max_table_capacity, 0);
OFFSET(soyokaze_h3_settings_t, qpack_blocked_streams, 8);
OFFSET(soyokaze_h3_settings_t, max_field_section_size, 16);
OFFSET(soyokaze_h3_settings_t, enable_connect_protocol, 24);
LAYOUT(soyokaze_huffman_symbol_t, 8, 4);
OFFSET(soyokaze_huffman_symbol_t, code, 0);
OFFSET(soyokaze_huffman_symbol_t, length, 4);
LAYOUT(soyokaze_huffman_transition_t, 4, 2);
OFFSET(soyokaze_huffman_transition_t, next, 0);
OFFSET(soyokaze_huffman_transition_t, symbol, 2);
OFFSET(soyokaze_huffman_transition_t, flags, 3);
LAYOUT(soyokaze_field_t, 32, 8);
OFFSET(soyokaze_field_t, name, 0);
OFFSET(soyokaze_field_t, value, 16);

#undef LAYOUT
#undef OFFSET
#endif

/* The codecs, driven with soyokaze_field_t arrays built in C. */
static void check_codecs(void) {
    soyokaze_buffer_t encoded = soyokaze_base64_encode(LIT("foobar"));
    assert(encoded.len == 8 && memcmp(encoded.data, "Zm9vYmFy", 8) == 0);
    soyokaze_buffer_free(encoded);

    soyokaze_hpack_encoder_t *encoder = soyokaze_hpack_encoder_new();
    soyokaze_hpack_decoder_t *decoder = soyokaze_hpack_decoder_new();

    soyokaze_field_t fields[2] = {
        {{(const uint8_t *)":method", 7}, {(const uint8_t *)"GET", 3}},
        {{(const uint8_t *)"x-custom", 8}, {(const uint8_t *)"value", 5}},
    };

    soyokaze_buffer_t block = soyokaze_hpack_encode(encoder, fields, 2);
    assert(block.data != NULL && block.len > 0);

    soyokaze_fields_t *decoded = NULL;
    assert(soyokaze_hpack_decode(decoder, block.data, block.len, &decoded, NULL) == SOYOKAZE_OK);
    assert(soyokaze_fields_count(decoded) == 2);

    soyokaze_slice_t name = soyokaze_fields_name(decoded, 1);
    assert(name.len == 8 && memcmp(name.data, "x-custom", 8) == 0);

    soyokaze_fields_free(decoded);
    soyokaze_buffer_free(block);
    soyokaze_hpack_decoder_free(decoder);
    soyokaze_hpack_encoder_free(encoder);
}

/* The content codings: the tokens either way, the preference order, the round
 * trip, the ceiling, and what a message says about its own coding. */
static void check_compression(void) {
    assert(soyokaze_compression_count() == 4);
    assert(soyokaze_compression_coding(0) == SOYOKAZE_COMPRESSION_ZSTD);
    assert(soyokaze_compression_coding(4) == -1);

    soyokaze_slice_t advertised = soyokaze_compression_accepted_field();
    assert(advertised.len == strlen("zstd, br, gzip, deflate"));

    for (size_t index = 0; index < soyokaze_compression_count(); index++) {
        int32_t coding = soyokaze_compression_coding(index);
        soyokaze_slice_t token = soyokaze_compression_name(coding);

        assert(token.len > 0);
        assert(soyokaze_compression_parse(token.data, token.len) == coding);
    }

    /* AUTO names nothing on the wire, and nonsense names no coding at all. */
    assert(soyokaze_compression_name(SOYOKAZE_COMPRESSION_AUTO).len == 0);
    assert(soyokaze_compression_parse(LIT("nonsense")) == -1);
    assert(soyokaze_compression_parse(LIT("identity")) == -1);

    /* An entry with no q parameter is fully acceptable. */
    assert(soyokaze_compression_quality(LIT("gzip")) == 1.0f);
    assert(soyokaze_compression_quality(LIT("gzip;q=0")) == 0.0f);
    assert(soyokaze_compression_qvalue(LIT("0.5")) == 0.5f);
    assert(soyokaze_compression_qvalue(LIT("1")) == 1.0f);
    assert(soyokaze_compression_qvalue(LIT("nonsense")) == -1.0f);

    soyokaze_buffer_t coded = {NULL, 0, 0};
    assert(soyokaze_compression_encode(SOYOKAZE_COMPRESSION_GZIP, LIT("hello, soyokaze"), &coded, NULL) == SOYOKAZE_OK);
    assert(coded.len > 0);

    soyokaze_buffer_t plain = {NULL, 0, 0};
    assert(soyokaze_compression_decode(SOYOKAZE_COMPRESSION_GZIP, coded.data, coded.len, 1024, &plain, NULL) == SOYOKAZE_OK);
    assert(plain.len == strlen("hello, soyokaze"));
    assert(memcmp(plain.data, "hello, soyokaze", plain.len) == 0);
    soyokaze_buffer_free(plain);

    /* A ceiling smaller than the body refuses it rather than holding it. */
    assert(soyokaze_compression_decode(SOYOKAZE_COMPRESSION_GZIP, coded.data, coded.len, 4, NULL, NULL) == SOYOKAZE_LIMIT);
    soyokaze_buffer_free(coded);

    /* AUTO names no coding to code in. */
    assert(soyokaze_compression_encode(SOYOKAZE_COMPRESSION_AUTO, LIT("hello"), NULL, NULL) != SOYOKAZE_OK);

    soyokaze_message_t *message = soyokaze_message_response(200, SOYOKAZE_HTTP_1_1);
    assert(message != NULL);

    /* A message the caller built has crossed nothing. */
    soyokaze_buffer_t client = soyokaze_message_client(message);
    assert(client.data == NULL);
    soyokaze_buffer_free(client);

    assert(soyokaze_message_compression(message) == -1);
    assert(!soyokaze_message_is_compressed(message));
    assert(soyokaze_message_accepted(message) == -1);

    assert(soyokaze_message_set_compression(message, SOYOKAZE_COMPRESSION_BROTLI));
    assert(soyokaze_message_compression(message) == SOYOKAZE_COMPRESSION_BROTLI);
    assert(!soyokaze_message_set_compression(message, 99));
    assert(soyokaze_message_set_compression(message, -1));
    assert(soyokaze_message_compression(message) == -1);

    /* A body coded and then decoded comes back as it went in, and the field
     * that named the coding is gone. */
    static const char body[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    assert(soyokaze_message_set_body_data(message, (const uint8_t *)body, strlen(body)));
    assert(soyokaze_message_set_compression(message, SOYOKAZE_COMPRESSION_ZSTD));
    assert(soyokaze_message_compress(message, -1, NULL) == SOYOKAZE_OK);
    assert(soyokaze_message_is_compressed(message));

    assert(soyokaze_message_decompress(message, 1024, NULL) == SOYOKAZE_OK);
    assert(!soyokaze_message_is_compressed(message));

    soyokaze_slice_t inline_body = soyokaze_message_body_inline(message);
    assert(inline_body.len == strlen(body));
    assert(memcmp(inline_body.data, body, inline_body.len) == 0);

    soyokaze_message_free(message);
}

/* What a server makes of the config it is built from, which is also what says
 * the struct the header describes is the one the library reads. */
static void check_server_config(void) {
    /* Connecting to a unix socket asks for write permission on it, so one is
     * left reachable by its owner and group — a reverse proxy in that group —
     * and nobody else unless asked otherwise. */
    soyokaze_server_t *server = soyokaze_server_new(NULL);
    assert(server != NULL);
    assert(soyokaze_server_uds_mode(server) == 0660);
    assert(soyokaze_server_reuseport(server));
    soyokaze_server_free(server);

    soyokaze_server_config_t config = {0};
    config.reuseport = false;
    config.uds_mode = 0600;

    soyokaze_server_t *restricted = soyokaze_server_new(&config);
    assert(restricted != NULL);
    assert(soyokaze_server_uds_mode(restricted) == 0600);
    assert(!soyokaze_server_reuseport(restricted));
    soyokaze_server_free(restricted);

    /* The fields added later take their defaults at zero, and the _default()
     * calls hand out what NULL stands for. */
    soyokaze_server_config_t defaults = soyokaze_server_config_default();
    assert(defaults.uds_mode == 0660 && defaults.reuseport && !defaults.disable_quic_retry);
    defaults.address = (soyokaze_slice_t){(const uint8_t *)"127.0.0.1", 9};
    defaults.ipv6_prefix = 56;
    defaults.ticket_rotation = 3600.0;
    soyokaze_server_t *tuned = soyokaze_server_new(&defaults);
    assert(tuned != NULL);
    soyokaze_server_free(tuned);

    defaults.address = (soyokaze_slice_t){(const uint8_t *)"nowhere", 7};
    assert(soyokaze_server_new(&defaults) == NULL);
    defaults.address = (soyokaze_slice_t){NULL, 0};
    defaults.ipv6_prefix = 129;
    assert(soyokaze_server_new(&defaults) == NULL);

    soyokaze_client_config_t client = soyokaze_client_config_default();
    assert(client.request_timeout == 300.0);
    assert(client.max_informational_responses == 8);
    assert(client.connection_attempt_delay == 0.25);
    soyokaze_client_t *built = soyokaze_client_new(&client);
    assert(built != NULL);
    soyokaze_client_free(built);

    soyokaze_tls_config_t tls = soyokaze_tls_config_default();
    assert(tls.minimum_version == 0x0303);

    assert(soyokaze_server_handle_callbacks(NULL) == NULL);
    assert(soyokaze_cluster_callbacks(NULL) == NULL);
    assert(soyokaze_callback_count_in_flight(NULL) == 0);
    soyokaze_callback_count_free(NULL);
}

/* What the header promises is refused, refused through the header's own
 * declarations: a number naming no enumeration value, inside an array as much
 * as alone, a payload past the 24-bit HTTP/2 frame length, and a number past
 * a QUIC variable-length integer. */
static void check_refusals(void) {
    const soyokaze_version_t mixed[] = {SOYOKAZE_HTTP_1_1, (soyokaze_version_t)99};
    soyokaze_buffer_t wire = soyokaze_alpn_wire(mixed, 2);
    assert(wire.data == NULL && wire.len == 0);
    soyokaze_version_t out = SOYOKAZE_HTTP_1_0;
    assert(soyokaze_alpn_negotiated(LIT("http/1.1"), mixed, 2, &out, NULL) == SOYOKAZE_INVALID);
    assert(soyokaze_alpn_negotiated(LIT("http/1.1"), mixed, 1, &out, NULL) == SOYOKAZE_OK);
    assert(out == SOYOKAZE_HTTP_1_1);

    assert(soyokaze_h2_frame_type_streamed((soyokaze_h2_frame_kind_t)0x2a) == -1);
    soyokaze_h2_frame_header_t header = {1u << 24, SOYOKAZE_H2_DATA, 0, 1};
    assert(soyokaze_h2_header_encode(header).data == NULL);
    header.length = (1u << 24) - 1;
    soyokaze_buffer_t encoded = soyokaze_h2_header_encode(header);
    assert(encoded.len == 9 && encoded.data[0] == 0xff && encoded.data[3] == SOYOKAZE_H2_DATA);
    soyokaze_buffer_free(encoded);

    assert(soyokaze_varint_encode(soyokaze_varint_maximum() + 1).data == NULL);
    assert(soyokaze_h3_frame_goaway(UINT64_MAX) == NULL);
    soyokaze_h2_frame_t *settings = soyokaze_h2_frame_settings(false, NULL, SIZE_MAX);
    assert(settings != NULL);
    soyokaze_h2_frame_free(settings);

    soyokaze_server_t *server = soyokaze_server_new(NULL);
    soyokaze_runtime_t *runtime = soyokaze_runtime_new(1);
    soyokaze_port_t port = {SOYOKAZE_PORT_TCP, 0, NULL, 0};
    soyokaze_server_handle_t *handle = NULL;
    assert(soyokaze_server_serve(runtime, server, NULL, &port, 1, &handle, NULL) == SOYOKAZE_INVALID);
    assert(handle == NULL);
    soyokaze_handler_t without = {NULL, NULL, NULL, NULL};
    assert(soyokaze_server_serve(runtime, server, &without, &port, 1, &handle, NULL) == SOYOKAZE_INVALID);
    assert(handle == NULL);
    assert(soyokaze_server_handle_close(runtime, NULL, 0.0) == SOYOKAZE_INVALID);

    /* A call that hands a handle back refuses a NULL `out` rather than
     * making the handle and dropping it. */
    soyokaze_error_t *error = NULL;
    assert(soyokaze_server_open(server, &port, NULL, &error) == SOYOKAZE_INVALID);
    assert(soyokaze_error_status(error) == SOYOKAZE_INVALID);
    soyokaze_error_free(error);
    soyokaze_raw_socket_t *socket = NULL;
    assert(soyokaze_server_open(server, &port, &socket, NULL) == SOYOKAZE_OK);
    assert(soyokaze_raw_socket_share(socket, NULL, NULL) == SOYOKAZE_INVALID);
    soyokaze_raw_socket_free(socket);

    /* Like every call that runs on a runtime, materialize takes it first. */
    soyokaze_message_t *message = soyokaze_response_new(200, LIT("inline"));
    assert(soyokaze_message_materialize(runtime, message, NULL) == SOYOKAZE_OK);
    assert(soyokaze_message_materialize(NULL, message, NULL) == SOYOKAZE_INVALID);
    soyokaze_message_free(message);

    soyokaze_runtime_free(runtime);
    soyokaze_server_free(server);

    soyokaze_connection_interrupt(NULL);
    soyokaze_websocket_interrupt(NULL);
    (void)soyokaze_server_callbacks_in_flight();
}

int main(void) {
    soyokaze_slice_t crate = soyokaze_version();
    printf("soyokaze %.*s\n", (int)crate.len, crate.data);
    assert(crate.len > 0);

    check_url();
    check_null_handles();
    check_layouts();
    check_server_config();
    check_codecs();
    check_compression();
    check_refusals();

    soyokaze_runtime_t *runtime = soyokaze_runtime_new(0);
    assert(runtime != NULL);

    /* Serve on a port the kernel picks, so the test names none. */
    int seen_header = 0;
    soyokaze_server_t *server = soyokaze_server_new(NULL);
    assert(server != NULL);

    soyokaze_port_t port = {SOYOKAZE_PORT_TCP, 0, NULL, 0};
    soyokaze_server_handle_t *handle = NULL;
    soyokaze_error_t *error = NULL;

    soyokaze_handler_t handler = {&seen_header, on_request, NULL, NULL};

    if (soyokaze_server_serve(runtime, server, &handler, &port, 1, &handle, &error) != SOYOKAZE_OK) {
        soyokaze_slice_t why = soyokaze_error_message(error);
        fprintf(stderr, "serve failed: %.*s\n", (int)why.len, why.data);
        return 1;
    }

    uint16_t bound = soyokaze_server_handle_port(handle);
    assert(bound != 0);

    char url[64];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/hello", bound);

    soyokaze_client_t *client = soyokaze_client_new(NULL);
    assert(client != NULL);

    soyokaze_message_t *request = soyokaze_message_request(SOYOKAZE_GET, LIT(url), SOYOKAZE_HTTP_1_1);
    assert(request != NULL);
    assert(soyokaze_message_append_header(request, LIT("x-probe"), LIT("value")));

    soyokaze_message_t *response = NULL;
    if (soyokaze_client_send(runtime, client, request, &response, &error) != SOYOKAZE_OK) {
        soyokaze_slice_t why = soyokaze_error_message(error);
        fprintf(stderr, "send failed: %.*s\n", (int)why.len, why.data);
        return 1;
    }

    assert(soyokaze_message_is_response(response));
    assert(soyokaze_message_status_code(response) == 200);
    assert(soyokaze_message_method(response) == -1);
    assert(seen_header == 1);

    soyokaze_slice_t kind = soyokaze_message_header(response, LIT("content-type"));
    assert(kind.data != NULL && kind.len == 10 && memcmp(kind.data, "text/plain", 10) == 0);

    /* An absent field is told apart from one that is there and empty. */
    assert(soyokaze_message_header(response, LIT("x-nothing")).data == NULL);
    assert(soyokaze_message_header_name(response, soyokaze_message_header_count(response)).data == NULL);

    soyokaze_buffer_t body = {NULL, 0, 0};
    assert(soyokaze_message_body(runtime, response, &body, &error) == SOYOKAZE_OK);
    assert(body.len == strlen(BODY) && memcmp(body.data, BODY, body.len) == 0);
    soyokaze_buffer_free(body);

    /* Nothing was underneath this plaintext exchange, and it says so rather
     * than reporting a TLS version that was never negotiated. */
    assert(!soyokaze_message_tls(response));
    assert(soyokaze_message_tls_version(response) == -1);
    assert(soyokaze_message_tls_group(response) == -1);
    assert(soyokaze_message_tls_cipher(response) == -1);
    assert(!soyokaze_message_quic(response));
    assert(soyokaze_message_quic_version(response) == -1);
    assert(!soyokaze_message_early_data(response));

    soyokaze_message_free(response);
    soyokaze_client_free(client);
    /* Without a runtime nothing could stop the server, so the handle is
     * left with the caller rather than freed with the server running. */
    assert(soyokaze_server_handle_close(NULL, handle, 5.0) == SOYOKAZE_INVALID);
    assert(soyokaze_server_handle_port(handle) == bound);
    assert(soyokaze_server_handle_close(runtime, handle, 5.0) == SOYOKAZE_OK);
    soyokaze_server_free(server);
    soyokaze_runtime_free(runtime);

    printf("ok\n");
    return 0;
}
