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

/* The sockets the server tests speak through are POSIX, which a strict
 * -std=c11 leaves undeclared unless asked for. */
#define _POSIX_C_SOURCE 200809L

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "soyokaze.h"

#define LIT(s) ((const uint8_t *)(s)), (strlen(s))

static const char *BODY = "hello from the callback";

/* A field value carrying obs-text (RFC 9110 §5.5): not UTF-8, so only the
 * bytes accessors see it, and it must cross the wire unchanged. */
static const uint8_t OPAQUE[] = {'c', 'a', 'f', 0xe9, ' ', 0x80, 0xff};

static soyokaze_message_t *on_request(void *context, soyokaze_message_t *request) {
    int *seen = (int *)context;

    assert(soyokaze_message_is_request(request));
    assert(soyokaze_message_target(request).data != NULL);

    /* The field the client sent has to survive the crossing. */
    soyokaze_slice_t probe = soyokaze_message_header(request, LIT("x-probe"));
    if (probe.data != NULL && probe.len == 5 && memcmp(probe.data, "value", 5) == 0) {
        *seen |= 1;
    }

    /* The query parameter the client added arrives decoded. */
    soyokaze_buffer_t q = {NULL, 0, 0};
    if (soyokaze_message_param(request, LIT("q"), &q)) {
        if (q.len == 3 && memcmp(q.data, "a b", 3) == 0) {
            *seen |= 2;
        }
        soyokaze_buffer_free(q);
    }

    /* The obs-text value arrives as the octets that were sent, and has no
     * string view. */
    soyokaze_slice_t opaque = soyokaze_message_header_bytes(request, LIT("x-opaque"));
    if (opaque.data != NULL && opaque.len == sizeof(OPAQUE) && memcmp(opaque.data, OPAQUE, sizeof(OPAQUE)) == 0
        && soyokaze_message_header(request, LIT("x-opaque")).data == NULL) {
        *seen |= 4;
    }

    soyokaze_message_free(request);

    soyokaze_message_t *response = soyokaze_response_new(200, LIT(BODY));
    soyokaze_message_append_header(response, LIT("content-type"), LIT("text/plain"));
    soyokaze_message_append_header(response, LIT("x-opaque"), OPAQUE, sizeof(OPAQUE));
    return response;
}

static bool keep_slash(void *context, uint8_t octet) {
    (void)context;
    return octet == '/';
}

static bool same(soyokaze_buffer_t buffer, const char *text) {
    bool equal = buffer.len == strlen(text) && (buffer.len == 0 || memcmp(buffer.data, text, buffer.len) == 0);
    soyokaze_buffer_free(buffer);
    return equal;
}

/* RFC 9110 §9.1: any token is a method, case-sensitive. The nine keep their
 * values; any other is SOYOKAZE_METHOD_OTHER and crosses by name. */
static void check_methods(void) {
    assert(soyokaze_method_parse(LIT("POST")) == SOYOKAZE_POST);
    assert(soyokaze_method_parse(LIT("PROPFIND")) == SOYOKAZE_METHOD_OTHER);
    assert(soyokaze_method_parse(LIT("get")) == SOYOKAZE_METHOD_OTHER);
    assert(soyokaze_method_parse(LIT("G T")) == -1);
    assert(soyokaze_method_name(SOYOKAZE_METHOD_OTHER).data == NULL);
    assert(!soyokaze_method_is_idempotent(SOYOKAZE_METHOD_OTHER));

    soyokaze_message_t *request = soyokaze_request_new_named(LIT("PROPFIND"), LIT("/dav/"));
    assert(request != NULL);
    assert(soyokaze_message_method(request) == SOYOKAZE_METHOD_OTHER);
    soyokaze_slice_t name = soyokaze_message_method_name(request);
    assert(name.len == 8 && memcmp(name.data, "PROPFIND", 8) == 0);
    assert(!soyokaze_message_set_method(request, SOYOKAZE_METHOD_OTHER));
    assert(soyokaze_message_set_method_name(request, LIT("DELETE")));
    assert(soyokaze_message_method(request) == SOYOKAZE_DELETE);
    soyokaze_message_free(request);

    char longer[SOYOKAZE_METHOD_CAPACITY + 1];
    memset(longer, 'M', sizeof(longer));
    assert(soyokaze_request_new_named((const uint8_t *)longer, sizeof(longer), LIT("/")) == NULL);
    assert(soyokaze_method_parse((const uint8_t *)longer, sizeof(longer) - 1) == SOYOKAZE_METHOD_OTHER);
}

/* The request target's pieces, and the codecs a binding builds them with:
 * percent-encoding (RFC 3986 §2.1), the form format (WHATWG URL §5) and
 * Punycode (RFC 3492). */
static void check_targets(void) {
    soyokaze_message_t *request = soyokaze_request_new(SOYOKAZE_GET, LIT("/search?page=2#top"));
    assert(request != NULL);
    assert(soyokaze_message_version(request) == SOYOKAZE_HTTP_1_1);
    assert(soyokaze_message_add_param(request, LIT("q"), LIT("x&y")));
    soyokaze_slice_t target = soyokaze_message_target(request);
    assert(target.len == 26 && memcmp(target.data, "/search?page=2&q=x%26y#top", 26) == 0);

    soyokaze_slice_t path = soyokaze_message_path(request);
    assert(path.len == 7 && memcmp(path.data, "/search", 7) == 0);
    assert(soyokaze_message_param_count(request) == 2);
    soyokaze_buffer_t name = {NULL, 0, 0};
    soyokaze_buffer_t value = {NULL, 0, 0};
    assert(soyokaze_message_param_at(request, 1, &name, &value));
    assert(same(name, "q") && same(value, "x&y"));
    assert(!soyokaze_message_param_at(request, 2, &name, &value));
    soyokaze_buffer_t found = {NULL, 0, 0};
    assert(soyokaze_message_param(request, LIT("page"), &found) && same(found, "2"));
    assert(!soyokaze_message_param(request, LIT("missing"), &found));
    soyokaze_message_free(request);

    soyokaze_message_t *bare = soyokaze_request_new(SOYOKAZE_GET, LIT("/"));
    assert(soyokaze_message_query(bare).data == NULL);
    assert(soyokaze_message_param_count(bare) == 0);
    soyokaze_message_free(bare);

    assert(soyokaze_percent_hex_value('a') == 10 && soyokaze_percent_hex_value('F') == 15);
    assert(soyokaze_percent_hex_value('g') == -1);
    assert(soyokaze_percent_form_safe('*') && !soyokaze_percent_form_safe(' '));
    assert(same(soyokaze_percent_decode(LIT("%41%zz%")), "A%zz%"));
    assert(same(soyokaze_percent_encode(LIT("a/b c"), keep_slash, NULL), "%61/%62%20%63"));
    assert(same(soyokaze_form_encode_part(LIT("a b&")), "a+b%26"));
    assert(same(soyokaze_form_decode_part(LIT("a+b%26")), "a b&"));
    soyokaze_slice_t names[] = {{(const uint8_t *)"a", 1}, {(const uint8_t *)"b", 1}};
    soyokaze_slice_t values[] = {{(const uint8_t *)"1 2", 3}, {(const uint8_t *)"", 0}};
    assert(same(soyokaze_form_build(names, values, 2), "a=1+2&b="));
    assert(same(soyokaze_form_extend(LIT("/p#f"), names, values, 1), "/p?a=1+2#f"));

    /* The IDNA label "bücher", and a null input, which is refused. */
    soyokaze_buffer_t encoded = {NULL, 0, 0};
    assert(soyokaze_punycode_encode(LIT("b\xc3\xbc""cher"), &encoded) && same(encoded, "bcher-kva"));
    assert(!soyokaze_punycode_encode(NULL, 0, &encoded));
    assert(soyokaze_punycode_digit(0) == 'a' && soyokaze_punycode_digit(26) == '0');
    assert(soyokaze_punycode_digit(36) == 0);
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
    /* A body that may arrive plain may arrive coded too, so the decoded
     * ceiling is never the tighter of the two. */
    assert(limits.max_decompressed_body_size >= limits.max_message_body_size);
    /* A server holds a body to a floor on its rate (mod_reqtimeout's
     * body=20,MinRate=500). */
    assert(limits.min_body_rate == 500.0);
    assert(limits.body_rate_grace == 20.0);

    soyokaze_client_limits_t client_limits = soyokaze_client_limits_default();
    assert(client_limits.connection_timeout == 10.0);
    assert(client_limits.message.max_header_count == 100);
    /* A client sets no floor, and says "none" with a negative number, since
     * zero takes the default. */
    assert(client_limits.message.min_body_rate < 0.0);

    /* Every status has a description, the boundary's own included. */
    assert(soyokaze_status_message(SOYOKAZE_PANIC).len > 0);
    assert(soyokaze_status_message(SOYOKAZE_RUNTIME).len > 0);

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
LAYOUT(soyokaze_limits_t, 376, 8);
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
OFFSET(soyokaze_limits_t, min_body_rate, 280);
OFFSET(soyokaze_limits_t, body_rate_grace, 288);
OFFSET(soyokaze_limits_t, zstd_level, 296);
OFFSET(soyokaze_limits_t, brotli_quality, 300);
OFFSET(soyokaze_limits_t, brotli_window, 304);
OFFSET(soyokaze_limits_t, deflate_level, 308);
OFFSET(soyokaze_limits_t, keepalive_interval, 312);
OFFSET(soyokaze_limits_t, keepalive_timeout, 320);
OFFSET(soyokaze_limits_t, h2_fair_share, 328);
OFFSET(soyokaze_limits_t, max_queued_datagrams, 332);
OFFSET(soyokaze_limits_t, max_datagram_size, 336);
OFFSET(soyokaze_limits_t, max_capsule_size, 344);
OFFSET(soyokaze_limits_t, websocket_deflate, 352);
OFFSET(soyokaze_limits_t, websocket_deflate_no_context_takeover, 353);
OFFSET(soyokaze_limits_t, h2_initial_window_size, 356);
OFFSET(soyokaze_limits_t, h2_max_send_frame_size, 360);
OFFSET(soyokaze_limits_t, disable_grease, 364);
OFFSET(soyokaze_limits_t, disable_content_codings, 365);
OFFSET(soyokaze_limits_t, h1_linger_timeout, 368);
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
LAYOUT(soyokaze_client_limits_t, 384, 8);
OFFSET(soyokaze_client_limits_t, message, 0);
OFFSET(soyokaze_client_limits_t, connection_timeout, 376);
LAYOUT(soyokaze_client_config_t, 320, 8);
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
OFFSET(soyokaze_client_config_t, total_timeout, 120);
OFFSET(soyokaze_client_config_t, identity, 128);
OFFSET(soyokaze_client_config_t, unix_sockets, 136);
OFFSET(soyokaze_client_config_t, unix_socket_count, 144);
OFFSET(soyokaze_client_config_t, proxy, 152);
OFFSET(soyokaze_client_config_t, no_proxy, 168);
OFFSET(soyokaze_client_config_t, proxy_from_environment, 184);
OFFSET(soyokaze_client_config_t, resolver, 192);
OFFSET(soyokaze_client_config_t, resolver_context, 200);
OFFSET(soyokaze_client_config_t, max_tls_sessions, 208);
OFFSET(soyokaze_client_config_t, disable_tls_resumption, 212);
OFFSET(soyokaze_client_config_t, disable_alt_svc, 213);
OFFSET(soyokaze_client_config_t, max_retries, 216);
OFFSET(soyokaze_client_config_t, retry_non_idempotent, 220);
OFFSET(soyokaze_client_config_t, retry_statuses, 224);
OFFSET(soyokaze_client_config_t, retry_status_count, 232);
OFFSET(soyokaze_client_config_t, retry_backoff, 240);
OFFSET(soyokaze_client_config_t, retry_max_backoff, 248);
OFFSET(soyokaze_client_config_t, retry_max_retry_after, 256);
OFFSET(soyokaze_client_config_t, credentials, 264);
OFFSET(soyokaze_client_config_t, credential_count, 272);
OFFSET(soyokaze_client_config_t, basic_over_plaintext, 280);
OFFSET(soyokaze_client_config_t, expect_timeout, 288);
OFFSET(soyokaze_client_config_t, redirect_policy, 296);
OFFSET(soyokaze_client_config_t, redirect_context, 304);
OFFSET(soyokaze_client_config_t, role, 312);
LAYOUT(soyokaze_origin_path_t, 32, 8);
OFFSET(soyokaze_origin_path_t, origin, 0);
OFFSET(soyokaze_origin_path_t, path, 16);
LAYOUT(soyokaze_origin_credentials_t, 48, 8);
OFFSET(soyokaze_origin_credentials_t, origin, 0);
OFFSET(soyokaze_origin_credentials_t, username, 16);
OFFSET(soyokaze_origin_credentials_t, password, 32);
LAYOUT(soyokaze_request_options_t, 16, 8);
OFFSET(soyokaze_request_options_t, timeout, 0);
OFFSET(soyokaze_request_options_t, total_timeout, 8);
LAYOUT(soyokaze_websocket_frame_head_t, 24, 8);
OFFSET(soyokaze_websocket_frame_head_t, fin, 0);
OFFSET(soyokaze_websocket_frame_head_t, opcode, 1);
OFFSET(soyokaze_websocket_frame_head_t, masked, 2);
OFFSET(soyokaze_websocket_frame_head_t, mask, 3);
OFFSET(soyokaze_websocket_frame_head_t, start, 8);
OFFSET(soyokaze_websocket_frame_head_t, length, 16);
LAYOUT(soyokaze_websocket_limits_t, 64, 8);
OFFSET(soyokaze_websocket_limits_t, max_message_size, 0);
OFFSET(soyokaze_websocket_limits_t, websocket_max_fragments, 8);
OFFSET(soyokaze_websocket_limits_t, websocket_linger_timeout, 16);
OFFSET(soyokaze_websocket_limits_t, read_timeout, 24);
OFFSET(soyokaze_websocket_limits_t, write_timeout, 32);
OFFSET(soyokaze_websocket_limits_t, read_chunk_size, 40);
OFFSET(soyokaze_websocket_limits_t, idle_capacity, 48);
OFFSET(soyokaze_websocket_limits_t, websocket_deflate, 56);
OFFSET(soyokaze_websocket_limits_t, websocket_deflate_no_context_takeover, 57);
OFFSET(soyokaze_websocket_limits_t, deflate_level, 60);
LAYOUT(soyokaze_handler_t, 80, 8);
OFFSET(soyokaze_handler_t, context, 0);
OFFSET(soyokaze_handler_t, on_request, 8);
OFFSET(soyokaze_handler_t, accept_websocket, 16);
OFFSET(soyokaze_handler_t, on_websocket, 24);
OFFSET(soyokaze_handler_t, websocket_any_origin, 32);
OFFSET(soyokaze_handler_t, on_connection, 40);
OFFSET(soyokaze_handler_t, accept_udp_proxy, 48);
OFFSET(soyokaze_handler_t, on_udp_proxy, 56);
OFFSET(soyokaze_handler_t, udp_proxy_template, 64);
LAYOUT(soyokaze_server_limits_t, 432, 8);
OFFSET(soyokaze_server_limits_t, message, 0);
OFFSET(soyokaze_server_limits_t, backlog, 376);
OFFSET(soyokaze_server_limits_t, max_connections, 380);
OFFSET(soyokaze_server_limits_t, max_connections_per_ip, 384);
OFFSET(soyokaze_server_limits_t, max_connection_rate, 392);
OFFSET(soyokaze_server_limits_t, rate_count, 400);
OFFSET(soyokaze_server_limits_t, max_connection_history, 408);
OFFSET(soyokaze_server_limits_t, worker_stack_size, 416);
OFFSET(soyokaze_server_limits_t, max_pending_handshakes_per_ip, 424);
LAYOUT(soyokaze_server_config_t, 232, 8);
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
OFFSET(soyokaze_server_config_t, shutdown_timeout, 152);
OFFSET(soyokaze_server_config_t, client_auth_roots, 160);
OFFSET(soyokaze_server_config_t, client_auth_root_count, 168);
OFFSET(soyokaze_server_config_t, client_auth_required, 176);
OFFSET(soyokaze_server_config_t, server_names, 184);
OFFSET(soyokaze_server_config_t, server_name_count, 192);
OFFSET(soyokaze_server_config_t, proxy_protocol, 200);
OFFSET(soyokaze_server_config_t, observer, 208);
OFFSET(soyokaze_server_config_t, omit_server_header, 224);
LAYOUT(soyokaze_observer_t, 16, 8);
OFFSET(soyokaze_observer_t, context, 0);
OFFSET(soyokaze_observer_t, on_event, 8);
LAYOUT(soyokaze_named_identity_t, 24, 8);
OFFSET(soyokaze_named_identity_t, name, 0);
OFFSET(soyokaze_named_identity_t, identity, 16);
LAYOUT(soyokaze_server_event_t, 144, 8);
OFFSET(soyokaze_server_event_t, kind, 0);
OFFSET(soyokaze_server_event_t, connection_id, 8);
OFFSET(soyokaze_server_event_t, client, 24);
OFFSET(soyokaze_server_event_t, version, 40);
OFFSET(soyokaze_server_event_t, stream_id, 48);
OFFSET(soyokaze_server_event_t, method, 56);
OFFSET(soyokaze_server_event_t, target, 64);
OFFSET(soyokaze_server_event_t, status_code, 80);
OFFSET(soyokaze_server_event_t, request_bytes, 88);
OFFSET(soyokaze_server_event_t, response_bytes, 96);
OFFSET(soyokaze_server_event_t, duration, 104);
OFFSET(soyokaze_server_event_t, error, 112);
OFFSET(soyokaze_server_event_t, method_name, 128);
LAYOUT(soyokaze_proxy_protocol_t, 32, 8);
OFFSET(soyokaze_proxy_protocol_t, sources, 0);
OFFSET(soyokaze_proxy_protocol_t, timeout, 8);
OFFSET(soyokaze_proxy_protocol_t, max_size, 16);
OFFSET(soyokaze_proxy_protocol_t, disable_v1, 24);
OFFSET(soyokaze_proxy_protocol_t, disable_v2, 25);
LAYOUT(soyokaze_multipart_limits_t, 24, 8);
OFFSET(soyokaze_multipart_limits_t, max_parts, 0);
OFFSET(soyokaze_multipart_limits_t, max_header_size, 4);
OFFSET(soyokaze_multipart_limits_t, max_part_size, 8);
OFFSET(soyokaze_multipart_limits_t, max_size, 16);
LAYOUT(soyokaze_multipart_event_t, 40, 8);
OFFSET(soyokaze_multipart_event_t, kind, 0);
OFFSET(soyokaze_multipart_event_t, headers, 8);
OFFSET(soyokaze_multipart_event_t, data, 16);
LAYOUT(soyokaze_h1_limits_t, 168, 8);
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
OFFSET(soyokaze_h1_limits_t, min_body_rate, 120);
OFFSET(soyokaze_h1_limits_t, body_rate_grace, 128);
OFFSET(soyokaze_h1_limits_t, zstd_level, 136);
OFFSET(soyokaze_h1_limits_t, brotli_quality, 140);
OFFSET(soyokaze_h1_limits_t, brotli_window, 144);
OFFSET(soyokaze_h1_limits_t, deflate_level, 148);
OFFSET(soyokaze_h1_limits_t, content_codings, 152);
OFFSET(soyokaze_h1_limits_t, linger_timeout, 160);
LAYOUT(soyokaze_h2_limits_t, 224, 8);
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
OFFSET(soyokaze_h2_limits_t, min_body_rate, 144);
OFFSET(soyokaze_h2_limits_t, body_rate_grace, 152);
OFFSET(soyokaze_h2_limits_t, zstd_level, 160);
OFFSET(soyokaze_h2_limits_t, brotli_quality, 164);
OFFSET(soyokaze_h2_limits_t, brotli_window, 168);
OFFSET(soyokaze_h2_limits_t, deflate_level, 172);
OFFSET(soyokaze_h2_limits_t, keepalive_interval, 176);
OFFSET(soyokaze_h2_limits_t, keepalive_timeout, 184);
OFFSET(soyokaze_h2_limits_t, fair_share, 192);
OFFSET(soyokaze_h2_limits_t, initial_window_size, 196);
OFFSET(soyokaze_h2_limits_t, max_send_frame_size, 200);
OFFSET(soyokaze_h2_limits_t, max_requests_per_connection, 208);
OFFSET(soyokaze_h2_limits_t, content_codings, 216);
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
OFFSET(soyokaze_h2_settings_t, no_rfc7540_priorities, 33);
LAYOUT(soyokaze_h3_limits_t, 216, 8);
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
OFFSET(soyokaze_h3_limits_t, min_body_rate, 152);
OFFSET(soyokaze_h3_limits_t, body_rate_grace, 160);
OFFSET(soyokaze_h3_limits_t, zstd_level, 168);
OFFSET(soyokaze_h3_limits_t, brotli_quality, 172);
OFFSET(soyokaze_h3_limits_t, brotli_window, 176);
OFFSET(soyokaze_h3_limits_t, deflate_level, 180);
OFFSET(soyokaze_h3_limits_t, keepalive_interval, 184);
OFFSET(soyokaze_h3_limits_t, keepalive_timeout, 192);
OFFSET(soyokaze_h3_limits_t, max_datagram_size, 200);
OFFSET(soyokaze_h3_limits_t, max_queued_datagrams, 208);
OFFSET(soyokaze_h3_limits_t, grease, 212);
OFFSET(soyokaze_h3_limits_t, content_codings, 213);
LAYOUT(soyokaze_h3_parameter_t, 16, 8);
OFFSET(soyokaze_h3_parameter_t, id, 0);
OFFSET(soyokaze_h3_parameter_t, value, 8);
LAYOUT(soyokaze_h3_settings_t, 32, 8);
OFFSET(soyokaze_h3_settings_t, qpack_max_table_capacity, 0);
OFFSET(soyokaze_h3_settings_t, qpack_blocked_streams, 8);
OFFSET(soyokaze_h3_settings_t, max_field_section_size, 16);
OFFSET(soyokaze_h3_settings_t, enable_connect_protocol, 24);
OFFSET(soyokaze_h3_settings_t, h3_datagram, 25);
LAYOUT(soyokaze_priority_t, 2, 1);
OFFSET(soyokaze_priority_t, urgency, 0);
OFFSET(soyokaze_priority_t, incremental, 1);
LAYOUT(soyokaze_encoder_settings_t, 16, 4);
OFFSET(soyokaze_encoder_settings_t, zstd_level, 0);
OFFSET(soyokaze_encoder_settings_t, brotli_quality, 4);
OFFSET(soyokaze_encoder_settings_t, brotli_window, 8);
OFFSET(soyokaze_encoder_settings_t, deflate_level, 12);
LAYOUT(soyokaze_huffman_symbol_t, 8, 4);
OFFSET(soyokaze_huffman_symbol_t, code, 0);
OFFSET(soyokaze_huffman_symbol_t, length, 4);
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

/* Field values are held as their octets (RFC 9110 §5.5): obs-text is kept,
 * the string accessors pass over a value that is not UTF-8, the bytes ones
 * see every value, and two values one octet apart stay apart. */
static void check_octets(void) {
    static const uint8_t first[] = {'c', 'a', 'f', 0xe9};
    static const uint8_t second[] = {'c', 'a', 'f', 0xe8};

    soyokaze_headers_t *headers = soyokaze_headers_new();
    assert(soyokaze_headers_append(headers, LIT("x-opaque"), first, sizeof(first)));
    assert(soyokaze_headers_append(headers, LIT("x-opaque"), second, sizeof(second)));

    assert(soyokaze_headers_get(headers, LIT("x-opaque")).data == NULL);
    assert(soyokaze_headers_get_all_count(headers, LIT("x-opaque")) == 0);
    soyokaze_slice_t got = soyokaze_headers_get_bytes(headers, LIT("x-opaque"));
    assert(got.len == sizeof(first) && memcmp(got.data, first, sizeof(first)) == 0);
    assert(soyokaze_headers_get_all_bytes_count(headers, LIT("x-opaque")) == 2);
    got = soyokaze_headers_get_all_bytes(headers, LIT("x-opaque"), 1);
    assert(got.len == sizeof(second) && memcmp(got.data, second, sizeof(second)) == 0);
    assert(soyokaze_headers_get_all_bytes(headers, LIT("x-opaque"), 2).data == NULL);
    soyokaze_headers_free(headers);

    soyokaze_octets_t *a = soyokaze_octets_from_slice(first, sizeof(first));
    soyokaze_octets_t *b = soyokaze_octets_from_slice(second, sizeof(second));
    assert(soyokaze_octets_len(a) == sizeof(first) && soyokaze_octets_is_inline(a));
    assert(soyokaze_octets_to_str(a).data == NULL);
    assert(!soyokaze_octets_equals(a, b) && soyokaze_octets_compare(a, b) > 0);
    soyokaze_buffer_t taken = soyokaze_octets_into_vec(a);
    assert(taken.len == sizeof(first) && memcmp(taken.data, first, sizeof(first)) == 0);
    soyokaze_buffer_free(taken);
    soyokaze_octets_free(b);

    /* CR, LF and NUL are never a field value, obs-text or not. */
    static const uint8_t bad[] = {0xff, '\r', '\n'};
    assert(soyokaze_h1_field_encode(LIT("x-opaque"), bad, sizeof(bad), SOYOKAZE_HEADER_CASE_LOWER).data == NULL);

    /* HPACK carries the octets through the table and back. */
    soyokaze_hpack_encoder_t *encoder = soyokaze_hpack_encoder_new();
    soyokaze_hpack_decoder_t *decoder = soyokaze_hpack_decoder_new();
    soyokaze_field_t field = {{(const uint8_t *)"x-opaque", 8}, {first, sizeof(first)}};
    for (int round = 0; round < 2; round++) {
        soyokaze_buffer_t block = soyokaze_hpack_encode(encoder, &field, 1);
        soyokaze_fields_t *decoded = NULL;
        assert(soyokaze_hpack_decode(decoder, block.data, block.len, &decoded, NULL) == SOYOKAZE_OK);
        soyokaze_slice_t value = soyokaze_fields_value(decoded, 0);
        assert(value.len == sizeof(first) && memcmp(value.data, first, sizeof(first)) == 0);
        soyokaze_fields_free(decoded);
        soyokaze_buffer_free(block);
    }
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

    /* Coding settings: every coding decodes to what was coded, at the
     * extremes of its range as at the defaults (RFC 9110 §8.4.1). */
    soyokaze_encoder_settings_t settings[3] = {soyokaze_encoder_settings_default(), soyokaze_encoder_settings_compact(), {-7, -1, 10, -1}};
    for (int i = 0; i < 3; i++) {
        for (int coding = SOYOKAZE_COMPRESSION_ZSTD; coding <= SOYOKAZE_COMPRESSION_DEFLATE; coding++) {
            soyokaze_buffer_t with = {NULL, 0, 0};
            assert(soyokaze_compression_encode_with((soyokaze_compression_t)coding, LIT("hello, soyokaze"), &settings[i], &with, NULL) == SOYOKAZE_OK);
            soyokaze_buffer_t back = {NULL, 0, 0};
            assert(soyokaze_compression_decode((soyokaze_compression_t)coding, with.data, with.len, 1024, &back, NULL) == SOYOKAZE_OK);
            assert(back.len == strlen("hello, soyokaze") && memcmp(back.data, "hello, soyokaze", back.len) == 0);
            soyokaze_buffer_free(back);
            soyokaze_buffer_free(with);
        }
    }

    /* The presets for small memory only lower what the defaults allow. */
    soyokaze_limits_t defaults = soyokaze_limits_default(), compact = soyokaze_limits_compact();
    assert(compact.max_message_size <= defaults.max_message_size);
    assert(compact.max_concurrent_streams <= defaults.max_concurrent_streams);
    assert(compact.max_connection_buffer_size <= defaults.max_connection_buffer_size);
    assert(soyokaze_server_limits_compact().max_connections <= soyokaze_server_limits_default().max_connections);
    assert(soyokaze_client_limits_compact().message.max_message_size == compact.max_message_size);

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
    assert(defaults.uds_mode == 0660 && defaults.reuseport && !defaults.disable_quic_retry && !defaults.omit_server_header);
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
    soyokaze_callback_count_seal(NULL);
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
    soyokaze_handler_t without = {NULL, NULL, NULL, NULL, false, NULL, NULL, NULL, {NULL, 0}};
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

/* ------------------------------------------------- digests, auth, proxy, ...
 * The hashes, HTTP authentication, proxies, Alt-Svc, server-sent events and
 * the built-in Public Suffix List, each checked against its specification. */

static bool same_slice(soyokaze_slice_t slice, const char *text) {
    return slice.data != NULL && slice.len == strlen(text) && (slice.len == 0 || memcmp(slice.data, text, slice.len) == 0);
}

static bool hex_is(soyokaze_buffer_t digest, const char *hex) {
    char text[129];
    bool fits = digest.len * 2 < sizeof(text);
    for (size_t index = 0; fits && index < digest.len; index++) {
        snprintf(text + index * 2, 3, "%02x", digest.data[index]);
    }
    bool equal = fits && digest.len * 2 == strlen(hex) && memcmp(text, hex, digest.len * 2) == 0;
    soyokaze_buffer_free(digest);
    return equal;
}

/* RFC 1321 §A.5's test suite, and FIPS 180-4's SHA-256 examples (NIST's
 * "abc", the two-block message, and one million 'a'). */
static void check_digests(void) {
    assert(soyokaze_md5_digest_size() == 16 && soyokaze_md5_block_size() == 64);
    assert(soyokaze_sha256_digest_size() == 32 && soyokaze_sha256_block_size() == 64);
    /* RFC 1321 §3.3 and FIPS 180-4 §5.3.3. */
    assert(soyokaze_md5_initial_state()[0] == 0x67452301 && soyokaze_md5_initial_state()[3] == 0x10325476);
    assert(soyokaze_md5_constants()[0] == 0xd76aa478 && soyokaze_md5_constants()[63] == 0xeb86d391);
    assert(soyokaze_sha256_initial_state()[0] == 0x6a09e667 && soyokaze_sha256_initial_state()[7] == 0x5be0cd19);
    assert(soyokaze_sha256_constants()[0] == 0x428a2f98 && soyokaze_sha256_constants()[63] == 0xc67178f2);

    assert(hex_is(soyokaze_md5(LIT("")), "d41d8cd98f00b204e9800998ecf8427e"));
    assert(hex_is(soyokaze_md5(NULL, 0), "d41d8cd98f00b204e9800998ecf8427e"));
    assert(hex_is(soyokaze_md5(LIT("a")), "0cc175b9c0f1b6a831c399e269772661"));
    assert(hex_is(soyokaze_md5(LIT("abc")), "900150983cd24fb0d6963f7d28e17f72"));
    assert(hex_is(soyokaze_md5(LIT("message digest")), "f96b697d7cb7938d525a2f31aaf161d0"));
    assert(hex_is(soyokaze_md5(LIT("abcdefghijklmnopqrstuvwxyz")), "c3fcd3d76192e4007dfb496cca67e13b"));
    assert(hex_is(soyokaze_md5(LIT("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")), "d174ab98d277d9f5a5611c2c9f419d9f"));
    assert(hex_is(soyokaze_md5(LIT("12345678901234567890123456789012345678901234567890123456789012345678901234567890")), "57edf4a22be3c955ac49da2e2107b67a"));

    assert(hex_is(soyokaze_sha256(LIT("abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    assert(hex_is(soyokaze_sha256(LIT("")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    assert(hex_is(soyokaze_sha256(LIT("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));

    /* Fed in pieces that straddle block boundaries, the hash is the same. */
    static uint8_t thousand[1000];
    memset(thousand, 'a', sizeof(thousand));
    soyokaze_sha256_t *sha = soyokaze_sha256_new();
    for (int round = 0; round < 1000; round++) {
        assert(soyokaze_sha256_update(sha, thousand, sizeof(thousand)));
    }
    soyokaze_buffer_t digest = {NULL, 0, 0};
    assert(soyokaze_sha256_finish(sha, &digest));
    assert(hex_is(digest, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));

    soyokaze_md5_t *md5 = soyokaze_md5_new();
    assert(soyokaze_md5_update(md5, LIT("message ")));
    assert(soyokaze_md5_update(md5, LIT("digest")));
    assert(!soyokaze_md5_update(NULL, LIT("x")));
    assert(!soyokaze_md5_compress(md5, LIT("too short for a block")));
    assert(soyokaze_md5_finish(md5, &digest));
    assert(hex_is(digest, "f96b697d7cb7938d525a2f31aaf161d0"));
    assert(!soyokaze_md5_finish(NULL, &digest));
    soyokaze_md5_free(NULL);
    soyokaze_sha256_free(soyokaze_sha256_new());
}

static const char *MUFASA_NONCE = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v";
static const char *MUFASA_CNONCE = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ";

/* The `response` an Authorization value carries, read back with the
 * challenge grammar (RFC 9110 §11.4: credentials share it). */
static bool answers_with(soyokaze_buffer_t value, const char *response) {
    soyokaze_challenges_t *list = soyokaze_challenges_parse(value.data, value.len);
    soyokaze_challenge_t *read = soyokaze_challenges_get(list, 0);
    bool equal = soyokaze_challenges_count(list) == 1 && same_slice(soyokaze_challenge_param(read, LIT("response")), response)
                 && same_slice(soyokaze_challenge_param(read, LIT("nc")), "00000001")
                 && same_slice(soyokaze_challenge_param(read, LIT("cnonce")), MUFASA_CNONCE)
                 && same_slice(soyokaze_challenge_param(read, LIT("username")), "Mufasa");
    soyokaze_challenge_free(read);
    soyokaze_challenges_free(list);
    soyokaze_buffer_free(value);
    return equal;
}

/* RFC 7617 §2 (Basic) and RFC 7616 §3.9.1 (Digest, SHA-256 and MD5). */
static void check_auth(void) {
    soyokaze_error_t *error = NULL;
    soyokaze_buffer_t value = {NULL, 0, 0};

    soyokaze_credentials_t *aladdin = soyokaze_credentials_new(LIT("Aladdin"), LIT("open sesame"));
    assert(soyokaze_credentials_basic(aladdin, &value, NULL) == SOYOKAZE_OK);
    assert(same(value, "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="));
    soyokaze_credentials_free(aladdin);

    /* RFC 7617 §2: a user-id containing a colon is invalid. */
    soyokaze_credentials_t *colon = soyokaze_credentials_new(LIT("a:b"), LIT("x"));
    assert(soyokaze_credentials_basic(colon, &value, &error) == SOYOKAZE_INVALID);
    assert(soyokaze_error_status(error) == SOYOKAZE_INVALID);
    soyokaze_error_free(error);
    error = NULL;
    soyokaze_credentials_free(colon);

    char field[512];
    snprintf(field, sizeof(field),
             "Digest realm=\"http-auth@example.org\", qop=\"auth, auth-int\", algorithm=SHA-256, nonce=\"%s\", "
             "opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\", "
             "Digest realm=\"http-auth@example.org\", qop=\"auth, auth-int\", algorithm=MD5, nonce=\"%s\", "
             "opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\"",
             MUFASA_NONCE, MUFASA_NONCE);

    soyokaze_challenges_t *list = soyokaze_challenges_parse(LIT(field));
    assert(soyokaze_challenges_count(list) == 2);
    soyokaze_challenge_t *sha = soyokaze_challenges_get(list, 0);
    soyokaze_challenge_t *md5 = soyokaze_challenges_get(list, 1);
    assert(soyokaze_challenges_get(list, 2) == NULL);
    soyokaze_challenges_free(list);

    /* RFC 9110 §11.1, §11.2: schemes and parameter names are
     * case-insensitive; quotes are removed from values. */
    assert(same_slice(soyokaze_challenge_scheme(sha), "digest"));
    assert(same_slice(soyokaze_challenge_param(sha, LIT("REALM")), "http-auth@example.org"));
    assert(soyokaze_challenge_token68(sha).data == NULL);

    /* RFC 7616 §3.7: SHA-256 is preferred over MD5. */
    const soyokaze_challenge_t *offered[2] = {md5, sha};
    size_t index = 99;
    assert(soyokaze_challenge_preferred(offered, 2, &index) && index == 1);

    soyokaze_credentials_t *mufasa = soyokaze_credentials_new(LIT("Mufasa"), LIT("Circle of Life"));
    soyokaze_digest_t *digest = NULL;
    assert(soyokaze_digest_from_challenge(sha, &digest, NULL) == SOYOKAZE_OK);
    assert(soyokaze_digest_algorithm(digest) == SOYOKAZE_DIGEST_SHA256);
    assert(same_slice(soyokaze_digest_nonce(digest), MUFASA_NONCE));
    assert(soyokaze_digest_qop_count(digest) == 2 && same_slice(soyokaze_digest_qop(digest, 1), "auth-int"));
    assert(soyokaze_digest_authorization(digest, mufasa, LIT("GET"), LIT("/dir/index.html"), 1, LIT(MUFASA_CNONCE), &value, NULL) == SOYOKAZE_OK);
    assert(answers_with(value, "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1"));
    /* RFC 7616 §3.4: nc counts from 1. */
    assert(soyokaze_digest_authorization(digest, mufasa, LIT("GET"), LIT("/"), 0, LIT(MUFASA_CNONCE), &value, NULL) == SOYOKAZE_INVALID);
    soyokaze_digest_free(digest);

    assert(soyokaze_digest_from_challenge(md5, &digest, NULL) == SOYOKAZE_OK);
    assert(soyokaze_digest_authorization(digest, mufasa, LIT("GET"), LIT("/dir/index.html"), 1, LIT(MUFASA_CNONCE), &value, NULL) == SOYOKAZE_OK);
    assert(answers_with(value, "8ca523f5e9506fed4657c9700eebdbec"));
    soyokaze_digest_free(digest);

    /* A Basic challenge is not a Digest one. */
    soyokaze_challenge_t *basic = soyokaze_challenge_new(LIT("basic"), NULL, 0);
    assert(soyokaze_challenge_append_param(basic, LIT("realm"), LIT("WallyWorld")));
    assert(soyokaze_digest_from_challenge(basic, &digest, NULL) == SOYOKAZE_INVALID);
    soyokaze_challenge_free(basic);

    /* RFC 7616 §3.4: the client nonce is an ASCII-only string. */
    assert(soyokaze_digest_cnonce(&value, NULL) == SOYOKAZE_OK);
    assert(value.len == soyokaze_digest_cnonce_size() * 2);
    soyokaze_buffer_free(value);

    /* RFC 7616 §6.1: the names compare case-insensitively. */
    assert(soyokaze_digest_algorithm_parse(LIT("sha-256-SESS")) == SOYOKAZE_DIGEST_SHA256_SESS);
    assert(soyokaze_digest_algorithm_parse(LIT("SHA-512-256")) == -1);
    assert(soyokaze_digest_algorithm_is_session(SOYOKAZE_DIGEST_MD5_SESS));
    assert(soyokaze_digest_algorithm_name((soyokaze_digest_algorithm_t)7).data == NULL);
    soyokaze_slice_t parts[3] = {{(const uint8_t *)"Mufasa", 6}, {(const uint8_t *)"http-auth@example.org", 21}, {(const uint8_t *)"Circle of Life", 14}};
    soyokaze_buffer_t ha1 = soyokaze_digest_algorithm_digest(SOYOKAZE_DIGEST_MD5, parts, 3);
    /* H(A1) of the RFC 7616 §3.9.1 MD5 example, as `md5 -s` computes it. */
    assert(same(ha1, "3d78807defe7de2157e2b0b6573a855f"));

    soyokaze_credentials_free(mufasa);
    soyokaze_challenge_free(sha);
    soyokaze_challenge_free(md5);
}

static bool lookup_pairs(void *context, const uint8_t *name, size_t name_len, soyokaze_slice_t *value) {
    const char *const *pairs = (const char *const *)context;
    for (size_t index = 0; pairs[index] != NULL; index += 2) {
        if (strlen(pairs[index]) == name_len && memcmp(pairs[index], name, name_len) == 0) {
            value->data = (const uint8_t *)pairs[index + 1];
            value->len = strlen(pairs[index + 1]);
            return true;
        }
    }
    return false;
}

static void check_proxy(void) {
    soyokaze_error_t *error = NULL;
    soyokaze_proxy_t *proxy = NULL;

    /* RFC 3986 §3.2.1: the userinfo is percent-decoded. */
    assert(soyokaze_proxy_parse(LIT("http://Aladdin:open%20sesame@proxy.example:3128"), &proxy, NULL) == SOYOKAZE_OK);
    assert(soyokaze_proxy_scheme(proxy) == SOYOKAZE_PROXY_HTTP);
    assert(same_slice(soyokaze_proxy_host(proxy), "proxy.example") && soyokaze_proxy_port(proxy) == 3128);
    assert(same_slice(soyokaze_proxy_credentials_password(soyokaze_proxy_credentials(proxy)), "open sesame"));
    /* RFC 7617 §2's example. */
    assert(same(soyokaze_proxy_authorization(proxy), "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="));
    soyokaze_proxy_free(proxy);

    /* RFC 3986 §3.2.2: an IPv6 host goes in brackets and is held without. */
    assert(soyokaze_proxy_parse(LIT("socks5h://[::1]:9050"), &proxy, NULL) == SOYOKAZE_OK);
    assert(same_slice(soyokaze_proxy_host(proxy), "::1") && soyokaze_proxy_credentials(proxy) == NULL);
    assert(soyokaze_proxy_authorization(proxy).data == NULL);
    soyokaze_proxy_free(proxy);

    assert(soyokaze_proxy_parse(LIT("ftp://proxy.example"), &proxy, &error) == SOYOKAZE_INVALID);
    soyokaze_error_free(error);
    error = NULL;

    assert(soyokaze_proxy_scheme_default_port(SOYOKAZE_PROXY_HTTPS) == 443);
    assert(soyokaze_proxy_scheme_from_name(LIT("SOCKS5")) == SOYOKAZE_PROXY_SOCKS5);
    assert(!soyokaze_proxy_scheme_resolves_remotely(SOYOKAZE_PROXY_SOCKS5));

    soyokaze_proxy_target_t *target = NULL;
    assert(soyokaze_proxy_target_parse(LIT("2001:db8::1"), &target, NULL) == SOYOKAZE_OK);
    assert(soyokaze_proxy_target_is_ip(target));
    /* RFC 9112 §3.2.3 authority-form, RFC 3986 §3.2.2 brackets. */
    assert(same(soyokaze_proxy_target_authority(target, 443), "[2001:db8::1]:443"));
    soyokaze_proxy_target_free(target);
    assert(soyokaze_proxy_target_parse(LIT("evil\r\nhost"), &target, NULL) == SOYOKAZE_INVALID);
    uint16_t port = 0;
    assert(soyokaze_proxy_target_parse_port(LIT("65535"), &port) && port == 65535);
    assert(!soyokaze_proxy_target_parse_port(LIT("0"), &port));

    const char *pairs[] = {"http_proxy", "http://proxy.example:3128", "HTTP_PROXY", "http://attacker.example",
                           "https_proxy", "socks5h://tunnel.example", "no_proxy", "internal.example, 10.0.0.0/8",
                           NULL};
    soyokaze_proxy_environment_t *environment = NULL;
    assert(soyokaze_proxy_environment_from_lookup(lookup_pairs, (void *)pairs, &environment, NULL) == SOYOKAZE_OK);
    const soyokaze_proxy_t *chosen = soyokaze_proxy_environment_select(environment, LIT("http"), LIT("www.example"), 80);
    assert(chosen != NULL && same_slice(soyokaze_proxy_host(chosen), "proxy.example"));
    chosen = soyokaze_proxy_environment_select(environment, LIT("wss"), LIT("www.example"), 443);
    assert(chosen != NULL && soyokaze_proxy_scheme(chosen) == SOYOKAZE_PROXY_SOCKS5H);
    assert(soyokaze_proxy_environment_select(environment, LIT("http"), LIT("a.internal.example"), 80) == NULL);
    assert(soyokaze_proxy_environment_select(environment, LIT("http"), LIT("10.1.2.3"), 80) == NULL);
    assert(soyokaze_no_proxy_count(soyokaze_proxy_environment_no_proxy(environment)) == 2);
    soyokaze_proxy_environment_free(environment);

    const char *broken[] = {"https_proxy", "ftp://nowhere", NULL};
    assert(soyokaze_proxy_environment_from_lookup(lookup_pairs, (void *)broken, &environment, &error) == SOYOKAZE_INVALID);
    soyokaze_error_free(error);
    assert(soyokaze_proxy_environment_from_lookup(NULL, NULL, &environment, NULL) == SOYOKAZE_INVALID);
    assert(same_slice(soyokaze_proxy_environment_variable(0, 0), "http_proxy"));
    assert(soyokaze_proxy_environment_variable(0, 1).data == NULL);

    soyokaze_no_proxy_t *list = soyokaze_no_proxy_parse(LIT("example.com, [::1]:8080, *"));
    assert(soyokaze_no_proxy_count(list) == 3);
    assert(soyokaze_no_proxy_matches(list, LIT("anything.test"), 1));
    soyokaze_no_proxy_free(list);
    list = soyokaze_no_proxy_parse(LIT("example.com"));
    assert(soyokaze_no_proxy_matches(list, LIT("a.example.com"), 80));
    assert(!soyokaze_no_proxy_matches(list, LIT("badexample.com"), 80));
    soyokaze_no_proxy_free(list);
}

/* RFC 7838 §3 and §3.1. */
static void check_altsvc(void) {
    soyokaze_altsvc_t *field = NULL;
    assert(soyokaze_altsvc_parse(LIT("h2=\"alt.example.com:8000\", h2=\":443\""), &field, NULL) == SOYOKAZE_OK);
    assert(!soyokaze_altsvc_is_clear(field) && soyokaze_altsvc_count(field) == 2);
    const soyokaze_alt_service_t *first = soyokaze_altsvc_get(field, 0);
    assert(same_slice(soyokaze_alt_service_protocol(first), "h2"));
    assert(same_slice(soyokaze_alt_service_host(first), "alt.example.com") && soyokaze_alt_service_port(first) == 8000);
    /* §3.1: ma defaults to 86400. */
    assert(soyokaze_alt_service_max_age(first) == 86400 && soyokaze_alt_service_default_max_age() == 86400);
    assert(soyokaze_alt_service_host(soyokaze_altsvc_get(field, 1)).data == NULL);
    assert(soyokaze_altsvc_get(field, 2) == NULL);

    /* RFC 7838 §3.1: 24 hours unless stated, less the response's age. */
    soyokaze_altsvc_t *stale = NULL;
    assert(soyokaze_altsvc_parse(LIT("h2=\":443\", h2=\":8443\"; ma=10"), &stale, NULL) == SOYOKAZE_OK);
    assert(soyokaze_altsvc_aged(stale, 60));
    assert(soyokaze_alt_service_max_age(soyokaze_altsvc_get(stale, 0)) == 86340);
    assert(soyokaze_alt_service_max_age(soyokaze_altsvc_get(stale, 1)) == 0);
    assert(!soyokaze_altsvc_aged(NULL, 60));
    soyokaze_altsvc_free(stale);

    soyokaze_altsvc_cache_t *cache = soyokaze_altsvc_cache_new(NULL);
    assert(soyokaze_altsvc_cache_learn(cache, LIT("https://example.com:443"), field));
    assert(soyokaze_altsvc_cache_len(cache) == 1);
    soyokaze_alt_service_t *found = soyokaze_altsvc_cache_lookup(cache, LIT("https://example.com:443"), LIT("h2"));
    assert(found != NULL && soyokaze_alt_service_port(found) == 8000);
    /* §2.4: a failed alternative is forgotten, and the next is tried. */
    assert(soyokaze_altsvc_cache_forget(cache, LIT("https://example.com:443"), found));
    soyokaze_alt_service_free(found);
    found = soyokaze_altsvc_cache_lookup(cache, LIT("https://example.com:443"), LIT("h2"));
    assert(found != NULL && soyokaze_alt_service_port(found) == 443);
    soyokaze_alt_service_free(found);
    assert(soyokaze_altsvc_cache_lookup(cache, LIT("https://example.com:443"), LIT("h3")) == NULL);
    soyokaze_altsvc_free(field);

    /* §3.1: only persist=1 survives a change of network. */
    assert(soyokaze_altsvc_parse(LIT("h3=\":443\"; ma=2592000; persist=1"), &field, NULL) == SOYOKAZE_OK);
    assert(soyokaze_alt_service_persist(soyokaze_altsvc_get(field, 0)));
    assert(soyokaze_altsvc_cache_learn(cache, LIT("https://persist.example:443"), field));
    soyokaze_altsvc_free(field);
    soyokaze_altsvc_cache_network_changed(cache);
    assert(soyokaze_altsvc_cache_len(cache) == 1);

    /* §3: `clear` withdraws every alternative, and stands alone. */
    soyokaze_altsvc_t *clear = soyokaze_altsvc_new_clear();
    assert(soyokaze_altsvc_cache_learn(cache, LIT("https://persist.example:443"), clear));
    assert(soyokaze_altsvc_cache_len(cache) == 0);
    soyokaze_altsvc_free(clear);
    soyokaze_error_t *error = NULL;
    assert(soyokaze_altsvc_parse(LIT("clear, h2=\":443\""), &field, &error) == SOYOKAZE_PROTOCOL);
    soyokaze_error_free(error);

    /* §3: the protocol id is percent-decoded. */
    soyokaze_alt_service_t *odd = soyokaze_alt_service_parse(LIT("w%3Dx%3Ay#z=\":443\""));
    assert(odd != NULL && same_slice(soyokaze_alt_service_protocol(odd), "w=x:y#z"));
    soyokaze_alt_service_free(odd);

    soyokaze_altsvc_limits_t limits = soyokaze_altsvc_limits_default();
    assert(limits.max_origins > 0 && limits.max_per_origin > 0);
    limits.max_origins = 0;
    soyokaze_altsvc_cache_t *none = soyokaze_altsvc_cache_new(&limits);
    assert(soyokaze_altsvc_cache_limits(none).max_origins == 0);
    soyokaze_altsvc_cache_free(none);
    soyokaze_altsvc_cache_free(cache);
}

static bool event_is(soyokaze_event_t *event, const char *type, const char *data, const char *id) {
    bool equal = event != NULL && same_slice(soyokaze_event_type(event), type) && same_slice(soyokaze_event_data(event), data)
                 && same_slice(soyokaze_event_id(event), id);
    soyokaze_event_free(event);
    return equal;
}

/* The HTML Living Standard §9.2.6 examples. */
static void check_sse(void) {
    assert(same_slice(soyokaze_event_stream_media_type(), "text/event-stream"));

    soyokaze_event_stream_t *stream = soyokaze_event_stream_new(NULL);
    soyokaze_event_t *event = NULL;
    /* The stock example, split mid-line and mid-CRLF. */
    assert(soyokaze_event_stream_push(stream, LIT("data: YHOO\r\ndata: +2\r"), NULL) == SOYOKAZE_OK);
    assert(soyokaze_event_stream_next_event(stream, &event, NULL) == SOYOKAZE_OK && event == NULL);
    assert(soyokaze_event_stream_push(stream, LIT("\ndata: 10\r\n\r\n"), NULL) == SOYOKAZE_OK);
    assert(soyokaze_event_stream_next_event(stream, &event, NULL) == SOYOKAZE_OK);
    assert(event_is(event, "message", "YHOO\n+2\n10", ""));

    /* The id example: the ID carries over, and an empty `id` clears it. */
    assert(soyokaze_event_stream_push(stream, LIT(": test stream\n\ndata: first event\nid: 1\n\ndata:second event\nid\n\ndata:  third event\n\n"), NULL) == SOYOKAZE_OK);
    assert(soyokaze_event_stream_next_event(stream, &event, NULL) == SOYOKAZE_OK);
    assert(event_is(event, "message", "first event", "1"));
    assert(same_slice(soyokaze_event_stream_last_event_id(stream), "1"));
    assert(soyokaze_event_stream_next_event(stream, &event, NULL) == SOYOKAZE_OK);
    assert(event_is(event, "message", "second event", ""));
    assert(soyokaze_event_stream_next_event(stream, &event, NULL) == SOYOKAZE_OK);
    assert(event_is(event, "message", " third event", ""));

    uint64_t retry = 0;
    assert(!soyokaze_event_stream_retry(stream, &retry));
    assert(soyokaze_event_stream_push(stream, LIT("retry: 1500\nevent: add\ndata: 73857293\n\ndata"), NULL) == SOYOKAZE_OK);
    assert(soyokaze_event_stream_next_event(stream, &event, NULL) == SOYOKAZE_OK);
    assert(event_is(event, "add", "73857293", ""));
    assert(soyokaze_event_stream_retry(stream, &retry) && retry == 1500);

    /* At the end of the body, an event without its blank line is dropped. */
    soyokaze_event_stream_finish(stream);
    assert(soyokaze_event_stream_next_event(stream, &event, NULL) == SOYOKAZE_OK && event == NULL);
    assert(soyokaze_event_stream_push(stream, LIT("data: late\n\n"), NULL) == SOYOKAZE_INVALID);
    soyokaze_event_stream_free(stream);

    soyokaze_event_limits_t limits = soyokaze_event_limits_default();
    limits.max_line = 4;
    stream = soyokaze_event_stream_new(&limits);
    assert(soyokaze_event_stream_push(stream, LIT("data: too long\n\n"), NULL) == SOYOKAZE_OK);
    assert(soyokaze_event_stream_next_event(stream, &event, NULL) == SOYOKAZE_LIMIT);
    soyokaze_event_stream_free(stream);
}

/* The Public Suffix List's own examples (its test file, checkPublicSuffix). */
static void check_bundled_suffixes(void) {
    if (!soyokaze_bundled_suffixes_available()) {
        assert(soyokaze_bundled_suffixes_source().len == 0);
        return;
    }
    assert(soyokaze_bundled_suffixes_date().len == 10);
    assert(soyokaze_bundled_suffixes_sha256().len == 64);
    assert(same_slice(soyokaze_bundled_suffixes_public_suffix(LIT("www.example.co.uk")), "co.uk"));
    assert(soyokaze_bundled_suffixes_is_public_suffix(LIT("co.uk")));
    assert(!soyokaze_bundled_suffixes_is_public_suffix(LIT("example.co.uk")));
    /* `*.ck` with the exception `!www.ck`. */
    assert(soyokaze_bundled_suffixes_is_public_suffix(LIT("test.ck")));
    assert(same_slice(soyokaze_bundled_suffixes_public_suffix(LIT("www.ck")), "ck"));
    assert(soyokaze_bundled_suffixes_public_suffix(NULL, 0).data == NULL);
}

/* Resolves the one name the client tests use to the loopback address, and
 * refuses every other name, so nothing reaches past this machine. */
static int64_t resolve_loopback(void *context, const uint8_t *host, size_t host_len, uint16_t port,
                                uint8_t *out, size_t out_capacity) {
    (void)port;
    int *calls = context;
    *calls += 1;
    static const char NAME[] = "loopback.test";
    if (host_len != sizeof(NAME) - 1 || memcmp(host, NAME, host_len) != 0 || out_capacity < 9) {
        return -1;
    }
    memcpy(out, "127.0.0.1", 9);
    return 9;
}

static bool refuse_redirects(void *context, const soyokaze_url_t *from, const soyokaze_url_t *to,
                             uint16_t status, int32_t method, uint32_t hop) {
    (void)context; (void)from; (void)to; (void)status; (void)method; (void)hop;
    return false;
}

/* The client fields added after 0.8.1: zero keeps every default, and what
 * cannot be honoured is refused when the client is built, not when it is
 * first used. */
static void check_client_features(void) {
    soyokaze_client_config_t config = soyokaze_client_config_default();
    assert(config.identity == NULL && config.unix_sockets == NULL && config.unix_socket_count == 0);
    assert(config.proxy.data == NULL && config.no_proxy.data == NULL && !config.proxy_from_environment);
    assert(config.resolver == NULL && config.redirect_policy == NULL);
    assert(!config.disable_tls_resumption && !config.disable_alt_svc);
    assert(config.max_retries == 0 && !config.retry_non_idempotent && config.retry_statuses == NULL);
    assert(config.credentials == NULL && !config.basic_over_plaintext);

    const soyokaze_origin_path_t sockets[] = {{{(const uint8_t *)"http://local.test", 17}, {(const uint8_t *)"/tmp/none.sock", 14}}};
    const soyokaze_origin_credentials_t credentials[] = {
        {{(const uint8_t *)"https://example.test", 20}, {(const uint8_t *)"Mufasa", 6}, {(const uint8_t *)"Circle of Life", 14}}};
    const uint16_t statuses[] = {503};
    config.unix_sockets = sockets;
    config.unix_socket_count = 1;
    config.credentials = credentials;
    config.credential_count = 1;
    config.retry_statuses = statuses;
    config.retry_status_count = 1;
    config.max_retries = 2;
    config.retry_backoff = -1.0;
    config.expect_timeout = 0.5;
    config.proxy = (soyokaze_slice_t){(const uint8_t *)"socks5h://user:pass@127.0.0.1:1080", 34};
    config.no_proxy = (soyokaze_slice_t){(const uint8_t *)"localhost, .test", 16};
    config.max_tls_sessions = 4;
    soyokaze_client_t *client = soyokaze_client_new(&config);
    assert(client != NULL);
    assert(soyokaze_client_alternative_count(client) == 0);
    soyokaze_client_clear_alternatives(client);
    soyokaze_client_network_changed(client);
    soyokaze_client_free(client);

    /* A proxy that is not a proxy URL is refused rather than ignored, which
     * would send the request direct. */
    config.proxy = (soyokaze_slice_t){(const uint8_t *)"ftp://127.0.0.1", 15};
    assert(soyokaze_client_new(&config) == NULL);
    config.proxy = (soyokaze_slice_t){NULL, 0};

    assert(soyokaze_client_alternative_count(NULL) == 0);
    soyokaze_client_clear_alternatives(NULL);
    soyokaze_client_network_changed(NULL);
    assert(soyokaze_websocket_subprotocol(NULL).data == NULL);
    assert(soyokaze_message_informational_count(NULL) == 0);
    assert(soyokaze_message_informational_at(NULL, 0) == NULL);
    assert(soyokaze_message_peer_certificate(NULL).data == NULL);

    /* A server that requires a client certificate needs roots to check it
     * against; without them it would refuse every client. */
    soyokaze_server_config_t server = soyokaze_server_config_default();
    assert(server.client_auth_roots == NULL && server.client_auth_root_count == 0 && !server.client_auth_required);
    server.client_auth_required = true;
    assert(soyokaze_server_new(&server) == NULL);
}

/* A resolver callback and a redirect policy, through a server on this
 * machine. */
static void check_client_callbacks(soyokaze_runtime_t *runtime, uint16_t bound) {
    int calls = 0;
    soyokaze_client_config_t config = soyokaze_client_config_default();
    config.resolver = resolve_loopback;
    config.resolver_context = &calls;
    config.redirect_policy = refuse_redirects;
    config.max_redirects = 5;
    soyokaze_client_t *client = soyokaze_client_new(&config);
    assert(client != NULL);

    char url[64];
    snprintf(url, sizeof(url), "http://loopback.test:%u/hello", bound);
    soyokaze_message_t *request = soyokaze_request_new(SOYOKAZE_GET, LIT(url));
    soyokaze_message_t *response = NULL;
    soyokaze_error_t *error = NULL;
    assert(soyokaze_client_send(runtime, client, request, &response, &error) == SOYOKAZE_OK);
    assert(calls == 1);
    assert(soyokaze_message_status_code(response) == 200);
    assert(soyokaze_message_informational_count(response) == 0);
    assert(soyokaze_message_informational_at(response, 0) == NULL);
    assert(soyokaze_message_peer_certificate(response).data == NULL);
    soyokaze_message_free(response);

    /* A name the resolver refuses fails the request, and nothing falls back
     * to the platform's resolver. */
    snprintf(url, sizeof(url), "http://elsewhere.test:%u/hello", bound);
    request = soyokaze_request_new(SOYOKAZE_GET, LIT(url));
    response = NULL;
    assert(soyokaze_client_send(runtime, client, request, &response, &error) != SOYOKAZE_OK);
    assert(response == NULL);
    soyokaze_error_free(error);
    soyokaze_client_free(client);
}

/* What was added after 2.0.0, and what a decoder says of input cut short. */
static void check_boundaries(soyokaze_runtime_t *runtime, uint16_t bound) {
    /* No more octets is no failure: an uninitialised pointer becomes NULL,
     * which may be freed. */
    soyokaze_error_t *error = (soyokaze_error_t *)(uintptr_t)0x4141;
    soyokaze_websocket_frame_head_t head;
    size_t read = 1;
    assert(soyokaze_websocket_frame_head((const uint8_t *)"\x81", 1, &head, &error) == SOYOKAZE_CLOSED);
    assert(error == NULL);
    error = (soyokaze_error_t *)(uintptr_t)0x4141;
    soyokaze_h2_frame_t *frame = NULL;
    assert(soyokaze_h2_frame_decode((const uint8_t *)"\0\0", 2, 16384, &frame, &read, &error) == SOYOKAZE_CLOSED);
    assert(error == NULL && frame == NULL && read == 0);
    soyokaze_error_free(error);

    /* A whole field section at once, from a message only read. */
    soyokaze_message_t *message = soyokaze_message_response(200, SOYOKAZE_HTTP_1_1);
    assert(soyokaze_message_append_header(message, LIT("X-One"), LIT("1")));
    assert(soyokaze_message_append_header(message, LIT("x-two"), OPAQUE, sizeof(OPAQUE)));
    soyokaze_field_t fields[3];
    memset(fields, 0, sizeof(fields));
    assert(soyokaze_message_fields(message, false, fields, 3) == 2);
    assert(same_slice(fields[0].name, "x-one") && same_slice(fields[0].value, "1"));
    assert(fields[1].value.len == sizeof(OPAQUE) && memcmp(fields[1].value.data, OPAQUE, sizeof(OPAQUE)) == 0);
    assert(fields[2].name.data == NULL);
    assert(soyokaze_message_fields(message, false, NULL, 0) == 2);
    assert(soyokaze_message_fields(message, true, fields, 3) == 0);
    soyokaze_message_free(message);

    /* An interrupter outlives the connection the handshake consumes. */
    soyokaze_client_config_t config = soyokaze_client_config_default();
    int32_t version = SOYOKAZE_HTTP_1_1;
    config.versions = &version;
    config.version_count = 1;
    config.secure = false;
    soyokaze_client_t *client = soyokaze_client_new(&config);
    soyokaze_port_t port = {.kind = SOYOKAZE_PORT_TCP, .number = bound};
    soyokaze_connection_t *connection = NULL;
    assert(soyokaze_client_connect(runtime, client, LIT("127.0.0.1"), &port, &connection, &error) == SOYOKAZE_OK);
    soyokaze_interrupter_t *interrupter = soyokaze_connection_interrupter(connection);
    assert(interrupter != NULL && soyokaze_connection_interrupter(NULL) == NULL);
    soyokaze_interrupter_raise(interrupter);
    soyokaze_websocket_t *socket = NULL;
    assert(soyokaze_connection_open_websocket(runtime, connection, LIT("x"), LIT("/"), NULL, &socket, NULL) == SOYOKAZE_CLOSED);
    soyokaze_interrupter_raise(interrupter);
    soyokaze_interrupter_raise(NULL);
    soyokaze_interrupter_free(interrupter);
    soyokaze_client_free(client);

    soyokaze_runtime_t *small = soyokaze_runtime_new_with(1, 2);
    assert(small != NULL);
    soyokaze_runtime_free(small);
    assert(soyokaze_server_run_with(NULL, NULL, NULL, 0, 1, 0, NULL, NULL) == SOYOKAZE_INVALID);
}

/* ------------------------------------------------- what a server offers */

/* Forwarded (RFC 7239), the PROXY protocol, forms (RFC 7578) and multiple
 * ranges (RFC 9110 §14), as the parsers read them. */
static void check_server_parsers(void) {
    soyokaze_error_t *error = NULL;

    /* RFC 7239 §4: elements separated by commas, pairs by semicolons, and
     * an IPv6 node quoted. */
    soyokaze_forwarded_t *forwarded = NULL;
    assert(soyokaze_forwarded_parse(LIT("for=192.0.2.60;proto=http;by=203.0.113.43, For=\"[2001:db8::17]:4711\""), 0, &forwarded, &error) == SOYOKAZE_OK);
    assert(soyokaze_forwarded_count(forwarded) == 2);
    assert(same_slice(soyokaze_forwarded_parameter(forwarded, 0, 1), "192.0.2.60"));
    assert(same_slice(soyokaze_forwarded_parameter(forwarded, 0, 0), "203.0.113.43"));
    assert(same_slice(soyokaze_forwarded_parameter(forwarded, 0, 3), "http"));
    assert(soyokaze_forwarded_parameter(forwarded, 0, 2).data == NULL);
    assert(same_slice(soyokaze_forwarded_parameter(forwarded, 1, 1), "[2001:db8::17]:4711"));
    assert(soyokaze_forwarded_parameter(forwarded, 2, 1).data == NULL);
    soyokaze_forwarded_free(forwarded);
    assert(soyokaze_forwarded_parse(LIT("for=1;for=2"), 0, &forwarded, &error) == SOYOKAZE_PROTOCOL);
    soyokaze_error_free(error);
    error = NULL;

    soyokaze_slice_t networks[] = {{(const uint8_t *)"10.0.0.0/8", 10}, {(const uint8_t *)"::1", 3}};
    soyokaze_trusted_proxies_t *proxies = NULL;
    assert(soyokaze_trusted_proxies_new(networks, 2, false, &proxies, &error) == SOYOKAZE_OK);
    assert(soyokaze_trusted_proxies_trusts(proxies, LIT("10.1.2.3")));
    assert(soyokaze_trusted_proxies_trusts(proxies, LIT("::1")));
    assert(!soyokaze_trusted_proxies_trusts(proxies, LIT("11.0.0.1")));
    assert(!soyokaze_trusted_proxies_trusts(proxies, NULL, 0));
    assert(soyokaze_trusted_proxies_set_fields(proxies, SOYOKAZE_FORWARDING_FORWARDED));
    assert(soyokaze_trusted_proxies_set_fields(proxies, SOYOKAZE_FORWARDING_X_FORWARDED));
    assert(!soyokaze_trusted_proxies_set_fields(proxies, 2));
    assert(!soyokaze_trusted_proxies_set_fields(NULL, SOYOKAZE_FORWARDING_FORWARDED));
    soyokaze_trusted_proxies_free(proxies);
    soyokaze_slice_t broken[] = {{(const uint8_t *)"not an address", 14}};
    assert(soyokaze_trusted_proxies_new(broken, 1, false, &proxies, &error) != SOYOKAZE_OK);
    soyokaze_error_free(error);
    error = NULL;

    /* PROXY protocol §2.1 and §2.2: the text form, and the binary one with
     * its signature, version and family octets. */
    soyokaze_proxy_header_t *header = NULL;
    size_t used = 0;
    assert(soyokaze_proxy_header_parse(LIT("PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\nGET"), 0, &header, &used, &error) == SOYOKAZE_OK);
    assert(header != NULL && used == 45);
    assert(soyokaze_proxy_header_version(header) == 1 && soyokaze_proxy_header_relayed(header));
    assert(same(soyokaze_proxy_header_source(header), "192.0.2.1:56324"));
    assert(same(soyokaze_proxy_header_destination(header), "198.51.100.1:443"));
    soyokaze_proxy_header_free(header);
    assert(soyokaze_proxy_header_parse(LIT("PROXY TCP4 192"), 0, &header, &used, &error) == SOYOKAZE_OK);
    assert(header == NULL && used == 0);

    assert(soyokaze_proxy_header_new(LIT("[2001:db8::1]:56324"), LIT("[2001:db8::2]:443"), &header, &error) == SOYOKAZE_OK);
    assert(soyokaze_proxy_header_add_tlv(header, 0x01, LIT("h2")) == SOYOKAZE_OK);
    soyokaze_buffer_t encoded = {NULL, 0, 0};
    assert(soyokaze_proxy_header_encode(header, 2, &encoded, &error) == SOYOKAZE_OK);
    assert(encoded.len > 16 && memcmp(encoded.data, "\r\n\r\n\0\r\nQUIT\n", 12) == 0);
    assert(encoded.data[12] == 0x21 && encoded.data[13] == 0x21);
    soyokaze_proxy_header_free(header);
    assert(soyokaze_proxy_header_parse(encoded.data, encoded.len, 0, &header, &used, &error) == SOYOKAZE_OK);
    assert(used == encoded.len && soyokaze_proxy_header_tlv_count(header) == 1);
    assert(soyokaze_proxy_header_tlv_type(header, 0) == 0x01 && same_slice(soyokaze_proxy_header_tlv_value(header, 0), "h2"));
    assert(soyokaze_proxy_header_tlv_type(header, 1) == -1);
    soyokaze_proxy_header_free(header);
    soyokaze_buffer_free(encoded);
    assert(soyokaze_proxy_header_parse(LIT("GET / HTTP/1.1\r\n\r\n"), 0, &header, &used, &error) == SOYOKAZE_PROTOCOL);
    soyokaze_error_free(error);
    error = NULL;

    soyokaze_proxy_protocol_t settings = soyokaze_proxy_protocol_default();
    assert(settings.sources == NULL && settings.timeout == 0.0 && settings.max_size == 0 && !settings.disable_v1 && !settings.disable_v2);

    /* The WHATWG urlencoded parser, and RFC 7578's parts. */
    soyokaze_multipart_limits_t limits = soyokaze_multipart_limits_default();
    assert(limits.max_parts == 128 && limits.max_header_size == 8 * 1024);
    soyokaze_form_t *form = NULL;
    assert(soyokaze_form_urlencoded(LIT("a=1&b=x+y"), NULL, &form, &error) == SOYOKAZE_OK);
    assert(soyokaze_form_count(form) == 2);
    assert(same_slice(soyokaze_form_field(form, 1, 0), "b") && same_slice(soyokaze_form_field(form, 1, 3), "x y"));
    assert(soyokaze_form_field(form, 1, 1).data == NULL);
    soyokaze_form_free(form);
    limits.max_parts = 1;
    assert(soyokaze_form_urlencoded(LIT("a=1&b=2"), &limits, &form, &error) == SOYOKAZE_LIMIT);
    soyokaze_error_free(error);
    error = NULL;

    const char *body = "--XyZ\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--XyZ--\r\n";
    assert(soyokaze_form_multipart(LIT("XyZ"), LIT(body), NULL, &form, &error) == SOYOKAZE_OK);
    assert(soyokaze_form_count(form) == 1);
    assert(same_slice(soyokaze_form_field(form, 0, 0), "upload") && same_slice(soyokaze_form_field(form, 0, 1), "a.txt"));
    assert(same_slice(soyokaze_form_field(form, 0, 2), "text/plain") && same_slice(soyokaze_form_field(form, 0, 3), "hello"));
    soyokaze_form_free(form);

    assert(same(soyokaze_multipart_boundary(LIT("multipart/form-data; boundary=\"a b\""), LIT("form-data")), "a b"));
    soyokaze_buffer_t none = soyokaze_multipart_boundary(LIT("text/plain"), LIT("form-data"));
    assert(none.len == 0);
    soyokaze_buffer_free(none);

    soyokaze_multipart_parser_t *parser = NULL;
    assert(soyokaze_multipart_parser_new(LIT("XyZ"), NULL, &parser, &error) == SOYOKAZE_OK);
    int kinds[8] = {0};
    size_t count = 0, content = 0;
    for (size_t offset = 0; offset < strlen(body); offset += 7) {
        size_t piece = strlen(body) - offset < 7 ? strlen(body) - offset : 7;
        assert(soyokaze_multipart_parser_push(parser, (const uint8_t *)body + offset, piece, &error) == SOYOKAZE_OK);
        for (;;) {
            soyokaze_multipart_event_t event;
            assert(soyokaze_multipart_parser_next_event(parser, &event, &error) == SOYOKAZE_OK);
            if (event.kind == 0) {
                break;
            }
            if (event.kind == 1) {
                assert(event.headers != NULL && soyokaze_headers_len(event.headers) == 2);
                soyokaze_headers_free(event.headers);
            }
            content += event.data.len;
            soyokaze_buffer_free(event.data);
            if (event.kind != 2 && count < 8) {
                kinds[count++] = event.kind;
            }
        }
    }
    assert(soyokaze_multipart_parser_finish(parser, &error) == SOYOKAZE_OK);
    assert(count == 3 && kinds[0] == 1 && kinds[1] == 3 && kinds[2] == 4 && content == 5);
    soyokaze_multipart_parser_free(parser);
    assert(soyokaze_multipart_parser_new(LIT("trailing "), NULL, &parser, &error) == SOYOKAZE_PROTOCOL);
    soyokaze_error_free(error);
    error = NULL;

    /* RFC 9110 §14.1.1: ranges sorted and merged; unsatisfiable only when
     * all are; §14.2: an unknown unit ignored. */
    uint64_t ranges[8];
    size_t found = 0;
    assert(soyokaze_byte_ranges_parse(LIT("bytes=500-599,0-99,50-149"), 10000, 4, ranges, &found) == 1);
    /* RFC 9110 §14.6: parts keep the order they were asked in; the two that
       overlap merge and take the place of the first of them. */
    assert(found == 2 && ranges[0] == 500 && ranges[1] == 599 && ranges[2] == 0 && ranges[3] == 149);
    assert(soyokaze_byte_ranges_parse(LIT("bytes=1000-"), 1000, 4, ranges, &found) == 2 && found == 0);
    assert(soyokaze_byte_ranges_parse(LIT("items=0-1"), 1000, 4, ranges, &found) == 0);
}

/* What the server below saw and told. */
typedef struct {
    _Atomic int events;
    _Atomic int kinds; /* each kind's digit, in the order they came */
    _Atomic int interim_sent;
    soyokaze_runtime_t *runtime;
} serving_t;

static void on_event(void *context, const soyokaze_server_event_t *event) {
    serving_t *serving = (serving_t *)context;
    int seen = serving->events++;
    if (seen < 8) {
        serving->kinds = serving->kinds * 10 + event->kind;
    }
    if (event->kind == 4) {
        assert(event->status_code == 200 && event->response_bytes == (int64_t)strlen("192.0.2.1:56324"));
        assert(same_slice(event->target, "/hinted") && event->method == SOYOKAZE_GET);
    }
}

static soyokaze_message_t *on_hinted(void *context, soyokaze_message_t *request) {
    serving_t *serving = (serving_t *)context;

    /* RFC 8297: a 103 ahead of the final response; a non-1xx is refused. */
    soyokaze_message_t *hint = soyokaze_response_new(103, NULL, 0);
    soyokaze_message_append_header(hint, LIT("link"), LIT("</a.css>; rel=preload"));
    bool sent = false;
    soyokaze_error_t *error = NULL;
    if (soyokaze_message_send_interim(serving->runtime, request, hint, &sent, &error) == SOYOKAZE_OK && sent) {
        serving->interim_sent++;
    }
    soyokaze_message_t *wrong = soyokaze_response_new(200, NULL, 0);
    if (soyokaze_message_send_interim(serving->runtime, request, wrong, &sent, &error) == SOYOKAZE_INVALID) {
        serving->interim_sent += 10;
    }
    soyokaze_error_free(error);

    soyokaze_buffer_t client = soyokaze_message_client(request);
    soyokaze_message_t *response = soyokaze_response_new(200, client.data, client.len);
    soyokaze_buffer_free(client);
    soyokaze_message_free(request);
    return response;
}

/* A loopback TCP connection to `port`, reads giving up after 5 seconds. */
static int dial(uint16_t port) {
    int socket_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(socket_fd >= 0);
    struct timeval wait = {5, 0};
    setsockopt(socket_fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof(wait));
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    assert(inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) == 1);
    assert(connect(socket_fd, (struct sockaddr *)&address, sizeof(address)) == 0);
    return socket_fd;
}

/* Writes `request` to the server on `port` and reads what comes back until
 * it closes, into `into`. */
static size_t raw_exchange(uint16_t port, const char *request, size_t request_len, char *into, size_t capacity) {
    int socket_fd = dial(port);
    assert(write(socket_fd, request, request_len) == (ssize_t)request_len);

    size_t received = 0;
    ssize_t got;
    while (received + 1 < capacity && (got = read(socket_fd, into + received, capacity - 1 - received)) > 0) {
        received += (size_t)got;
    }
    into[received] = '\0';
    close(socket_fd);
    return received;
}

/* A server reading the PROXY protocol, sending an interim response, and
 * telling an observer. */
static void check_serving(soyokaze_runtime_t *runtime) {
    serving_t serving = {0, 0, 0, runtime};
    soyokaze_error_t *error = NULL;

    soyokaze_slice_t loopback[] = {{(const uint8_t *)"127.0.0.1", 9}};
    soyokaze_trusted_proxies_t *sources = NULL;
    assert(soyokaze_trusted_proxies_new(loopback, 1, false, &sources, &error) == SOYOKAZE_OK);
    soyokaze_proxy_protocol_t proxy_protocol = soyokaze_proxy_protocol_default();
    proxy_protocol.sources = sources;

    soyokaze_server_config_t config = soyokaze_server_config_default();
    assert(config.server_names == NULL && config.proxy_protocol == NULL && config.observer.on_event == NULL);
    config.proxy_protocol = &proxy_protocol;
    config.observer.context = &serving;
    config.observer.on_event = on_event;
    soyokaze_server_t *server = soyokaze_server_new(&config);
    assert(server != NULL);
    /* The server copied the sources, so they are the caller's to free. */
    soyokaze_trusted_proxies_free(sources);
    /* A server without TLS has no identity to replace. */
    assert(soyokaze_server_reload(server, NULL, NULL, 0, &error) == SOYOKAZE_INVALID);
    soyokaze_error_free(error);
    error = NULL;

    soyokaze_handler_t handler = soyokaze_handler_default();
    assert(handler.on_connection == NULL);
    handler.context = &serving;
    handler.on_request = on_hinted;
    soyokaze_port_t port = {SOYOKAZE_PORT_TCP, 0, NULL, 0};
    soyokaze_server_handle_t *handle = NULL;
    assert(soyokaze_server_serve(runtime, server, &handler, &port, 1, &handle, &error) == SOYOKAZE_OK);
    uint16_t bound = soyokaze_server_handle_port(handle);

    const char *request = "PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\nGET /hinted HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    char received[2048];
    raw_exchange(bound, request, strlen(request), received, sizeof(received));
    assert(soyokaze_server_handle_close(runtime, handle, 5.0) == SOYOKAZE_OK);
    soyokaze_server_free(server);

    char *hint = strstr(received, "HTTP/1.1 103");
    char *final = strstr(received, "HTTP/1.1 200");
    assert(hint == received && final != NULL && hint < final);
    assert(strstr(received, "</a.css>; rel=preload") != NULL);
    assert(strstr(final, "192.0.2.1:56324") != NULL);
    assert(serving.interim_sent == 11);
    assert(serving.events == 4 && serving.kinds == 1342);
}

/* Counts the 103s a request is told of, and whether each carried its Link. */
static void on_interim(void *context, const soyokaze_message_t *response) {
    int *seen = (int *)context;
    if (soyokaze_message_status_code(response) == 103 && soyokaze_message_header(response, LIT("link")).data != NULL) {
        (*seen)++;
    }
}

/* What a client acting for others needs: interim responses as they arrive
 * (RFC 9110 §15.2), a client that neither asks for nor decodes codings
 * (RFC 9110 §7.7), and a trailer section set on a streamed body (§6.5). */
static void check_relaying(soyokaze_runtime_t *runtime) {
    soyokaze_client_config_t config = soyokaze_client_config_default();
    assert(config.role == SOYOKAZE_ROLE_USER_AGENT);
    config.role = SOYOKAZE_ROLE_PROXY;
    soyokaze_client_t *client = soyokaze_client_new(&config);
    assert(client != NULL);
    config.role = 9;
    assert(soyokaze_client_new(&config) == NULL);

    serving_t serving = {0, 0, 0, runtime};
    soyokaze_error_t *error = NULL;
    soyokaze_server_t *server = soyokaze_server_new(NULL);
    assert(server != NULL);
    soyokaze_handler_t handler = soyokaze_handler_default();
    handler.context = &serving;
    handler.on_request = on_hinted;
    soyokaze_port_t port = {SOYOKAZE_PORT_TCP, 0, NULL, 0};
    soyokaze_server_handle_t *handle = NULL;
    assert(soyokaze_server_serve(runtime, server, &handler, &port, 1, &handle, &error) == SOYOKAZE_OK);

    char url[64];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/hinted", soyokaze_server_handle_port(handle));
    soyokaze_message_t *request = soyokaze_request_new(SOYOKAZE_GET, LIT(url));
    int seen = 0;
    assert(!soyokaze_message_set_interim_callback(NULL, on_interim, &seen));
    assert(soyokaze_message_set_interim_callback(request, on_interim, &seen));
    soyokaze_message_t *response = NULL;
    assert(soyokaze_client_send(runtime, client, request, &response, &error) == SOYOKAZE_OK);
    assert(soyokaze_message_status_code(response) == 200);
    assert(seen == 1);
    assert(soyokaze_message_informational_count(response) == 1);
    soyokaze_message_free(response);

    assert(soyokaze_server_handle_close(runtime, handle, 5.0) == SOYOKAZE_OK);
    soyokaze_server_free(server);
    soyokaze_client_free(client);

    /* RFC 9110 §6.5.1: a framing field may not trail; an extension may. */
    soyokaze_message_t *streamed = soyokaze_response_new(200, NULL, 0);
    soyokaze_body_sender_t *sender = soyokaze_message_set_body_channel(streamed, 1, -1);
    assert(sender != NULL);
    soyokaze_headers_t *trailers = soyokaze_headers_new();
    assert(soyokaze_headers_append(trailers, LIT("content-length"), LIT("1")));
    assert(soyokaze_body_sender_set_trailers(sender, trailers, &error) == SOYOKAZE_INVALID);
    soyokaze_error_free(error);
    error = NULL;
    soyokaze_headers_free(trailers);
    trailers = soyokaze_headers_new();
    assert(soyokaze_headers_append(trailers, LIT("x-checksum"), LIT("1")));
    assert(soyokaze_body_sender_set_trailers(sender, trailers, &error) == SOYOKAZE_OK);
    assert(soyokaze_body_sender_set_trailers(NULL, trailers, NULL) == SOYOKAZE_INVALID);
    soyokaze_headers_free(trailers);
    soyokaze_body_sender_free(sender);
    soyokaze_message_free(streamed);
}

/* A handler that runs its connection itself: answers a CONNECT with 200
 * and echoes the tunnel (RFC 9110 §9.3.6). */
static void on_tunnel(void *context, soyokaze_connection_t *connection) {
    soyokaze_runtime_t *runtime = (soyokaze_runtime_t *)context;
    soyokaze_message_t *request = NULL;
    soyokaze_error_t *error = NULL;
    if (soyokaze_connection_receive(runtime, connection, &request, &error) != SOYOKAZE_OK) {
        soyokaze_error_free(error);
        soyokaze_connection_close(runtime, connection);
        soyokaze_connection_free(connection);
        return;
    }
    assert(soyokaze_message_method(request) == SOYOKAZE_CONNECT);
    assert(soyokaze_connection_send(runtime, connection, soyokaze_response_new(200, NULL, 0), &error) == SOYOKAZE_OK);

    /* HTTP/1.1 gives the connection up: the handle is consumed. */
    soyokaze_tunnel_t *tunnel = NULL;
    assert(soyokaze_connection_tunnel(connection, request, &tunnel, &error) == SOYOKAZE_OK);
    soyokaze_message_free(request);

    uint8_t buffer[256];
    size_t got = 0;
    while (soyokaze_tunnel_read(runtime, tunnel, buffer, sizeof(buffer), &got, &error) == SOYOKAZE_OK && got > 0) {
        assert(soyokaze_tunnel_write(runtime, tunnel, buffer, got, &error) == SOYOKAZE_OK);
    }
    assert(soyokaze_tunnel_shutdown(runtime, tunnel, &error) == SOYOKAZE_OK);
    soyokaze_tunnel_free(tunnel);
}

/* What on_request would answer; never reached once on_connection runs
 * every connection. */
static soyokaze_message_t *on_unreached(void *context, soyokaze_message_t *request) {
    (void)context;
    soyokaze_message_free(request);
    return soyokaze_response_new(500, NULL, 0);
}

static void check_tunnel(soyokaze_runtime_t *runtime) {
    soyokaze_server_t *server = soyokaze_server_new(NULL);
    soyokaze_handler_t handler = soyokaze_handler_default();
    handler.context = runtime;
    handler.on_request = on_unreached;
    handler.on_connection = on_tunnel;
    soyokaze_port_t port = {SOYOKAZE_PORT_TCP, 0, NULL, 0};
    soyokaze_server_handle_t *handle = NULL;
    soyokaze_error_t *error = NULL;
    assert(soyokaze_server_serve(runtime, server, &handler, &port, 1, &handle, &error) == SOYOKAZE_OK);
    uint16_t bound = soyokaze_server_handle_port(handle);

    int socket_fd = dial(bound);
    const char *open = "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n";
    assert(write(socket_fd, open, strlen(open)) == (ssize_t)strlen(open));

    char head[512];
    size_t got = 0;
    while (got < 4 || memcmp(head + got - 4, "\r\n\r\n", 4) != 0) {
        assert(read(socket_fd, head + got, 1) == 1);
        got++;
        assert(got < sizeof(head));
    }
    head[got] = '\0';
    assert(strncmp(head, "HTTP/1.1 200", 12) == 0);
    /* RFC 9110 §9.3.6: no framing fields on a 2xx to CONNECT. */
    assert(strstr(head, "ontent-length") == NULL && strstr(head, "ransfer-encoding") == NULL);

    assert(write(socket_fd, "ping", 4) == 4);
    char echo[4];
    size_t echoed = 0;
    while (echoed < 4) {
        ssize_t piece = read(socket_fd, echo + echoed, 4 - echoed);
        assert(piece > 0);
        echoed += (size_t)piece;
    }
    assert(memcmp(echo, "ping", 4) == 0);
    shutdown(socket_fd, SHUT_WR);
    assert(read(socket_fd, echo, 1) == 0);
    close(socket_fd);

    assert(soyokaze_server_handle_close(runtime, handle, 5.0) == SOYOKAZE_OK);
    soyokaze_server_free(server);
}

/* RFC 9218: the Priority field's parameters, and the PRIORITY_UPDATE frames
 * of HTTP/2 (§7.1) and HTTP/3 (§7.2). */
static void check_priorities(void) {
    soyokaze_priority_t standard = soyokaze_priority_default();
    assert(standard.urgency == 3 && !standard.incremental);

    soyokaze_priority_t parsed = soyokaze_priority_parse(LIT("u=5, i"));
    assert(parsed.urgency == 5 && parsed.incremental);
    /* §4: out of range or of the wrong type is ignored, and so is a value
     * that does not parse. */
    parsed = soyokaze_priority_parse(LIT("u=9, i=?0"));
    assert(parsed.urgency == 3 && !parsed.incremental);
    parsed = soyokaze_priority_parse(LIT("u=\"1\""));
    assert(parsed.urgency == 3);
    parsed = soyokaze_priority_parse(LIT("(((("));
    assert(parsed.urgency == 3 && !parsed.incremental);
    parsed = soyokaze_priority_parse(NULL, 0);
    assert(parsed.urgency == 3 && !parsed.incremental);

    /* §8: a server's answer laid over the request keeps what it leaves out. */
    soyokaze_priority_t asked = {1, true};
    soyokaze_priority_t merged = soyokaze_priority_merged(asked, LIT("u=6"));
    assert(merged.urgency == 6 && merged.incremental);

    soyokaze_buffer_t field = soyokaze_priority_to_field(standard);
    assert(field.len == 0);
    soyokaze_buffer_free(field);
    field = soyokaze_priority_to_field(asked);
    assert(field.len == 6 && memcmp(field.data, "u=1, i", 6) == 0);
    soyokaze_buffer_free(field);

    soyokaze_message_t *request = soyokaze_request_new(SOYOKAZE_GET, LIT("http://example.test/"));
    assert(soyokaze_priority_of(request).urgency == 3);
    assert(soyokaze_message_append_header(request, LIT("priority"), LIT("u=0")));
    assert(soyokaze_priority_of(request).urgency == 0);
    soyokaze_message_free(request);
    assert(soyokaze_priority_of(NULL).urgency == 3);

    /* Frame type 0x10, on stream 0, carrying the prioritized stream ID. */
    assert(SOYOKAZE_H2_PRIORITY_UPDATE == 0x10);
    soyokaze_h2_frame_t *h2 = soyokaze_h2_frame_priority_update(5, LIT("u=2"));
    assert(h2 != NULL);
    assert(soyokaze_h2_frame_kind(h2) == SOYOKAZE_H2_PRIORITY_UPDATE);
    assert(soyokaze_h2_frame_stream_id(h2) == 0);
    assert(soyokaze_h2_frame_other_stream_id(h2) == 5);
    soyokaze_slice_t value = soyokaze_h2_frame_bytes(h2);
    assert(value.len == 3 && memcmp(value.data, "u=2", 3) == 0);
    soyokaze_buffer_t wire = soyokaze_h2_frame_encode(h2);
    static const uint8_t H2_WIRE[] = {0, 0, 7, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 5, 'u', '=', '2'};
    assert(wire.len == sizeof(H2_WIRE) && memcmp(wire.data, H2_WIRE, sizeof(H2_WIRE)) == 0);
    soyokaze_buffer_free(wire);
    soyokaze_h2_frame_free(h2);

    /* SETTINGS_NO_RFC7540_PRIORITIES is 0x9 (§2.1). */
    assert(soyokaze_h2_setting_no_rfc7540_priorities() == 0x9);

    /* 0xf0700 for a request stream, 0xf0701 for a push (§7.2). */
    assert(SOYOKAZE_H3_PRIORITY_UPDATE_REQUEST == 0xf0700 && SOYOKAZE_H3_PRIORITY_UPDATE_PUSH == 0xf0701);
    soyokaze_h3_frame_t *h3 = soyokaze_h3_frame_priority_update(false, 4, LIT("i"));
    assert(h3 != NULL);
    assert(soyokaze_h3_frame_kind(h3) == SOYOKAZE_H3_PRIORITY_UPDATE_REQUEST);
    assert(soyokaze_h3_frame_id(h3) == 4);
    wire = soyokaze_h3_frame_encode(h3);
    static const uint8_t H3_WIRE[] = {0x80, 0x0f, 0x07, 0x00, 2, 4, 'i'};
    assert(wire.len == sizeof(H3_WIRE) && memcmp(wire.data, H3_WIRE, sizeof(H3_WIRE)) == 0);
    soyokaze_buffer_free(wire);
    soyokaze_h3_frame_free(h3);
    h3 = soyokaze_h3_frame_priority_update(true, 1, NULL, 0);
    assert(h3 != NULL && soyokaze_h3_frame_kind(h3) == SOYOKAZE_H3_PRIORITY_UPDATE_PUSH);
    soyokaze_h3_frame_free(h3);

    /* RFC 9297 §2.1.1: SETTINGS_H3_DATAGRAM is 0x33. */
    assert(soyokaze_h3_setting_h3_datagram() == 0x33);

    soyokaze_error_t *error = NULL;
    bool sent = false;
    assert(soyokaze_connection_prioritize(NULL, NULL, 1, standard, &sent, &error) == SOYOKAZE_INVALID);
    soyokaze_error_free(error);
}

/* RFC 9297 §3: capsules and Capsule-Protocol; RFC 9298: the URI template
 * and the target it names. */
static void check_capsules(void) {
    /* A DATAGRAM capsule holding Context ID 0 and "hi" (RFC 9298 §5). */
    static const uint8_t PAYLOAD[] = {0x00, 'h', 'i'};
    soyokaze_buffer_t capsule = soyokaze_capsule_encode(0x00, PAYLOAD, sizeof(PAYLOAD));
    static const uint8_t CAPSULE[] = {0x00, 0x03, 0x00, 'h', 'i'};
    assert(capsule.len == sizeof(CAPSULE) && memcmp(capsule.data, CAPSULE, sizeof(CAPSULE)) == 0);

    uint64_t kind = 1;
    soyokaze_slice_t value = {NULL, 0};
    size_t read = 0;
    soyokaze_error_t *error = NULL;
    assert(soyokaze_capsule_decode(capsule.data, capsule.len, 65600, &kind, &value, &read, &error) == SOYOKAZE_OK);
    assert(kind == 0 && read == capsule.len && value.len == 3 && memcmp(value.data, PAYLOAD, 3) == 0);
    /* An incomplete capsule waits for more; one over the limit is refused. */
    assert(soyokaze_capsule_decode(capsule.data, capsule.len - 1, 65600, &kind, &value, &read, &error) == SOYOKAZE_CLOSED);
    soyokaze_error_free(error);
    error = NULL;
    assert(soyokaze_capsule_decode(capsule.data, capsule.len, 4, &kind, &value, &read, &error) == SOYOKAZE_LIMIT);
    soyokaze_error_free(error);
    error = NULL;
    soyokaze_buffer_free(capsule);

    /* A type past 2^62 - 1 has no encoding. */
    capsule = soyokaze_capsule_encode(UINT64_MAX, NULL, 0);
    assert(capsule.len == 0);
    soyokaze_buffer_free(capsule);

    soyokaze_headers_t *headers = soyokaze_headers_new();
    assert(!soyokaze_capsule_protocol_present(headers));
    soyokaze_capsule_protocol_announce(headers);
    assert(soyokaze_capsule_protocol_present(headers));
    soyokaze_slice_t announced = soyokaze_headers_get(headers, LIT("capsule-protocol"));
    assert(announced.len == 2 && memcmp(announced.data, "?1", 2) == 0);
    soyokaze_headers_free(headers);
    headers = soyokaze_headers_new();
    assert(soyokaze_headers_append(headers, LIT("capsule-protocol"), LIT("?0")));
    assert(!soyokaze_capsule_protocol_present(headers));
    soyokaze_headers_free(headers);

    soyokaze_slice_t standard = soyokaze_udp_template_default();
    const char *DEFAULT = "/.well-known/masque/udp/{target_host}/{target_port}/";
    assert(standard.len == strlen(DEFAULT) && memcmp(standard.data, DEFAULT, standard.len) == 0);

    const char *template_ = "https://proxy.test/.well-known/masque/udp/{target_host}/{target_port}/";
    soyokaze_buffer_t expanded = {NULL, 0, 0};
    assert(soyokaze_udp_template_expand(LIT(template_), LIT("192.0.2.6"), 443, &expanded, &error) == SOYOKAZE_OK);
    const char *EXPANDED = "https://proxy.test/.well-known/masque/udp/192.0.2.6/443/";
    assert(expanded.len == strlen(EXPANDED) && memcmp(expanded.data, EXPANDED, expanded.len) == 0);
    soyokaze_buffer_free(expanded);
    /* RFC 9298 §2: an IPv6 literal has its colons percent-encoded. */
    assert(soyokaze_udp_template_expand(LIT(template_), LIT("2001:db8::42"), 53, &expanded, &error) == SOYOKAZE_OK);
    const char *V6 = "https://proxy.test/.well-known/masque/udp/2001%3Adb8%3A%3A42/53/";
    assert(expanded.len == strlen(V6) && memcmp(expanded.data, V6, expanded.len) == 0);
    soyokaze_buffer_free(expanded);

    soyokaze_buffer_t host = {NULL, 0, 0};
    uint16_t port = 0;
    assert(soyokaze_udp_template_match(LIT(DEFAULT), LIT("/.well-known/masque/udp/example.test/53/"), &host, &port));
    assert(port == 53 && host.len == 12 && memcmp(host.data, "example.test", 12) == 0);
    soyokaze_buffer_free(host);
    assert(soyokaze_udp_template_match(LIT(DEFAULT), LIT("/.well-known/masque/udp/2001%3Adb8%3A%3A42/53/"), &host, &port));
    assert(host.len == 12 && memcmp(host.data, "2001:db8::42", 12) == 0);
    soyokaze_buffer_free(host);
    assert(!soyokaze_udp_template_match(LIT(DEFAULT), LIT("/elsewhere"), &host, &port));
    assert(!soyokaze_udp_template_match(LIT(DEFAULT), LIT("/.well-known/masque/udp/example.test/0/"), &host, &port));
    /* RFC 9298 §2: a template naming neither variable, one with a fragment,
     * a reserved operator or a character outside 0x21-0x7E is not one;
     * variables other than the two expand to nothing. */
    const char *REFUSED[] = {
        "https://proxy.test/udp/{target_host}/",
        "https://proxy.test/udp/{target_host}/{target_port}/#here",
        "https://proxy.test/udp/{+target_host}/{target_port}/",
        "https://proxy.test/udp/{target_host:3}/{target_port}/",
        "https://proxy.test/udp /{target_host}/{target_port}/",
    };
    for (size_t i = 0; i < sizeof(REFUSED) / sizeof(REFUSED[0]); i++) {
        assert(soyokaze_udp_template_expand(LIT(REFUSED[i]), LIT("192.0.2.6"), 443, &expanded, &error) == SOYOKAZE_INVALID);
        soyokaze_error_free(error);
        error = NULL;
        assert(!soyokaze_udp_template_match(LIT(REFUSED[i]), LIT("/udp/192.0.2.6/443/"), &host, &port));
    }
    assert(soyokaze_udp_template_expand(LIT("https://proxy.test/udp{?target_host,target_port,other}"), LIT("192.0.2.6"), 443, &expanded, &error) == SOYOKAZE_OK);
    const char *QUERY = "https://proxy.test/udp?target_host=192.0.2.6&target_port=443";
    assert(expanded.len == strlen(QUERY) && memcmp(expanded.data, QUERY, expanded.len) == 0);
    soyokaze_buffer_free(expanded);

    /* The default policy permits nothing; internal addresses take an
     * explicit allow_internal. */
    soyokaze_udp_policy_t *policy = soyokaze_udp_policy_new();
    assert(!soyokaze_udp_policy_permits(policy, LIT("8.8.8.8")));
    assert(soyokaze_udp_policy_add(policy, false, LIT("8.8.0.0/16")));
    assert(soyokaze_udp_policy_permits(policy, LIT("8.8.8.8")));
    assert(soyokaze_udp_policy_add(policy, true, LIT("8.8.8.8")));
    assert(!soyokaze_udp_policy_permits(policy, LIT("8.8.8.8")));
    assert(soyokaze_udp_policy_permits(policy, LIT("8.8.4.4")));
    /* Documentation and other special-purpose ranges are internal: an
     * allow list alone does not open them. */
    assert(soyokaze_udp_policy_add(policy, false, LIT("192.0.2.0/24")));
    assert(!soyokaze_udp_policy_permits(policy, LIT("192.0.2.1")));
    assert(!soyokaze_udp_policy_add(policy, false, LIT("not a network")));
    soyokaze_udp_policy_free(policy);

    policy = soyokaze_udp_policy_internet();
    assert(soyokaze_udp_policy_permits(policy, LIT("8.8.8.8")));
    assert(!soyokaze_udp_policy_permits(policy, LIT("127.0.0.1")));
    assert(!soyokaze_udp_policy_permits(policy, LIT("10.0.0.1")));
    assert(!soyokaze_udp_policy_permits(policy, LIT("::1")));
    soyokaze_udp_policy_set_allow_internal(policy, true);
    assert(soyokaze_udp_policy_permits(policy, LIT("127.0.0.1")));
    assert(soyokaze_udp_address_internal(LIT("169.254.0.1")));
    assert(!soyokaze_udp_address_internal(LIT("8.8.8.8")));
    /* The special-purpose blocks IANA does not list as globally reachable
     * (RFC 6890 and its updates), and IPv6 forms that carry an IPv4 address,
     * judged by that address. */
    const char *INTERNAL[] = {"192.88.99.1", "2001:db8::1", "3fff::1", "2001::1", "100::1", "5f00::1",
                              "fc00::1", "fe80::1", "fec0::1", "ff02::1", "::ffff:10.0.0.1", "::10.0.0.1",
                              "2002:0a00:0001::1", "64:ff9b::808:808"};
    for (size_t i = 0; i < sizeof(INTERNAL) / sizeof(INTERNAL[0]); i++) {
        assert(soyokaze_udp_address_internal(LIT(INTERNAL[i])));
    }
    assert(!soyokaze_udp_address_internal(LIT("::ffff:8.8.8.8")));
    assert(!soyokaze_udp_address_internal(LIT("2002:0808:0808::1")));
    assert(!soyokaze_udp_address_internal(LIT("2606:4700::1111")));

    soyokaze_udp_forwarder_t *forwarder = soyokaze_udp_forwarder_new(policy, 0);
    assert(forwarder != NULL);
    soyokaze_udp_forwarder_free(forwarder);
    /* An endless idle timeout means none, not a failure. */
    forwarder = soyokaze_udp_forwarder_new(policy, 1.0 / 0.0);
    assert(forwarder != NULL);
    soyokaze_udp_forwarder_free(forwarder);
    forwarder = soyokaze_udp_forwarder_new(policy, 1e300);
    assert(forwarder != NULL);
    soyokaze_udp_forwarder_free(forwarder);
    assert(soyokaze_udp_forwarder_new(policy, 0.0 / 0.0) == NULL);
    assert(soyokaze_udp_forwarder_new(NULL, 0) == NULL);
    soyokaze_udp_policy_free(policy);

    soyokaze_handler_t handler = soyokaze_handler_default();
    assert(handler.accept_udp_proxy == NULL && handler.on_udp_proxy == NULL && handler.udp_proxy_template.data == NULL);
}

static bool accept_udp_proxy(void *context, const soyokaze_message_t *request) {
    (void)context;
    (void)request;
    return true;
}

static void on_udp_proxy(void *context, soyokaze_udp_request_t *request) {
    soyokaze_udp_forwarder_t *forwarder = (soyokaze_udp_forwarder_t *)context;
    assert(soyokaze_udp_request_port(request) != 0);
    soyokaze_slice_t host = soyokaze_udp_request_host(request);
    assert(host.len == 9 && memcmp(host.data, "127.0.0.1", 9) == 0);
    soyokaze_error_t *error = NULL;
    assert(soyokaze_udp_forwarder_serve(forwarder, request, &error) == SOYOKAZE_OK);
}

static void on_udp_proxy_without_out(void *context, soyokaze_udp_request_t *request) {
    (void)context;
    soyokaze_error_t *error = NULL;
    assert(soyokaze_udp_request_accept(request, NULL, &error) == SOYOKAZE_INVALID);
    soyokaze_error_free(error);
}

/* An accept with nowhere to put the session still answers the request: it
 * is refused, and the client is not left waiting. */
static void check_udp_accept_without_out(soyokaze_runtime_t *runtime) {
    int32_t version = SOYOKAZE_HTTP_1_1;
    soyokaze_server_config_t server_config = soyokaze_server_config_default();
    server_config.versions = &version;
    server_config.version_count = 1;
    soyokaze_server_t *server = soyokaze_server_new(&server_config);
    soyokaze_handler_t handler = soyokaze_handler_default();
    handler.on_request = on_unreached;
    handler.accept_udp_proxy = accept_udp_proxy;
    handler.on_udp_proxy = on_udp_proxy_without_out;
    soyokaze_port_t port = {SOYOKAZE_PORT_TCP, 0, NULL, 0};
    soyokaze_server_handle_t *handle = NULL;
    soyokaze_error_t *error = NULL;
    assert(soyokaze_server_serve(runtime, server, &handler, &port, 1, &handle, &error) == SOYOKAZE_OK);

    char template_[128];
    snprintf(template_, sizeof(template_), "http://127.0.0.1:%u/.well-known/masque/udp/{target_host}/{target_port}/", soyokaze_server_handle_port(handle));
    soyokaze_client_config_t client_config = soyokaze_client_config_default();
    client_config.versions = &version;
    client_config.version_count = 1;
    client_config.secure = false;
    soyokaze_client_t *client = soyokaze_client_new(&client_config);
    soyokaze_udp_session_t *session = NULL;
    assert(soyokaze_client_udp_proxy(runtime, client, LIT(template_), LIT("127.0.0.1"), 9, &session, &error) != SOYOKAZE_OK);
    assert(session == NULL);
    soyokaze_error_free(error);
    soyokaze_client_free(client);

    assert(soyokaze_server_handle_close(runtime, handle, 5.0) == SOYOKAZE_OK);
    soyokaze_server_free(server);
}

/* A UDP payload crosses an HTTP/1.1 Upgrade or an HTTP/2 extended CONNECT
 * to connect-udp, through the forwarder to a socket on the loopback and
 * back. */
static void check_udp_proxy(soyokaze_runtime_t *runtime, int32_t version) {
    int target = socket(AF_INET, SOCK_DGRAM, 0);
    assert(target >= 0);
    struct sockaddr_in local;
    memset(&local, 0, sizeof(local));
    local.sin_family = AF_INET;
    assert(inet_pton(AF_INET, "127.0.0.1", &local.sin_addr) == 1);
    assert(bind(target, (struct sockaddr *)&local, sizeof(local)) == 0);
    socklen_t local_len = sizeof(local);
    assert(getsockname(target, (struct sockaddr *)&local, &local_len) == 0);
    struct timeval patience = {10, 0};
    assert(setsockopt(target, SOL_SOCKET, SO_RCVTIMEO, &patience, sizeof(patience)) == 0);

    soyokaze_udp_policy_t *policy = soyokaze_udp_policy_new();
    assert(soyokaze_udp_policy_add(policy, false, LIT("127.0.0.1")));
    soyokaze_udp_policy_set_allow_internal(policy, true);
    soyokaze_udp_forwarder_t *forwarder = soyokaze_udp_forwarder_new(policy, 0);
    soyokaze_udp_policy_free(policy);

    soyokaze_server_config_t server_config = soyokaze_server_config_default();
    server_config.versions = &version;
    server_config.version_count = 1;
    soyokaze_server_t *server = soyokaze_server_new(&server_config);
    soyokaze_handler_t handler = soyokaze_handler_default();
    handler.context = forwarder;
    handler.on_request = on_unreached;
    handler.accept_udp_proxy = accept_udp_proxy;
    handler.on_udp_proxy = on_udp_proxy;
    soyokaze_port_t port = {SOYOKAZE_PORT_TCP, 0, NULL, 0};
    soyokaze_server_handle_t *handle = NULL;
    soyokaze_error_t *error = NULL;
    assert(soyokaze_server_serve(runtime, server, &handler, &port, 1, &handle, &error) == SOYOKAZE_OK);
    uint16_t bound = soyokaze_server_handle_port(handle);

    char template_[128];
    snprintf(template_, sizeof(template_), "http://127.0.0.1:%u/.well-known/masque/udp/{target_host}/{target_port}/", bound);
    soyokaze_client_config_t client_config = soyokaze_client_config_default();
    client_config.versions = &version;
    client_config.version_count = 1;
    client_config.secure = false;
    soyokaze_client_t *client = soyokaze_client_new(&client_config);
    soyokaze_udp_session_t *session = NULL;
    assert(soyokaze_client_udp_proxy(runtime, client, LIT(template_), LIT("127.0.0.1"), ntohs(local.sin_port), &session, &error) == SOYOKAZE_OK);
    assert(soyokaze_udp_session_port(session) == ntohs(local.sin_port));
    assert(!soyokaze_udp_session_unreliable(session));

    /* RFC 9298 §5: no payload past 65527 octets is sent. */
    static uint8_t oversized[65528];
    assert(soyokaze_udp_session_send(session, oversized, sizeof(oversized), &error) == SOYOKAZE_INVALID);
    soyokaze_error_free(error);
    error = NULL;

    assert(soyokaze_udp_session_send(session, LIT("ping"), &error) == SOYOKAZE_OK);
    char payload[16];
    struct sockaddr_in peer;
    socklen_t peer_len = sizeof(peer);
    ssize_t got = recvfrom(target, payload, sizeof(payload), 0, (struct sockaddr *)&peer, &peer_len);
    assert(got == 4 && memcmp(payload, "ping", 4) == 0);
    assert(sendto(target, "pong", 4, 0, (struct sockaddr *)&peer, peer_len) == 4);

    soyokaze_buffer_t answer = {NULL, 0, 0};
    assert(soyokaze_udp_session_receive(session, 10.0, &answer, &error) == SOYOKAZE_OK);
    assert(answer.len == 4 && memcmp(answer.data, "pong", 4) == 0);
    soyokaze_buffer_free(answer);
    assert(soyokaze_udp_session_receive(session, -1.0, &answer, &error) == SOYOKAZE_INVALID);
    soyokaze_error_free(error);
    error = NULL;

    /* One direction interrupted leaves the other, and the close, working. */
    soyokaze_udp_session_interrupt_receive(session);
    assert(soyokaze_udp_session_receive(session, 10.0, &answer, &error) == SOYOKAZE_CLOSED);
    soyokaze_error_free(error);
    error = NULL;
    assert(soyokaze_udp_session_send(session, LIT("more"), &error) == SOYOKAZE_OK);
    got = recvfrom(target, payload, sizeof(payload), 0, (struct sockaddr *)&peer, &peer_len);
    assert(got == 4 && memcmp(payload, "more", 4) == 0);
    soyokaze_udp_session_interrupt_send(session);
    assert(soyokaze_udp_session_send(session, LIT("late"), &error) == SOYOKAZE_CLOSED);
    soyokaze_error_free(error);
    error = NULL;
    soyokaze_udp_session_interrupt_send(NULL);
    soyokaze_udp_session_interrupt_receive(NULL);

    assert(soyokaze_udp_session_close(session, &error) == SOYOKAZE_OK);
    /* RFC 9297 §2.1: nothing is sent once this end's side is closed. */
    assert(soyokaze_udp_session_send(session, LIT("late"), &error) == SOYOKAZE_CLOSED);
    soyokaze_error_free(error);
    error = NULL;
    soyokaze_udp_session_free(session);
    soyokaze_client_free(client);
    close(target);

    assert(soyokaze_server_handle_close(runtime, handle, 5.0) == SOYOKAZE_OK);
    soyokaze_server_free(server);
    soyokaze_udp_forwarder_free(forwarder);
}

int main(void) {
    soyokaze_slice_t crate = soyokaze_version();
    printf("soyokaze %.*s\n", (int)crate.len, crate.data);
    assert(crate.len > 0);

    check_url();
    check_targets();
    check_methods();
    check_null_handles();
    check_layouts();
    check_server_config();
    check_codecs();
    check_octets();
    check_compression();
    check_refusals();
    check_digests();
    check_auth();
    check_proxy();
    check_altsvc();
    check_sse();
    check_bundled_suffixes();
    check_client_features();
    check_server_parsers();
    check_priorities();
    check_capsules();

    soyokaze_runtime_t *runtime = soyokaze_runtime_new(0);
    assert(runtime != NULL);
    check_serving(runtime);
    check_relaying(runtime);
    check_tunnel(runtime);
    check_udp_proxy(runtime, SOYOKAZE_HTTP_1_1);
    check_udp_proxy(runtime, SOYOKAZE_HTTP_2);
    check_udp_accept_without_out(runtime);

    /* Serve on a port the kernel picks, so the test names none. */
    int seen_header = 0;
    soyokaze_server_t *server = soyokaze_server_new(NULL);
    assert(server != NULL);

    soyokaze_port_t port = {SOYOKAZE_PORT_TCP, 0, NULL, 0};
    soyokaze_server_handle_t *handle = NULL;
    soyokaze_error_t *error = NULL;

    soyokaze_handler_t handler = soyokaze_handler_default();
    assert(handler.context == NULL && handler.on_request == NULL && !handler.websocket_any_origin);
    handler.context = &seen_header;
    handler.on_request = on_request;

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

    soyokaze_message_t *request = soyokaze_request_new(SOYOKAZE_GET, LIT(url));
    assert(request != NULL);
    assert(soyokaze_message_append_header(request, LIT("x-probe"), LIT("value")));
    assert(soyokaze_message_append_header(request, LIT("x-opaque"), OPAQUE, sizeof(OPAQUE)));
    assert(soyokaze_message_add_param(request, LIT("q"), LIT("a b")));

    soyokaze_request_options_t options = soyokaze_request_options_default();
    assert(options.timeout == 0.0 && options.total_timeout == 0.0);
    options.total_timeout = 30.0;

    soyokaze_message_t *response = NULL;
    if (soyokaze_client_send_with(runtime, client, request, &options, &response, &error) != SOYOKAZE_OK) {
        soyokaze_slice_t why = soyokaze_error_message(error);
        fprintf(stderr, "send failed: %.*s\n", (int)why.len, why.data);
        return 1;
    }

    assert(soyokaze_message_is_response(response));
    assert(soyokaze_message_status_code(response) == 200);
    assert(soyokaze_message_method(response) == -1);
    assert(seen_header == 7);

    soyokaze_slice_t opaque = soyokaze_message_header_bytes(response, LIT("x-opaque"));
    assert(opaque.len == sizeof(OPAQUE) && memcmp(opaque.data, OPAQUE, sizeof(OPAQUE)) == 0);
    assert(soyokaze_message_header(response, LIT("x-opaque")).data == NULL);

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
    check_client_callbacks(runtime, bound);
    check_boundaries(runtime, bound);
    /* Without a runtime nothing could stop the server, so the handle is
     * left with the caller rather than freed with the server running. */
    assert(soyokaze_server_handle_close(NULL, handle, 5.0) == SOYOKAZE_INVALID);
    assert(soyokaze_server_handle_port(handle) == bound);
    /* The shutdown signal outlives the handle, and reads true once the
     * server has started closing. */
    soyokaze_shutdown_t *shutdown = soyokaze_server_handle_signal(handle);
    assert(shutdown != NULL && !soyokaze_shutdown_signalled(shutdown));
    assert(soyokaze_server_handle_close(runtime, handle, 5.0) == SOYOKAZE_OK);
    assert(soyokaze_shutdown_signalled(shutdown));
    soyokaze_shutdown_free(shutdown);
    assert(!soyokaze_shutdown_signalled(NULL));
    soyokaze_server_free(server);
    soyokaze_runtime_free(runtime);

    printf("ok\n");
    return 0;
}
