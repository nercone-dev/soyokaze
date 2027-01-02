/*
 * soyokaze — an HTTP/1, HTTP/2 and HTTP/3 library.
 *
 * The C declarations for the shared library the crate builds as. See the
 * `soyokaze::ffi` module for what each call does.
 *
 * Conventions:
 *
 *  - A fallible call returns a soyokaze_status_t and writes its result through
 *    an out parameter. Passing a non-NULL `error` takes ownership of a
 *    soyokaze_error_t describing the failure, freed with soyokaze_error_free.
 *    A decoder that answers SOYOKAZE_CLOSED for want of more octets reports no
 *    failure: it writes NULL there, which soyokaze_error_free accepts.
 *    soyokaze_capsule_decode is the exception, and says so.
 *  - Text and octets go in as a pointer and a length, never NUL-terminated.
 *  - Text and octets come back either as a soyokaze_slice_t, borrowed from a
 *    handle and valid until that handle is freed or modified, or as a
 *    soyokaze_buffer_t, owned by the caller and freed with
 *    soyokaze_buffer_free.
 *  - A handle is freed exactly once, with the `_free` call matching the one
 *    that produced it. A call documented as consuming a handle frees it itself.
 *  - A NULL handle is treated as absent and is never dereferenced.
 *  - Every other pointer argument is NULL or points to a live, aligned object
 *    of its type. An out parameter may point to uninitialised memory; the
 *    call writes it without reading it. An out parameter must not overlap
 *    anything else the same call reads or writes, except that two out
 *    parameters of the same C type may be the same pointer (the type as the
 *    platform sees it: uint64_t and size_t are one type on LP64 Linux), in
 *    which case the later result is what remains.
 *  - Text, octets and arrays passed in must not point into a handle the same
 *    call takes through a non-const pointer: a slice read from a header set
 *    is copied out before it is passed back to change that set, since the
 *    change may move or free what the slice points into.
 *  - An array goes in as a pointer and a count. A NULL pointer is the empty
 *    array whatever the count says, so a caller with nothing to pass may pass
 *    NULL and any count. A call that needs at least one entry refuses an
 *    empty array as it would any other unusable argument.
 *  - An enumeration value outside the ones named here is refused rather than
 *    acted on. Every call reads the number it was given before it stands for
 *    anything, and answers as it would for an absent argument: false, zero,
 *    an absent slice, an empty buffer, NULL, or SOYOKAZE_INVALID, whichever
 *    the return type can say. Nothing is ever taken for a value it is not.
 *  - A call that takes a handle through a non-const pointer may change it, so
 *    it must not run alongside any other call on the same handle; calls that
 *    take it through a const pointer may run together. Freeing a handle while
 *    a call on it is still running is a use after free. The one exception is
 *    an `_interrupt` call, which may be made from any thread while another
 *    call on the same handle is running, to make that call give up.
 *  - No call lets a panic (a bug in the library) unwind into the caller, which
 *    would abort the process. A call that panics answers as it would for an
 *    absent argument; one that returns a soyokaze_status_t answers
 *    SOYOKAZE_PANIC, with the panic's message through `error`. The handles
 *    the call was given may then be left half-changed: free them, do not use
 *    them. A blocking call made on a thread that is driving the runtime's
 *    asynchronous work (inside a callback that is not run on a blocking
 *    thread) answers SOYOKAZE_RUNTIME rather than blocking.
 *  - A configuration struct (soyokaze_tls_config_t, soyokaze_client_config_t,
 *    soyokaze_server_config_t, ...) may grow fields at its end between
 *    releases, which changes its size: rebuild against the header that
 *    matches the library. Start from the matching `_default()` call rather
 *    than a struct literal, so new fields hold their defaults; a field added
 *    later is chosen so that zero also takes its default.
 *  - Every `double` in a configuration struct that is passed in
 *    (soyokaze_limits_t, soyokaze_client_config_t, ...), and every timeout
 *    argument but that of soyokaze_udp_session_receive (which says what it
 *    does instead), follows one rule: zero takes the
 *    default, and a negative number stands for the Rust zero ("no bound",
 *    "wait forever", "no floor", "at once"); anything else means what the
 *    Rust field means. A boolean is named for the state that is not the
 *    default (disable_pool, disable_quic_retry, websocket_any_origin), so
 *    false keeps it. A count means what the Rust count means, except where
 *    its comment says "0 takes N": there the Rust zero is said with a
 *    boolean (disable_pool), or is not a value Rust accepts.
 *  - A field may also be widened in place, which moves every field after it:
 *    `websocket_max_fragments` in soyokaze_limits_t and soyokaze_websocket_limits_t
 *    went from uint16_t to uint32_t, so a message may be allowed more than
 *    65535 fragments. Code built against an older header must be rebuilt.
 */

#ifndef SOYOKAZE_H
#define SOYOKAZE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ common */

typedef struct {
    const uint8_t *data; /* NULL when the value was absent */
    size_t len;
} soyokaze_slice_t;

typedef struct {
    uint8_t *data;
    size_t len;
    size_t capacity;
} soyokaze_buffer_t;

typedef enum {
    SOYOKAZE_OK = 0,
    SOYOKAZE_CLOSED = 1,
    SOYOKAZE_PROTOCOL = 2,
    SOYOKAZE_LIMIT = 3,
    SOYOKAZE_STREAM = 4,
    SOYOKAZE_TIMEOUT = 5,
    SOYOKAZE_TLS = 6,
    SOYOKAZE_VERSION = 7,
    SOYOKAZE_IO = 8,
    SOYOKAZE_INVALID = 9,
    SOYOKAZE_RUNTIME = 10, /* no runtime, or a blocking call made on a thread driving one */
    SOYOKAZE_PANIC = 11    /* the library panicked: a bug; the handles involved are fit only to be freed */
} soyokaze_status_t;

typedef enum {
    SOYOKAZE_HTTP_1_0 = 0,
    SOYOKAZE_HTTP_1_1 = 1,
    SOYOKAZE_HTTP_2 = 2,
    SOYOKAZE_HTTP_3 = 3
} soyokaze_version_t;

typedef enum {
    SOYOKAZE_GET = 0,
    SOYOKAZE_HEAD = 1,
    SOYOKAZE_POST = 2,
    SOYOKAZE_PUT = 3,
    SOYOKAZE_DELETE = 4,
    SOYOKAZE_CONNECT = 5,
    SOYOKAZE_OPTIONS = 6,
    SOYOKAZE_TRACE = 7,
    SOYOKAZE_PATCH = 8,
    /* Added after 0.9.0: any other method (RFC 9110 §9.1: a token, case
     * sensitive), of at most SOYOKAZE_METHOD_CAPACITY octets. The code alone
     * names none: soyokaze_message_method_name reads a message's name,
     * soyokaze_request_new_named and soyokaze_message_set_method_name set
     * one. Neither safe nor idempotent. */
    SOYOKAZE_METHOD_OTHER = 9
} soyokaze_method_t;

/* The longest method name held (ExtensionMethod::CAPACITY). A longer one is
 * refused; an HTTP/1.x server answers it 501 (RFC 9112 §3). */
#define SOYOKAZE_METHOD_CAPACITY 32

/* What a port or a version runs over. Nothing keys on a particular version
 * number: a port carries exactly the versions whose transport matches its own,
 * so a future version is routed by what it runs over rather than by name. */
typedef enum {
    SOYOKAZE_TRANSPORT_STREAM = 0,
    SOYOKAZE_TRANSPORT_QUIC = 1
} soyokaze_transport_kind_t;

/* How field names are cased on the way out. Names are always stored lowercase
 * and re-cased as they are written. */
typedef enum {
    SOYOKAZE_HEADER_CASE_TITLE = 0,
    SOYOKAZE_HEADER_CASE_LOWER = 1
} soyokaze_header_case_t;

/* Which kind of body a message carries. */
typedef enum {
    SOYOKAZE_BODY_NONE = 0,
    SOYOKAZE_BODY_DATA = 1,
    SOYOKAZE_BODY_TEXT = 2,
    SOYOKAZE_BODY_FILE = 3,
    SOYOKAZE_BODY_STREAM = 4  /* read a piece at a time as it is sent */
} soyokaze_body_kind_t;

/* One sliding-window rate limit: `count` connections per `period` seconds. */
typedef struct {
    double period;
    uint32_t count;
} soyokaze_rate_t;

typedef enum {
    SOYOKAZE_PORT_UDS = 0,
    SOYOKAZE_PORT_TCP = 1,
    SOYOKAZE_PORT_QUIC = 2
} soyokaze_port_kind_t;

typedef struct {
    soyokaze_port_kind_t kind;
    uint16_t number;      /* read for TCP and QUIC */
    const uint8_t *path;  /* read for UDS */
    size_t path_len;
} soyokaze_port_t;

/* What one end of a connection is doing on it. A user agent and a proxy send
 * requests; an origin and a gateway answer them; a tunnel relays octets
 * without reading the messages inside. */
typedef enum {
    SOYOKAZE_ROLE_USER_AGENT = 0,
    SOYOKAZE_ROLE_ORIGIN = 1,
    SOYOKAZE_ROLE_PROXY = 2,
    SOYOKAZE_ROLE_GATEWAY = 3,
    SOYOKAZE_ROLE_TUNNEL = 4
} soyokaze_role_t;

/* A content coding a message body may be carried in. SOYOKAZE_COMPRESSION_AUTO
 * names nothing on the wire: it is a choice, settled against what the peer said
 * it accepts just before the body goes out. Wherever a coding may be absent it
 * crosses as -1. */
typedef enum {
    SOYOKAZE_COMPRESSION_AUTO = 0,
    SOYOKAZE_COMPRESSION_ZSTD = 1,
    SOYOKAZE_COMPRESSION_BROTLI = 2,
    SOYOKAZE_COMPRESSION_GZIP = 3,
    SOYOKAZE_COMPRESSION_DEFLATE = 4
} soyokaze_compression_t;

/* How hard, and with how much memory, each codec encodes. Zero takes the
 * default; a negative quality or level is the crate's zero. What one encoder
 * holds for each setting is in docs/limits.md. Start from
 * soyokaze_encoder_settings_default() and adjust. */
typedef struct {
    int32_t zstd_level;     /* 0 takes 3; negative is one of zstd's fast levels; above 19 is held to 19 */
    int32_t brotli_quality; /* 0-11; 0 takes 5, negative is 0 */
    int32_t brotli_window;  /* log2 of the window, 10-24; 0 takes 22 */
    int32_t deflate_level;  /* gzip and deflate, 0-9; 0 takes 6, negative is 0 (stored) */
} soyokaze_encoder_settings_t;

/* What one connection is allowed to spend on the peer's behalf. Every field
 * is a ceiling. Timeouts are in seconds; as every double here, zero takes the
 * default and a negative value is the Rust zero, which for a timeout waits
 * forever. Counts mean what the Rust fields mean. Start from
 * soyokaze_limits_default() and adjust. */
typedef struct {
    uint64_t max_message_size;
    uint64_t max_message_body_size;
    uint64_t max_decompressed_body_size; /* what a received body may reach once decoded */

    uint32_t max_start_line_size;
    uint64_t max_headers_size;
    uint16_t max_header_count;
    uint32_t max_chunk_header_size;

    uint64_t read_chunk_size; /* room each read is given, not a cap */
    uint64_t stream_chunk_size; /* largest piece a file or stream body is sent in */
    uint64_t idle_capacity;

    uint32_t max_pending_handshakes;

    double handshake_timeout;
    double read_timeout;
    double write_timeout;
    double receive_timeout;
    double send_timeout;

    uint64_t inline_body_size;

    uint32_t max_concurrent_streams;
    uint64_t max_connection_buffer_size;
    uint32_t max_premature_resets;
    uint64_t max_encoder_table_size;

    uint32_t max_idle_frames;
    uint64_t h2_progress_octets; /* payload octets that buy back one idle frame */
    double h2_linger_timeout;    /* seconds an HTTP/2 close reads and discards what the peer still sends; negative does not */
    uint64_t output_high_water;

    uint64_t max_requests_per_connection; /* served per connection lifetime; zero serves forever */
    double qpack_block_timeout;
    double qpack_feedback_delay;          /* seconds QPACK decoder feedback waits to be batched; negative sends at once */
    double qpack_feedback_timeout;        /* longest seconds QPACK decoder feedback is held without stream data to carry it */
    uint32_t max_peer_uni_streams;
    uint32_t max_outstanding_sections;
    uint32_t max_blocked_streams;
    uint32_t tunnel_backlog;
    uint32_t command_backlog;

    double websocket_linger_timeout;
    uint32_t websocket_max_fragments;

    uint32_t max_cookies;
    uint16_t max_cookies_per_domain;
    uint32_t max_hsts_entries;

    /* Added after 0.7.0. */
    double quic_ack_hold; /* seconds a QUIC acknowledgement may wait for its response; 0 takes 0.001, negative sends at once */

    /* Added after 0.8.1. */
    double min_body_rate;   /* octets a second a body being received must keep up while its reader waits; 0 takes 500, negative sets no floor */
    double body_rate_grace; /* seconds a body's reader may wait before min_body_rate applies; 0 takes 20, negative allows none */
    /* How a body this end codes is encoded, as soyokaze_encoder_settings_t. */
    int32_t zstd_level;     /* 0 takes 3; negative is one of zstd's fast levels */
    int32_t brotli_quality; /* 0-11; 0 takes 5, negative is 0 */
    int32_t brotli_window;  /* log2 of the window, 10-24; 0 takes 22 */
    int32_t deflate_level;  /* gzip and deflate, 0-9; 0 takes 6, negative is 0 (stored) */
    double keepalive_interval; /* seconds without hearing from the peer before an HTTP/2 or QUIC PING asks it to answer; 0 and negative ask nothing (default) */
    double keepalive_timeout;  /* seconds a keepalive waits for an answer before the connection closes; 0 takes 20, negative waits as long as it takes */
    /* Added after 0.8.1. */
    int32_t h2_fair_share;         /* one HTTP/2 frame in this many goes to the stream that has waited longest, whatever its priority; 0 takes 8, negative leaves the order to priority alone */
    uint32_t max_queued_datagrams; /* received HTTP Datagrams one stream may hold unread; 0 takes 32 */
    uint64_t max_datagram_size;    /* largest HTTP Datagram payload sent or accepted; 0 takes 65535 */
    uint64_t max_capsule_size;     /* longest capsule accepted, type and length included; 0 takes 65600 */
    /* Added after 0.9.0. */
    bool websocket_deflate;        /* WebSocket connections offer and accept permessage-deflate (RFC 7692); off when false */
    bool websocket_deflate_no_context_takeover; /* a compressed WebSocket gives up its window between messages */
    uint32_t h2_initial_window_size; /* flow control window each HTTP/2 stream gives the peer (SETTINGS_INITIAL_WINDOW_SIZE); 0 takes 1 MiB */
    uint32_t h2_max_send_frame_size; /* largest HTTP/2 frame this end sends, below the peer's SETTINGS_MAX_FRAME_SIZE; 0 takes 16384 */
    bool disable_grease;           /* true sends no values of no meaning where a protocol reserves them, such as HTTP/3's reserved settings (RFC 9114 §7.2.4.1); false sends them */
    bool disable_content_codings;  /* true: a client connection adds no Accept-Encoding and decodes no response, handing the body and Content-Encoding over as received; false negotiates and decodes */
    /* Added after 2.0.0. */
    double h1_linger_timeout;      /* seconds a closing HTTP/1.x server reads and discards what the client still sends; 0 takes 10, negative does not */
} soyokaze_limits_t;

soyokaze_limits_t soyokaze_limits_default(void);
/* Limits for small memory (Limits::compact in the crate; docs/limits.md says
 * what each changes and why). Adjust and pass back as the default ones. */
soyokaze_limits_t soyokaze_limits_compact(void);

typedef struct soyokaze_runtime soyokaze_runtime_t;
typedef struct soyokaze_error soyokaze_error_t;
typedef struct soyokaze_url soyokaze_url_t;
typedef struct soyokaze_message soyokaze_message_t;
typedef struct soyokaze_cookie soyokaze_cookie_t;
typedef struct soyokaze_setcookie soyokaze_setcookie_t;
typedef struct soyokaze_cookiejar soyokaze_cookiejar_t;
typedef struct soyokaze_identity soyokaze_identity_t;
typedef struct soyokaze_ech_keys soyokaze_ech_keys_t;
typedef struct soyokaze_ech_config_list soyokaze_ech_config_list_t;
typedef struct soyokaze_client soyokaze_client_t;
typedef struct soyokaze_connection soyokaze_connection_t;
typedef struct soyokaze_websocket soyokaze_websocket_t;
typedef struct soyokaze_server soyokaze_server_t;
typedef struct soyokaze_server_handle soyokaze_server_handle_t;
typedef struct soyokaze_cluster soyokaze_cluster_t;
typedef struct soyokaze_callback_count soyokaze_callback_count_t;
typedef struct soyokaze_gate soyokaze_gate_t;
typedef struct soyokaze_permit soyokaze_permit_t;
typedef struct soyokaze_raw_socket soyokaze_raw_socket_t;
typedef struct soyokaze_headers soyokaze_headers_t;
typedef struct soyokaze_octets soyokaze_octets_t;
typedef struct soyokaze_text soyokaze_text_t;
typedef struct soyokaze_sha1 soyokaze_sha1_t;
typedef struct soyokaze_static_index soyokaze_static_index_t;
typedef struct soyokaze_fields soyokaze_fields_t;
typedef struct soyokaze_hpack_table soyokaze_hpack_table_t;
typedef struct soyokaze_hpack_encoder soyokaze_hpack_encoder_t;
typedef struct soyokaze_hpack_decoder soyokaze_hpack_decoder_t;
typedef struct soyokaze_qpack_table soyokaze_qpack_table_t;
typedef struct soyokaze_qpack_encoder soyokaze_qpack_encoder_t;
typedef struct soyokaze_qpack_decoder soyokaze_qpack_decoder_t;
typedef struct soyokaze_qpack_encoder_instruction soyokaze_qpack_encoder_instruction_t;
typedef struct soyokaze_qpack_decoder_instruction soyokaze_qpack_decoder_instruction_t;
typedef struct soyokaze_hsts_store soyokaze_hsts_store_t;
typedef struct soyokaze_date_cache soyokaze_date_cache_t;
typedef struct soyokaze_request_finalizer soyokaze_request_finalizer_t;
typedef struct soyokaze_response_finalizer soyokaze_response_finalizer_t;

void soyokaze_buffer_free(soyokaze_buffer_t buffer);
soyokaze_slice_t soyokaze_version(void);

/* `workers` of 0 uses one thread per core. Returns NULL on failure.
 *
 * Every call that runs on a runtime takes it through a const pointer: any
 * number of them, from any threads, may share one runtime at once — a
 * server's accept loops and a client's requests, most of all. Only
 * soyokaze_runtime_free must have it to itself, once nothing else uses it.
 * It waits for the runtime's work to finish, except on a thread inside a
 * runtime (a callback's), where it cannot wait: there the work is dropped
 * where it stands.
 *
 * A runtime does not survive fork(): the child has its memory but none of its
 * threads, so a call on it, or on anything made with it (a client, a server,
 * a connection, a socket), waits forever, and so does freeing it. In the
 * child make new ones and leave the inherited ones alone. A
 * soyokaze_raw_socket_t is only a descriptor and may be used on both sides. */
soyokaze_runtime_t *soyokaze_runtime_new(uint32_t workers);
/* Added after 2.0.0. soyokaze_runtime_new with at most `blocking_threads`
 * threads for work that blocks; 0 takes 512, and 1 is taken as 2. Each server
 * callback holds one until it returns (a WebSocket's or a connection's for as
 * long as that lives), and files are read and names resolved on them. One in
 * eight, and at least one, is kept from callbacks: past the rest, 448 of 512,
 * a callback waits until another returns. Threads are started as they are
 * needed, so a high ceiling costs nothing until it is reached. */
soyokaze_runtime_t *soyokaze_runtime_new_with(uint32_t workers, uint32_t blocking_threads);
void soyokaze_runtime_free(soyokaze_runtime_t *runtime);

/* ------------------------------------------------------------------ errors */

void soyokaze_error_free(soyokaze_error_t *error);
soyokaze_status_t soyokaze_error_status(const soyokaze_error_t *error);
soyokaze_slice_t soyokaze_error_message(const soyokaze_error_t *error);

/* Set on a SOYOKAZE_STREAM failure, which names the one stream that failed
 * while the connection itself stays usable; -1 on every other failure. */
int64_t soyokaze_error_stream_id(const soyokaze_error_t *error);
int64_t soyokaze_error_code(const soyokaze_error_t *error);

soyokaze_slice_t soyokaze_status_message(soyokaze_status_t status);
/* What went wrong without the prefix the message carries. */
soyokaze_slice_t soyokaze_error_reason(const soyokaze_error_t *error);

/* Raising a failure of your own, so it reads exactly like one the crate
 * raised. A SOYOKAZE_STREAM built by soyokaze_error_new names stream zero and
 * code zero; soyokaze_error_stream names them properly. */
soyokaze_error_t *soyokaze_error_new(soyokaze_status_t status, const uint8_t *reason, size_t reason_len);
soyokaze_error_t *soyokaze_error_stream(uint64_t stream_id, uint64_t code,
                                        const uint8_t *reason, size_t reason_len);
soyokaze_error_t *soyokaze_error_tls(const uint8_t *reason, size_t reason_len);
soyokaze_error_t *soyokaze_error_quic(const uint8_t *reason, size_t reason_len);
/* Consumes `error`. A protocol or limit failure becomes a stream one, so the
 * stream is reset instead of the connection; everything else comes back
 * unchanged. */
soyokaze_error_t *soyokaze_error_on_stream(soyokaze_error_t *error, uint64_t stream_id, uint64_t code);

/* ------------------------------------------------------------- vocabulary */

/* Ports, versions and what runs over what. A port carries exactly the versions
 * whose transport matches its own. */
soyokaze_transport_kind_t soyokaze_port_transport(const soyokaze_port_t *port);
bool soyokaze_port_carries(const soyokaze_port_t *port, soyokaze_version_t version);
/* Writes at most `count` versions through `out` and returns how many there
 * were; a NULL `out` counts without writing. Every array of versions taken
 * here and below is read entry by entry, and one holding a number that names
 * no version is refused as a whole: 0 here, empty or absent from the ALPN
 * calls, SOYOKAZE_INVALID from the negotiations. */
size_t soyokaze_port_offers(const soyokaze_port_t *port,
                            const soyokaze_version_t *versions, size_t count,
                            soyokaze_version_t *out);

soyokaze_slice_t soyokaze_version_alpn(soyokaze_version_t version);
/* -1 when the identifier names no version. */
int32_t soyokaze_version_from_alpn(const uint8_t *alpn, size_t alpn_len);
uint8_t soyokaze_version_major(soyokaze_version_t version);
soyokaze_transport_kind_t soyokaze_version_transport(soyokaze_version_t version);
soyokaze_slice_t soyokaze_version_name(soyokaze_version_t version);
/* -1 when the name spells no version. */
int32_t soyokaze_version_parse(const uint8_t *name, size_t name_len);

/* The ALPN protocol list, each identifier preceded by its length. */
soyokaze_buffer_t soyokaze_alpn_wire(const soyokaze_version_t *versions, size_t count);
/* Borrowed from `client`; absent when nothing matched. */
soyokaze_slice_t soyokaze_alpn_select(const soyokaze_version_t *versions, size_t count,
                                      const uint8_t *client, size_t client_len);
/* A NULL `alpn` stands for a handshake that agreed on nothing. */
soyokaze_status_t soyokaze_alpn_negotiated(const uint8_t *alpn, size_t alpn_len,
                                           const soyokaze_version_t *versions, size_t count,
                                           soyokaze_version_t *out,
                                           soyokaze_error_t **error);

/* Absent for SOYOKAZE_METHOD_OTHER, which names no one method. */
soyokaze_slice_t soyokaze_method_name(soyokaze_method_t method);
/* The name exactly as written ("get" is not GET): one of the nine,
 * SOYOKAZE_METHOD_OTHER for any other token of at most
 * SOYOKAZE_METHOD_CAPACITY octets, or -1 when the name spells no method. */
int32_t soyokaze_method_parse(const uint8_t *name, size_t name_len);
/* Both false for SOYOKAZE_METHOD_OTHER (RFC 9110 §9.2: this end does not know
 * what an extension method does, so it is never retried on its own). */
bool soyokaze_method_is_safe(soyokaze_method_t method);
bool soyokaze_method_is_idempotent(soyokaze_method_t method);

bool soyokaze_role_is_client(soyokaze_role_t role);
bool soyokaze_role_is_server(soyokaze_role_t role);

soyokaze_header_case_t soyokaze_header_case_from_version(soyokaze_version_t version);
soyokaze_buffer_t soyokaze_header_case_apply(soyokaze_header_case_t header_case,
                                             const uint8_t *name, size_t name_len);
bool soyokaze_header_case_apply_in_place(soyokaze_header_case_t header_case,
                                         uint8_t *name, size_t name_len);

/* ----------------------------------------------------------------- headers */

/* A field section on its own. One borrowed from a message belongs to that
 * message and must not be freed. */
uint32_t soyokaze_headers_well_known(const uint8_t *name, size_t name_len);
uint32_t soyokaze_headers_bit(bool matched, uint32_t index);
bool soyokaze_headers_named(const uint8_t *stored, size_t stored_len,
                            const uint8_t *name, size_t name_len);
soyokaze_headers_t *soyokaze_headers_new(void);

/* Room is an optimisation: a section grows past `fields` as fields are added,
 * and an ask larger than any section could hold is taken as the ceiling rather
 * than made into an allocation the machine would refuse. */
soyokaze_headers_t *soyokaze_headers_with_capacity(size_t fields);

/* Only a section from soyokaze_headers_new or soyokaze_headers_with_capacity
 * is freed this way; one borrowed from a message belongs to that message. */
void soyokaze_headers_free(soyokaze_headers_t *headers);
size_t soyokaze_headers_len(const soyokaze_headers_t *headers);
bool soyokaze_headers_is_empty(const soyokaze_headers_t *headers);
soyokaze_slice_t soyokaze_headers_name(const soyokaze_headers_t *headers, size_t index);
/* The value exactly as held (RFC 9110 5.5: obs-text, 0x80-0xFF, included). */
soyokaze_slice_t soyokaze_headers_value(const soyokaze_headers_t *headers, size_t index);
bool soyokaze_headers_contains(const soyokaze_headers_t *headers, const uint8_t *name, size_t name_len);
bool soyokaze_headers_absent(const soyokaze_headers_t *headers, const uint8_t *name, size_t name_len);
/* Values are held as the octets that were given or received, never decoded.
 * _get and _get_all are the crate's string views: a value that is not UTF-8
 * reads as absent from _get (as when the first field under the name has such
 * a value) and is passed over by _get_all and its count. The _bytes forms read
 * every value exactly as held. */
soyokaze_slice_t soyokaze_headers_get(const soyokaze_headers_t *headers, const uint8_t *name, size_t name_len);
size_t soyokaze_headers_get_all_count(const soyokaze_headers_t *headers, const uint8_t *name, size_t name_len);
soyokaze_slice_t soyokaze_headers_get_all(const soyokaze_headers_t *headers,
                                          const uint8_t *name, size_t name_len, size_t index);
soyokaze_slice_t soyokaze_headers_get_bytes(const soyokaze_headers_t *headers, const uint8_t *name, size_t name_len);
size_t soyokaze_headers_get_all_bytes_count(const soyokaze_headers_t *headers, const uint8_t *name, size_t name_len);
soyokaze_slice_t soyokaze_headers_get_all_bytes(const soyokaze_headers_t *headers,
                                                const uint8_t *name, size_t name_len, size_t index);
/* The name must be UTF-8; the value is taken as any octets. A value carrying
 * CR, LF or NUL is refused when the message is sent. */
bool soyokaze_headers_append(soyokaze_headers_t *headers,
                             const uint8_t *name, size_t name_len,
                             const uint8_t *value, size_t value_len);
/* Added after 2.0.0. soyokaze_headers_append, putting the field before every
 * other: RFC 9110 §7.2 has a user agent send Host first. */
bool soyokaze_headers_prepend(soyokaze_headers_t *headers,
                              const uint8_t *name, size_t name_len,
                              const uint8_t *value, size_t value_len);
/* The name must already be lowercase; one carrying an uppercase ASCII letter
 * is refused, since no lookup would ever find it. */
bool soyokaze_headers_append_lowercase(soyokaze_headers_t *headers,
                                       const uint8_t *name, size_t name_len,
                                       const uint8_t *value, size_t value_len);
bool soyokaze_headers_set(soyokaze_headers_t *headers,
                          const uint8_t *name, size_t name_len,
                          const uint8_t *value, size_t value_len);
bool soyokaze_headers_remove(soyokaze_headers_t *headers, const uint8_t *name, size_t name_len);

/* --------------------------------------------------------------------- url */

uint16_t soyokaze_url_default_port(const uint8_t *scheme, size_t scheme_len);
soyokaze_buffer_t soyokaze_url_authority_of(const uint8_t *scheme, size_t scheme_len,
                                            const uint8_t *host, size_t host_len,
                                            uint16_t port);
soyokaze_status_t soyokaze_url_parse(const uint8_t *url, size_t url_len,
                                     soyokaze_url_t **out,
                                     soyokaze_error_t **error);
void soyokaze_url_free(soyokaze_url_t *url);
soyokaze_slice_t soyokaze_url_scheme(const soyokaze_url_t *url);
soyokaze_slice_t soyokaze_url_host(const soyokaze_url_t *url);
soyokaze_slice_t soyokaze_url_target(const soyokaze_url_t *url);
uint16_t soyokaze_url_port(const soyokaze_url_t *url);
bool soyokaze_url_is_secure(const soyokaze_url_t *url);
soyokaze_buffer_t soyokaze_url_authority(const soyokaze_url_t *url);

/* ----------------------------------------------------------------- message */

soyokaze_message_t *soyokaze_message_new(soyokaze_version_t version);
/* A request as Request::new builds one: framed as HTTP/1.1 until a connection
 * says otherwise. What a client sends; soyokaze_message_request is the
 * lower-level Message::request, whose `version` a client replaces with the
 * one it negotiated anyway. */
soyokaze_message_t *soyokaze_request_new(soyokaze_method_t method, const uint8_t *target, size_t target_len);
/* soyokaze_request_new with the method by name: any token of at most
 * SOYOKAZE_METHOD_CAPACITY octets, exactly as written (the nine take their own
 * values). NULL when the name is no such token or the target not UTF-8.
 * Added after 0.9.0. */
soyokaze_message_t *soyokaze_request_new_named(const uint8_t *method, size_t method_len,
                                               const uint8_t *target, size_t target_len);
soyokaze_message_t *soyokaze_message_request(soyokaze_method_t method,
                                             const uint8_t *target,
                                             size_t target_len,
                                             soyokaze_version_t version);
soyokaze_message_t *soyokaze_message_response(uint16_t status_code,
                                              soyokaze_version_t version);
void soyokaze_message_free(soyokaze_message_t *message);

soyokaze_version_t soyokaze_message_version(const soyokaze_message_t *message);
int32_t soyokaze_message_method(const soyokaze_message_t *message);      /* -1 on a response; SOYOKAZE_METHOD_OTHER for an extension method */
/* The method as written, any method; borrowed from the message, absent on a
 * response. Added after 0.9.0. */
soyokaze_slice_t soyokaze_message_method_name(const soyokaze_message_t *message);
int32_t soyokaze_message_status_code(const soyokaze_message_t *message); /* -1 on a request */
soyokaze_slice_t soyokaze_message_target(const soyokaze_message_t *message);
/* The target's path without its query (not percent-decoded), and its query
 * without the `?`, borrowed from the message; absent when there is none. */
soyokaze_slice_t soyokaze_message_path(const soyokaze_message_t *message);
soyokaze_slice_t soyokaze_message_query(const soyokaze_message_t *message);
/* The query's name and value pairs, decoded as
 * application/x-www-form-urlencoded (WHATWG URL §5.1), into buffers the
 * caller frees. soyokaze_message_param finds the first called `name` and is
 * false when there is none. soyokaze_message_add_param adds one to the end of
 * the target's query, encoded. */
size_t soyokaze_message_param_count(const soyokaze_message_t *message);
bool soyokaze_message_param_at(const soyokaze_message_t *message, size_t index,
                               soyokaze_buffer_t *name, soyokaze_buffer_t *value);
bool soyokaze_message_param(const soyokaze_message_t *message, const uint8_t *name, size_t name_len,
                            soyokaze_buffer_t *out);
bool soyokaze_message_add_param(soyokaze_message_t *message,
                                const uint8_t *name, size_t name_len,
                                const uint8_t *value, size_t value_len);
bool soyokaze_message_is_request(const soyokaze_message_t *message);
bool soyokaze_message_is_response(const soyokaze_message_t *message);
bool soyokaze_message_is_informational(const soyokaze_message_t *message);
bool soyokaze_message_secure(const soyokaze_message_t *message);
bool soyokaze_message_set_secure(soyokaze_message_t *message, bool secure);

bool soyokaze_message_set_version(soyokaze_message_t *message, soyokaze_version_t version);
/* A negative `method` or `status_code`, or a NULL `target`, clears it.
 * soyokaze_message_set_method is false, changing nothing, for
 * SOYOKAZE_METHOD_OTHER (which names no method) or a value naming none. */
bool soyokaze_message_set_method(soyokaze_message_t *message, int32_t method);
/* Sets the method by name, as soyokaze_request_new_named reads it; a NULL
 * `name` clears it. False, changing nothing, for a name that is no such
 * token. Added after 0.9.0. */
bool soyokaze_message_set_method_name(soyokaze_message_t *message, const uint8_t *name, size_t name_len);
bool soyokaze_message_set_target(soyokaze_message_t *message, const uint8_t *target, size_t target_len);
bool soyokaze_message_set_status_code(soyokaze_message_t *message, int32_t status_code);
/* `method` is the request method a response is read against; -1 when none. */
bool soyokaze_message_opens_tunnel(const soyokaze_message_t *message, int32_t method);

/* Borrowed from the message, built empty when it has none yet. Belongs to the
 * message: do not free it, and do not hold it past the message. */
soyokaze_headers_t *soyokaze_message_headers(soyokaze_message_t *message);
soyokaze_headers_t *soyokaze_message_trailers(soyokaze_message_t *message);

size_t soyokaze_message_header_count(const soyokaze_message_t *message);
soyokaze_slice_t soyokaze_message_header_name(const soyokaze_message_t *message, size_t index);
soyokaze_slice_t soyokaze_message_header_value(const soyokaze_message_t *message, size_t index);
/* By index: every field, values exactly as held. By name: _header is absent
 * when the first value is not UTF-8, as soyokaze_headers_get; _header_bytes
 * reads it as held. */
soyokaze_slice_t soyokaze_message_header(const soyokaze_message_t *message,
                                         const uint8_t *name, size_t name_len);
soyokaze_slice_t soyokaze_message_header_bytes(const soyokaze_message_t *message,
                                               const uint8_t *name, size_t name_len);
bool soyokaze_message_append_header(soyokaze_message_t *message,
                                    const uint8_t *name, size_t name_len,
                                    const uint8_t *value, size_t value_len);
bool soyokaze_message_set_header(soyokaze_message_t *message,
                                 const uint8_t *name, size_t name_len,
                                 const uint8_t *value, size_t value_len);
bool soyokaze_message_remove_header(soyokaze_message_t *message,
                                    const uint8_t *name, size_t name_len);

size_t soyokaze_message_trailer_count(const soyokaze_message_t *message);
soyokaze_slice_t soyokaze_message_trailer_name(const soyokaze_message_t *message, size_t index);
soyokaze_slice_t soyokaze_message_trailer_value(const soyokaze_message_t *message, size_t index);
soyokaze_slice_t soyokaze_message_trailer(const soyokaze_message_t *message,
                                          const uint8_t *name, size_t name_len);
soyokaze_slice_t soyokaze_message_trailer_bytes(const soyokaze_message_t *message,
                                                const uint8_t *name, size_t name_len);
bool soyokaze_message_append_trailer(soyokaze_message_t *message,
                                     const uint8_t *name, size_t name_len,
                                     const uint8_t *value, size_t value_len);
bool soyokaze_message_set_trailer(soyokaze_message_t *message,
                                  const uint8_t *name, size_t name_len,
                                  const uint8_t *value, size_t value_len);
bool soyokaze_message_remove_trailer(soyokaze_message_t *message,
                                     const uint8_t *name, size_t name_len);

int64_t soyokaze_message_stream_id(const soyokaze_message_t *message); /* -1 when none */
bool soyokaze_message_set_stream_id(soyokaze_message_t *message, int64_t stream_id);
soyokaze_slice_t soyokaze_message_connection_id(const soyokaze_message_t *message);
/* A NULL `id` clears it. */
bool soyokaze_message_set_connection_id(soyokaze_message_t *message, const uint8_t *id, size_t id_len);

/* The address the request was received from, and its port, as text. Empty on a
 * response, on a message the caller built, and over a Unix socket, whose
 * accepted address names nothing. Free with soyokaze_buffer_free. */
soyokaze_buffer_t soyokaze_message_client(const soyokaze_message_t *message);

/* The content coding the body is to go out in. Set it before sending to have
 * the body coded on the way out; on a message that was received it reads as
 * what the coding the connection took off the body. This is Content-Encoding
 * and nothing else: Transfer-Encoding frames a body rather than codes it. */
int32_t soyokaze_message_compression(const soyokaze_message_t *message); /* -1 when none */
bool soyokaze_message_set_compression(soyokaze_message_t *message, int32_t compression); /* -1 clears it */
/* Whether the body is currently carried compressed, per Content-Encoding. */
bool soyokaze_message_is_compressed(const soyokaze_message_t *message);
/* The best coding the message's Accept-Encoding permits. */
int32_t soyokaze_message_accepted(const soyokaze_message_t *message); /* -1 when none */

/* Reads a body that is not in memory — a file, or a body still arriving from
 * the peer — into memory, so it can be coded. A body arriving from the peer
 * brings its trailer section with it, onto soyokaze_message_trailers. */
soyokaze_status_t soyokaze_message_materialize(const soyokaze_runtime_t *runtime,
                                               soyokaze_message_t *message,
                                               soyokaze_error_t **error);
/* Takes the next piece of the body into `*out`, waiting for it to arrive.
 * A body arriving from the peer comes a piece at a time; once it has ended,
 * `*ended` is set, `*out` is empty, and the trailer section, if one came, is
 * on the message. Any other body comes whole, as one piece. Free `*out` with
 * soyokaze_buffer_free. */
soyokaze_status_t soyokaze_message_next_body_piece(const soyokaze_runtime_t *runtime,
                                                   soyokaze_message_t *message,
                                                   soyokaze_buffer_t *out,
                                                   bool *ended,
                                                   soyokaze_error_t **error);
/* Codes the body in soyokaze_message_compression. `accepted` is the coding the
 * exchange permits, which is what SOYOKAZE_COMPRESSION_AUTO settles on; -1
 * permits none. The body must already be in memory. */
soyokaze_status_t soyokaze_message_compress(soyokaze_message_t *message, int32_t accepted, soyokaze_error_t **error);
/* As soyokaze_message_compress, encoding with `settings`; NULL takes the
 * defaults. A connection codes with the settings in its soyokaze_limits_t. */
soyokaze_status_t soyokaze_message_compress_with(soyokaze_message_t *message, int32_t accepted,
                                                 const soyokaze_encoder_settings_t *settings,
                                                 soyokaze_error_t **error);
/* Decodes a body that arrived coded and takes Content-Encoding off it. `max`
 * bounds what the decoded body may reach; passing it is SOYOKAZE_LIMIT.
 * A body still arriving is decoded as it is read instead, and the read is
 * where those failures are reported. A client decodes responses this way on
 * its own, so a large coded response arrives a piece at a time. */
soyokaze_status_t soyokaze_message_decompress(soyokaze_message_t *message, uint64_t max, soyokaze_error_t **error);

/* What the transport underneath turned out to be. Stamped on every message a
 * connection receives, so these read as absent on one the caller built. A
 * QUIC connection reports TLS 1.3, which is what it carries, but not the
 * cipher suite or group: the QUIC stack does not hand its session out. */
bool soyokaze_message_early_data(const soyokaze_message_t *message);
bool soyokaze_message_tls(const soyokaze_message_t *message);
int32_t soyokaze_message_tls_version(const soyokaze_message_t *message); /* wire code, -1 when none */
int32_t soyokaze_message_tls_group(const soyokaze_message_t *message);   /* wire code, -1 when none */
int32_t soyokaze_message_tls_cipher(const soyokaze_message_t *message);  /* wire code, -1 when none */
bool soyokaze_message_quic(const soyokaze_message_t *message);
int64_t soyokaze_message_quic_version(const soyokaze_message_t *message); /* -1 when none */
/* The DER certificate the peer presented (mutual TLS on a server, the
 * server's on a client), borrowed from the message; absent when none. */
soyokaze_slice_t soyokaze_message_peer_certificate(const soyokaze_message_t *message);

/* The informational (1xx) responses that came before a final response a
 * client received, in order (a 103 Early Hints, a 100 Continue), at most 16.
 * Each is borrowed from the message and valid while it is: never free it. */
size_t soyokaze_message_informational_count(const soyokaze_message_t *message);
const soyokaze_message_t *soyokaze_message_informational_at(const soyokaze_message_t *message, size_t index); /* NULL past the end */
/* Added after 0.9.0. Hands the interim (1xx) responses to `message`, a request
 * about to be sent, to `callback` as they arrive, ahead of the final response
 * soyokaze_client_send or soyokaze_client_request returns (the first 16, the
 * ones soyokaze_message_informational_at lists too). `response` is borrowed
 * for the call. Called from the runtime, on the task reading the connection,
 * from any thread: it must not block. It can still be called after the send
 * returns or gives up (a timeout, say), until the connection has let go of
 * the request's stream: keep `context` valid until the connection that sent
 * the request is closed, or the client that opened it is freed. A request a server received already
 * passes them back to that server's client when sent on, as a proxy must
 * (RFC 9110 §15.2); a NULL callback stops that. False for a NULL message. */
typedef void (*soyokaze_interim_callback_t)(void *context, const soyokaze_message_t *response);
bool soyokaze_message_set_interim_callback(soyokaze_message_t *message, soyokaze_interim_callback_t callback, void *context);

bool soyokaze_message_set_body_data(soyokaze_message_t *message, const uint8_t *data, size_t data_len);
bool soyokaze_message_set_body_text(soyokaze_message_t *message, const uint8_t *text, size_t text_len);
bool soyokaze_message_set_body_file(soyokaze_message_t *message, const uint8_t *path, size_t path_len);
bool soyokaze_message_clear_body(soyokaze_message_t *message);
soyokaze_body_kind_t soyokaze_message_body_kind(const soyokaze_message_t *message);
bool soyokaze_message_body_is_empty(const soyokaze_message_t *message);
/* Borrowed from the message; absent for a file that has not been read. */
soyokaze_slice_t soyokaze_message_body_inline(const soyokaze_message_t *message);
soyokaze_slice_t soyokaze_message_body_path(const soyokaze_message_t *message);
int64_t soyokaze_message_body_len(const soyokaze_message_t *message); /* -1 when unknown */

/* A body fed a piece at a time, read only while the message is sent, so it is
 * never held whole. `capacity` pieces may wait before a send blocks; `length`
 * is -1 when unknown, and otherwise must be delivered exactly. Feed it from a
 * thread of its own after the message has been handed over; free the sender to
 * end the body, or abort it to cut the body off so the peer sees it incomplete.
 * soyokaze_body_sender_send returns SOYOKAZE_CLOSED once nothing will read the
 * body, and SOYOKAZE_RUNTIME on a thread driving the runtime's asynchronous
 * work. A handler's callback is not one, but the body is read only once the
 * callback has returned the message: more than `capacity` pieces sent before
 * that wait forever. */
typedef struct soyokaze_body_sender soyokaze_body_sender_t;
soyokaze_body_sender_t *soyokaze_message_set_body_channel(soyokaze_message_t *message, size_t capacity, int64_t length);
soyokaze_status_t soyokaze_body_sender_send(const soyokaze_body_sender_t *sender, const uint8_t *data, size_t data_len,
                                            soyokaze_error_t **error);
void soyokaze_body_sender_abort(soyokaze_body_sender_t *sender, const uint8_t *reason, size_t reason_len);
/* Added after 0.9.0. Sets the trailer section the body ends with, a copy of
 * `trailers` (borrowed): sent after the last piece, as chunked trailers over
 * HTTP/1.1 and a trailing HEADERS over HTTP/2 and HTTP/3, after the
 * message's own trailers. Set it before freeing the last sender, or, for a
 * body with a length, before sending its last piece. SOYOKAZE_INVALID
 * for a field a trailer may not carry or a section set already; never blocks. */
soyokaze_status_t soyokaze_body_sender_set_trailers(const soyokaze_body_sender_t *sender, const soyokaze_headers_t *trailers,
                                                    soyokaze_error_t **error);
void soyokaze_body_sender_free(soyokaze_body_sender_t *sender);
/* Moves the body of `from` onto `to` without reading it; false when either is
 * null or both are the same message. */
bool soyokaze_message_move_body(soyokaze_message_t *to, soyokaze_message_t *from);
soyokaze_status_t soyokaze_message_body(const soyokaze_runtime_t *runtime,
                                        const soyokaze_message_t *message,
                                        soyokaze_buffer_t *out,
                                        soyokaze_error_t **error);

/* --------------------------------------------------------------- responses */

/* One constructor per ready-made response type; each returns a response
 * message with its Content-Type set, or NULL when the text is NULL or not
 * UTF-8. None takes a version: a server frames the response in the version of
 * the request it answers. soyokaze_response_new is Response::new with a body;
 * a NULL body leaves it absent. */
soyokaze_message_t *soyokaze_response_new(uint16_t status_code, const uint8_t *body, size_t body_len);
soyokaze_message_t *soyokaze_plain_text_response(const uint8_t *content, size_t content_len);
soyokaze_message_t *soyokaze_html_response(const uint8_t *content, size_t content_len);
soyokaze_message_t *soyokaze_markdown_response(const uint8_t *content, size_t content_len);
soyokaze_message_t *soyokaze_json_response(const uint8_t *content, size_t content_len);
soyokaze_message_t *soyokaze_file_response(const uint8_t *path, size_t path_len);
/* Answers `request` (only read) with the file the way a static file server
 * does: Range and 206/416, If-Match/If-None-Match/If-Modified-Since/
 * If-Unmodified-Since/If-Range and 304/412, ETag, Last-Modified and 405 for
 * anything but GET and HEAD. The file is read a piece at a time as it is sent. */
soyokaze_message_t *soyokaze_file_response_serve(const soyokaze_runtime_t *runtime, const soyokaze_message_t *request,
                                                 const uint8_t *path, size_t path_len);
soyokaze_message_t *soyokaze_redirect_response(const uint8_t *location, size_t location_len);
soyokaze_status_t soyokaze_message_set_cookie(soyokaze_message_t *message,
                                              const soyokaze_setcookie_t *cookie,
                                              soyokaze_error_t **error);
soyokaze_status_t soyokaze_message_delete_cookie(soyokaze_message_t *message,
                                                 const soyokaze_setcookie_t *cookie,
                                                 soyokaze_error_t **error);

/* The reason phrase a status code is conventionally sent with, and the media
 * type a path's extension names. Both borrowed from the library. */
soyokaze_slice_t soyokaze_status_reason(uint16_t status_code);
soyokaze_slice_t soyokaze_content_type(const uint8_t *path, size_t path_len);
/* `request` is read, not consumed. */
soyokaze_message_t *soyokaze_response_upgrade_required(const soyokaze_message_t *request,
                                                       soyokaze_version_t version,
                                                       const uint8_t *protocol, size_t protocol_len);
/* Added after 0.8.1. Reads a Range value against a representation of `size`
 * octets, for at most `max` ranges (ByteRange::parse_set): 1 when satisfiable,
 * with each range as first and last offset, inclusive, in `ranges` (room for
 * 2 * max numbers) and their number in *count; ranges that overlap or
 * nearly touch are merged, and the rest kept in the order the value names
 * them (a merged range where the earliest it absorbed was). 2 when nothing
 * it asks for exists
 * (416); 0 when it is to be ignored, as more than `max` ranges are.
 * soyokaze_file_response_serve answers several ranges with
 * multipart/byteranges itself. */
int32_t soyokaze_byte_ranges_parse(const uint8_t *value, size_t value_len, uint64_t size, size_t max,
                                   uint64_t *ranges, size_t *count);

/* ----------------------------------------------------------------- cookies */

soyokaze_cookie_t *soyokaze_cookie_new(void);
/* NULL for a value that is not UTF-8. */
soyokaze_cookie_t *soyokaze_cookie_parse(const uint8_t *value, size_t value_len);
/* Added after 2.0.0. soyokaze_cookie_parse for a field value as it arrived: a
 * pair that is not UTF-8 is skipped and the others are still read. */
soyokaze_cookie_t *soyokaze_cookie_parse_bytes(const uint8_t *value, size_t value_len);
void soyokaze_cookie_free(soyokaze_cookie_t *cookie);
size_t soyokaze_cookie_count(const soyokaze_cookie_t *cookie);
soyokaze_slice_t soyokaze_cookie_name(const soyokaze_cookie_t *cookie, size_t index);
soyokaze_slice_t soyokaze_cookie_value(const soyokaze_cookie_t *cookie, size_t index);
soyokaze_slice_t soyokaze_cookie_get(const soyokaze_cookie_t *cookie,
                                     const uint8_t *name, size_t name_len);
bool soyokaze_cookie_append(soyokaze_cookie_t *cookie,
                            const uint8_t *name, size_t name_len,
                            const uint8_t *value, size_t value_len);
soyokaze_buffer_t soyokaze_cookie_build(const soyokaze_cookie_t *cookie);

soyokaze_setcookie_t *soyokaze_setcookie_new(const uint8_t *name, size_t name_len,
                                             const uint8_t *value, size_t value_len);
soyokaze_status_t soyokaze_setcookie_parse(const uint8_t *value, size_t value_len,
                                           soyokaze_setcookie_t **out,
                                           soyokaze_error_t **error);
void soyokaze_setcookie_free(soyokaze_setcookie_t *cookie);
soyokaze_slice_t soyokaze_setcookie_name(const soyokaze_setcookie_t *cookie);
soyokaze_slice_t soyokaze_setcookie_value(const soyokaze_setcookie_t *cookie);
soyokaze_slice_t soyokaze_setcookie_expires(const soyokaze_setcookie_t *cookie);
bool soyokaze_setcookie_max_age(const soyokaze_setcookie_t *cookie, int64_t *out);
soyokaze_slice_t soyokaze_setcookie_domain(const soyokaze_setcookie_t *cookie);
soyokaze_slice_t soyokaze_setcookie_path(const soyokaze_setcookie_t *cookie);
bool soyokaze_setcookie_secure(const soyokaze_setcookie_t *cookie);
bool soyokaze_setcookie_httponly(const soyokaze_setcookie_t *cookie);
int32_t soyokaze_setcookie_samesite(const soyokaze_setcookie_t *cookie); /* 0 Strict, 1 Lax, 2 None, -1 unset */
bool soyokaze_setcookie_set_value(soyokaze_setcookie_t *cookie, const uint8_t *value, size_t value_len);
bool soyokaze_setcookie_set_expires(soyokaze_setcookie_t *cookie, const uint8_t *value, size_t value_len);
bool soyokaze_setcookie_set_max_age(soyokaze_setcookie_t *cookie, bool present, int64_t max_age);
bool soyokaze_setcookie_set_domain(soyokaze_setcookie_t *cookie, const uint8_t *value, size_t value_len);
bool soyokaze_setcookie_set_path(soyokaze_setcookie_t *cookie, const uint8_t *value, size_t value_len);
bool soyokaze_setcookie_set_secure(soyokaze_setcookie_t *cookie, bool secure);
bool soyokaze_setcookie_set_httponly(soyokaze_setcookie_t *cookie, bool http_only);
bool soyokaze_setcookie_set_samesite(soyokaze_setcookie_t *cookie, int32_t same_site);
soyokaze_status_t soyokaze_setcookie_build(const soyokaze_setcookie_t *cookie,
                                           soyokaze_buffer_t *out,
                                           soyokaze_error_t **error);

soyokaze_cookiejar_t *soyokaze_cookiejar_new(const soyokaze_limits_t *limits);
void soyokaze_cookiejar_free(soyokaze_cookiejar_t *jar);
bool soyokaze_cookiejar_learn(const soyokaze_cookiejar_t *jar, const soyokaze_url_t *url,
                              const soyokaze_slice_t *values, size_t value_count);
soyokaze_buffer_t soyokaze_cookiejar_cookie(const soyokaze_cookiejar_t *jar, const soyokaze_url_t *url);
void soyokaze_cookiejar_prune(const soyokaze_cookiejar_t *jar);
/* Reads a Public Suffix List in its own text format and refuses `Domain`
 * attributes it names (RFC 6265 §5.3 step 5). A jar starts with the copy
 * built into the library (soyokaze_bundled_suffixes_* below), which goes
 * stale; a caller that keeps a fresher copy hands it over here. */
bool soyokaze_cookiejar_set_public_suffixes(const soyokaze_cookiejar_t *jar, const uint8_t *text, size_t text_len);
bool soyokaze_cookiejar_is_public_suffix(const soyokaze_cookiejar_t *jar, const uint8_t *domain, size_t domain_len);

/* A stored cookie, as a jar holds it. The text points into a buffer handed
 * back through `storage`, which the caller frees once it is done with the
 * entry. `expires_in` is -1 when the cookie lasts the session. */
typedef struct {
    soyokaze_slice_t name;
    soyokaze_slice_t value;
    soyokaze_slice_t domain;
    bool host_only;
    soyokaze_slice_t path;
    bool secure;
    double expires_in;
} soyokaze_stored_cookie_t;

uint32_t soyokaze_cookie_default_max_cookies(void);
uint16_t soyokaze_cookie_default_max_cookies_per_domain(void);
bool soyokaze_cookie_is_separator(uint8_t octet);
soyokaze_slice_t soyokaze_samesite_name(int32_t same_site);
/* -1 when the name spells no attribute. */
int32_t soyokaze_samesite_parse(const uint8_t *name, size_t name_len);
bool soyokaze_setcookie_age(const uint8_t *text, size_t text_len, int64_t *out);
bool soyokaze_cookie_path_matches(const uint8_t *target, size_t target_len,
                                  const uint8_t *path, size_t path_len);
soyokaze_buffer_t soyokaze_cookie_default_path(const uint8_t *target, size_t target_len);
size_t soyokaze_cookiejar_count(const soyokaze_cookiejar_t *jar);
uint32_t soyokaze_cookiejar_max_cookies(const soyokaze_cookiejar_t *jar);
uint16_t soyokaze_cookiejar_max_cookies_per_domain(const soyokaze_cookiejar_t *jar);
bool soyokaze_cookiejar_entry(const soyokaze_cookiejar_t *jar, size_t index,
                              soyokaze_stored_cookie_t *out, soyokaze_buffer_t *storage);

/* The copy of the Public Suffix List built into the library (BundledSuffixes
 * in the crate), which a jar uses by default. The source, date and SHA-256
 * are borrowed from the library, and empty when it was built without the
 * list (soyokaze_bundled_suffixes_available() is then false, and the rules
 * are the default `*` alone). */
soyokaze_slice_t soyokaze_bundled_suffixes_source(void);
soyokaze_slice_t soyokaze_bundled_suffixes_date(void);
soyokaze_slice_t soyokaze_bundled_suffixes_sha256(void);
bool soyokaze_bundled_suffixes_available(void);
/* Borrowed from `domain` itself: a tail of the caller's octets. Absent when
 * `domain` is not UTF-8. */
soyokaze_slice_t soyokaze_bundled_suffixes_public_suffix(const uint8_t *domain, size_t domain_len);
/* `domain` is compared as given: lowercase, no leading or trailing dot. */
bool soyokaze_bundled_suffixes_is_public_suffix(const uint8_t *domain, size_t domain_len);

/* -------------------------------------------------------------------- hsts */

typedef struct {
    int64_t max_age; /* seconds; zero withdraws the policy */
    bool include_subdomains;
    bool preload;
} soyokaze_hsts_policy_t;

bool soyokaze_hsts_policy_parse(const uint8_t *value, size_t value_len, soyokaze_hsts_policy_t *out);
soyokaze_buffer_t soyokaze_hsts_policy_build(const soyokaze_hsts_policy_t *policy);

soyokaze_hsts_store_t *soyokaze_hsts_store_new(const soyokaze_limits_t *limits);
void soyokaze_hsts_store_free(soyokaze_hsts_store_t *store);
bool soyokaze_hsts_store_learn(const soyokaze_hsts_store_t *store,
                               const uint8_t *host, size_t host_len,
                               const uint8_t *header, size_t header_len,
                               bool secure);
bool soyokaze_hsts_store_is_known_host(const soyokaze_hsts_store_t *store,
                                const uint8_t *host, size_t host_len);
void soyokaze_hsts_store_prune(const soyokaze_hsts_store_t *store);

uint32_t soyokaze_hsts_default_max_entries(void);
soyokaze_hsts_policy_t soyokaze_hsts_policy_new(int64_t max_age);
/* Empty with a NULL pointer for an empty name and for an IP address, since
 * HSTS applies to host names only. */
soyokaze_buffer_t soyokaze_hsts_normalize(const uint8_t *host, size_t host_len);
size_t soyokaze_hsts_store_len(const soyokaze_hsts_store_t *store);
uint32_t soyokaze_hsts_store_max_entries(const soyokaze_hsts_store_t *store);

/* -------------------------------------------------------------------- auth */

/* HTTP authentication, the client's side (RFC 9110 §11, RFC 7617 Basic,
 * RFC 7616 Digest). A `WWW-Authenticate` or `Proxy-Authenticate` value is read
 * into a list, whose entries are copied out as challenges of their own. Which
 * challenge to answer, and whether to send Basic credentials over a connection
 * that is not encrypted, is the caller's decision. */
typedef struct soyokaze_challenges soyokaze_challenges_t;
typedef struct soyokaze_challenge soyokaze_challenge_t;
typedef struct soyokaze_credentials soyokaze_credentials_t;
typedef struct soyokaze_digest soyokaze_digest_t;

typedef enum {
    SOYOKAZE_DIGEST_MD5 = 0,
    SOYOKAZE_DIGEST_MD5_SESS = 1,
    SOYOKAZE_DIGEST_SHA256 = 2,
    SOYOKAZE_DIGEST_SHA256_SESS = 3
} soyokaze_digest_algorithm_t;

size_t soyokaze_challenge_max_challenges(void);
size_t soyokaze_challenge_max_params(void);
/* Malformed challenges are left out, so reading never fails; NULL only when
 * `value` is NULL or not UTF-8. */
soyokaze_challenges_t *soyokaze_challenges_parse(const uint8_t *value, size_t value_len);
void soyokaze_challenges_free(soyokaze_challenges_t *list);
size_t soyokaze_challenges_count(const soyokaze_challenges_t *list);
/* A copy owned by the caller, freed with soyokaze_challenge_free; NULL past
 * the end. */
soyokaze_challenge_t *soyokaze_challenges_get(const soyokaze_challenges_t *list, size_t index);
/* The scheme is kept as given (parsing lowercases it; a Digest challenge is
 * known by `digest`). A NULL `token68` means none. */
soyokaze_challenge_t *soyokaze_challenge_new(const uint8_t *scheme, size_t scheme_len,
                                             const uint8_t *token68, size_t token68_len);
void soyokaze_challenge_free(soyokaze_challenge_t *challenge);
/* Appended as given: nothing is lowercased or checked. */
bool soyokaze_challenge_append_param(soyokaze_challenge_t *challenge,
                                     const uint8_t *name, size_t name_len,
                                     const uint8_t *value, size_t value_len);
soyokaze_slice_t soyokaze_challenge_scheme(const soyokaze_challenge_t *challenge);
/* Absent when the challenge carries parameters instead. */
soyokaze_slice_t soyokaze_challenge_token68(const soyokaze_challenge_t *challenge);
size_t soyokaze_challenge_param_count(const soyokaze_challenge_t *challenge);
soyokaze_slice_t soyokaze_challenge_param_name(const soyokaze_challenge_t *challenge, size_t index);
soyokaze_slice_t soyokaze_challenge_param_value(const soyokaze_challenge_t *challenge, size_t index);
/* `name` is compared case-insensitively. */
soyokaze_slice_t soyokaze_challenge_param(const soyokaze_challenge_t *challenge,
                                          const uint8_t *name, size_t name_len);
/* Writes the index of the challenge answered most strongly (Digest with
 * SHA-256, then with MD5, then Basic; the first among equals). False when
 * none can be answered or an entry is NULL. */
bool soyokaze_challenge_preferred(const soyokaze_challenge_t *const *challenges, size_t count, size_t *index);

soyokaze_credentials_t *soyokaze_credentials_new(const uint8_t *username, size_t username_len,
                                                 const uint8_t *password, size_t password_len);
void soyokaze_credentials_free(soyokaze_credentials_t *credentials);
soyokaze_slice_t soyokaze_credentials_username(const soyokaze_credentials_t *credentials);
soyokaze_slice_t soyokaze_credentials_password(const soyokaze_credentials_t *credentials);
/* `Basic base64(user ":" password)`. SOYOKAZE_INVALID for a user name with a
 * colon, or a control character in either. */
soyokaze_status_t soyokaze_credentials_basic(const soyokaze_credentials_t *credentials,
                                             soyokaze_buffer_t *out, soyokaze_error_t **error);

/* -1 when the name is not one of the supported algorithms. */
int32_t soyokaze_digest_algorithm_parse(const uint8_t *name, size_t name_len);
soyokaze_slice_t soyokaze_digest_algorithm_name(soyokaze_digest_algorithm_t algorithm);
bool soyokaze_digest_algorithm_is_session(soyokaze_digest_algorithm_t algorithm);
uint8_t soyokaze_digest_algorithm_strength(soyokaze_digest_algorithm_t algorithm);
/* H(parts joined by ':') in lowercase hex. */
soyokaze_buffer_t soyokaze_digest_algorithm_digest(soyokaze_digest_algorithm_t algorithm,
                                                   const soyokaze_slice_t *parts, size_t count);

size_t soyokaze_digest_cnonce_size(void);
soyokaze_status_t soyokaze_digest_cnonce(soyokaze_buffer_t *out, soyokaze_error_t **error);
soyokaze_status_t soyokaze_digest_from_challenge(const soyokaze_challenge_t *challenge,
                                                 soyokaze_digest_t **out, soyokaze_error_t **error);
void soyokaze_digest_free(soyokaze_digest_t *digest);
soyokaze_slice_t soyokaze_digest_realm(const soyokaze_digest_t *digest);
soyokaze_slice_t soyokaze_digest_nonce(const soyokaze_digest_t *digest);
soyokaze_slice_t soyokaze_digest_opaque(const soyokaze_digest_t *digest);
soyokaze_slice_t soyokaze_digest_charset(const soyokaze_digest_t *digest);
/* A soyokaze_digest_algorithm_t, or -1 for a NULL `digest`. */
int32_t soyokaze_digest_algorithm(const soyokaze_digest_t *digest);
size_t soyokaze_digest_qop_count(const soyokaze_digest_t *digest);
soyokaze_slice_t soyokaze_digest_qop(const soyokaze_digest_t *digest, size_t index);
bool soyokaze_digest_userhash(const soyokaze_digest_t *digest);
bool soyokaze_digest_stale(const soyokaze_digest_t *digest);
/* The whole `Authorization` value for a request of `method` to `uri`. `nc`
 * starts at 1; `cnonce` comes from soyokaze_digest_cnonce, and a NULL one is
 * empty. Both are used only when the server offered `qop`. */
soyokaze_status_t soyokaze_digest_authorization(const soyokaze_digest_t *digest,
                                                const soyokaze_credentials_t *credentials,
                                                const uint8_t *method, size_t method_len,
                                                const uint8_t *uri, size_t uri_len,
                                                uint32_t nc,
                                                const uint8_t *cnonce, size_t cnonce_len,
                                                soyokaze_buffer_t *out, soyokaze_error_t **error);

/* ------------------------------------------------------------------- proxy */

/* Which proxy to use (the `http_proxy` family, read as curl reads it) and the
 * pieces it is described by. Nothing here dials. The tunnel handshake
 * (ProxyTunnel in the crate) is not bound: it runs over a transport the
 * caller connected, which no handle here stands for. */
typedef struct soyokaze_proxy soyokaze_proxy_t;
typedef struct soyokaze_proxy_credentials soyokaze_proxy_credentials_t;
typedef struct soyokaze_proxy_target soyokaze_proxy_target_t;
typedef struct soyokaze_no_proxy soyokaze_no_proxy_t;
typedef struct soyokaze_proxy_environment soyokaze_proxy_environment_t;

typedef enum {
    SOYOKAZE_PROXY_HTTP = 0,
    SOYOKAZE_PROXY_HTTPS = 1,
    SOYOKAZE_PROXY_SOCKS5 = 2,
    SOYOKAZE_PROXY_SOCKS5H = 3
} soyokaze_proxy_scheme_t;

/* -1 for a name other than http, https, socks5 and socks5h. */
int32_t soyokaze_proxy_scheme_from_name(const uint8_t *name, size_t name_len);
soyokaze_slice_t soyokaze_proxy_scheme_name(soyokaze_proxy_scheme_t scheme);
uint16_t soyokaze_proxy_scheme_default_port(soyokaze_proxy_scheme_t scheme);
bool soyokaze_proxy_scheme_resolves_remotely(soyokaze_proxy_scheme_t scheme);

/* Taken as given, not percent-decoded. */
soyokaze_proxy_credentials_t *soyokaze_proxy_credentials_new(const uint8_t *username, size_t username_len,
                                                             const uint8_t *password, size_t password_len);
/* `user[:password]`, each part percent-decoded. */
soyokaze_status_t soyokaze_proxy_credentials_from_userinfo(const uint8_t *userinfo, size_t userinfo_len,
                                                           soyokaze_proxy_credentials_t **out,
                                                           soyokaze_error_t **error);
void soyokaze_proxy_credentials_free(soyokaze_proxy_credentials_t *credentials);
soyokaze_slice_t soyokaze_proxy_credentials_username(const soyokaze_proxy_credentials_t *credentials);
soyokaze_slice_t soyokaze_proxy_credentials_password(const soyokaze_proxy_credentials_t *credentials);
soyokaze_status_t soyokaze_proxy_credentials_basic(const soyokaze_proxy_credentials_t *credentials,
                                                   soyokaze_buffer_t *out, soyokaze_error_t **error);

/* `scheme://[user[:password]@]host[:port][/]`; no scheme reads as http. The
 * error message never repeats the credentials. */
soyokaze_status_t soyokaze_proxy_parse(const uint8_t *url, size_t url_len,
                                       soyokaze_proxy_t **out, soyokaze_error_t **error);
/* From its parts, unchecked; `credentials` is copied and may be NULL. */
soyokaze_proxy_t *soyokaze_proxy_new(soyokaze_proxy_scheme_t scheme, const uint8_t *host, size_t host_len,
                                     uint16_t port, const soyokaze_proxy_credentials_t *credentials);
void soyokaze_proxy_free(soyokaze_proxy_t *proxy);
/* A soyokaze_proxy_scheme_t, or -1 for a NULL `proxy`. */
int32_t soyokaze_proxy_scheme(const soyokaze_proxy_t *proxy);
/* An IPv6 address without brackets. */
soyokaze_slice_t soyokaze_proxy_host(const soyokaze_proxy_t *proxy);
uint16_t soyokaze_proxy_port(const soyokaze_proxy_t *proxy);
/* Borrowed from `proxy`; NULL when it has none. */
const soyokaze_proxy_credentials_t *soyokaze_proxy_credentials(const soyokaze_proxy_t *proxy);
/* Empty with a NULL pointer when there are no credentials Basic can carry. */
soyokaze_buffer_t soyokaze_proxy_authorization(const soyokaze_proxy_t *proxy);

size_t soyokaze_proxy_target_max_name(void);
soyokaze_status_t soyokaze_proxy_target_parse(const uint8_t *host, size_t host_len,
                                              soyokaze_proxy_target_t **out, soyokaze_error_t **error);
void soyokaze_proxy_target_free(soyokaze_proxy_target_t *target);
bool soyokaze_proxy_target_is_ip(const soyokaze_proxy_target_t *target);
/* The name, or the address in text (IPv6 without brackets). */
soyokaze_buffer_t soyokaze_proxy_target_host(const soyokaze_proxy_target_t *target);
/* `host:port`, IPv6 in brackets. */
soyokaze_buffer_t soyokaze_proxy_target_authority(const soyokaze_proxy_target_t *target, uint16_t port);
bool soyokaze_proxy_target_is_name(const uint8_t *host, size_t host_len);
bool soyokaze_proxy_target_parse_port(const uint8_t *port, size_t port_len, uint16_t *out);

size_t soyokaze_no_proxy_max_entries(void);
/* Malformed entries are skipped; NULL only when `list` is NULL or not UTF-8. */
soyokaze_no_proxy_t *soyokaze_no_proxy_parse(const uint8_t *list, size_t list_len);
void soyokaze_no_proxy_free(soyokaze_no_proxy_t *list);
size_t soyokaze_no_proxy_count(const soyokaze_no_proxy_t *list);
bool soyokaze_no_proxy_matches(const soyokaze_no_proxy_t *list, const uint8_t *host, size_t host_len, uint16_t port);

/* What soyokaze_proxy_environment_from_lookup asks a variable's value of:
 * write it through `value` and return true, or return false when unset. The
 * value must stay readable until the from_lookup call returns; it is called
 * on the calling thread, before that call returns. */
typedef bool (*soyokaze_proxy_lookup_t)(void *context, const uint8_t *name, size_t name_len,
                                        soyokaze_slice_t *value);

/* The `index`-th variable a setting is read from, in the order tried:
 * setting 0 http, 1 https, 2 all, 3 no_proxy. Absent past the end. */
soyokaze_slice_t soyokaze_proxy_environment_variable(int32_t setting, size_t index);
soyokaze_status_t soyokaze_proxy_environment_read(soyokaze_proxy_environment_t **out, soyokaze_error_t **error);
soyokaze_status_t soyokaze_proxy_environment_from_lookup(soyokaze_proxy_lookup_t lookup, void *context,
                                                         soyokaze_proxy_environment_t **out,
                                                         soyokaze_error_t **error);
/* Each part copied; NULL proxies are none, a NULL `no_proxy` the empty list. */
soyokaze_proxy_environment_t *soyokaze_proxy_environment_new(const soyokaze_proxy_t *http,
                                                             const soyokaze_proxy_t *https,
                                                             const soyokaze_proxy_t *all,
                                                             const soyokaze_no_proxy_t *no_proxy);
void soyokaze_proxy_environment_free(soyokaze_proxy_environment_t *environment);
/* These four borrow from `environment`; a proxy is NULL when unset. */
const soyokaze_proxy_t *soyokaze_proxy_environment_http(const soyokaze_proxy_environment_t *environment);
const soyokaze_proxy_t *soyokaze_proxy_environment_https(const soyokaze_proxy_environment_t *environment);
const soyokaze_proxy_t *soyokaze_proxy_environment_all(const soyokaze_proxy_environment_t *environment);
const soyokaze_no_proxy_t *soyokaze_proxy_environment_no_proxy(const soyokaze_proxy_environment_t *environment);
/* Borrowed from `environment`; NULL to go direct. */
const soyokaze_proxy_t *soyokaze_proxy_environment_select(const soyokaze_proxy_environment_t *environment,
                                                          const uint8_t *scheme, size_t scheme_len,
                                                          const uint8_t *host, size_t host_len,
                                                          uint16_t port);

/* ------------------------------------------------------------------ altsvc */

/* HTTP Alternative Services (RFC 7838). Learn only from a field that arrived
 * over a connection trusted for the origin (§9.2), and join several Alt-Svc
 * field lines with ", " before parsing. The cache reads the clock itself. */
typedef struct soyokaze_altsvc soyokaze_altsvc_t;
typedef struct soyokaze_alt_service soyokaze_alt_service_t;
typedef struct soyokaze_altsvc_cache soyokaze_altsvc_cache_t;

/* Each count means what the Rust count means, zero included. Start from
 * soyokaze_altsvc_limits_default(). */
typedef struct {
    size_t max_origins;
    size_t max_per_origin;
} soyokaze_altsvc_limits_t;

soyokaze_altsvc_limits_t soyokaze_altsvc_limits_default(void);
uint64_t soyokaze_alt_service_default_max_age(void);
size_t soyokaze_altsvc_max_alternatives(void);
uint64_t soyokaze_altsvc_cache_max_age(void);

/* One alt-value; NULL when it is not a usable alternative. */
soyokaze_alt_service_t *soyokaze_alt_service_parse(const uint8_t *member, size_t member_len);
/* From its parts, unchecked; a NULL `host` is the origin's own. */
soyokaze_alt_service_t *soyokaze_alt_service_new(const uint8_t *protocol, size_t protocol_len,
                                                 const uint8_t *host, size_t host_len,
                                                 uint16_t port, uint64_t max_age, bool persist);
void soyokaze_alt_service_free(soyokaze_alt_service_t *service);
soyokaze_slice_t soyokaze_alt_service_protocol(const soyokaze_alt_service_t *service);
/* Absent when the alternative is on the origin's own host. */
soyokaze_slice_t soyokaze_alt_service_host(const soyokaze_alt_service_t *service);
uint16_t soyokaze_alt_service_port(const soyokaze_alt_service_t *service);
uint64_t soyokaze_alt_service_max_age(const soyokaze_alt_service_t *service);
bool soyokaze_alt_service_persist(const soyokaze_alt_service_t *service);
/* The same protocol, host and port. */
bool soyokaze_alt_service_same(const soyokaze_alt_service_t *service, const soyokaze_alt_service_t *other);
/* The Alt-Used value (RFC 7838 §5) naming it; freed with soyokaze_buffer_free. */
soyokaze_buffer_t soyokaze_alt_service_alt_used(const soyokaze_alt_service_t *service,
                                                const uint8_t *origin_host, size_t origin_host_len);

/* SOYOKAZE_PROTOCOL for `clear` beside alternatives, or no usable one. */
soyokaze_status_t soyokaze_altsvc_parse(const uint8_t *value, size_t value_len,
                                        soyokaze_altsvc_t **out, soyokaze_error_t **error);
soyokaze_altsvc_t *soyokaze_altsvc_new_clear(void);
/* Each copied; NULL for an empty array or a NULL entry. */
soyokaze_altsvc_t *soyokaze_altsvc_new_services(const soyokaze_alt_service_t *const *services, size_t count);
void soyokaze_altsvc_free(soyokaze_altsvc_t *field);
/* Added after 2.0.0. Takes `age` seconds (the response's Age, say) off the
 * freshness of every alternative, down to none (RFC 7838 §3.1). False for a
 * NULL field. */
bool soyokaze_altsvc_aged(soyokaze_altsvc_t *field, uint64_t age);
bool soyokaze_altsvc_is_clear(const soyokaze_altsvc_t *field);
size_t soyokaze_altsvc_count(const soyokaze_altsvc_t *field);
/* Borrowed from `field`, in the server's order of preference. */
const soyokaze_alt_service_t *soyokaze_altsvc_get(const soyokaze_altsvc_t *field, size_t index);

/* A NULL `limits` takes the defaults. */
soyokaze_altsvc_cache_t *soyokaze_altsvc_cache_new(const soyokaze_altsvc_limits_t *limits);
void soyokaze_altsvc_cache_free(soyokaze_altsvc_cache_t *cache);
soyokaze_altsvc_limits_t soyokaze_altsvc_cache_limits(const soyokaze_altsvc_cache_t *cache);
/* `origin` is the origin's serialization with the port always given
 * (`https://example.com:443`). */
bool soyokaze_altsvc_cache_learn(const soyokaze_altsvc_cache_t *cache, const uint8_t *origin, size_t origin_len,
                                 const soyokaze_altsvc_t *field);
/* A copy owned by the caller; NULL when there is none. */
soyokaze_alt_service_t *soyokaze_altsvc_cache_lookup(const soyokaze_altsvc_cache_t *cache,
                                                     const uint8_t *origin, size_t origin_len,
                                                     const uint8_t *protocol, size_t protocol_len);
bool soyokaze_altsvc_cache_forget(const soyokaze_altsvc_cache_t *cache, const uint8_t *origin, size_t origin_len,
                                  const soyokaze_alt_service_t *service);
void soyokaze_altsvc_cache_network_changed(const soyokaze_altsvc_cache_t *cache);
void soyokaze_altsvc_cache_prune(const soyokaze_altsvc_cache_t *cache);
void soyokaze_altsvc_cache_clear(const soyokaze_altsvc_cache_t *cache);
size_t soyokaze_altsvc_cache_len(const soyokaze_altsvc_cache_t *cache);

/* --------------------------------------------------------------------- sse */

/* Server-sent events: a text/event-stream body read incrementally (HTML
 * Living Standard §9.2.5, §9.2.6). Push what the body delivers, then call
 * soyokaze_event_stream_next_event until it hands back NULL; an error ends
 * the stream. */
typedef struct soyokaze_event_stream soyokaze_event_stream_t;
typedef struct soyokaze_event soyokaze_event_t;

/* Each count means what the Rust count means. Start from
 * soyokaze_event_limits_default(). */
typedef struct {
    size_t max_line;
    size_t max_event;
} soyokaze_event_limits_t;

soyokaze_event_limits_t soyokaze_event_limits_default(void);
soyokaze_slice_t soyokaze_event_stream_media_type(void);
/* A NULL `limits` takes the defaults. */
soyokaze_event_stream_t *soyokaze_event_stream_new(const soyokaze_event_limits_t *limits);
void soyokaze_event_stream_free(soyokaze_event_stream_t *stream);
/* SOYOKAZE_INVALID once the stream has ended. */
soyokaze_status_t soyokaze_event_stream_push(soyokaze_event_stream_t *stream, const uint8_t *data, size_t data_len,
                                             soyokaze_error_t **error);
void soyokaze_event_stream_finish(soyokaze_event_stream_t *stream);
/* `out` is NULL when no further event is dispatched yet; an event is owned by
 * the caller. SOYOKAZE_LIMIT when a line or an event's data grows too long. */
soyokaze_status_t soyokaze_event_stream_next_event(soyokaze_event_stream_t *stream, soyokaze_event_t **out,
                                                   soyokaze_error_t **error);
/* Empty when there is none. */
soyokaze_slice_t soyokaze_event_stream_last_event_id(const soyokaze_event_stream_t *stream);
/* Milliseconds; false when no valid `retry` field has come. */
bool soyokaze_event_stream_retry(const soyokaze_event_stream_t *stream, uint64_t *out);
void soyokaze_event_free(soyokaze_event_t *event);
soyokaze_slice_t soyokaze_event_type(const soyokaze_event_t *event);
soyokaze_slice_t soyokaze_event_data(const soyokaze_event_t *event);
soyokaze_slice_t soyokaze_event_id(const soyokaze_event_t *event);

/* --------------------------------------------------------------- forwarded */

/* Added after 0.8.1. Who a request came from behind proxies that are
 * trusted: Forwarded (RFC 7239) or X-Forwarded-For/-Proto/-Host, believed only
 * from a peer in one of the networks given. Nothing reads these fields
 * otherwise. */
typedef struct soyokaze_trusted_proxies soyokaze_trusted_proxies_t;
typedef struct soyokaze_forwarded_client soyokaze_forwarded_client_t;
typedef struct soyokaze_forwarded soyokaze_forwarded_t;

/* Each network an address or address/prefix ("10.0.0.0/8", "::1"). `unix`
 * trusts a peer on a Unix socket too. SOYOKAZE_INVALID for one that does not
 * parse. */
soyokaze_status_t soyokaze_trusted_proxies_new(const soyokaze_slice_t *networks, size_t network_count, bool unix,
                                               soyokaze_trusted_proxies_t **out, soyokaze_error_t **error);
void soyokaze_trusted_proxies_free(soyokaze_trusted_proxies_t *proxies);
/* The most entries read from one request; 0 takes 32. */
void soyokaze_trusted_proxies_set_max_hops(soyokaze_trusted_proxies_t *proxies, size_t max_hops);
/* Added after 0.9.0. The fields the trusted proxies write, and the only ones
 * read: SOYOKAZE_FORWARDING_X_FORWARDED (X-Forwarded-For/-Proto/-Host, the
 * default) or SOYOKAZE_FORWARDING_FORWARDED (Forwarded, RFC 7239). A proxy
 * passes every other field through as the client wrote it. False, changing
 * nothing, for any other value. */
#define SOYOKAZE_FORWARDING_X_FORWARDED 0
#define SOYOKAZE_FORWARDING_FORWARDED 1
bool soyokaze_trusted_proxies_set_fields(soyokaze_trusted_proxies_t *proxies, uint8_t fields);
/* NULL `address` is a Unix socket peer. */
bool soyokaze_trusted_proxies_trusts(const soyokaze_trusted_proxies_t *proxies, const uint8_t *address, size_t address_len);
/* Who sent `message`, a request a server received; NULL when either is. */
soyokaze_forwarded_client_t *soyokaze_trusted_proxies_resolve(const soyokaze_trusted_proxies_t *proxies,
                                                              const soyokaze_message_t *message);
void soyokaze_forwarded_client_free(soyokaze_forwarded_client_t *client);
soyokaze_buffer_t soyokaze_forwarded_client_address(const soyokaze_forwarded_client_t *client); /* empty: unknown */
int32_t soyokaze_forwarded_client_port(const soyokaze_forwarded_client_t *client);              /* -1: unknown */
soyokaze_slice_t soyokaze_forwarded_client_proto(const soyokaze_forwarded_client_t *client);    /* absent: unknown */
soyokaze_slice_t soyokaze_forwarded_client_host(const soyokaze_forwarded_client_t *client);     /* absent: unknown */
size_t soyokaze_forwarded_client_hops(const soyokaze_forwarded_client_t *client);

/* One Forwarded field value, at most `max` elements (0 takes 32). */
soyokaze_status_t soyokaze_forwarded_parse(const uint8_t *value, size_t value_len, size_t max,
                                           soyokaze_forwarded_t **out, soyokaze_error_t **error);
void soyokaze_forwarded_free(soyokaze_forwarded_t *forwarded);
size_t soyokaze_forwarded_count(const soyokaze_forwarded_t *forwarded);
/* `parameter` 0 by, 1 for, 2 host, 3 proto; absent when the element lacks it. */
soyokaze_slice_t soyokaze_forwarded_parameter(const soyokaze_forwarded_t *forwarded, size_t index, int32_t parameter);

/* ----------------------------------------------------------- proxyprotocol */

/* Added after 0.8.1. The PROXY protocol, versions 1 and 2: a load balancer's
 * header carrying the client's address ahead of the connection's octets. A
 * server reads one only when its config says so (proxy_protocol). */
typedef struct soyokaze_proxy_header soyokaze_proxy_header_t;

/* Zero is every default. */
typedef struct {
    const soyokaze_trusted_proxies_t *sources; /* the load balancers believed; NULL believes any peer */
    double timeout;     /* seconds to deliver the header; 0 takes 5, negative bounds it by the handshake timeout */
    size_t max_size;    /* the longest version 2 header; 0 takes 4096 */
    bool disable_v1;
    bool disable_v2;
} soyokaze_proxy_protocol_t;

soyokaze_proxy_protocol_t soyokaze_proxy_protocol_default(void);
/* *out NULL and *used 0 while `data` is the start of a header still arriving.
 * `max` bounds a version 2 header; 0 takes 4096. */
soyokaze_status_t soyokaze_proxy_header_parse(const uint8_t *data, size_t data_len, size_t max,
                                              soyokaze_proxy_header_t **out, size_t *used,
                                              soyokaze_error_t **error);
/* Each address "ip:port" ("[v6]:port"); either absent makes a header that
 * relays nothing. */
soyokaze_status_t soyokaze_proxy_header_new(const uint8_t *source, size_t source_len,
                                            const uint8_t *destination, size_t destination_len,
                                            soyokaze_proxy_header_t **out, soyokaze_error_t **error);
void soyokaze_proxy_header_free(soyokaze_proxy_header_t *header);
uint8_t soyokaze_proxy_header_version(const soyokaze_proxy_header_t *header);
bool soyokaze_proxy_header_relayed(const soyokaze_proxy_header_t *header);
soyokaze_buffer_t soyokaze_proxy_header_source(const soyokaze_proxy_header_t *header);      /* empty: none */
soyokaze_buffer_t soyokaze_proxy_header_destination(const soyokaze_proxy_header_t *header); /* empty: none */
size_t soyokaze_proxy_header_tlv_count(const soyokaze_proxy_header_t *header);
int32_t soyokaze_proxy_header_tlv_type(const soyokaze_proxy_header_t *header, size_t index); /* -1 past the end */
soyokaze_slice_t soyokaze_proxy_header_tlv_value(const soyokaze_proxy_header_t *header, size_t index);
soyokaze_status_t soyokaze_proxy_header_add_tlv(soyokaze_proxy_header_t *header, uint8_t kind,
                                                const uint8_t *value, size_t value_len);
/* `version` 1 or 2. */
soyokaze_status_t soyokaze_proxy_header_encode(const soyokaze_proxy_header_t *header, uint8_t version,
                                               soyokaze_buffer_t *out, soyokaze_error_t **error);

/* --------------------------------------------------------------- multipart */

/* Added after 0.8.1. Forms (application/x-www-form-urlencoded and
 * multipart/form-data) and multipart bodies read as they arrive (RFC 2046
 * §5.1, RFC 7578). Zero in a limit takes its default. */
typedef struct soyokaze_form soyokaze_form_t;
typedef struct soyokaze_multipart_parser soyokaze_multipart_parser_t;

typedef struct {
    uint32_t max_parts;       /* parts or urlencoded fields; 0 takes 128 */
    uint32_t max_header_size; /* one part's field section; 0 takes 8 KiB */
    uint64_t max_part_size;   /* one part's content; 0 takes 16 MiB */
    uint64_t max_size;        /* the whole body; 0 takes 64 MiB */
} soyokaze_multipart_limits_t;

soyokaze_multipart_limits_t soyokaze_multipart_limits_default(void);
/* Reads the form a request carries, whichever of the two it is; the body is
 * gone from `message` afterwards. SOYOKAZE_PROTOCOL for a body that is neither
 * or does not parse, SOYOKAZE_LIMIT past `limits` (NULL takes the defaults). */
soyokaze_status_t soyokaze_message_form(const soyokaze_runtime_t *runtime, soyokaze_message_t *message,
                                        const soyokaze_multipart_limits_t *limits,
                                        soyokaze_form_t **out, soyokaze_error_t **error);
soyokaze_status_t soyokaze_form_urlencoded(const uint8_t *data, size_t data_len,
                                           const soyokaze_multipart_limits_t *limits,
                                           soyokaze_form_t **out, soyokaze_error_t **error);
soyokaze_status_t soyokaze_form_multipart(const uint8_t *boundary, size_t boundary_len,
                                          const uint8_t *data, size_t data_len,
                                          const soyokaze_multipart_limits_t *limits,
                                          soyokaze_form_t **out, soyokaze_error_t **error);
void soyokaze_form_free(soyokaze_form_t *form);
size_t soyokaze_form_count(const soyokaze_form_t *form);
/* `property` 0 name, 1 file name, 2 Content-Type, 3 value; absent when the
 * field lacks it. */
soyokaze_slice_t soyokaze_form_field(const soyokaze_form_t *form, size_t index, int32_t property);

/* The boundary a Content-Type names for multipart/<subtype>; empty if none. */
soyokaze_buffer_t soyokaze_multipart_boundary(const uint8_t *content_type, size_t content_type_len,
                                              const uint8_t *subtype, size_t subtype_len);
typedef struct {
    int32_t kind;                 /* 0 nothing until more is pushed, 1 a part begins, 2 content, 3 the part ends, 4 the end */
    soyokaze_headers_t *headers;  /* 1: the part's fields, owned by the caller; NULL otherwise */
    soyokaze_buffer_t data;       /* 2: the piece, owned by the caller; empty otherwise */
} soyokaze_multipart_event_t;

soyokaze_status_t soyokaze_multipart_parser_new(const uint8_t *boundary, size_t boundary_len,
                                                const soyokaze_multipart_limits_t *limits,
                                                soyokaze_multipart_parser_t **out, soyokaze_error_t **error);
void soyokaze_multipart_parser_free(soyokaze_multipart_parser_t *parser);
soyokaze_status_t soyokaze_multipart_parser_push(soyokaze_multipart_parser_t *parser, const uint8_t *data, size_t data_len,
                                                 soyokaze_error_t **error);
soyokaze_status_t soyokaze_multipart_parser_finish(soyokaze_multipart_parser_t *parser, soyokaze_error_t **error);
soyokaze_status_t soyokaze_multipart_parser_next_event(soyokaze_multipart_parser_t *parser, soyokaze_multipart_event_t *out,
                                                 soyokaze_error_t **error);

/* --------------------------------------------------------------------- tls */

/* The TLS details a context is built with, beyond its identity and roots.
 * Start from soyokaze_tls_config_default() and adjust. Each string is an
 * OpenSSL list, entries separated by ':' and most preferred first; an absent
 * slice takes soyokaze's safe default list, never BoringSSL's wider one. In
 * `ciphers`, entries with an RFC 8446 name (TLS_AES_256_GCM_SHA384, ...)
 * restrict and order TLS 1.3 and the rest TLS 1.2. The defaults admit ECDSA
 * and RSA certificates (ECDSA preferred, no SHA-1); see docs/tls.md. */
typedef struct {
    soyokaze_slice_t ciphers;              /* TLS 1.2 and 1.3 in one list */
    soyokaze_slice_t groups;               /* key exchange groups */
    soyokaze_slice_t signature_algorithms; /* ecdsa_secp384r1_sha384, rsa_pss_rsae_sha256 names */
    bool prefer_server_ciphers;            /* true in soyokaze_tls_config_default();
                                            * a zeroed struct turns it off */
    bool session_tickets;
    bool early_data;
    bool certificate_compression;          /* RFC 8879 zlib */
    /* The oldest TLS version to negotiate, as its wire code: 0x0303 is
     * TLS 1.2, 0x0304 TLS 1.3. 0 takes the default, TLS 1.2; anything older
     * or unknown makes building a context fail. Added after 0.6.3. */
    uint16_t minimum_version;
} soyokaze_tls_config_t;

soyokaze_tls_config_t soyokaze_tls_config_default(void);

soyokaze_identity_t *soyokaze_identity_new(const soyokaze_slice_t *certificates, size_t certificate_count,
                                           const uint8_t *key, size_t key_len);
soyokaze_status_t soyokaze_identity_from_pkcs12(const uint8_t *data, size_t data_len,
                                                const uint8_t *passphrase, size_t passphrase_len,
                                                soyokaze_identity_t **out,
                                                soyokaze_error_t **error);
void soyokaze_identity_free(soyokaze_identity_t *identity);
/* Added after 0.8.1. Staples `ocsp`, a DER OCSPResponse, to every handshake
 * serving this identity; absent staples none. Nothing is fetched: hand a
 * fresh one to soyokaze_server_reload. */
soyokaze_status_t soyokaze_identity_set_ocsp(soyokaze_identity_t *identity, const uint8_t *ocsp, size_t ocsp_len);

soyokaze_status_t soyokaze_ech_keys_generate(const uint8_t *public_name, size_t public_name_len,
                                             uint8_t config_id,
                                             soyokaze_ech_keys_t **out,
                                             soyokaze_error_t **error);
/* Returns NULL when an argument is NULL or `config` is longer than 65535
 * octets, which no ECHConfigList can carry. */
soyokaze_ech_keys_t *soyokaze_ech_keys_new(const uint8_t *config, size_t config_len,
                                           const uint8_t *private_key, size_t private_key_len);
void soyokaze_ech_keys_free(soyokaze_ech_keys_t *keys);
soyokaze_slice_t soyokaze_ech_keys_config(const soyokaze_ech_keys_t *keys);
soyokaze_slice_t soyokaze_ech_keys_private_key(const soyokaze_ech_keys_t *keys);
soyokaze_buffer_t soyokaze_ech_keys_config_list(const soyokaze_ech_keys_t *keys);

soyokaze_status_t soyokaze_ech_config_list_parse(const uint8_t *data, size_t data_len,
                                                 soyokaze_ech_config_list_t **out,
                                                 soyokaze_error_t **error);
void soyokaze_ech_config_list_free(soyokaze_ech_config_list_t *list);
size_t soyokaze_ech_config_list_count(const soyokaze_ech_config_list_t *list);
uint16_t soyokaze_ech_config_version(const soyokaze_ech_config_list_t *list, size_t index);
soyokaze_slice_t soyokaze_ech_config_public_name(const soyokaze_ech_config_list_t *list, size_t index);
int32_t soyokaze_ech_config_maximum_name_length(const soyokaze_ech_config_list_t *list, size_t index);

/* Which encoding a certificate or key blob is in. One DER blob holds exactly
 * one object; one PEM blob holds as many as were concatenated into it. */
typedef enum {
    SOYOKAZE_FORMAT_DER = 0,
    SOYOKAZE_FORMAT_PEM = 1
} soyokaze_format_t;

/* What a connection turned out to be underneath. A -1 stands for a value the
 * handshake did not settle. A QUIC connection reports TLS 1.3, which is what
 * it carries, but not the cipher suite or group. */
typedef struct {
    bool secure;
    bool early_data;
    bool tls;
    int32_t tls_version;
    int32_t tls_group;
    int32_t tls_cipher;
    bool quic;
    int64_t quic_version;
} soyokaze_security_t;

uint16_t soyokaze_tls_version_1_3(void);
uint8_t soyokaze_format_sequence(void);
soyokaze_format_t soyokaze_format_of(const uint8_t *raw, size_t raw_len);
/* -1 when the blob will not parse. */
ptrdiff_t soyokaze_format_certificate_count(const uint8_t *raw, size_t raw_len);
soyokaze_buffer_t soyokaze_format_certificate(const uint8_t *raw, size_t raw_len, size_t index);
soyokaze_buffer_t soyokaze_format_private_key(const uint8_t *raw, size_t raw_len);
soyokaze_security_t soyokaze_security_default(void);
soyokaze_security_t soyokaze_security_quic(int64_t quic_version);
bool soyokaze_security_apply(const soyokaze_security_t *security, soyokaze_message_t *message);
soyokaze_security_t soyokaze_message_security(const soyokaze_message_t *message);
uint16_t soyokaze_ech_config_supported_version(void);
uint16_t soyokaze_ech_kem_x25519_hkdf_sha256(void);
uint16_t soyokaze_ech_kdf_hkdf_sha256(void);
uint16_t soyokaze_ech_aead_aes_128_gcm(void);
uint8_t soyokaze_ech_maximum_name_length(void);
soyokaze_buffer_t soyokaze_ech_keys_encode(const uint8_t *public_name, size_t public_name_len,
                                           uint8_t config_id,
                                           const uint8_t *public_key, size_t public_key_len);
/* -1 when the chain will not parse. */
ptrdiff_t soyokaze_identity_certificate_count(const soyokaze_identity_t *identity);
soyokaze_buffer_t soyokaze_identity_certificate(const soyokaze_identity_t *identity, size_t index);
soyokaze_buffer_t soyokaze_identity_private_key(const soyokaze_identity_t *identity);

/* --------------------------------------------------------------------- api */

/* The versions offered when nothing narrows them, newest first. */
size_t soyokaze_versions_count(void);
int32_t soyokaze_versions_at(size_t index); /* -1 past the end */
const soyokaze_version_t *soyokaze_versions(void);

/* The server's admission control. A server builds its own from its limits, so
 * nothing here needs calling for an ordinary server; it is for a caller that
 * admits connections itself, and for reading what a running gate is doing.
 * An admitted connection holds a permit until it is freed. A NULL `rates`
 * carries none, whatever `rate_count` says. */
soyokaze_gate_t *soyokaze_gate_new(uint32_t max_connections, uint32_t max_connections_per_ip,
                                   const soyokaze_rate_t *rates, size_t rate_count,
                                   size_t max_connection_history);
void soyokaze_gate_free(soyokaze_gate_t *gate);
uint32_t soyokaze_gate_count(const soyokaze_gate_t *gate);
uint32_t soyokaze_gate_max_connections(const soyokaze_gate_t *gate);
uint32_t soyokaze_gate_max_connections_per_ip(const soyokaze_gate_t *gate);
size_t soyokaze_gate_max_connection_history(const soyokaze_gate_t *gate);
size_t soyokaze_gate_rate_count(const soyokaze_gate_t *gate);
soyokaze_rate_t soyokaze_gate_rate(const soyokaze_gate_t *gate, size_t index);
double soyokaze_gate_window(const soyokaze_gate_t *gate);
/* `ip` is an address in its text form; NULL counts the connections admitted
 * without one. */
uint32_t soyokaze_gate_count_for(const soyokaze_gate_t *gate, const uint8_t *ip, size_t ip_len);
/* NULL when the connection is turned away. */
soyokaze_permit_t *soyokaze_gate_admit(const soyokaze_gate_t *gate, const uint8_t *ip, size_t ip_len);
void soyokaze_gate_sweep(const soyokaze_gate_t *gate);
void soyokaze_permit_free(soyokaze_permit_t *permit);
soyokaze_buffer_t soyokaze_permit_address(const soyokaze_permit_t *permit);
/* A handle of its own, freed with soyokaze_gate_free. */
soyokaze_gate_t *soyokaze_permit_gate(const soyokaze_permit_t *permit);

/* ------------------------------------------------------------------ client */

/* The limits a client applies on top of the per-message ones. Start from
 * soyokaze_client_limits_default() and adjust. */
typedef struct {
    soyokaze_limits_t message;
    double connection_timeout; /* seconds; 0 takes 10, negative waits forever */
} soyokaze_client_limits_t;

soyokaze_client_limits_t soyokaze_client_limits_default(void);
/* Client limits for small memory: soyokaze_limits_compact() with no floor on
 * how fast a body arrives. A client for small memory also takes smaller pool
 * ceilings: 2 idle connections per origin and 8 in all. */
soyokaze_client_limits_t soyokaze_client_limits_compact(void);

/* One host's ECH configuration list; a host of "*" applies wherever no exact
 * entry matches. */
typedef struct {
    soyokaze_slice_t host;
    soyokaze_slice_t config_list;
} soyokaze_ech_entry_t;

/* An origin (an http:// or https:// URL) and the Unix socket that reaches it. */
typedef struct {
    soyokaze_slice_t origin;
    soyokaze_slice_t path;
} soyokaze_origin_path_t;

/* An origin and the credentials its 401 challenges are answered with. */
typedef struct {
    soyokaze_slice_t origin;
    soyokaze_slice_t username;
    soyokaze_slice_t password;
} soyokaze_origin_credentials_t;

/* Resolves `host`: writes IP literals, one per line, into the out_capacity
 * octets at `out` and returns how many octets it wrote, or a negative number
 * when the name does not resolve. Called on a blocking thread, from any
 * thread at once. A call cannot be cancelled: it can still be running after
 * the request that made it gave up, and after soyokaze_client_free. Keep
 * `context` alive until soyokaze_client_callbacks_in_flight() is zero. */
typedef int64_t (*soyokaze_resolve_t)(void *context, const uint8_t *host, size_t host_len, uint16_t port,
                                      uint8_t *out, size_t out_capacity);

/* Decides whether a redirect is followed. `from` and `to` are borrowed for the
 * call; `method` is the redirected request's soyokaze_method_t
 * (SOYOKAZE_METHOD_OTHER for an extension method, which is the request's own
 * method kept: only a 303 changes one, to GET); `hop` says
 * which redirect of the request this is, counting from 1. Called from the client's runtime, from any thread at once; it must
 * not block. */
typedef bool (*soyokaze_redirect_policy_t)(void *context, const soyokaze_url_t *from, const soyokaze_url_t *to,
                                           uint16_t status, int32_t method, uint32_t hop);

/* NULL wherever a config is asked for takes every default; a NULL pointer
 * inside the struct takes that field's default the same way. */
typedef struct {
    const int32_t *versions; /* soyokaze_version_t values, most preferred first */
    size_t version_count;
    const soyokaze_client_limits_t *limits;
    bool secure;
    bool cookies;
    bool hsts;
    const soyokaze_slice_t *roots; /* each DER or PEM; NULL keeps the platform store */
    size_t root_count;
    const soyokaze_tls_config_t *tls; /* NULL takes every default */
    const soyokaze_ech_entry_t *ech;
    size_t ech_count;
    /* Added after 0.6.3; zero keeps the default unless said otherwise. */
    uint32_t max_informational_responses; /* 1xx responses read past; 0 takes 8 */
    double request_timeout;               /* seconds for one exchange up to the response head; 0 takes 300, negative waits forever */
    double connection_attempt_delay;      /* RFC 8305 seconds before trying the next address; 0 takes 0.25, negative tries all at once */
    /* Added after 0.7.0. */
    uint32_t max_redirects;               /* redirects soyokaze_client_send follows; 0 follows none */
    bool disable_pool;                    /* true dials a connection for every request instead of reusing idle ones */
    uint32_t pool_idle_per_origin;        /* idle connections kept per origin; 0 takes 8 */
    uint32_t pool_idle_total;             /* idle connections kept in all; 0 takes 64 */
    double pool_idle_timeout;             /* seconds a connection may sit idle; 0 takes 30, negative (or INFINITY) keeps it */
    /* Added after 0.8.1. */
    double total_timeout;                 /* seconds for a whole request, body included; 0 takes the default (none), negative sets none */
    const soyokaze_identity_t *identity;  /* presented when a server asks for a certificate (mutual TLS); borrowed
                                           * and copied; NULL presents none */
    const soyokaze_origin_path_t *unix_sockets; /* origins reached through a Unix socket instead of TCP */
    size_t unix_socket_count;
    soyokaze_slice_t proxy;               /* http://, https://, socks5:// or socks5h:// URL; absent goes direct */
    soyokaze_slice_t no_proxy;            /* hosts the proxy skips, in the no_proxy syntax; refused when not UTF-8 */
    bool proxy_from_environment;          /* true reads http_proxy, https_proxy, all_proxy and no_proxy when proxy is absent */
    soyokaze_resolve_t resolver;          /* NULL takes the platform's resolver */
    void *resolver_context;               /* passed to resolver as is */
    uint32_t max_tls_sessions;            /* TLS sessions kept to resume with; 0 takes 64 */
    bool disable_tls_resumption;          /* true never resumes a TLS session */
    bool disable_alt_svc;                 /* true ignores Alt-Svc instead of trying HTTP/3 */
    uint32_t max_retries;                 /* times a failed request is sent again; 0 never retries */
    bool retry_non_idempotent;            /* true retries POST and other non-idempotent methods too */
    const uint16_t *retry_statuses;       /* statuses retried; NULL takes 429 and 503, a count of 0 retries none */
    size_t retry_status_count;
    double retry_backoff;                 /* seconds before the first retry; 0 takes 0.1, negative waits none */
    double retry_max_backoff;             /* seconds the backoff grows to; 0 takes 10, negative waits none */
    double retry_max_retry_after;         /* longest Retry-After waited for; 0 takes 60, negative waits for none */
    const soyokaze_origin_credentials_t *credentials; /* answers to 401 challenges (Basic, Digest), by origin */
    size_t credential_count;
    bool basic_over_plaintext;            /* true lets Basic credentials go over plain http:// */
    double expect_timeout;                /* seconds Expect: 100-continue waits; 0 takes 1, negative sends at once */
    soyokaze_redirect_policy_t redirect_policy; /* asked before each redirect; NULL follows every one */
    void *redirect_context;               /* passed to redirect_policy as is */
    /* Added after 0.9.0. */
    int32_t role;                         /* soyokaze_role_t the connections act as; 0 (a user agent) adds Accept-Encoding
                                           * and decodes, SOYOKAZE_ROLE_PROXY does neither; a role that sends no
                                           * requests fails each connection with SOYOKAZE_INVALID */
} soyokaze_client_config_t;

/* What a NULL config stands for; adjust it and pass it back. */
soyokaze_client_config_t soyokaze_client_config_default(void);
soyokaze_client_t *soyokaze_client_new(const soyokaze_client_config_t *config);
void soyokaze_client_free(soyokaze_client_t *client);
/* Added after 0.9.0. How many resolver callbacks, across every client in the
 * process, are queued or running; see soyokaze_resolve_t. */
size_t soyokaze_client_callbacks_in_flight(void);

/* Sends one request, whose target is the absolute URL to fetch, and hands
 * back the response. `request` is consumed whatever happens. Build it with
 * soyokaze_request_new; fields go on with soyokaze_message_set_header and
 * query parameters with soyokaze_message_add_param. */
soyokaze_status_t soyokaze_client_send(const soyokaze_runtime_t *runtime,
                                       const soyokaze_client_t *client,
                                       soyokaze_message_t *request,
                                       soyokaze_message_t **out,
                                       soyokaze_error_t **error);

/* Per-request settings, each overriding the client's own for one request:
 * zero takes the client's value, a negative one sets no bound. Start from
 * soyokaze_request_options_default(). */
typedef struct {
    double timeout;       /* seconds for each exchange up to the response head (request_timeout) */
    double total_timeout; /* seconds up to the last octet of the body (total_timeout); reading the body
                           * after it fails with SOYOKAZE_TIMEOUT */
} soyokaze_request_options_t;

soyokaze_request_options_t soyokaze_request_options_default(void);
/* soyokaze_client_send with `options`; NULL takes the client's own values. */
soyokaze_status_t soyokaze_client_send_with(const soyokaze_runtime_t *runtime,
                                            const soyokaze_client_t *client,
                                            soyokaze_message_t *request,
                                            const soyokaze_request_options_t *options,
                                            soyokaze_message_t **out,
                                            soyokaze_error_t **error);
soyokaze_status_t soyokaze_client_get(const soyokaze_runtime_t *runtime, const soyokaze_client_t *client,
                                      const uint8_t *url, size_t url_len,
                                      soyokaze_message_t **out, soyokaze_error_t **error);

soyokaze_status_t soyokaze_client_open(const soyokaze_runtime_t *runtime, const soyokaze_client_t *client,
                                       const soyokaze_url_t *url,
                                       soyokaze_connection_t **out, soyokaze_error_t **error);
soyokaze_status_t soyokaze_client_connect(const soyokaze_runtime_t *runtime, const soyokaze_client_t *client,
                                          const uint8_t *host, size_t host_len,
                                          const soyokaze_port_t *port,
                                          soyokaze_connection_t **out, soyokaze_error_t **error);
/* `request` is consumed. */
soyokaze_status_t soyokaze_client_request(const soyokaze_runtime_t *runtime, const soyokaze_client_t *client,
                                          soyokaze_connection_t *connection,
                                          soyokaze_message_t *request,
                                          soyokaze_message_t **out, soyokaze_error_t **error);
/* What a client would use for a host and port, without dialing anything. */
soyokaze_buffer_t soyokaze_client_id(const soyokaze_client_t *client,
                                     const uint8_t *host, size_t host_len,
                                     const soyokaze_port_t *target);
soyokaze_buffer_t soyokaze_client_authority(const soyokaze_client_t *client,
                                            const uint8_t *host, size_t host_len,
                                            const soyokaze_port_t *target);
soyokaze_slice_t soyokaze_client_ech(const soyokaze_client_t *client,
                                     const uint8_t *host, size_t host_len);
soyokaze_status_t soyokaze_client_prior_version(const soyokaze_client_t *client,
                                                soyokaze_version_t *out,
                                                soyokaze_error_t **error);
bool soyokaze_client_only_quic(const soyokaze_client_t *client);
size_t soyokaze_client_version_count(const soyokaze_client_t *client);
int32_t soyokaze_client_version_at(const soyokaze_client_t *client, size_t index);
/* Borrowed from the client: do not free, and do not hold past the client. */
const soyokaze_cookiejar_t *soyokaze_client_jar(const soyokaze_client_t *client);
const soyokaze_hsts_store_t *soyokaze_client_store(const soyokaze_client_t *client);
bool soyokaze_client_apply_hsts(const soyokaze_client_t *client, soyokaze_url_t *url);
/* Freed with soyokaze_request_finalizer_free. */
soyokaze_request_finalizer_t *soyokaze_client_request_finalizer(const soyokaze_client_t *client,
                                                                const uint8_t *authority, size_t authority_len);

soyokaze_status_t soyokaze_client_websocket(const soyokaze_runtime_t *runtime, const soyokaze_client_t *client,
                                            const uint8_t *url, size_t url_len,
                                            soyokaze_websocket_t **out, soyokaze_error_t **error);
/* As soyokaze_client_websocket, with extra request headers (NULL for none;
 * the handshake's own fields are refused) and the subprotocols to offer, most
 * preferred first. The one the server chose is soyokaze_websocket_subprotocol. */
soyokaze_status_t soyokaze_client_websocket_with(const soyokaze_runtime_t *runtime, const soyokaze_client_t *client,
                                                 const uint8_t *url, size_t url_len, const soyokaze_headers_t *headers,
                                                 const soyokaze_slice_t *protocols, size_t protocol_count,
                                                 soyokaze_websocket_t **out, soyokaze_error_t **error);
/* The HTTP/3 alternatives learnt from Alt-Svc. */
size_t soyokaze_client_alternative_count(const soyokaze_client_t *client);
void soyokaze_client_clear_alternatives(const soyokaze_client_t *client);
/* Forgets what was learnt on the old network: the alternatives not marked
 * persist, and the TLS sessions kept to resume. */
void soyokaze_client_network_changed(const soyokaze_client_t *client);

soyokaze_version_t soyokaze_connection_version(const soyokaze_connection_t *connection);
soyokaze_role_t soyokaze_connection_role(const soyokaze_connection_t *connection);
soyokaze_buffer_t soyokaze_connection_id(const soyokaze_connection_t *connection);
/* The address the peer connected from, and its port, as text. Empty on a client
 * connection and over a Unix socket. Free with soyokaze_buffer_free. */
soyokaze_buffer_t soyokaze_connection_client(const soyokaze_connection_t *connection);
bool soyokaze_connection_reusable(const soyokaze_connection_t *connection);
/* `message` is consumed. */
soyokaze_status_t soyokaze_connection_send(const soyokaze_runtime_t *runtime,
                                           soyokaze_connection_t *connection,
                                           soyokaze_message_t *message,
                                           soyokaze_error_t **error);
soyokaze_status_t soyokaze_connection_receive(const soyokaze_runtime_t *runtime,
                                              soyokaze_connection_t *connection,
                                              soyokaze_message_t **out,
                                              soyokaze_error_t **error);
/* `connection` is consumed, whether the handshake succeeds or not. */
soyokaze_status_t soyokaze_connection_open_websocket(const soyokaze_runtime_t *runtime,
                                                     soyokaze_connection_t *connection,
                                                     const uint8_t *authority, size_t authority_len,
                                                     const uint8_t *target, size_t target_len,
                                                     const soyokaze_limits_t *limits,
                                                     soyokaze_websocket_t **out,
                                                     soyokaze_error_t **error);
void soyokaze_connection_close(const soyokaze_runtime_t *runtime, soyokaze_connection_t *connection);
/* The one call that may run alongside another on the same connection, from
 * any thread. The send, receive, request or WebSocket handshake waiting on it
 * returns SOYOKAZE_CLOSED, and so does every later one; the connection is then
 * fit only to be closed and freed — and not freed until that call returns. The
 * handshake frees the handle as it returns, so a thread that cannot tell
 * whether it has uses an interrupter. */
void soyokaze_connection_interrupt(const soyokaze_connection_t *connection);
/* Added after 2.0.0. What interrupts a connection apart from its handle: made
 * before the call, raised from any thread at any time, whatever became of the
 * connection, and freed with soyokaze_interrupter_free. */
typedef struct soyokaze_interrupter soyokaze_interrupter_t;
soyokaze_interrupter_t *soyokaze_connection_interrupter(const soyokaze_connection_t *connection);
void soyokaze_interrupter_raise(const soyokaze_interrupter_t *interrupter);
void soyokaze_interrupter_free(soyokaze_interrupter_t *interrupter);
void soyokaze_connection_free(soyokaze_connection_t *connection);

/* Added after 0.8.1. The byte stream under one exchange, for a CONNECT tunnel
 * or another protocol taking the exchange over. `message` is the request on a
 * server (answer it with a 2xx first) or the response on a client; its body
 * is taken. HTTP/2 and HTTP/3 give up that stream alone and the connection
 * stays the caller's; HTTP/1.x gives up the connection, whose handle is then
 * consumed whether this succeeds or not. One thread may read while another
 * writes. */
typedef struct soyokaze_tunnel soyokaze_tunnel_t;
soyokaze_status_t soyokaze_connection_tunnel(soyokaze_connection_t *connection, soyokaze_message_t *message,
                                             soyokaze_tunnel_t **out, soyokaze_error_t **error);
/* *read is 0 once the far end has finished sending. */
soyokaze_status_t soyokaze_tunnel_read(const soyokaze_runtime_t *runtime, const soyokaze_tunnel_t *tunnel,
                                       uint8_t *data, size_t capacity, size_t *read, soyokaze_error_t **error);
soyokaze_status_t soyokaze_tunnel_write(const soyokaze_runtime_t *runtime, const soyokaze_tunnel_t *tunnel,
                                        const uint8_t *data, size_t data_len, soyokaze_error_t **error);
soyokaze_status_t soyokaze_tunnel_shutdown(const soyokaze_runtime_t *runtime, const soyokaze_tunnel_t *tunnel,
                                           soyokaze_error_t **error);
void soyokaze_tunnel_free(soyokaze_tunnel_t *tunnel);

/* --------------------------------------------------------------- priority */

/* Added after 0.8.1. The Extensible Prioritization Scheme (RFC 9218): a
 * response's urgency, 0 the most urgent to 7 the least, and whether it is
 * useful a piece at a time. An urgency past 7 is taken as 7. */
typedef struct {
    uint8_t urgency;
    bool incremental;
} soyokaze_priority_t;

/* Urgency 3, not incremental. */
soyokaze_priority_t soyokaze_priority_default(void);
/* A value that does not parse, and a member out of range, leave the default
 * (RFC 9218 §4). */
soyokaze_priority_t soyokaze_priority_parse(const uint8_t *value, size_t value_len);
/* `priority` with what `value` states laid over it (RFC 9218 §8). */
soyokaze_priority_t soyokaze_priority_merged(soyokaze_priority_t priority, const uint8_t *value, size_t value_len);
/* What the message's Priority field asks for, or the default. */
soyokaze_priority_t soyokaze_priority_of(const soyokaze_message_t *message);
/* The Priority field value, members at their defaults left out; empty for
 * the default itself. Free with soyokaze_buffer_free. */
soyokaze_buffer_t soyokaze_priority_to_field(soyokaze_priority_t priority);
/* Reprioritizes the response on `stream_id`: a client sends PRIORITY_UPDATE
 * (unless the server said it does not use these signals), a server reorders
 * what it sends. *sent says whether anything took effect. SOYOKAZE_VERSION
 * over HTTP/1.x, which has no streams. */
soyokaze_status_t soyokaze_connection_prioritize(const soyokaze_runtime_t *runtime,
                                                 const soyokaze_connection_t *connection,
                                                 uint64_t stream_id, soyokaze_priority_t priority,
                                                 bool *sent, soyokaze_error_t **error);

/* ------------------------------------------------------ capsules, connect-udp */

/* Added after 0.8.1. Capsules (RFC 9297 §3) and proxying UDP in HTTP
 * (RFC 9298). */

/* Empty when the type or the length does not fit a variable-length integer. */
soyokaze_buffer_t soyokaze_capsule_encode(uint64_t kind, const uint8_t *value, size_t value_len);
/* The capsule at the start of `data`; *value points into `data`.
 * SOYOKAZE_CLOSED when no whole capsule has arrived, SOYOKAZE_LIMIT for one
 * longer than `max_capsule_size` (type and length included). Either writes an
 * error to free. */
soyokaze_status_t soyokaze_capsule_decode(const uint8_t *data, size_t data_len, uint64_t max_capsule_size,
                                          uint64_t *kind, soyokaze_slice_t *value, size_t *read,
                                          soyokaze_error_t **error);
/* Whether Capsule-Protocol is ?1 (RFC 9297 §3.4); announce sets it. */
bool soyokaze_capsule_protocol_present(const soyokaze_headers_t *headers);
void soyokaze_capsule_protocol_announce(soyokaze_headers_t *headers);

/* The default path template: /.well-known/masque/udp/{target_host}/{target_port}/.
 * Static. Templates are held to RFC 9298 §2 and refused with SOYOKAZE_INVALID
 * otherwise: ASCII 0x21-0x7E only, level 3 at most with {name,name},
 * {?name,name} and {&name,name} expressions, no fragment, and either a whole
 * URI whose variables are all in the path or query, or a path from "/".
 * Variables other than target_host and target_port expand to nothing. */
soyokaze_slice_t soyokaze_udp_template_default(void);
soyokaze_status_t soyokaze_udp_template_expand(const uint8_t *template_, size_t template_len,
                                               const uint8_t *host, size_t host_len, uint16_t port,
                                               soyokaze_buffer_t *out, soyokaze_error_t **error);
/* The target a request target (path and query) names; *host is freed with
 * soyokaze_buffer_free. False when the template is not one or it does not fit. */
bool soyokaze_udp_template_match(const uint8_t *template_, size_t template_len,
                                 const uint8_t *target, size_t target_len,
                                 soyokaze_buffer_t *host, uint16_t *port);

/* An open UDP proxying tunnel, from either end. Like a WebSocket it carries
 * its runtime, so its calls take none; one thread may receive while another
 * sends. Payloads go under Context ID 0; datagrams under any other are
 * dropped. Over HTTP/3 they go in QUIC DATAGRAM frames when they fit, and may
 * be lost as UDP is; otherwise in DATAGRAM capsules on the stream. */
typedef struct soyokaze_udp_session soyokaze_udp_session_t;
/* `template_` is a whole URI template naming target_host and target_port. */
soyokaze_status_t soyokaze_client_udp_proxy(const soyokaze_runtime_t *runtime, const soyokaze_client_t *client,
                                            const uint8_t *template_, size_t template_len,
                                            const uint8_t *host, size_t host_len, uint16_t port,
                                            soyokaze_udp_session_t **out, soyokaze_error_t **error);
/* SOYOKAZE_INVALID for a payload over 65527 octets (RFC 9298 §5), and
 * SOYOKAZE_CLOSED after _close or once the stream is reset: nothing is sent
 * for a stream whose send side is not open (RFC 9297 §2.1). receive fails
 * with SOYOKAZE_PROTOCOL, after aborting the stream, for one the peer sent
 * over that. */
soyokaze_status_t soyokaze_udp_session_send(const soyokaze_udp_session_t *session,
                                            const uint8_t *data, size_t data_len, soyokaze_error_t **error);
/* SOYOKAZE_CLOSED once the tunnel has closed; SOYOKAZE_TIMEOUT when nothing
 * came within `timeout` seconds, losing nothing. There is no default to take
 * here, so this one timeout reads 0 as no bound and refuses a negative number
 * or NaN with SOYOKAZE_INVALID. */
soyokaze_status_t soyokaze_udp_session_receive(const soyokaze_udp_session_t *session, double timeout,
                                               soyokaze_buffer_t *out, soyokaze_error_t **error);
/* Ends this end's side, finishing first a capsule the stream has part of,
 * which waits for the peer to read. Works after either direction was
 * interrupted. After soyokaze_udp_session_interrupt, or when it is called
 * meanwhile, the tunnel is ended at once instead and this is
 * SOYOKAZE_CLOSED. */
soyokaze_status_t soyokaze_udp_session_close(const soyokaze_udp_session_t *session, soyokaze_error_t **error);
/* As soyokaze_connection_interrupt, for a session: a send, receive or close
 * waiting gives up with SOYOKAZE_CLOSED, and so does every later one. The
 * _send and _receive forms, added after 2.0.0, do so for one direction, and
 * leave the other and the close working. */
void soyokaze_udp_session_interrupt(const soyokaze_udp_session_t *session);
void soyokaze_udp_session_interrupt_send(const soyokaze_udp_session_t *session);
void soyokaze_udp_session_interrupt_receive(const soyokaze_udp_session_t *session);
soyokaze_slice_t soyokaze_udp_session_host(const soyokaze_udp_session_t *session);
uint16_t soyokaze_udp_session_port(const soyokaze_udp_session_t *session);
bool soyokaze_udp_session_unreliable(const soyokaze_udp_session_t *session);
void soyokaze_udp_session_free(soyokaze_udp_session_t *session);

/* A request to proxy UDP a server holds while on_udp_proxy decides. accept,
 * refuse and soyokaze_udp_forwarder_serve consume it; one freed unanswered is
 * refused with 500. */
typedef struct soyokaze_udp_request soyokaze_udp_request_t;
const soyokaze_message_t *soyokaze_udp_request_message(const soyokaze_udp_request_t *request);
soyokaze_slice_t soyokaze_udp_request_host(const soyokaze_udp_request_t *request);
uint16_t soyokaze_udp_request_port(const soyokaze_udp_request_t *request);
/* A NULL `out` is refused with SOYOKAZE_INVALID, and `request` is still
 * consumed, refused with 500. */
soyokaze_status_t soyokaze_udp_request_accept(soyokaze_udp_request_t *request,
                                              soyokaze_udp_session_t **out, soyokaze_error_t **error);
/* `status_code` is a 4xx or 5xx. */
soyokaze_status_t soyokaze_udp_request_refuse(soyokaze_udp_request_t *request, uint16_t status_code,
                                              soyokaze_error_t **error);
void soyokaze_udp_request_free(soyokaze_udp_request_t *request);

/* Where a forwarder may send. A new policy permits nothing; _internet
 * permits every address outside the internal ranges (loopback, private,
 * link-local, and the like). An address is permitted when no denied network
 * holds it and an allowed one does, and an internal one only with
 * allow_internal set as well. Networks are "address" or "address/prefix". */
typedef struct soyokaze_udp_policy soyokaze_udp_policy_t;
soyokaze_udp_policy_t *soyokaze_udp_policy_new(void);
soyokaze_udp_policy_t *soyokaze_udp_policy_internet(void);
bool soyokaze_udp_policy_add(soyokaze_udp_policy_t *policy, bool deny, const uint8_t *network, size_t network_len);
void soyokaze_udp_policy_set_allow_internal(soyokaze_udp_policy_t *policy, bool allow_internal);
bool soyokaze_udp_policy_permits(const soyokaze_udp_policy_t *policy, const uint8_t *address, size_t address_len);
bool soyokaze_udp_address_internal(const uint8_t *address, size_t address_len);
void soyokaze_udp_policy_free(soyokaze_udp_policy_t *policy);

/* Relays a request to its target within a copy of `policy`, closing a relay
 * idle for `idle_timeout` seconds (0 takes 120; negative, infinite or too
 * large for a timer waits for ever; NaN is refused with NULL). serve resolves
 * the target before answering: 502 with Proxy-Status error=dns_error when it
 * does not resolve, 502 with error=destination_ip_prohibited when no address
 * is permitted, 500 with error=proxy_internal_error when no socket opens; then
 * blocks until the relay ends, failing with an I/O error when the socket
 * becomes unusable. Datagrams are sent unfragmented (DF set where possible).
 * serve with a NULL forwarder still consumes `request`, refusing it with 500. */
typedef struct soyokaze_udp_forwarder soyokaze_udp_forwarder_t;
soyokaze_udp_forwarder_t *soyokaze_udp_forwarder_new(const soyokaze_udp_policy_t *policy, double idle_timeout);
soyokaze_status_t soyokaze_udp_forwarder_serve(const soyokaze_udp_forwarder_t *forwarder,
                                               soyokaze_udp_request_t *request, soyokaze_error_t **error);
void soyokaze_udp_forwarder_free(soyokaze_udp_forwarder_t *forwarder);

/* --------------------------------------------------------------- websocket */

/* Opcodes and close codes cross as their wire numbers: opcodes 0x0
 * continuation, 0x1 text, 0x2 binary, 0x8 close, 0x9 ping, 0xa pong; close
 * codes 1000-1011 as defined. These calls take no runtime — the socket
 * carries its own, so they may be made from a server callback.
 *
 * A socket is full duplex: a send (or send_message) may run on one thread
 * while a receive (or receive_message) waits on another, and the receive
 * keeps answering pings and echoing a close meanwhile. Two sends, or two
 * receives, wait for each other; frames never interleave on the wire.
 * role, closing, id and limits may be read while either runs. close sends
 * its frame once a send in flight is done and waits up to the linger
 * timeout for the answer, which a receive running meanwhile returns as
 * opcode 0x8. Only free must have the socket to itself. */
void soyokaze_websocket_free(soyokaze_websocket_t *socket);
soyokaze_role_t soyokaze_websocket_role(const soyokaze_websocket_t *socket);
bool soyokaze_websocket_closing(const soyokaze_websocket_t *socket);
/* Whether the handshake agreed on permessage-deflate. Messages, and the
 * payloads of received frames, are decompressed for the caller; a frame sent
 * with soyokaze_websocket_send goes out uncompressed. */
bool soyokaze_websocket_deflate(const soyokaze_websocket_t *socket);
soyokaze_buffer_t soyokaze_websocket_id(const soyokaze_websocket_t *socket);
/* The subprotocol the server chose; absent when none was. Borrowed from the socket. */
soyokaze_slice_t soyokaze_websocket_subprotocol(const soyokaze_websocket_t *socket);
soyokaze_status_t soyokaze_websocket_send(soyokaze_websocket_t *socket,
                                          bool fin, uint8_t opcode,
                                          const uint8_t *payload, size_t payload_len,
                                          soyokaze_error_t **error);
soyokaze_status_t soyokaze_websocket_receive(soyokaze_websocket_t *socket,
                                             bool *fin, uint8_t *opcode,
                                             soyokaze_buffer_t *out,
                                             soyokaze_error_t **error);
soyokaze_status_t soyokaze_websocket_send_message(soyokaze_websocket_t *socket,
                                                  uint8_t opcode,
                                                  const uint8_t *payload, size_t payload_len,
                                                  soyokaze_error_t **error);
soyokaze_status_t soyokaze_websocket_receive_message(soyokaze_websocket_t *socket,
                                                     uint8_t *opcode,
                                                     soyokaze_buffer_t *out,
                                                     soyokaze_error_t **error);
bool soyokaze_websocket_close(soyokaze_websocket_t *socket, uint16_t code,
                              const uint8_t *reason, size_t reason_len);
/* As soyokaze_connection_interrupt, for one direction of a socket, from any
 * thread: the send (or receive) waiting returns SOYOKAZE_CLOSED, and so does
 * every later one in that direction, while the other direction carries on.
 * A frame given up part-way — a send's, or a pong or close echo a receive
 * owed — is finished ahead of anything else by the next send or close, so the
 * peer never reads half a frame. soyokaze_websocket_interrupt does both
 * directions. send refuses (SOYOKAZE_PROTOCOL) a frame RFC 6455 forbids: a
 * control frame fragmented or over 125 octets, a close payload with a code
 * that may not be sent or a reason that is not UTF-8, a whole text message
 * that is not UTF-8. The
 * handle must still not be freed until the interrupted call has returned. */
void soyokaze_websocket_interrupt(const soyokaze_websocket_t *socket);
void soyokaze_websocket_interrupt_send(const soyokaze_websocket_t *socket);
void soyokaze_websocket_interrupt_receive(const soyokaze_websocket_t *socket);

/* The framing and the handshake underneath a WebSocket connection, for a
 * caller driving one by hand. The head of a frame, with `masked` standing for
 * the mask being present. */
typedef struct {
    bool fin;
    uint8_t opcode;
    bool masked;
    uint8_t mask[4];
    size_t start;
    size_t length;
} soyokaze_websocket_frame_head_t;

/* What one WebSocket connection may spend on the peer's behalf. Derived from a
 * soyokaze_limits_t when a connection is built. A view that is only read, so
 * it carries the Rust values as they are (soyokaze_h1_limits_t and its
 * siblings too): a timeout of zero here waits forever. */
typedef struct {
    uint64_t max_message_size;
    uint32_t websocket_max_fragments;
    double websocket_linger_timeout;
    double read_timeout;
    double write_timeout;
    uint64_t read_chunk_size;
    uint64_t idle_capacity;
    /* Added after 0.9.0. */
    bool websocket_deflate;
    bool websocket_deflate_no_context_takeover;
    uint32_t deflate_level;
} soyokaze_websocket_limits_t;

soyokaze_slice_t soyokaze_websocket_guid(void);
soyokaze_slice_t soyokaze_websocket_version(void);
soyokaze_slice_t soyokaze_websocket_protocol(void);
size_t soyokaze_websocket_maximum_control_payload(void);
bool soyokaze_websocket_opcode_known(uint8_t opcode);
bool soyokaze_websocket_opcode_control(uint8_t opcode);
bool soyokaze_websocket_close_code_known(uint16_t code);
bool soyokaze_websocket_close_code_permitted(uint16_t code);
bool soyokaze_websocket_random(uint8_t *out, size_t out_len);
/* Four octets; empty with a NULL pointer when no randomness was reachable. */
soyokaze_buffer_t soyokaze_websocket_masking_key(void);
/* `mask` is four octets; the payload is masked in place. */
bool soyokaze_websocket_apply_mask(const uint8_t *mask, uint8_t *payload, size_t payload_len);
/* SOYOKAZE_CLOSED when more octets are needed. */
soyokaze_status_t soyokaze_websocket_frame_head(const uint8_t *data, size_t data_len,
                                                soyokaze_websocket_frame_head_t *out,
                                                soyokaze_error_t **error);
/* A NULL `mask` writes an unmasked frame, which is what a server sends. */
soyokaze_buffer_t soyokaze_websocket_frame_encode(bool fin, uint8_t opcode, const uint8_t *mask,
                                                  const uint8_t *payload, size_t payload_len);
soyokaze_status_t soyokaze_websocket_frame_decode(const uint8_t *data, size_t data_len,
                                                  soyokaze_websocket_frame_head_t *out,
                                                  soyokaze_buffer_t *payload, size_t *read,
                                                  soyokaze_error_t **error);
soyokaze_buffer_t soyokaze_websocket_accept_key(const uint8_t *key, size_t key_len);
soyokaze_buffer_t soyokaze_websocket_nonce(void);
soyokaze_message_t *soyokaze_websocket_upgrade_request(const uint8_t *host, size_t host_len,
                                                       const uint8_t *target, size_t target_len,
                                                       const uint8_t *key, size_t key_len,
                                                       soyokaze_version_t version);
soyokaze_message_t *soyokaze_websocket_upgrade_response(const uint8_t *key, size_t key_len,
                                                        soyokaze_version_t version);
soyokaze_status_t soyokaze_websocket_verify_upgrade_request(const soyokaze_message_t *request,
                                                            soyokaze_buffer_t *key,
                                                            soyokaze_error_t **error);
/* The request builders here offer no subprotocol, so both verify_*_response
 * calls refuse an answer carrying Sec-WebSocket-Protocol (RFC 6455 §4.1). */
soyokaze_status_t soyokaze_websocket_verify_upgrade_response(const soyokaze_message_t *response,
                                                             const uint8_t *key, size_t key_len,
                                                             soyokaze_error_t **error);
soyokaze_message_t *soyokaze_websocket_connect_request(const uint8_t *authority, size_t authority_len,
                                                       const uint8_t *target, size_t target_len,
                                                       soyokaze_version_t version);
soyokaze_message_t *soyokaze_websocket_connect_response(soyokaze_version_t version);
soyokaze_status_t soyokaze_websocket_verify_connect_request(const soyokaze_message_t *request,
                                                            soyokaze_error_t **error);
soyokaze_status_t soyokaze_websocket_verify_connect_response(const soyokaze_message_t *response,
                                                             soyokaze_error_t **error);
bool soyokaze_websocket_requested(const soyokaze_message_t *request);
soyokaze_status_t soyokaze_websocket_verify(const soyokaze_message_t *request, soyokaze_error_t **error);
soyokaze_message_t *soyokaze_websocket_refusal(const soyokaze_message_t *request, soyokaze_version_t version);
/* Whether a handshake's Origin is one of `origins` (RFC 6454 serialisations
 * such as "https://example.com", compared ignoring ASCII case). `absent`
 * decides a handshake carrying none; one carrying more than one is refused.
 * A server answers a refused origin with soyokaze_websocket_forbidden, a
 * 403 (RFC 6455 §4.2.2, §10.2). False when the arguments are unusable. */
bool soyokaze_websocket_origin_allowed(const soyokaze_message_t *request,
                                       const soyokaze_slice_t *origins, size_t origin_count,
                                       bool absent);
/* Whether a handshake's Origin names the host it was sent to: the Origin's
 * host and port against the Host (or :authority), ignoring ASCII case and a
 * default port; over TLS the Origin must also be https. Absent, repeated or
 * "null" Origins are never the same origin. Added after 0.7.0. */
bool soyokaze_websocket_same_origin(const soyokaze_message_t *request);
soyokaze_message_t *soyokaze_websocket_forbidden(const soyokaze_message_t *request, soyokaze_version_t version);
bool soyokaze_websocket_token_present(const soyokaze_headers_t *headers,
                                      const uint8_t *name, size_t name_len,
                                      const uint8_t *token, size_t token_len);
soyokaze_websocket_limits_t soyokaze_websocket_limits_default(void);
soyokaze_websocket_limits_t soyokaze_websocket_limits_of(const soyokaze_limits_t *limits);
soyokaze_websocket_limits_t soyokaze_websocket_limits(const soyokaze_websocket_t *socket);

/* ------------------------------------------------------------------ server */

/* Takes ownership of `request` — free it, or return it as the response. The
 * response returned is taken over by the library. NULL answers with a bare
 * 500. Runs on a blocking thread and may block. */
typedef soyokaze_message_t *(*soyokaze_on_request_t)(void *context, soyokaze_message_t *request);

/* Decides whether to accept a WebSocket upgrade. `request` is borrowed for the
 * call. true hands the socket to on_websocket; false hands the request to
 * on_request like any other. Runs on a blocking thread. */
typedef bool (*soyokaze_accept_websocket_t)(void *context, const soyokaze_message_t *request);

/* Takes ownership of `socket` — drive it, then free it with
 * soyokaze_websocket_free — and of `request`, the request that asked for it,
 * freed with soyokaze_message_free. Runs on its own blocking thread. A socket
 * not closed by the time this returns is closed then, with 1000. */
typedef void (*soyokaze_on_websocket_t)(void *context, soyokaze_websocket_t *socket, soyokaze_message_t *request);

/* Takes ownership of `connection` and runs it, in place of the default loop:
 * receive requests with soyokaze_connection_receive, answer each with
 * soyokaze_connection_send (on HTTP/2 and HTTP/3 with the request's stream
 * set), tunnel with soyokaze_connection_tunnel, then close and free it. Runs
 * on its own blocking thread for as long as the connection lives. */
typedef void (*soyokaze_on_connection_t)(void *context, soyokaze_connection_t *connection);

/* Decides whether to take on a request to proxy UDP; `request` is borrowed.
 * false hands it to on_request. Runs on a blocking thread. */
typedef bool (*soyokaze_accept_udp_proxy_t)(void *context, const soyokaze_message_t *request);

/* Takes ownership of `request`: accept, refuse, or hand it to
 * soyokaze_udp_forwarder_serve. Runs on its own blocking thread. */
typedef void (*soyokaze_on_udp_proxy_t)(void *context, soyokaze_udp_request_t *request);

/* A server's handler: the C form of the Rust Handler trait. `on_request` is
 * required. With both `accept_websocket` and `on_websocket`, each upgrade is
 * offered to `accept_websocket`; with either NULL, none is accepted. `context`
 * is handed to every callback, from more than one thread at a time. The
 * struct is copied by soyokaze_server_serve and soyokaze_server_run. */
typedef struct {
    void *context;
    soyokaze_on_request_t on_request;
    soyokaze_accept_websocket_t accept_websocket;
    soyokaze_on_websocket_t on_websocket;
    /* Added after 0.7.0; zero keeps the default. False answers 403 to every
     * handshake whose Origin is not the host it was sent to, even one
     * accept_websocket accepted. True leaves the Origin to accept_websocket
     * (see soyokaze_websocket_origin_allowed, soyokaze_websocket_same_origin). */
    bool websocket_any_origin;
    /* Added after 0.8.1. Runs each connection itself; NULL keeps the default
     * loop, which hands each request to on_request. */
    soyokaze_on_connection_t on_connection;
    /* Added after 0.8.1. With both, each request to proxy UDP (RFC 9298) is
     * offered to accept_udp_proxy; with either NULL, none is taken on. Its
     * target is read against udp_proxy_template (from the path on; absent
     * takes soyokaze_udp_template_default), copied when the server starts;
     * one that does not fit is answered 400. */
    soyokaze_accept_udp_proxy_t accept_udp_proxy;
    soyokaze_on_udp_proxy_t on_udp_proxy;
    soyokaze_slice_t udp_proxy_template;
} soyokaze_handler_t;

/* Every field at its default (no context, no callbacks, the same-origin
 * check on): start from this and set on_request, rather than writing the
 * struct out positionally. */
soyokaze_handler_t soyokaze_handler_default(void);

/* The limits a server applies on top of the per-message ones. Start from
 * soyokaze_server_limits_default() and adjust. */
typedef struct {
    soyokaze_limits_t message;
    uint32_t backlog;                /* a TCP listen backlog; a QUIC port's accept queue */
    uint32_t max_connections;        /* 4096 in the default; 0 is unbounded */
    uint32_t max_connections_per_ip; /* 256 in the default; 0 is unbounded */
    const soyokaze_rate_t *max_connection_rate; /* NULL means none */
    size_t rate_count;
    size_t max_connection_history;
    size_t worker_stack_size;        /* the stack size for a worker thread */
    /* Added after 2.0.0. The pending handshakes one address may hold on one
     * port; its connections past that wait. 0 takes a quarter of
     * message.max_pending_handshakes while max_connections_per_ip is set, and
     * is unbounded otherwise. */
    uint32_t max_pending_handshakes_per_ip;
} soyokaze_server_limits_t;

soyokaze_server_limits_t soyokaze_server_limits_default(void);
/* Server limits for small memory: soyokaze_limits_compact() for each
 * connection, and fewer connections held. A server for small memory is the
 * default soyokaze_server_config_t with `limits` pointing at these. */
soyokaze_server_limits_t soyokaze_server_limits_compact(void);

uint32_t soyokaze_cores(void);

/* Added after 0.8.1. What a server tells an observer of each connection and
 * exchange, borrowed for one call. kind: 1 a connection opened, 2 it closed,
 * 3 a request started, 4 it finished. */
typedef struct {
    int32_t kind;
    soyokaze_slice_t connection_id;
    soyokaze_slice_t client;     /* "ip:port"; absent when there is none */
    soyokaze_version_t version;
    int64_t stream_id;           /* -1 for none */
    int32_t method;              /* a soyokaze_method_t, or -1 */
    soyokaze_slice_t target;     /* absent for a connection event */
    int32_t status_code;         /* the final status sent (4), or 0 */
    uint64_t request_bytes;      /* request body octets that arrived (4) */
    int64_t response_bytes;      /* response body octets sent (4), or -1 */
    double duration;             /* seconds the connection (2) or exchange (4) lasted */
    soyokaze_slice_t error;      /* why the exchange failed (4); absent when it did not */
    /* Added after 0.9.0. */
    soyokaze_slice_t method_name; /* the method as written, whichever it is (an extension method's too); absent for a connection event */
} soyokaze_server_event_t;

/* Called on the connection's own thread: return quickly, never block. Counted
 * among the server's callbacks (soyokaze_server_handle_callbacks): keep
 * `context` until that count is zero after the close. */
typedef void (*soyokaze_on_event_t)(void *context, const soyokaze_server_event_t *event);

/* A NULL on_event observes nothing and costs nothing. */
typedef struct {
    void *context;
    soyokaze_on_event_t on_event;
} soyokaze_observer_t;

/* An identity served for one server name (SNI): exactly, or as "*.example.com"
 * any name of one more label. The identity is borrowed. */
typedef struct {
    soyokaze_slice_t name;
    const soyokaze_identity_t *identity;
} soyokaze_named_identity_t;

/* NULL wherever a config is asked for takes every default. The identity and
 * ECH handles are borrowed: the server copies what it needs. */
typedef struct {
    const int32_t *versions; /* soyokaze_version_t values; NULL offers every one */
    size_t version_count;
    const soyokaze_server_limits_t *limits;
    const soyokaze_identity_t *identity;   /* takes precedence over certificate/key */
    soyokaze_slice_t certificate;          /* DER or PEM; absent, with key, serves TCP in plaintext */
    soyokaze_slice_t key;                  /* one without the other is refused: soyokaze_server_new returns NULL */
    const soyokaze_tls_config_t *tls;      /* NULL takes every default */
    const soyokaze_ech_keys_t *ech;
    const soyokaze_hsts_policy_t *hsts;
    bool reuseport;
    uint32_t uds_mode;                     /* a unix socket's mode; 0 leaves it to the umask */
    /* Added after 0.6.3; zero keeps the default. */
    soyokaze_slice_t address;              /* bind address as text: "::" every interface, "0.0.0.0" every
                                            * IPv4 one; absent takes 127.0.0.1, this machine only */
    uint8_t ipv6_prefix;                   /* bits naming one IPv6 peer, 1-128; 0 takes 64 */
    double accept_backoff_initial;         /* seconds; 0 takes 0.01, negative does not pause */
    double accept_backoff_maximum;         /* seconds; 0 takes 1, negative does not pause */
    double ticket_rotation;                /* session ticket key period, seconds; 0 (or negative) takes 48 hours */
    /* Added after 0.7.0; zero keeps the default. */
    bool disable_quic_retry;               /* true starts QUIC handshakes without a Retry first */
    /* Added after 0.8.1. */
    double shutdown_timeout;               /* seconds soyokaze_server_handle_close(0) lets connections finish
                                            * before aborting them; 0 takes 30, negative waits as long as they take */
    const soyokaze_slice_t *client_auth_roots; /* certificates (DER or PEM) client certificates must chain to;
                                                * NULL asks for none (no mutual TLS) */
    size_t client_auth_root_count;
    bool client_auth_required;             /* true refuses a client without a certificate; needs client_auth_roots */
    const soyokaze_named_identity_t *server_names; /* identities chosen by the name a client asks for;
                                                    * one that matches none is served `identity`, or refused */
    size_t server_name_count;
    const soyokaze_proxy_protocol_t *proxy_protocol; /* read a PROXY header off every stream connection; NULL reads none */
    soyokaze_observer_t observer;
    bool omit_server_header;               /* true sends no `Server: Soyokaze` where the handler set no Server */
} soyokaze_server_config_t;

/* What a NULL config stands for; adjust it and pass it back. */
soyokaze_server_config_t soyokaze_server_config_default(void);
soyokaze_server_t *soyokaze_server_new(const soyokaze_server_config_t *config);
void soyokaze_server_free(soyokaze_server_t *server);
/* Added after 0.8.1. Replaces the identities the server presents, on every
 * port and worker served or run from it: handshakes that start afterwards
 * see the new ones, established connections keep theirs. Both borrowed;
 * SOYOKAZE_INVALID for a server configured without TLS, and nothing is
 * replaced on any error. */
soyokaze_status_t soyokaze_server_reload(const soyokaze_server_t *server, const soyokaze_identity_t *identity,
                                         const soyokaze_named_identity_t *names, size_t name_count,
                                         soyokaze_error_t **error);
/* Added after 0.8.1. From inside on_request: sends `response`, a 1xx other
 * than 101, ahead of the final response (103 Early Hints, say) and waits
 * until it is written. `response` is consumed. *sent is false where there is
 * nowhere to send it (an HTTP/1.0 request). A 100 Continue is sent at most
 * once; without one, the server sends it when the body is first read. */
soyokaze_status_t soyokaze_message_send_interim(const soyokaze_runtime_t *runtime, const soyokaze_message_t *request,
                                                soyokaze_message_t *response, bool *sent, soyokaze_error_t **error);

/* Returns once the ports are bound; the accept loops keep running on
 * `runtime`, which must outlive the handle. A NULL `handler`, or one without
 * `on_request`, is refused with SOYOKAZE_INVALID. */
soyokaze_status_t soyokaze_server_serve(const soyokaze_runtime_t *runtime,
                                        const soyokaze_server_t *server,
                                        const soyokaze_handler_t *handler,
                                        const soyokaze_port_t *ports, size_t port_count,
                                        soyokaze_server_handle_t **out,
                                        soyokaze_error_t **error);
uint16_t soyokaze_server_handle_port(const soyokaze_server_handle_t *handle);
size_t soyokaze_server_handle_address_count(const soyokaze_server_handle_t *handle);
uint16_t soyokaze_server_handle_port_at(const soyokaze_server_handle_t *handle, size_t index);
soyokaze_buffer_t soyokaze_server_handle_address_at(const soyokaze_server_handle_t *handle, size_t index);
size_t soyokaze_server_version_count(const soyokaze_server_t *server);
int32_t soyokaze_server_version_at(const soyokaze_server_t *server, size_t index);
bool soyokaze_server_reuseport(const soyokaze_server_t *server);
uint32_t soyokaze_server_uds_mode(const soyokaze_server_t *server);
/* The admission gate these limits describe, freed with soyokaze_gate_free. */
soyokaze_gate_t *soyokaze_server_limits_gate(const soyokaze_server_limits_t *limits);

/* Binding a port without starting anything on it, for a caller that wants to
 * drop privileges after binding or hand a socket to another process. The
 * handle owns the descriptor: freeing it closes it. A NULL `out` is refused
 * with SOYOKAZE_INVALID before anything is bound or duplicated. */
soyokaze_status_t soyokaze_server_open(const soyokaze_server_t *server, const soyokaze_port_t *target,
                                       soyokaze_raw_socket_t **out, soyokaze_error_t **error);
void soyokaze_raw_socket_free(soyokaze_raw_socket_t *socket);
soyokaze_buffer_t soyokaze_raw_socket_address(const soyokaze_raw_socket_t *socket);
uint16_t soyokaze_raw_socket_port(const soyokaze_raw_socket_t *socket);
soyokaze_status_t soyokaze_raw_socket_share(const soyokaze_raw_socket_t *socket,
                                            soyokaze_raw_socket_t **out, soyokaze_error_t **error);
/* The socket's file descriptor; -1 for NULL. */
int32_t soyokaze_raw_socket_descriptor(const soyokaze_raw_socket_t *socket);
/* Takes up a socket opened elsewhere and handed over by its descriptor (one a
 * parent process opened with soyokaze_server_open, say). `transport` is a
 * soyokaze_transport_kind_t the socket is checked against: a stream socket
 * must be a listening TCP or Unix one, a QUIC socket a UDP one; anything else
 * is refused with SOYOKAZE_INVALID. The descriptor is duplicated, so it stays
 * the caller's whatever the result, and it turns non-blocking, as the
 * duplicate shares its open file description. */
soyokaze_status_t soyokaze_raw_socket_from_descriptor(int32_t transport, int32_t descriptor,
                                                      soyokaze_raw_socket_t **out, soyokaze_error_t **error);
/* soyokaze_server_serve for sockets already open: each socket serves the port
 * it is bound to, so the server's address, reuseport and uds_mode do not
 * apply. The sockets are borrowed (each is duplicated) and may be freed once
 * this returns. An empty array or a NULL entry is refused with
 * SOYOKAZE_INVALID. */
soyokaze_status_t soyokaze_server_adopt(const soyokaze_runtime_t *runtime,
                                        const soyokaze_server_t *server,
                                        const soyokaze_handler_t *handler,
                                        const soyokaze_raw_socket_t *const *sockets, size_t socket_count,
                                        soyokaze_server_handle_t **out,
                                        soyokaze_error_t **error);

/* How many handler and observer callbacks, across every server in the
 * process, are queued or running: each is counted from just before it is
 * queued until it has returned. */
size_t soyokaze_server_callbacks_in_flight(void);
/* The same count for one server: a reference that outlives the handle or
 * cluster it was taken from, freed with soyokaze_callback_count_free. A close
 * under a deadline can return while a callback of that server is still
 * running, so a caller whose callbacks are themselves freeable takes this
 * before closing and frees them once it reads zero. No callback, the
 * observer's included, starts once the close has returned, so a zero read
 * then is final. */
soyokaze_callback_count_t *soyokaze_server_handle_callbacks(const soyokaze_server_handle_t *handle);
soyokaze_callback_count_t *soyokaze_cluster_callbacks(const soyokaze_cluster_t *cluster);
size_t soyokaze_callback_count_in_flight(const soyokaze_callback_count_t *count);
/* Added after 2.0.0. Lets no further callback of that server start, as a close
 * does when it returns, for a caller whose callbacks are about to become
 * unusable while the server still runs (a language runtime ending, say). The
 * server answers what it would have asked a callback about as though the
 * callback had failed. Callbacks queued or running already are not stopped:
 * a zero count read after this is final. There is no undoing it. */
void soyokaze_callback_count_seal(const soyokaze_callback_count_t *count);
void soyokaze_callback_count_free(soyokaze_callback_count_t *count);
/* The signal a server gives its connections when it starts closing, for a
 * callback to poll (say, a long-running on_websocket that does not read):
 * a handle of its own that outlives the server handle, freed with
 * soyokaze_shutdown_free. soyokaze_shutdown_signalled says whether the
 * server has started closing. */
typedef struct soyokaze_shutdown soyokaze_shutdown_t;
soyokaze_shutdown_t *soyokaze_server_handle_signal(const soyokaze_server_handle_t *handle);
soyokaze_shutdown_t *soyokaze_cluster_signal(const soyokaze_cluster_t *cluster);
bool soyokaze_shutdown_signalled(const soyokaze_shutdown_t *shutdown);
void soyokaze_shutdown_free(soyokaze_shutdown_t *shutdown);
/* Consumes `handle` on SOYOKAZE_OK. Every connection is told the server is
 * closing: the callback handler answers the request in progress (HTTP/1.x
 * with `Connection: close`) and closes, and every WebSocket is closed with
 * 1001 Going Away. `timeout` bounds the wait in seconds, after which what is
 * still running is aborted: 0 takes the server's shutdown_timeout (30 s by
 * default), and a negative value waits as long as it takes. A NULL `runtime`
 * or `handle` is refused with SOYOKAZE_INVALID and
 * nothing is consumed: without a runtime the server cannot be stopped, so its
 * handle is left with the caller rather than freed with the server still
 * running. A call made from a callback, on a thread driving the runtime, is
 * refused with SOYOKAZE_RUNTIME and consumes nothing either. */
soyokaze_status_t soyokaze_server_handle_close(const soyokaze_runtime_t *runtime,
                                               soyokaze_server_handle_t *handle,
                                               double timeout);

/* The multi-worker counterpart of soyokaze_server_serve: each worker brings
 * its own runtime, with 512 blocking threads. A `workers` of 0 takes one per
 * core. */
soyokaze_status_t soyokaze_server_run(const soyokaze_server_t *server,
                                      const soyokaze_handler_t *handler,
                                      const soyokaze_port_t *ports, size_t port_count,
                                      uint32_t workers,
                                      soyokaze_cluster_t **out,
                                      soyokaze_error_t **error);
/* Added after 2.0.0. soyokaze_server_run with `blocking_threads` on each
 * worker, read as soyokaze_runtime_new_with reads it. */
soyokaze_status_t soyokaze_server_run_with(const soyokaze_server_t *server,
                                           const soyokaze_handler_t *handler,
                                           const soyokaze_port_t *ports, size_t port_count,
                                           uint32_t workers, uint32_t blocking_threads,
                                           soyokaze_cluster_t **out,
                                           soyokaze_error_t **error);
uint16_t soyokaze_cluster_port(const soyokaze_cluster_t *cluster);
size_t soyokaze_cluster_address_count(const soyokaze_cluster_t *cluster);
uint16_t soyokaze_cluster_port_at(const soyokaze_cluster_t *cluster, size_t index);
uint32_t soyokaze_cluster_workers(const soyokaze_cluster_t *cluster);
soyokaze_buffer_t soyokaze_cluster_address_at(const soyokaze_cluster_t *cluster, size_t index);
/* Consumes `cluster` and blocks until the workers finish. `timeout` as for
 * soyokaze_server_handle_close: 0 takes shutdown_timeout, negative waits as
 * long as it takes. Under a timeout callbacks may still be running when this
 * returns, as there; do not call it from one with a negative timeout, which
 * would wait for the caller itself. An observer runs on its worker's only
 * thread, so one that blocks holds this up for as long as it does. */
void soyokaze_cluster_close(soyokaze_cluster_t *cluster, double timeout);

/* --------------------------------------------------------------- finalizer */

/* The IMF-fixdate for a Unix timestamp; always 29 octets. */
soyokaze_buffer_t soyokaze_http_date(uint64_t unix_seconds);

size_t soyokaze_date_length(void);
soyokaze_slice_t soyokaze_day_name(size_t index);   /* Sunday first */
soyokaze_slice_t soyokaze_month_name(size_t index); /* January first */
void soyokaze_civil_from_days(int64_t days, int64_t *year, uint32_t *month, uint32_t *day);

/* A cache renders at most once a second and hands the same date back in
 * between, which is what a busy server wants. A NULL cache uses the shared
 * one. soyokaze_date_cache_now returns an empty buffer when the clock gives
 * no reasonable approximation of the current time (RFC 9110 §6.6.1). */
soyokaze_date_cache_t *soyokaze_date_cache_new(void);
void soyokaze_date_cache_free(soyokaze_date_cache_t *cache);
soyokaze_buffer_t soyokaze_date_cache_now(const soyokaze_date_cache_t *cache);

/* The two halves that put the finishing fields on a message before it goes
 * out. A connection runs both itself, so nothing here needs calling for an
 * ordinary exchange. */
soyokaze_response_finalizer_t *soyokaze_response_finalizer_new(const soyokaze_hsts_policy_t *hsts);
void soyokaze_response_finalizer_free(soyokaze_response_finalizer_t *finalizer);
bool soyokaze_response_finalizer_finalize(const soyokaze_response_finalizer_t *finalizer,
                                          soyokaze_role_t role, bool secure,
                                          soyokaze_message_t *message);
soyokaze_request_finalizer_t *soyokaze_request_finalizer_new(const uint8_t *authority, size_t authority_len);
void soyokaze_request_finalizer_free(soyokaze_request_finalizer_t *finalizer);
soyokaze_slice_t soyokaze_request_finalizer_authority(const soyokaze_request_finalizer_t *finalizer);
/* A null value takes Alt-Used away; false when value is not UTF-8. */
bool soyokaze_request_finalizer_with_alt_used(soyokaze_request_finalizer_t *finalizer,
                                              const uint8_t *value, size_t value_len);
/* Absent when the finalizer adds no Alt-Used. */
soyokaze_slice_t soyokaze_request_finalizer_alt_used(const soyokaze_request_finalizer_t *finalizer);
bool soyokaze_request_finalizer_finalize(const soyokaze_request_finalizer_t *finalizer,
                                         soyokaze_role_t role, soyokaze_message_t *message);
/* As soyokaze_request_finalizer_finalize, adding Accept-Encoding only when
 * `content_codings` is true too (a connection whose limits set
 * disable_content_codings passes false). Added after 0.9.0. */
bool soyokaze_request_finalizer_finalize_with(const soyokaze_request_finalizer_t *finalizer,
                                              soyokaze_role_t role, bool content_codings,
                                              soyokaze_message_t *message);
bool soyokaze_message_finalize_response(soyokaze_message_t *message,
                                        const soyokaze_date_cache_t *cache,
                                        const soyokaze_hsts_policy_t *hsts);
bool soyokaze_message_finalize_request(soyokaze_message_t *message,
                                       const uint8_t *authority, size_t authority_len);

/* ---------------------------------------------------------------- protocol */

/* The wire format each version is written in — frames, field sections, start
 * lines, chunks — on its own. Nothing here touches a connection: a connection
 * is reached through the client and server sections above, as one kind of
 * handle whichever version framed it. */

typedef struct soyokaze_read_buffer soyokaze_read_buffer_t;
typedef struct soyokaze_h2_frame soyokaze_h2_frame_t;
typedef struct soyokaze_h3_frame soyokaze_h3_frame_t;

/* --- common. The read buffer a connection fills from its transport, and the
 * pseudo-field vocabulary HTTP/2 and HTTP/3 turn a message into and back. */
size_t soyokaze_read_buffer_default_chunk_size(void);
size_t soyokaze_read_buffer_chunk_ramp(void);
bool soyokaze_read_buffer_oversized(size_t capacity, size_t len, size_t idle_capacity);
soyokaze_read_buffer_t *soyokaze_read_buffer_new(void);
soyokaze_read_buffer_t *soyokaze_read_buffer_with_chunk_size(size_t chunk_size);
void soyokaze_read_buffer_free(soyokaze_read_buffer_t *buffer);
size_t soyokaze_read_buffer_chunk_size(const soyokaze_read_buffer_t *buffer);
bool soyokaze_read_buffer_set_chunk_size(soyokaze_read_buffer_t *buffer, size_t chunk_size);
size_t soyokaze_read_buffer_len(const soyokaze_read_buffer_t *buffer);
bool soyokaze_read_buffer_is_empty(const soyokaze_read_buffer_t *buffer);
bool soyokaze_read_buffer_eof(const soyokaze_read_buffer_t *buffer);
size_t soyokaze_read_buffer_capacity(const soyokaze_read_buffer_t *buffer);
soyokaze_slice_t soyokaze_read_buffer_bytes(const soyokaze_read_buffer_t *buffer);
bool soyokaze_read_buffer_extend(soyokaze_read_buffer_t *buffer, const uint8_t *data, size_t data_len);
bool soyokaze_read_buffer_consume(soyokaze_read_buffer_t *buffer, size_t count);
soyokaze_buffer_t soyokaze_read_buffer_take(soyokaze_read_buffer_t *buffer, size_t count);
bool soyokaze_read_buffer_reclaim(soyokaze_read_buffer_t *buffer, size_t idle_capacity);

size_t soyokaze_pseudo_request_count(void);
soyokaze_slice_t soyokaze_pseudo_request_name(size_t index);
size_t soyokaze_pseudo_response_count(void);
soyokaze_slice_t soyokaze_pseudo_response_name(size_t index);
size_t soyokaze_connection_specific_count(void);
soyokaze_slice_t soyokaze_connection_specific_name(size_t index);
bool soyokaze_connection_specific(const uint8_t *name, size_t name_len);
soyokaze_buffer_t soyokaze_pseudo_status(uint16_t status_code);
soyokaze_status_t soyokaze_fields_of_message(const soyokaze_message_t *message,
                                             soyokaze_fields_t **out,
                                             soyokaze_error_t **error);
/* `fields` is read, not consumed. */
soyokaze_status_t soyokaze_fields_to_message(const soyokaze_fields_t *fields,
                                             soyokaze_version_t version,
                                             soyokaze_message_t **out,
                                             soyokaze_error_t **error);

/* --- quic. What HTTP/3 needs of QUIC and nothing more. */
uint64_t soyokaze_varint_maximum(void);
size_t soyokaze_varint_max_size(void);
size_t soyokaze_varint_len(uint64_t value);
/* Empty for a value past soyokaze_varint_maximum(). */
soyokaze_buffer_t soyokaze_varint_encode(uint64_t value);
bool soyokaze_varint_decode(const uint8_t *data, size_t data_len, uint64_t *out, size_t *read);
soyokaze_status_t soyokaze_varint_only(const uint8_t *payload, size_t payload_len,
                                       const uint8_t *name, size_t name_len,
                                       uint64_t *out, soyokaze_error_t **error);
uint64_t soyokaze_quic_stream_step(void);
bool soyokaze_quic_stream_is_bidi(uint64_t stream_id);
bool soyokaze_quic_stream_is_uni(uint64_t stream_id);
bool soyokaze_quic_stream_client_initiated(uint64_t stream_id);
uint64_t soyokaze_quic_stream_first_bidi(soyokaze_role_t role);
uint64_t soyokaze_quic_stream_first_uni(soyokaze_role_t role);
soyokaze_status_t soyokaze_quic_handshake_negotiated(const uint8_t *alpn, size_t alpn_len,
                                                     const soyokaze_version_t *versions, size_t count,
                                                     soyokaze_version_t *out,
                                                     soyokaze_error_t **error);
soyokaze_security_t soyokaze_quic_handshake_security(uint32_t quic_version);

/* --- h1. The start line, one field, one chunk, and how a body is framed. */

/* What one HTTP/1.x connection may spend. Derived from a soyokaze_limits_t. */
typedef struct {
    uint64_t max_message_size;
    uint64_t max_message_body_size;
    uint64_t max_decompressed_body_size;
    uint32_t max_start_line_size;
    uint64_t max_headers_size;
    uint16_t max_header_count;
    uint32_t max_chunk_header_size;
    uint64_t inline_body_size;
    uint32_t max_concurrent_streams;
    uint64_t read_chunk_size;
    uint64_t stream_chunk_size;
    uint64_t idle_capacity;
    double read_timeout;
    double write_timeout;
    double receive_timeout;
    double send_timeout;
    uint64_t min_body_rate; /* octets a second a body must keep up while its reader waits; 0 sets no floor */
    double body_rate_grace; /* seconds a body's reader may wait before min_body_rate applies */
    int32_t zstd_level;      /* how a body this connection codes is encoded */
    uint32_t brotli_quality;
    uint32_t brotli_window;
    uint32_t deflate_level;
    bool content_codings;    /* a client connection adds Accept-Encoding and decodes responses (added after 0.9.0) */
    double linger_timeout;   /* seconds a closing server reads and discards what the client still sends (added after 2.0.0) */
} soyokaze_h1_limits_t;

/* How the length of a message body is determined. */
typedef enum {
    SOYOKAZE_H1_BODY_NONE = 0,
    SOYOKAZE_H1_BODY_CHUNKED = 1,
    SOYOKAZE_H1_BODY_FIXED = 2,
    SOYOKAZE_H1_BODY_CLOSE = 3
} soyokaze_h1_body_kind_t;

soyokaze_h1_limits_t soyokaze_h1_limits_default(void);
soyokaze_h1_limits_t soyokaze_h1_limits_of(const soyokaze_limits_t *limits);
uint8_t soyokaze_h1_token(void);
uint8_t soyokaze_h1_field(void);
/* Always 256 octets. */
soyokaze_slice_t soyokaze_h1_octet_table(void);
bool soyokaze_h1_is_control(uint8_t octet);
bool soyokaze_h1_is_token(const uint8_t *text, size_t text_len);
bool soyokaze_h1_keep_alive(const soyokaze_headers_t *headers, soyokaze_version_t version);
soyokaze_buffer_t soyokaze_h1_start_line_encode(const soyokaze_message_t *message);
soyokaze_status_t soyokaze_h1_start_line_parse(const uint8_t *line, size_t line_len,
                                               soyokaze_message_t **out,
                                               soyokaze_error_t **error);
uint16_t soyokaze_h1_start_line_error_status(const uint8_t *line, size_t line_len);
soyokaze_status_t soyokaze_h1_version_parse(const uint8_t *text, size_t text_len,
                                            soyokaze_version_t *out,
                                            soyokaze_error_t **error);
soyokaze_buffer_t soyokaze_h1_field_encode(const uint8_t *name, size_t name_len,
                                           const uint8_t *value, size_t value_len,
                                           soyokaze_header_case_t header_case);
soyokaze_buffer_t soyokaze_h1_field_encode_all(const soyokaze_headers_t *headers,
                                               soyokaze_header_case_t header_case);
uint64_t soyokaze_h1_field_size(const soyokaze_headers_t *headers);
soyokaze_status_t soyokaze_h1_field_parse(const uint8_t *line, size_t line_len,
                                          soyokaze_buffer_t *name, soyokaze_buffer_t *value,
                                          soyokaze_error_t **error);
soyokaze_status_t soyokaze_h1_field_parse_block(const uint8_t *block, size_t block_len,
                                                size_t max_count,
                                                soyokaze_headers_t **out,
                                                soyokaze_error_t **error);
/* `fields_end` is where the field lines stop and `section_end` where the
 * section as a whole ends, the blank line included. `searched` carries how far
 * a previous call already looked; feed it back so repeated calls stay
 * linear. A `searched` past `data_len` starts the search over. */
bool soyokaze_h1_field_block_end(const uint8_t *data, size_t data_len,
                                 size_t *searched, size_t *fields_end, size_t *section_end);
soyokaze_buffer_t soyokaze_h1_chunk_encode(const uint8_t *data, size_t data_len);
/* SOYOKAZE_CLOSED when more octets are needed. */
soyokaze_status_t soyokaze_h1_chunk_parse_size(const uint8_t *data, size_t data_len,
                                               size_t *size, size_t *read,
                                               soyokaze_error_t **error);
soyokaze_status_t soyokaze_h1_chunk_decode(const uint8_t *data, size_t data_len,
                                           size_t *start, size_t *end, size_t *read,
                                           soyokaze_error_t **error);
/* `method` is the method of the request a response answers; -1 for a request. */
soyokaze_status_t soyokaze_h1_body_length(const soyokaze_message_t *message, int32_t method,
                                          soyokaze_h1_body_kind_t *kind, uint64_t *length,
                                          soyokaze_error_t **error);
soyokaze_status_t soyokaze_h1_content_length(const uint8_t *value, size_t value_len,
                                             uint64_t *out, soyokaze_error_t **error);
soyokaze_buffer_t soyokaze_h1_decimal(uint64_t value);
soyokaze_buffer_t soyokaze_h1_hexadecimal(uint64_t value);

/* --- h2. The preface, the frame header, every frame, and the settings. */

typedef struct {
    uint64_t max_message_size;
    uint64_t max_message_body_size;
    uint64_t max_decompressed_body_size;
    uint64_t max_headers_size;
    uint16_t max_header_count;
    uint32_t max_concurrent_streams;
    uint64_t max_connection_buffer_size;
    uint32_t max_premature_resets;
    uint32_t max_idle_frames;
    uint64_t output_high_water;
    uint64_t max_encoder_table_size;
    uint64_t read_chunk_size;
    uint64_t stream_chunk_size;
    uint64_t idle_capacity;
    double read_timeout;
    double write_timeout;
    double receive_timeout;
    double send_timeout;
    uint64_t progress_octets;
    double linger_timeout;
    uint64_t min_body_rate; /* octets a second a body must keep up while its reader waits; 0 sets no floor */
    double body_rate_grace; /* seconds a body's reader may wait before min_body_rate applies */
    int32_t zstd_level;      /* how a body this connection codes is encoded */
    uint32_t brotli_quality;
    uint32_t brotli_window;
    uint32_t deflate_level;
    double keepalive_interval; /* seconds without hearing from the peer before a PING (0 sends none) */
    double keepalive_timeout;  /* seconds a keepalive PING waits for an answer (0 waits forever) */
    uint32_t fair_share; /* every this many frames the server sends, the longest waiting stream goes first (0: never) */
    uint32_t initial_window_size; /* flow control window each stream gives the peer */
    uint32_t max_send_frame_size; /* largest frame this end sends */
    uint64_t max_requests_per_connection; /* streams the peer may open before GOAWAY winds the connection down (0: never) */
    bool content_codings; /* a client connection adds Accept-Encoding and decodes responses (added after 0.9.0) */
} soyokaze_h2_limits_t;

typedef enum {
    SOYOKAZE_H2_NO_ERROR = 0x0,
    SOYOKAZE_H2_PROTOCOL_ERROR = 0x1,
    SOYOKAZE_H2_INTERNAL_ERROR = 0x2,
    SOYOKAZE_H2_FLOW_CONTROL_ERROR = 0x3,
    SOYOKAZE_H2_SETTINGS_TIMEOUT = 0x4,
    SOYOKAZE_H2_STREAM_CLOSED = 0x5,
    SOYOKAZE_H2_FRAME_SIZE_ERROR = 0x6,
    SOYOKAZE_H2_REFUSED_STREAM = 0x7,
    SOYOKAZE_H2_CANCEL = 0x8,
    SOYOKAZE_H2_COMPRESSION_ERROR = 0x9,
    SOYOKAZE_H2_CONNECT_ERROR = 0xa,
    SOYOKAZE_H2_ENHANCE_YOUR_CALM = 0xb,
    SOYOKAZE_H2_INADEQUATE_SECURITY = 0xc,
    SOYOKAZE_H2_HTTP_1_1_REQUIRED = 0xd
} soyokaze_h2_error_code_t;

typedef enum {
    SOYOKAZE_H2_DATA = 0x0,
    SOYOKAZE_H2_HEADERS = 0x1,
    SOYOKAZE_H2_PRIORITY = 0x2,
    SOYOKAZE_H2_RST_STREAM = 0x3,
    SOYOKAZE_H2_SETTINGS = 0x4,
    SOYOKAZE_H2_PUSH_PROMISE = 0x5,
    SOYOKAZE_H2_PING = 0x6,
    SOYOKAZE_H2_GOAWAY = 0x7,
    SOYOKAZE_H2_WINDOW_UPDATE = 0x8,
    SOYOKAZE_H2_CONTINUATION = 0x9,
    SOYOKAZE_H2_PRIORITY_UPDATE = 0x10
} soyokaze_h2_frame_kind_t;

typedef struct {
    uint32_t length;
    soyokaze_h2_frame_kind_t kind;
    uint8_t flags;
    uint64_t stream_id;
} soyokaze_h2_frame_header_t;

typedef struct {
    uint16_t id;
    uint32_t value;
} soyokaze_h2_parameter_t;

/* A -1 stands for a parameter the peer left unset. */
typedef struct {
    uint32_t header_table_size;
    bool enable_push;
    int64_t max_concurrent_streams;
    uint32_t initial_window_size;
    uint32_t max_frame_size;
    int64_t max_header_list_size;
    bool enable_connect_protocol;
    bool no_rfc7540_priorities;
} soyokaze_h2_settings_t;

soyokaze_h2_limits_t soyokaze_h2_limits_default(void);
soyokaze_h2_limits_t soyokaze_h2_limits_of(const soyokaze_limits_t *limits);
soyokaze_slice_t soyokaze_h2_preface(void);
uint8_t soyokaze_h2_flag_end_stream(void);
uint8_t soyokaze_h2_flag_ack(void);
uint8_t soyokaze_h2_flag_end_headers(void);
uint8_t soyokaze_h2_flag_padded(void);
uint8_t soyokaze_h2_flag_priority(void);
bool soyokaze_h2_frame_type_known(uint8_t code);
/* 1 for a frame that must name a stream, 0 for one that must not, -1 either,
 * and -1 for a number that names no kind. */
int32_t soyokaze_h2_frame_type_streamed(soyokaze_h2_frame_kind_t kind);
size_t soyokaze_h2_header_size(void);
/* Empty when `kind` names no frame type or `length` does not fit 24 bits. */
soyokaze_buffer_t soyokaze_h2_header_encode(soyokaze_h2_frame_header_t header);
/* `length` is written even for a frame kind this library does not know, so a
 * caller can skip past one it cannot read. */
bool soyokaze_h2_header_decode(const uint8_t *data, size_t data_len,
                               soyokaze_h2_frame_header_t *out, uint32_t *length);
/* Each constructor returns NULL for a payload longer than the 24-bit frame
 * length can state (16777215 octets): it would be cut short on the wire and
 * the rest read as further frames. A NULL `params` carries no settings. */
soyokaze_h2_frame_t *soyokaze_h2_frame_data(uint64_t stream_id, bool end_stream,
                                            const uint8_t *data, size_t data_len);
soyokaze_h2_frame_t *soyokaze_h2_frame_headers(uint64_t stream_id, bool end_stream, bool end_headers,
                                               const uint8_t *block, size_t block_len);
soyokaze_h2_frame_t *soyokaze_h2_frame_priority(uint64_t stream_id, uint64_t dependency,
                                                bool exclusive, uint8_t weight);
soyokaze_h2_frame_t *soyokaze_h2_frame_rst_stream(uint64_t stream_id, uint32_t error_code);
soyokaze_h2_frame_t *soyokaze_h2_frame_settings(bool ack, const soyokaze_h2_parameter_t *params, size_t count);
soyokaze_h2_frame_t *soyokaze_h2_frame_push_promise(uint64_t stream_id, uint64_t promised_stream_id,
                                                    const uint8_t *block, size_t block_len);
/* `payload` is exactly eight octets. */
soyokaze_h2_frame_t *soyokaze_h2_frame_ping(bool ack, const uint8_t *payload);
soyokaze_h2_frame_t *soyokaze_h2_frame_goaway(uint64_t last_stream_id, uint32_t error_code,
                                              const uint8_t *debug_data, size_t debug_data_len);
soyokaze_h2_frame_t *soyokaze_h2_frame_window_update(uint64_t stream_id, uint32_t increment);
soyokaze_h2_frame_t *soyokaze_h2_frame_continuation(uint64_t stream_id, bool end_headers,
                                                    const uint8_t *block, size_t block_len);
/* RFC 9218 §7.1: `value` is the Priority field value for `prioritized`;
 * soyokaze_h2_frame_bytes reads it back, soyokaze_h2_frame_other_stream_id
 * the stream. */
soyokaze_h2_frame_t *soyokaze_h2_frame_priority_update(uint64_t prioritized, const uint8_t *value, size_t value_len);
void soyokaze_h2_frame_free(soyokaze_h2_frame_t *frame);
soyokaze_h2_frame_kind_t soyokaze_h2_frame_kind(const soyokaze_h2_frame_t *frame);
uint64_t soyokaze_h2_frame_stream_id(const soyokaze_h2_frame_t *frame);
uint8_t soyokaze_h2_frame_flags(const soyokaze_h2_frame_t *frame);
soyokaze_slice_t soyokaze_h2_frame_bytes(const soyokaze_h2_frame_t *frame);
int64_t soyokaze_h2_frame_error_code(const soyokaze_h2_frame_t *frame);
int64_t soyokaze_h2_frame_other_stream_id(const soyokaze_h2_frame_t *frame);
int64_t soyokaze_h2_frame_increment(const soyokaze_h2_frame_t *frame);
int32_t soyokaze_h2_frame_weight(const soyokaze_h2_frame_t *frame);
bool soyokaze_h2_frame_exclusive(const soyokaze_h2_frame_t *frame);
size_t soyokaze_h2_frame_parameter_count(const soyokaze_h2_frame_t *frame);
soyokaze_h2_parameter_t soyokaze_h2_frame_parameter(const soyokaze_h2_frame_t *frame, size_t index);
soyokaze_buffer_t soyokaze_h2_frame_encode(const soyokaze_h2_frame_t *frame);
soyokaze_buffer_t soyokaze_h2_frame_payload(const soyokaze_h2_frame_t *frame);
/* SOYOKAZE_CLOSED when more octets are needed; a non-zero `read` alongside it
 * means a frame kind this library does not know was skipped. */
soyokaze_status_t soyokaze_h2_frame_decode(const uint8_t *data, size_t data_len, uint32_t max_frame_size,
                                           soyokaze_h2_frame_t **out, size_t *read,
                                           soyokaze_error_t **error);
soyokaze_h2_settings_t soyokaze_h2_settings_default(void);
soyokaze_h2_settings_t soyokaze_h2_settings_peer(void);
size_t soyokaze_h2_settings_parameter_count(const soyokaze_h2_settings_t *settings);
soyokaze_h2_parameter_t soyokaze_h2_settings_parameter(const soyokaze_h2_settings_t *settings, size_t index);
/* `window_delta` is how much every open stream's window moves as a result. */
soyokaze_status_t soyokaze_h2_settings_apply(soyokaze_h2_settings_t *settings, uint16_t id, uint32_t value,
                                             int64_t *window_delta, soyokaze_error_t **error);
uint16_t soyokaze_h2_setting_header_table_size(void);
uint16_t soyokaze_h2_setting_enable_push(void);
uint16_t soyokaze_h2_setting_max_concurrent_streams(void);
uint16_t soyokaze_h2_setting_initial_window_size(void);
uint16_t soyokaze_h2_setting_max_frame_size(void);
uint16_t soyokaze_h2_setting_max_header_list_size(void);
uint16_t soyokaze_h2_setting_enable_connect_protocol(void);
uint16_t soyokaze_h2_setting_no_rfc7540_priorities(void);
uint32_t soyokaze_h2_default_initial_window_size(void);
uint32_t soyokaze_h2_default_max_frame_size(void);
uint32_t soyokaze_h2_maximum_frame_size(void);
uint32_t soyokaze_h2_maximum_window_size(void);
soyokaze_slice_t soyokaze_h2_error_code_name(uint32_t code);

/* --- h3. Every frame, the unidirectional stream kinds, and the settings. */

typedef struct {
    uint64_t max_message_size;
    uint64_t max_message_body_size;
    uint64_t max_decompressed_body_size;
    uint64_t max_headers_size;
    uint16_t max_header_count;
    uint32_t max_concurrent_streams;
    uint64_t max_connection_buffer_size;
    uint32_t max_premature_resets;
    uint64_t max_requests_per_connection;
    uint64_t max_encoder_table_size;
    double qpack_block_timeout;
    double qpack_feedback_delay;
    double qpack_feedback_timeout;
    uint32_t max_peer_uni_streams;
    uint32_t max_outstanding_sections;
    uint32_t max_blocked_streams;
    uint32_t tunnel_backlog;
    uint32_t command_backlog;
    uint64_t stream_chunk_size;
    uint64_t idle_capacity;
    double receive_timeout;
    double send_timeout;
    uint64_t min_body_rate; /* octets a second a body must keep up while its reader waits; 0 sets no floor */
    double body_rate_grace; /* seconds a body's reader may wait before min_body_rate applies */
    int32_t zstd_level;      /* how a body this connection codes is encoded */
    uint32_t brotli_quality;
    uint32_t brotli_window;
    uint32_t deflate_level;
    double keepalive_interval; /* seconds without hearing from the peer before a PING (0 sends none) */
    double keepalive_timeout;  /* seconds a keepalive PING waits for an answer (0 waits forever) */
    uint64_t max_datagram_size;    /* the longest HTTP Datagram payload sent or taken */
    uint32_t max_queued_datagrams; /* QUIC datagrams held per stream before more are dropped */
    bool grease;                   /* SETTINGS carry a reserved setting of no meaning (RFC 9114 §7.2.4.1) */
    bool content_codings;          /* a client connection adds Accept-Encoding and decodes responses (added after 0.9.0) */
} soyokaze_h3_limits_t;

typedef enum {
    SOYOKAZE_H3_STREAM_CONTROL = 0x00,
    SOYOKAZE_H3_STREAM_PUSH = 0x01,
    SOYOKAZE_H3_STREAM_QPACK_ENCODER = 0x02,
    SOYOKAZE_H3_STREAM_QPACK_DECODER = 0x03,
    SOYOKAZE_H3_STREAM_REQUEST = 0x04
} soyokaze_h3_stream_kind_t;

typedef enum {
    SOYOKAZE_H3_DATA = 0x00,
    SOYOKAZE_H3_HEADERS = 0x01,
    SOYOKAZE_H3_CANCEL_PUSH = 0x03,
    SOYOKAZE_H3_SETTINGS = 0x04,
    SOYOKAZE_H3_PUSH_PROMISE = 0x05,
    SOYOKAZE_H3_GOAWAY = 0x07,
    SOYOKAZE_H3_MAX_PUSH_ID = 0x0d,
    SOYOKAZE_H3_PRIORITY_UPDATE_REQUEST = 0xf0700,
    SOYOKAZE_H3_PRIORITY_UPDATE_PUSH = 0xf0701
} soyokaze_h3_frame_kind_t;

typedef struct {
    uint64_t id;
    uint64_t value;
} soyokaze_h3_parameter_t;

/* A -1 stands for a parameter the peer left unset. */
typedef struct {
    uint64_t qpack_max_table_capacity;
    uint64_t qpack_blocked_streams;
    int64_t max_field_section_size;
    bool enable_connect_protocol;
    bool h3_datagram;
} soyokaze_h3_settings_t;

soyokaze_h3_limits_t soyokaze_h3_limits_default(void);
soyokaze_h3_limits_t soyokaze_h3_limits_of(const soyokaze_limits_t *limits);
/* -1 for a request stream, which is bidirectional and announces nothing, and
 * for a number that names no kind. */
int64_t soyokaze_h3_stream_kind_code(soyokaze_h3_stream_kind_t kind);
int32_t soyokaze_h3_stream_kind_from_code(uint64_t code);
bool soyokaze_h3_frame_type_known(uint64_t code);
size_t soyokaze_h3_reserved_frame_count(void);
int64_t soyokaze_h3_reserved_frame(size_t index);
soyokaze_h3_frame_t *soyokaze_h3_frame_data(const uint8_t *data, size_t data_len);
soyokaze_h3_frame_t *soyokaze_h3_frame_headers(const uint8_t *block, size_t block_len);
/* The constructors that carry numbers return NULL for one past
 * soyokaze_varint_maximum(), which no variable-length integer holds. A NULL
 * `params` carries no settings. */
soyokaze_h3_frame_t *soyokaze_h3_frame_cancel_push(uint64_t push_id);
soyokaze_h3_frame_t *soyokaze_h3_frame_settings(const soyokaze_h3_parameter_t *params, size_t count);
soyokaze_h3_frame_t *soyokaze_h3_frame_push_promise(uint64_t push_id, const uint8_t *block, size_t block_len);
soyokaze_h3_frame_t *soyokaze_h3_frame_goaway(uint64_t id);
soyokaze_h3_frame_t *soyokaze_h3_frame_max_push_id(uint64_t push_id);
/* RFC 9218 §7.2: PRIORITY_UPDATE for request stream `id`, or for push `id`
 * when `push`; soyokaze_h3_frame_bytes reads the value back. */
soyokaze_h3_frame_t *soyokaze_h3_frame_priority_update(bool push, uint64_t id, const uint8_t *value, size_t value_len);
void soyokaze_h3_frame_free(soyokaze_h3_frame_t *frame);
soyokaze_h3_frame_kind_t soyokaze_h3_frame_kind(const soyokaze_h3_frame_t *frame);
soyokaze_slice_t soyokaze_h3_frame_bytes(const soyokaze_h3_frame_t *frame);
int64_t soyokaze_h3_frame_id(const soyokaze_h3_frame_t *frame);
size_t soyokaze_h3_frame_parameter_count(const soyokaze_h3_frame_t *frame);
soyokaze_h3_parameter_t soyokaze_h3_frame_parameter(const soyokaze_h3_frame_t *frame, size_t index);
size_t soyokaze_h3_frame_payload_len(const soyokaze_h3_frame_t *frame);
soyokaze_buffer_t soyokaze_h3_frame_encode(const soyokaze_h3_frame_t *frame);
soyokaze_buffer_t soyokaze_h3_frame_payload(const soyokaze_h3_frame_t *frame);
soyokaze_status_t soyokaze_h3_frame_decode(const uint8_t *data, size_t data_len,
                                           soyokaze_h3_frame_t **out, size_t *read,
                                           soyokaze_error_t **error);
soyokaze_h3_settings_t soyokaze_h3_settings_default(void);
soyokaze_h3_settings_t soyokaze_h3_settings_peer(void);
size_t soyokaze_h3_settings_parameter_count(const soyokaze_h3_settings_t *settings);
soyokaze_h3_parameter_t soyokaze_h3_settings_parameter(const soyokaze_h3_settings_t *settings, size_t index);
soyokaze_status_t soyokaze_h3_settings_apply(soyokaze_h3_settings_t *settings, uint64_t id, uint64_t value,
                                             soyokaze_error_t **error);
uint64_t soyokaze_h3_setting_qpack_max_table_capacity(void);
uint64_t soyokaze_h3_setting_max_field_section_size(void);
uint64_t soyokaze_h3_setting_qpack_blocked_streams(void);
uint64_t soyokaze_h3_setting_enable_connect_protocol(void);
uint64_t soyokaze_h3_setting_h3_datagram(void);
size_t soyokaze_h3_reserved_setting_count(void);
int64_t soyokaze_h3_reserved_setting(size_t index);
soyokaze_slice_t soyokaze_h3_error_code_name(uint64_t code);

/* ----------------------------------------------------------------- helpers */

/* --- octets. The compact byte string the crate holds field values in: any
 * octets, kept exactly. _to_str is absent when they are not UTF-8. */
size_t soyokaze_octets_inline(void);
soyokaze_octets_t *soyokaze_octets_new(void);
soyokaze_octets_t *soyokaze_octets_from_slice(const uint8_t *data, size_t data_len);
void soyokaze_octets_free(soyokaze_octets_t *octets);
soyokaze_slice_t soyokaze_octets_bytes(const soyokaze_octets_t *octets);
soyokaze_slice_t soyokaze_octets_to_str(const soyokaze_octets_t *octets);
size_t soyokaze_octets_len(const soyokaze_octets_t *octets);
bool soyokaze_octets_is_empty(const soyokaze_octets_t *octets);
bool soyokaze_octets_is_inline(const soyokaze_octets_t *octets);
bool soyokaze_octets_make_ascii_lowercase(soyokaze_octets_t *octets);
/* Consumes `octets`. */
soyokaze_buffer_t soyokaze_octets_into_vec(soyokaze_octets_t *octets);
bool soyokaze_octets_equals(const soyokaze_octets_t *octets, const soyokaze_octets_t *other);
int32_t soyokaze_octets_compare(const soyokaze_octets_t *octets, const soyokaze_octets_t *other);

/* --- text. The compact string the crate holds field names and other text in,
 * built on octets known to be UTF-8.
 * Text goes in as a pointer and a length everywhere else, so a C caller rarely
 * needs one; the crate's own surface is written in terms of it, so it crosses
 * whole. */
size_t soyokaze_text_inline(void);
soyokaze_text_t *soyokaze_text_new(void);
soyokaze_text_t *soyokaze_text_from_utf8(const uint8_t *data, size_t data_len);
soyokaze_text_t *soyokaze_text_from_utf8_lossy(const uint8_t *data, size_t data_len);
soyokaze_text_t *soyokaze_text_from_ascii_lowercase(const uint8_t *data, size_t data_len);
void soyokaze_text_free(soyokaze_text_t *text);
soyokaze_slice_t soyokaze_text_bytes(const soyokaze_text_t *text);
size_t soyokaze_text_len(const soyokaze_text_t *text);
bool soyokaze_text_is_empty(const soyokaze_text_t *text);
bool soyokaze_text_is_inline(const soyokaze_text_t *text);
bool soyokaze_text_make_ascii_lowercase(soyokaze_text_t *text);
/* Consumes `text`. */
soyokaze_buffer_t soyokaze_text_into_bytes(soyokaze_text_t *text);
bool soyokaze_text_equals(const soyokaze_text_t *text, const soyokaze_text_t *other);
int32_t soyokaze_text_compare(const soyokaze_text_t *text, const soyokaze_text_t *other);

/* --- scan. The word-at-a-time primitives the parsers are built out of. */
size_t soyokaze_scan_lanes(void);
uint64_t soyokaze_scan_low(void);
uint64_t soyokaze_scan_high(void);
uint64_t soyokaze_scan_holds_zero(uint64_t word);
/* `bound` must be at most 0x80; above that nothing is marked. */
uint64_t soyokaze_scan_holds_less(uint64_t word, uint64_t bound);
uint64_t soyokaze_scan_marks_zero(uint64_t word);
uint64_t soyokaze_scan_word_at(const uint8_t *data, size_t data_len, size_t offset);
/* -1 when the needle does not appear. */
ptrdiff_t soyokaze_scan_find(const uint8_t *data, size_t data_len, uint8_t needle);
bool soyokaze_scan_copy(uint8_t *destination, size_t destination_len,
                        const uint8_t *source, size_t source_len);
bool soyokaze_scan_same(const uint8_t *left, size_t left_len,
                        const uint8_t *right, size_t right_len);
uint8_t soyokaze_scan_value_control(void);
uint8_t soyokaze_scan_value_obs_text(void);
uint8_t soyokaze_scan_classify_field_value(const uint8_t *data, size_t data_len);
bool soyokaze_scan_is_field_value(const uint8_t *data, size_t data_len);
/* `table` is 256 octets. */
bool soyokaze_scan_all_in_class(const uint8_t *data, size_t data_len, const uint8_t *table, uint8_t mask);

/* --- sync. What a timeout in seconds means, as the soyokaze_limits_t fields
 * describe it. Zero, negative and non-finite values all disable the timeout. */
bool soyokaze_timeout_armed(double seconds);
/* -1 when the timeout arms no deadline. */
int64_t soyokaze_timeout_nanos(double seconds);
soyokaze_buffer_t soyokaze_elapsed_message(double seconds);
soyokaze_status_t soyokaze_elapsed_status(void);

/* --- compression. The content codings a message body may be carried in. */

/* The coding's token, as Content-Encoding spells it. Empty for
 * SOYOKAZE_COMPRESSION_AUTO, which names no coding, and for a code that names
 * none. Borrowed from the library. */
soyokaze_slice_t soyokaze_compression_name(int32_t compression);
/* The coding a token names, ignoring case. Never answers AUTO. */
int32_t soyokaze_compression_parse(const uint8_t *token, size_t token_len); /* -1 when none */

/* Every coding that names something, in the order one is preferred over the
 * next, and that list written as an Accept-Encoding value. */
size_t soyokaze_compression_count(void);
int32_t soyokaze_compression_coding(size_t index); /* -1 past the end */
soyokaze_slice_t soyokaze_compression_accepted_field(void);

/* What a field section says about coding: the best coding its Accept-Encoding
 * permits, the coding its Content-Encoding applied, and whether the body is
 * coded at all -- which stays true for a coding this library does not decode. */
int32_t soyokaze_compression_accepted(const soyokaze_headers_t *headers); /* -1 when none */
int32_t soyokaze_compression_applied(const soyokaze_headers_t *headers); /* -1 when none */
bool soyokaze_compression_encoded(const soyokaze_headers_t *headers);

/* The quality one entry of a coding list carries; an entry with no q parameter
 * is fully acceptable and reads as 1. -1 when the entry is unreadable. */
float soyokaze_compression_quality(const uint8_t *entry, size_t entry_len);

/* The quality a qvalue text names on its own, as RFC 9110 12.4.2 writes one.
 * -1 when the text is outside that grammar. */
float soyokaze_compression_qvalue(const uint8_t *text, size_t text_len);

/* Codes octets, and undoes it. Encoding refuses SOYOKAZE_COMPRESSION_AUTO,
 * which names no coding. Decoding produces at most `max` octets; passing it is
 * SOYOKAZE_LIMIT and produces nothing. Free `out` with
 * soyokaze_buffer_free. */
soyokaze_status_t soyokaze_compression_encode(int32_t compression,
                                              const uint8_t *data, size_t data_len,
                                              soyokaze_buffer_t *out, soyokaze_error_t **error);
soyokaze_status_t soyokaze_compression_decode(int32_t compression,
                                              const uint8_t *data, size_t data_len, uint64_t max,
                                              soyokaze_buffer_t *out, soyokaze_error_t **error);
/* As soyokaze_compression_encode, with `settings`; NULL takes the defaults. */
soyokaze_status_t soyokaze_compression_encode_with(int32_t compression,
                                                   const uint8_t *data, size_t data_len,
                                                   const soyokaze_encoder_settings_t *settings,
                                                   soyokaze_buffer_t *out, soyokaze_error_t **error);

/* The settings encoding uses, and the ones for small memory (quality 4 and a
 * 256 KiB window for brotli, level 1 for zstd). */
soyokaze_encoder_settings_t soyokaze_encoder_settings_default(void);
soyokaze_encoder_settings_t soyokaze_encoder_settings_compact(void);

/* --- percent. %XX triplets (RFC 3986 §2.1) and the
 * application/x-www-form-urlencoded format (WHATWG URL §5). Every result is a
 * buffer the caller frees. */
int32_t soyokaze_percent_hex_value(uint8_t digit); /* -1 for a non-digit */
bool soyokaze_percent_form_safe(uint8_t octet);
soyokaze_buffer_t soyokaze_percent_decode(const uint8_t *input, size_t input_len);
/* `keep` says which octets are left as they are; NULL keeps none. */
typedef bool (*soyokaze_percent_keep_t)(void *context, uint8_t octet);
soyokaze_buffer_t soyokaze_percent_encode(const uint8_t *input, size_t input_len,
                                          soyokaze_percent_keep_t keep, void *context);
soyokaze_buffer_t soyokaze_form_decode_part(const uint8_t *part, size_t part_len);
soyokaze_buffer_t soyokaze_form_encode_part(const uint8_t *part, size_t part_len);
/* `names` and `values` are `count` entries each, side by side. */
soyokaze_buffer_t soyokaze_form_build(const soyokaze_slice_t *names, const soyokaze_slice_t *values, size_t count);
soyokaze_buffer_t soyokaze_form_extend(const uint8_t *target, size_t target_len,
                                       const soyokaze_slice_t *names, const soyokaze_slice_t *values, size_t count);

/* --- punycode (RFC 3492), the encoding after a host label's xn-- prefix. */
bool soyokaze_punycode_encode(const uint8_t *input, size_t input_len, soyokaze_buffer_t *out);
uint8_t soyokaze_punycode_digit(uint32_t value);

/* --- base64. The standard alphabet, always padded, decoded strictly. */

/* Why a base64 string would not decode. SOYOKAZE_BASE64_INVALID_LENGTH and
 * SOYOKAZE_BASE64_INVALID_SYMBOL write the length or the symbol through the
 * `detail` out parameter. */
typedef enum {
    SOYOKAZE_BASE64_OK = 0,
    SOYOKAZE_BASE64_INVALID_LENGTH = 1,
    SOYOKAZE_BASE64_INVALID_SYMBOL = 2,
    SOYOKAZE_BASE64_INVALID_PADDING = 3,
    SOYOKAZE_BASE64_INVALID = 4
} soyokaze_base64_error_t;

soyokaze_slice_t soyokaze_base64_error_message(soyokaze_base64_error_t error);
/* Always 64 octets. */
soyokaze_slice_t soyokaze_base64_alphabet(void);
uint8_t soyokaze_base64_pad(void);
uint8_t soyokaze_base64_invalid(void);
/* Always 256 octets. */
soyokaze_slice_t soyokaze_base64_values(void);
uint8_t soyokaze_base64_symbol(uint8_t value);
/* -1 when the symbol is outside the alphabet. */
int32_t soyokaze_base64_value(uint8_t symbol);
size_t soyokaze_base64_encoded_len(const uint8_t *data, size_t data_len);
bool soyokaze_base64_sextets(const uint8_t *group, size_t group_len, uint32_t *out,
                             soyokaze_base64_error_t *error, uint64_t *detail);
soyokaze_buffer_t soyokaze_base64_encode(const uint8_t *data, size_t data_len);
bool soyokaze_base64_decode(const uint8_t *text, size_t text_len, soyokaze_buffer_t *out,
                            soyokaze_base64_error_t *error, uint64_t *detail);

/* --- sha1. Here because the WebSocket handshake needs it; not a
 * general-purpose hash to build anything new on. */
size_t soyokaze_sha1_block_size(void);
size_t soyokaze_sha1_digest_size(void);
/* Five words. */
const uint32_t *soyokaze_sha1_initial_state(void);
/* Four words. */
const uint32_t *soyokaze_sha1_constants(void);
/* Always 20 octets. */
soyokaze_buffer_t soyokaze_sha1(const uint8_t *data, size_t data_len);
soyokaze_sha1_t *soyokaze_sha1_new(void);
void soyokaze_sha1_free(soyokaze_sha1_t *hash);
bool soyokaze_sha1_update(soyokaze_sha1_t *hash, const uint8_t *data, size_t data_len);
/* `block` is exactly soyokaze_sha1_block_size() octets, and its length is not
 * counted towards the padding; soyokaze_sha1_update is what an ordinary caller
 * wants. */
bool soyokaze_sha1_compress(soyokaze_sha1_t *hash, const uint8_t *block, size_t block_len);
/* Consumes `hash`. */
bool soyokaze_sha1_finish(soyokaze_sha1_t *hash, soyokaze_buffer_t *out);

/* --- md5 (RFC 1321). Here because HTTP Digest authentication still names it;
 * not collision resistant, and no hash to build anything new on. */
typedef struct soyokaze_md5 soyokaze_md5_t;
size_t soyokaze_md5_block_size(void);
size_t soyokaze_md5_digest_size(void);
/* Four words. */
const uint32_t *soyokaze_md5_initial_state(void);
/* Sixty-four words. */
const uint32_t *soyokaze_md5_constants(void);
/* Always 16 octets. */
soyokaze_buffer_t soyokaze_md5(const uint8_t *data, size_t data_len);
soyokaze_md5_t *soyokaze_md5_new(void);
void soyokaze_md5_free(soyokaze_md5_t *hash);
bool soyokaze_md5_update(soyokaze_md5_t *hash, const uint8_t *data, size_t data_len);
/* As soyokaze_sha1_compress. */
bool soyokaze_md5_compress(soyokaze_md5_t *hash, const uint8_t *block, size_t block_len);
/* Consumes `hash`. */
bool soyokaze_md5_finish(soyokaze_md5_t *hash, soyokaze_buffer_t *out);

/* --- sha256 (FIPS 180-4 §6.2). */
typedef struct soyokaze_sha256 soyokaze_sha256_t;
size_t soyokaze_sha256_block_size(void);
size_t soyokaze_sha256_digest_size(void);
/* Eight words. */
const uint32_t *soyokaze_sha256_initial_state(void);
/* Sixty-four words. */
const uint32_t *soyokaze_sha256_constants(void);
/* Always 32 octets. */
soyokaze_buffer_t soyokaze_sha256(const uint8_t *data, size_t data_len);
soyokaze_sha256_t *soyokaze_sha256_new(void);
void soyokaze_sha256_free(soyokaze_sha256_t *hash);
bool soyokaze_sha256_update(soyokaze_sha256_t *hash, const uint8_t *data, size_t data_len);
/* As soyokaze_sha1_compress. */
bool soyokaze_sha256_compress(soyokaze_sha256_t *hash, const uint8_t *block, size_t block_len);
/* Consumes `hash`. */
bool soyokaze_sha256_finish(soyokaze_sha256_t *hash, soyokaze_buffer_t *out);

/* --- huffman. One code serves both compression formats. */

typedef enum {
    SOYOKAZE_HUFFMAN_OK = 0,
    SOYOKAZE_HUFFMAN_INVALID_PADDING = 1,
    SOYOKAZE_HUFFMAN_UNKNOWN_SYMBOL = 2,
    SOYOKAZE_HUFFMAN_INVALID = 3
} soyokaze_huffman_error_t;

/* One code word: `length` bits, right-aligned in `code`. */
typedef struct {
    uint32_t code;
    uint8_t length;
} soyokaze_huffman_symbol_t;

soyokaze_slice_t soyokaze_huffman_error_message(soyokaze_huffman_error_t error);
uint16_t soyokaze_huffman_eos(void);
size_t soyokaze_huffman_table_len(void);
soyokaze_huffman_symbol_t soyokaze_huffman_symbol(size_t index);
size_t soyokaze_huffman_encoded_len(const uint8_t *data, size_t data_len);
soyokaze_buffer_t soyokaze_huffman_encode(const uint8_t *data, size_t data_len);
bool soyokaze_huffman_decode(const uint8_t *data, size_t data_len, soyokaze_buffer_t *out,
                             soyokaze_huffman_error_t *error);

/* --- fields. The vocabulary HPACK and QPACK share. One field goes into an
 * encoder as a soyokaze_field_t; a decoded section comes back out as a
 * soyokaze_fields_t. */

typedef enum {
    SOYOKAZE_FIELDS_OK = 0,
    SOYOKAZE_FIELDS_INTEGER_OVERFLOW = 1,
    SOYOKAZE_FIELDS_INCOMPLETE = 2,
    SOYOKAZE_FIELDS_HUFFMAN_INVALID_PADDING = 3,
    SOYOKAZE_FIELDS_HUFFMAN_UNKNOWN_SYMBOL = 4,
    SOYOKAZE_FIELDS_INVALID = 5,
    SOYOKAZE_FIELDS_NAME = 6               /* a field name is not UTF-8 */
} soyokaze_fields_error_t;

typedef struct {
    soyokaze_slice_t name;
    soyokaze_slice_t value;
} soyokaze_field_t;

/* Added after 2.0.0. Every field of the message, or with `trailers` every
 * trailer field, in one call: names and values exactly as held, borrowed from
 * the message. Writes at most `capacity` entries and returns how many the
 * section holds, so a larger answer means calling again with more room. */
size_t soyokaze_message_fields(const soyokaze_message_t *message, bool trailers,
                               soyokaze_field_t *out, size_t capacity);

soyokaze_slice_t soyokaze_fields_error_message(soyokaze_fields_error_t error);
size_t soyokaze_field_overhead(void);
size_t soyokaze_field_sensitive_count(void);
soyokaze_slice_t soyokaze_field_sensitive_name(size_t index);
size_t soyokaze_field_size(const uint8_t *name, size_t name_len,
                           const uint8_t *value, size_t value_len);
bool soyokaze_field_is_sensitive(const uint8_t *name, size_t name_len);
soyokaze_fields_t *soyokaze_fields_new(void);
bool soyokaze_fields_append(soyokaze_fields_t *fields,
                            const uint8_t *name, size_t name_len,
                            const uint8_t *value, size_t value_len);
void soyokaze_fields_free(soyokaze_fields_t *fields);
size_t soyokaze_fields_count(const soyokaze_fields_t *fields);
soyokaze_slice_t soyokaze_fields_name(const soyokaze_fields_t *fields, size_t index);
soyokaze_slice_t soyokaze_fields_value(const soyokaze_fields_t *fields, size_t index);
/* Whether a field arrived, or is to leave, in a never-indexed representation
 * (RFC 7541 §6.2.3, RFC 9204 §4.5.4). The *_encode_fields calls honour it. */
bool soyokaze_fields_never_indexed(const soyokaze_fields_t *fields, size_t index);
bool soyokaze_fields_set_never_indexed(soyokaze_fields_t *fields, size_t index, bool never_indexed);

/* The prefixed integer and the string literal both formats are built out of. */
uint64_t soyokaze_integer_limit(uint8_t prefix_bits);
soyokaze_buffer_t soyokaze_integer_encode(uint64_t value, uint8_t prefix_bits, uint8_t flags);
bool soyokaze_integer_decode(const uint8_t *data, size_t data_len, uint8_t prefix_bits,
                             uint64_t *out, size_t *read, soyokaze_fields_error_t *error);
bool soyokaze_string_prefers_huffman(const uint8_t *data, size_t data_len);

/* The bit just above a string literal's prefix carries the Huffman mark, so a
 * `prefix_bits` past `soyokaze_string_max_prefix_bits()` names no
 * representation. The encoders answer with an empty buffer and the decoder
 * with SOYOKAZE_FIELDS_INVALID. */
uint8_t soyokaze_string_max_prefix_bits(void);
soyokaze_buffer_t soyokaze_string_encode(const uint8_t *data, size_t data_len,
                                         uint8_t prefix_bits, uint8_t flags, bool huffman);
soyokaze_buffer_t soyokaze_string_encode_shorter(const uint8_t *data, size_t data_len,
                                                 uint8_t prefix_bits, uint8_t flags);
bool soyokaze_string_decode(const uint8_t *data, size_t data_len, uint8_t prefix_bits,
                            soyokaze_buffer_t *out, size_t *read, soyokaze_fields_error_t *error);

/* A reverse index over a static table, borrowed from the library and never
 * freed. `name_index` and `exact` come back -1 when there is none. */
bool soyokaze_static_index_lookup(const soyokaze_static_index_t *index,
                                  const uint8_t *name, size_t name_len,
                                  const uint8_t *value, size_t value_len,
                                  int64_t *name_index, int64_t *exact);

/* --- hpack. An encoder and a decoder are stateful; feed blocks in order.
 * Indices are the wire ones, numbered from soyokaze_hpack_static_base(). */
size_t soyokaze_hpack_default_capacity(void);
size_t soyokaze_hpack_default_capacity_limit(void);
size_t soyokaze_hpack_default_max_decoded_size(void);
size_t soyokaze_hpack_static_count(void);
size_t soyokaze_hpack_static_base(void);
soyokaze_slice_t soyokaze_hpack_static_name(size_t index);
soyokaze_slice_t soyokaze_hpack_static_value(size_t index);
const soyokaze_static_index_t *soyokaze_hpack_static_index(void);
bool soyokaze_hpack_static_find(const uint8_t *name, size_t name_len,
                                const uint8_t *value, size_t value_len,
                                size_t *out, bool *exact);
size_t soyokaze_hpack_table_size(const soyokaze_hpack_table_t *table);
size_t soyokaze_hpack_table_capacity(const soyokaze_hpack_table_t *table);
size_t soyokaze_hpack_table_len(const soyokaze_hpack_table_t *table);
bool soyokaze_hpack_table_is_empty(const soyokaze_hpack_table_t *table);
soyokaze_slice_t soyokaze_hpack_table_name(const soyokaze_hpack_table_t *table, size_t index);
soyokaze_slice_t soyokaze_hpack_table_value(const soyokaze_hpack_table_t *table, size_t index);
bool soyokaze_hpack_table_find(const soyokaze_hpack_table_t *table,
                               const uint8_t *name, size_t name_len,
                               const uint8_t *value, size_t value_len,
                               size_t *out, bool *exact);
soyokaze_hpack_encoder_t *soyokaze_hpack_encoder_new(void);
void soyokaze_hpack_encoder_free(soyokaze_hpack_encoder_t *encoder);
bool soyokaze_hpack_encoder_set_max_capacity(soyokaze_hpack_encoder_t *encoder, size_t max_capacity);
bool soyokaze_hpack_encoder_set_capacity_limit(soyokaze_hpack_encoder_t *encoder, size_t capacity_limit);
size_t soyokaze_hpack_encoder_capacity_limit(const soyokaze_hpack_encoder_t *encoder);
size_t soyokaze_hpack_encoder_max_capacity(const soyokaze_hpack_encoder_t *encoder);
const soyokaze_hpack_table_t *soyokaze_hpack_encoder_table(const soyokaze_hpack_encoder_t *encoder);
bool soyokaze_hpack_encoder_reference(const soyokaze_hpack_encoder_t *encoder,
                                      const uint8_t *name, size_t name_len,
                                      const uint8_t *value, size_t value_len,
                                      size_t *out, bool *exact);
soyokaze_buffer_t soyokaze_hpack_encode(soyokaze_hpack_encoder_t *encoder,
                                        const soyokaze_field_t *fields, size_t field_count);
/* As soyokaze_hpack_encode, over a fields handle that keeps never-indexed marks. */
soyokaze_buffer_t soyokaze_hpack_encode_fields(soyokaze_hpack_encoder_t *encoder,
                                               const soyokaze_fields_t *fields);
soyokaze_buffer_t soyokaze_hpack_encode_field(soyokaze_hpack_encoder_t *encoder,
                                              const uint8_t *name, size_t name_len,
                                              const uint8_t *value, size_t value_len);
soyokaze_hpack_decoder_t *soyokaze_hpack_decoder_new(void);
void soyokaze_hpack_decoder_free(soyokaze_hpack_decoder_t *decoder);
bool soyokaze_hpack_decoder_set_max_decoded_size(soyokaze_hpack_decoder_t *decoder, size_t max_size);
bool soyokaze_hpack_decoder_set_max_capacity(soyokaze_hpack_decoder_t *decoder, size_t max_capacity);
const soyokaze_hpack_table_t *soyokaze_hpack_decoder_table(const soyokaze_hpack_decoder_t *decoder);
bool soyokaze_hpack_decoder_resolve(const soyokaze_hpack_decoder_t *decoder, uint64_t index,
                                    soyokaze_slice_t *name, soyokaze_slice_t *value);
soyokaze_status_t soyokaze_hpack_decode(soyokaze_hpack_decoder_t *decoder,
                                        const uint8_t *block, size_t block_len,
                                        soyokaze_fields_t **out,
                                        soyokaze_error_t **error);

/* --- qpack. Instruction streams cross either as raw octets, exactly as they
 * travel, or one instruction at a time as a handle. Indices into the static
 * table are numbered from soyokaze_qpack_static_base(); indices into a dynamic
 * table are absolute unless the call says otherwise. */

typedef enum {
    SOYOKAZE_QPACK_SET_DYNAMIC_TABLE_CAPACITY = 0,
    SOYOKAZE_QPACK_INSERT_WITH_NAME_REFERENCE = 1,
    SOYOKAZE_QPACK_INSERT_WITH_LITERAL_NAME = 2,
    SOYOKAZE_QPACK_DUPLICATE = 3
} soyokaze_qpack_encoder_instruction_kind_t;

typedef enum {
    SOYOKAZE_QPACK_SECTION_ACKNOWLEDGMENT = 0,
    SOYOKAZE_QPACK_STREAM_CANCELLATION = 1,
    SOYOKAZE_QPACK_INSERT_COUNT_INCREMENT = 2
} soyokaze_qpack_decoder_instruction_kind_t;

size_t soyokaze_qpack_default_capacity(void);
size_t soyokaze_qpack_default_capacity_limit(void);
size_t soyokaze_qpack_default_max_outstanding_sections(void);
size_t soyokaze_qpack_default_max_instruction_size(void);
size_t soyokaze_qpack_default_idle_capacity(void);
size_t soyokaze_qpack_default_max_capacity(void);
size_t soyokaze_qpack_default_max_decoded_size(void);
size_t soyokaze_qpack_default_max_blocked_streams(void);
size_t soyokaze_qpack_static_count(void);
size_t soyokaze_qpack_static_base(void);
soyokaze_slice_t soyokaze_qpack_static_name(size_t index);
soyokaze_slice_t soyokaze_qpack_static_value(size_t index);
const soyokaze_static_index_t *soyokaze_qpack_static_index(void);
bool soyokaze_qpack_static_find(const uint8_t *name, size_t name_len,
                                const uint8_t *value, size_t value_len,
                                uint64_t *out, bool *exact);
size_t soyokaze_qpack_table_size(const soyokaze_qpack_table_t *table);
size_t soyokaze_qpack_table_capacity(const soyokaze_qpack_table_t *table);
size_t soyokaze_qpack_table_len(const soyokaze_qpack_table_t *table);
bool soyokaze_qpack_table_is_empty(const soyokaze_qpack_table_t *table);
uint64_t soyokaze_qpack_table_inserted_count(const soyokaze_qpack_table_t *table);
soyokaze_slice_t soyokaze_qpack_table_name(const soyokaze_qpack_table_t *table, uint64_t absolute_index);
soyokaze_slice_t soyokaze_qpack_table_value(const soyokaze_qpack_table_t *table, uint64_t absolute_index);
bool soyokaze_qpack_table_fits(const soyokaze_qpack_table_t *table,
                               const uint8_t *name, size_t name_len,
                               const uint8_t *value, size_t value_len);
/* -1 when the index names no live entry. */
int64_t soyokaze_qpack_table_relative(const soyokaze_qpack_table_t *table, uint64_t index);
int64_t soyokaze_qpack_table_indexed(const soyokaze_qpack_table_t *table, uint64_t base, uint64_t index);
int64_t soyokaze_qpack_table_post_base(const soyokaze_qpack_table_t *table, uint64_t base, uint64_t index);
bool soyokaze_qpack_table_find(const soyokaze_qpack_table_t *table,
                               const uint8_t *name, size_t name_len,
                               const uint8_t *value, size_t value_len,
                               uint64_t *out, bool *exact);
bool soyokaze_qpack_table_probe(const soyokaze_qpack_table_t *table,
                                const uint8_t *name, size_t name_len,
                                const uint8_t *value, size_t value_len, uint64_t below,
                                uint64_t *out, bool *exact, bool *blocked);

uint64_t soyokaze_qpack_prefix_max_entries(size_t max_capacity);
uint64_t soyokaze_qpack_prefix_relative(uint64_t base, uint64_t absolute);
uint64_t soyokaze_qpack_prefix_encode_insert_count(uint64_t required, size_t max_capacity);
bool soyokaze_qpack_prefix_decode_insert_count(uint64_t encoded, uint64_t inserted,
                                               size_t max_capacity, uint64_t *out);

soyokaze_qpack_encoder_instruction_t *soyokaze_qpack_encoder_instruction_set_capacity(size_t capacity);
soyokaze_qpack_encoder_instruction_t *soyokaze_qpack_encoder_instruction_insert_with_name_reference(
    bool from_static, uint64_t name_index, const uint8_t *value, size_t value_len);
soyokaze_qpack_encoder_instruction_t *soyokaze_qpack_encoder_instruction_insert_with_literal_name(
    const uint8_t *name, size_t name_len, const uint8_t *value, size_t value_len);
soyokaze_qpack_encoder_instruction_t *soyokaze_qpack_encoder_instruction_duplicate(uint64_t index);
void soyokaze_qpack_encoder_instruction_free(soyokaze_qpack_encoder_instruction_t *instruction);
soyokaze_qpack_encoder_instruction_kind_t soyokaze_qpack_encoder_instruction_kind(
    const soyokaze_qpack_encoder_instruction_t *instruction);
size_t soyokaze_qpack_encoder_instruction_capacity(const soyokaze_qpack_encoder_instruction_t *instruction);
bool soyokaze_qpack_encoder_instruction_from_static(const soyokaze_qpack_encoder_instruction_t *instruction);
uint64_t soyokaze_qpack_encoder_instruction_index(const soyokaze_qpack_encoder_instruction_t *instruction);
soyokaze_slice_t soyokaze_qpack_encoder_instruction_name(const soyokaze_qpack_encoder_instruction_t *instruction);
soyokaze_slice_t soyokaze_qpack_encoder_instruction_value(const soyokaze_qpack_encoder_instruction_t *instruction);
soyokaze_buffer_t soyokaze_qpack_encoder_instruction_encode(const soyokaze_qpack_encoder_instruction_t *instruction);
soyokaze_status_t soyokaze_qpack_encoder_instruction_decode(const uint8_t *data, size_t data_len,
                                                            soyokaze_qpack_encoder_instruction_t **out,
                                                            size_t *read, soyokaze_error_t **error);

soyokaze_qpack_decoder_instruction_t *soyokaze_qpack_decoder_instruction_section_acknowledgment(uint64_t stream_id);
soyokaze_qpack_decoder_instruction_t *soyokaze_qpack_decoder_instruction_stream_cancellation(uint64_t stream_id);
soyokaze_qpack_decoder_instruction_t *soyokaze_qpack_decoder_instruction_insert_count_increment(uint64_t increment);
void soyokaze_qpack_decoder_instruction_free(soyokaze_qpack_decoder_instruction_t *instruction);
soyokaze_qpack_decoder_instruction_kind_t soyokaze_qpack_decoder_instruction_kind(
    const soyokaze_qpack_decoder_instruction_t *instruction);
uint64_t soyokaze_qpack_decoder_instruction_stream_id(const soyokaze_qpack_decoder_instruction_t *instruction);
uint64_t soyokaze_qpack_decoder_instruction_increment(const soyokaze_qpack_decoder_instruction_t *instruction);
soyokaze_buffer_t soyokaze_qpack_decoder_instruction_encode(const soyokaze_qpack_decoder_instruction_t *instruction);
soyokaze_status_t soyokaze_qpack_decoder_instruction_decode(const uint8_t *data, size_t data_len,
                                                            soyokaze_qpack_decoder_instruction_t **out,
                                                            size_t *read, soyokaze_error_t **error);

soyokaze_qpack_encoder_t *soyokaze_qpack_encoder_new(void);
void soyokaze_qpack_encoder_free(soyokaze_qpack_encoder_t *encoder);
bool soyokaze_qpack_encoder_set_max_capacity(soyokaze_qpack_encoder_t *encoder, size_t max_capacity,
                                             soyokaze_buffer_t *instructions);
bool soyokaze_qpack_encoder_set_capacity_limit(soyokaze_qpack_encoder_t *encoder, size_t capacity_limit,
                                               soyokaze_buffer_t *instructions);
bool soyokaze_qpack_encoder_set_max_outstanding_sections(soyokaze_qpack_encoder_t *encoder, size_t max_sections);
bool soyokaze_qpack_encoder_set_max_instruction_size(soyokaze_qpack_encoder_t *encoder, size_t max_size);
bool soyokaze_qpack_encoder_set_idle_capacity(soyokaze_qpack_encoder_t *encoder, size_t idle_capacity);
size_t soyokaze_qpack_encoder_capacity_limit(const soyokaze_qpack_encoder_t *encoder);
size_t soyokaze_qpack_encoder_max_capacity(const soyokaze_qpack_encoder_t *encoder);
size_t soyokaze_qpack_encoder_outstanding(const soyokaze_qpack_encoder_t *encoder);
uint64_t soyokaze_qpack_encoder_known_received_count(const soyokaze_qpack_encoder_t *encoder);
const soyokaze_qpack_table_t *soyokaze_qpack_encoder_table(const soyokaze_qpack_encoder_t *encoder);
bool soyokaze_qpack_encoder_reference(const soyokaze_qpack_encoder_t *encoder,
                                      const uint8_t *name, size_t name_len,
                                      const uint8_t *value, size_t value_len,
                                      bool *from_static, uint64_t *out, bool *exact);
/* Consumes every instruction in `instructions` when it returns true. A NULL
 * entry anywhere refuses the call before anything is consumed, so on false
 * every instruction still belongs to the caller. */
bool soyokaze_qpack_encoder_queue(soyokaze_qpack_encoder_t *encoder,
                                  soyokaze_qpack_encoder_instruction_t **instructions, size_t count);
soyokaze_slice_t soyokaze_qpack_encoder_stream(const soyokaze_qpack_encoder_t *encoder);
soyokaze_buffer_t soyokaze_qpack_encoder_take_stream(soyokaze_qpack_encoder_t *encoder);
/* Consumes `buffer`. */
bool soyokaze_qpack_encoder_reclaim_stream(soyokaze_qpack_encoder_t *encoder, soyokaze_buffer_t buffer);
/* `block` and `instructions` must be two pointers: one pointer for both is
 * refused (false) before the encoder changes, since the block would be lost. */
bool soyokaze_qpack_encode(soyokaze_qpack_encoder_t *encoder, uint64_t stream_id,
                           const soyokaze_field_t *fields, size_t field_count,
                           soyokaze_buffer_t *block, soyokaze_buffer_t *instructions);
/* As soyokaze_qpack_encode, over a fields handle that keeps never-indexed marks. */
bool soyokaze_qpack_encode_fields(soyokaze_qpack_encoder_t *encoder, uint64_t stream_id,
                                  const soyokaze_fields_t *fields,
                                  soyokaze_buffer_t *block, soyokaze_buffer_t *instructions);
soyokaze_status_t soyokaze_qpack_encoder_on_decoder_instructions(soyokaze_qpack_encoder_t *encoder,
                                                                 const uint8_t *data, size_t data_len,
                                                                 soyokaze_error_t **error);
/* Consumes `instruction`. */
/* false also when the instruction breaks RFC 9204 §4.4 (a QPACK_DECODER_STREAM_ERROR). */
bool soyokaze_qpack_encoder_on_decoder_instruction(soyokaze_qpack_encoder_t *encoder,
                                                   soyokaze_qpack_decoder_instruction_t *instruction);
bool soyokaze_qpack_encoder_cancel(soyokaze_qpack_encoder_t *encoder, uint64_t stream_id);

soyokaze_qpack_decoder_t *soyokaze_qpack_decoder_new(void);
void soyokaze_qpack_decoder_free(soyokaze_qpack_decoder_t *decoder);
bool soyokaze_qpack_decoder_set_max_decoded_size(soyokaze_qpack_decoder_t *decoder, size_t max_size);
bool soyokaze_qpack_decoder_set_max_capacity(soyokaze_qpack_decoder_t *decoder, size_t max_capacity);
bool soyokaze_qpack_decoder_set_max_instruction_size(soyokaze_qpack_decoder_t *decoder, size_t max_size);
bool soyokaze_qpack_decoder_set_max_blocked_streams(soyokaze_qpack_decoder_t *decoder, size_t max_streams);
bool soyokaze_qpack_decoder_set_idle_capacity(soyokaze_qpack_decoder_t *decoder, size_t idle_capacity);
size_t soyokaze_qpack_decoder_blocked(const soyokaze_qpack_decoder_t *decoder);
/* One stream identifier per eight octets, in native order. */
soyokaze_buffer_t soyokaze_qpack_decoder_unblocked(const soyokaze_qpack_decoder_t *decoder);
bool soyokaze_qpack_decoder_cancel(soyokaze_qpack_decoder_t *decoder, uint64_t stream_id);
const soyokaze_qpack_table_t *soyokaze_qpack_decoder_table(const soyokaze_qpack_decoder_t *decoder);
bool soyokaze_qpack_decoder_resolve(const soyokaze_qpack_decoder_t *decoder, bool from_static,
                                    uint64_t base, uint64_t index,
                                    soyokaze_buffer_t *name, soyokaze_buffer_t *value);
soyokaze_buffer_t soyokaze_qpack_decoder_resolve_name(const soyokaze_qpack_decoder_t *decoder, bool from_static,
                                                      uint64_t base, uint64_t index);
/* Consumes every instruction in `instructions` when it returns true. A NULL
 * entry anywhere refuses the call before anything is consumed, so on false
 * every instruction still belongs to the caller. */
bool soyokaze_qpack_decoder_queue(soyokaze_qpack_decoder_t *decoder,
                                  soyokaze_qpack_decoder_instruction_t **instructions, size_t count);
soyokaze_slice_t soyokaze_qpack_decoder_stream(const soyokaze_qpack_decoder_t *decoder);
soyokaze_buffer_t soyokaze_qpack_decoder_take_stream(soyokaze_qpack_decoder_t *decoder);
/* Consumes `buffer`. */
bool soyokaze_qpack_decoder_reclaim_stream(soyokaze_qpack_decoder_t *decoder, soyokaze_buffer_t buffer);
soyokaze_status_t soyokaze_qpack_decoder_on_encoder_instructions(soyokaze_qpack_decoder_t *decoder,
                                                                 const uint8_t *data, size_t data_len,
                                                                 soyokaze_buffer_t *instructions,
                                                                 soyokaze_error_t **error);
/* Consumes `instruction`. `out` is left NULL when the decoder owes nothing. */
soyokaze_status_t soyokaze_qpack_decoder_on_encoder_instruction(soyokaze_qpack_decoder_t *decoder,
                                                                soyokaze_qpack_encoder_instruction_t *instruction,
                                                                soyokaze_qpack_decoder_instruction_t **out,
                                                                soyokaze_error_t **error);
soyokaze_status_t soyokaze_qpack_decode(soyokaze_qpack_decoder_t *decoder, uint64_t stream_id,
                                        const uint8_t *block, size_t block_len,
                                        soyokaze_fields_t **out,
                                        soyokaze_buffer_t *instructions,
                                        soyokaze_error_t **error);

#ifdef __cplusplus
}
#endif

#endif /* SOYOKAZE_H */
