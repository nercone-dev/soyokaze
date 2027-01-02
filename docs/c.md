# C

The crate builds as a shared library (`libsoyokaze.so`, `libsoyokaze.dylib`) and a
static one (`libsoyokaze.a`), exporting a C ABI whose every symbol is prefixed
`soyokaze_`. The declarations are in [`include/soyokaze.h`](../include/soyokaze.h);
the calling conventions are written at the top of that file and are the contract.
The Python package is built on this same ABI, so everything here is exercised
through it as well.

## Building and linking

```bash
cargo build --release --lib
cc -std=c11 -Iinclude my.c -Ltarget/release -lsoyokaze -o my
LD_LIBRARY_PATH=target/release ./my        # DYLD_LIBRARY_PATH on macOS
```

For static linking, ask rustc which native libraries the static library needs and
pass them to the linker (as the `test-ffi` job of CI does):

```bash
cargo rustc --release --lib --crate-type staticlib -- --print native-static-libs
```

A release archive for each supported platform holds `lib/` (shared, static),
`include/soyokaze.h`, the README, the licence and, except on RISC-V 64, the
Python wheel.

## Conventions

- **Status and errors.** A fallible call returns a `soyokaze_status_t`
  (`SOYOKAZE_OK`, `_CLOSED`, `_PROTOCOL`, `_LIMIT`, `_STREAM`, `_TIMEOUT`, `_TLS`,
  `_VERSION`, `_IO`, `_INVALID`, `_RUNTIME`, `_PANIC`) and writes its result through
  an out parameter. Pass a non-NULL `error` to receive a `soyokaze_error_t *`
  describing the failure, and free it with `soyokaze_error_free`. `_INVALID` is an
  argument the boundary refuses; `_RUNTIME` and `_PANIC` exist only at the C
  boundary.
- **Panics never cross the boundary.** Every function catches a panic in the
  library (a bug) and answers it: a call that returns a status returns
  `SOYOKAZE_PANIC`, and any other call returns what it returns for an absent
  argument (false, zero, -1 for a signed count, an absent slice, an empty buffer,
  NULL). The handles that call was given may be left half-changed, and are fit
  only to be freed.
- **Blocking calls refuse to run on a thread that drives the runtime**, where
  waiting would stall the threads that should make progress: such a call returns
  `SOYOKAZE_RUNTIME` rather than aborting. A server's observer, a client's
  `redirect_policy` and an interim callback are called on such threads. The
  callbacks of a `soyokaze_handler_t` and a client's `resolver` are not: each has a
  thread it may block, so it may make blocking calls of its own. `soyokaze_runtime_free` called there shuts the runtime down without
  waiting for its tasks.
- **Text and octets in** go as a pointer and a length, never NUL-terminated, so a
  value may hold a NUL and need not be copied.
- **Text and octets out** come back as a `soyokaze_slice_t` (borrowed from a handle,
  valid until that handle is freed or modified) or a `soyokaze_buffer_t` (owned by
  you, freed with `soyokaze_buffer_free`). A slice with `data == NULL` means the
  value was **absent**; non-NULL with length zero means present and empty.
- **Handles** are freed exactly once, with the `_free` matching the call that made
  them. A call documented as consuming a handle frees it itself, and you must not.
  A NULL handle is treated as absent and never dereferenced.
- **Out parameters** point to live, aligned memory that may be uninitialized, and
  must not overlap anything else the call reads or writes.
- **Do not pass a slice that points into a handle** to a call that takes that
  handle through a non-const pointer: copy it out first, since the change may move
  or free it.
- **Arrays** go as pointer and count. A NULL pointer is the empty array whatever the
  count says. A call that needs at least one entry refuses an empty array.
- **Enumerations:** a value outside the ones named is refused, not acted on, and the
  call answers as for an absent argument: false, zero, an absent slice, an empty
  buffer, NULL, or `SOYOKAZE_INVALID`.
- **Threading.** A call that takes a handle through a non-const pointer may change it
  and must not run alongside another call on the same handle; calls through const
  pointers may run together. Freeing a handle while a call on it is running is a use
  after free. The one exception is an `_interrupt` call, which may come from any
  thread while another call on the same handle runs, to make a waiting call give up.
- **Configuration structs** (`soyokaze_client_config_t`, `soyokaze_server_config_t`,
  `soyokaze_tls_config_t`, ...) may grow fields at their end between releases,
  which changes their size. **Always start from the matching `_default()` call**, not a
  struct literal, so new fields hold their defaults (a field added later is chosen so
  that zero also takes its default), and **rebuild against the header that matches
  the library**. A field is occasionally widened in place; the header names which.
  A number follows the rule in [Zero and negative numbers](#zero-and-negative-numbers).
- For small memory, start from `soyokaze_limits_compact()`,
  `soyokaze_server_limits_compact()` or `soyokaze_client_limits_compact()` instead;
  see [Limits](limits.md#compact-limits). `soyokaze_encoder_settings_compact()` and
  `soyokaze_compression_encode_with()` / `soyokaze_message_compress_with()` take the
  coding settings on their own.

## Zero and negative numbers

In Rust and Python a zero means what the field says it means: no bound for a
timeout, at once for a delay, no floor for a rate. A C struct has no
`Option`, and its zero has to mean "the default" so that a field added in a
later release takes its default in a struct written for an earlier one. So C
says the Rust zero differently:

| Kind | C `0` | C negative | Anything else |
|---|---|---|---|
| A `double` you pass in (every timeout, delay and rate in a config or `soyokaze_limits_t`) | the default | the Rust zero | itself |
| A timeout argument whose Rust form is `Option<f64>` (`soyokaze_server_handle_close`, `soyokaze_cluster_close`, `soyokaze_request_options_t`) | `None`: the configured value | `Some(0.0)`: no bound | itself |
| A `bool` | the default | — | — (each is named for the non-default state: `disable_pool`, `disable_quic_retry`, `omit_server_header`) |
| A count | what Rust means by zero, unless the field's comment says "0 takes N" | — | itself |
| A coding quality, window or level (`soyokaze_encoder_settings_t` and the same four fields of `soyokaze_limits_t`) | the default | the Rust zero, except `zstd_level`, where a negative number is one of zstd's fast levels (zstd's own level 0 is its default, so nothing is lost) | itself |
| A struct you only read (`soyokaze_websocket_limits_t`, `soyokaze_h1_limits_t`, ...) | the Rust value as it is | — | — |

A value read back from a `_default()` call or another struct you pass in is
written the same way, so it can be passed back unchanged: a Rust zero reads back
as `-1`. `soyokaze_client_limits_default().message.min_body_rate` is negative,
for instance, because a client sets no floor.

## Runtime

The crate's async surface becomes blocking calls on a `soyokaze_runtime_t`:

```c
soyokaze_runtime_t *runtime = soyokaze_runtime_new(0);   /* 0: one worker per core */
```

Calls that wait on a peer take the runtime as their first argument and block the
calling thread until they finish.

A runtime also has threads for work that blocks, 512 at most unless
`soyokaze_runtime_new_with(workers, blocking_threads)` says otherwise. Each server
callback holds one until it returns, `on_websocket` and `on_connection` for as long
as the socket or connection lives. Files are read and host names resolved on the same
threads, so one in eight (and at least one) is kept from callbacks. With the default,
448 callbacks run at once, and **the next one waits until one returns**. A server
that holds many WebSockets or answers slowly needs a higher ceiling:
threads are started only as they are needed, so a high one costs nothing until it is
reached. `soyokaze_server_run_with` sets it for each worker of a cluster.

**A runtime does not survive `fork()`.** The child has a copy of its memory but none
of its threads, so any call on it, or on a client, server, connection or socket made
with it, waits forever, and so does freeing it. Fork before the library is used, or
make new objects in the child and leave the inherited ones alone. A
`soyokaze_raw_socket_t` is only a descriptor: open the ports with
`soyokaze_server_open`, fork, and have each child serve them with a server and a
runtime of its own (`soyokaze_server_adopt`).

## A server

```c
static soyokaze_message_t *greet(void *context, soyokaze_message_t *request) {
    soyokaze_message_free(request);              /* the callback owns the request */
    return soyokaze_plain_text_response((const uint8_t *)"hi", 2);
}

soyokaze_handler_t handler = soyokaze_handler_default();  /* no context, no callbacks, the same-origin check on */
handler.on_request = greet;
soyokaze_port_t port = {SOYOKAZE_PORT_TCP, 8080, NULL, 0};
soyokaze_server_handle_t *handle = NULL;
soyokaze_server_serve(runtime, server, &handler, &port, 1, &handle, &error);
```

The handler is the C form of the Rust `Handler`:

| Callback | Notes |
|---|---|
| `on_request(context, request)` | **Required.** Takes ownership of `request`: free it, or return it as the response. The response returned is taken over by the library. NULL answers a bare `500`. Runs on a blocking thread and may block |
| `accept_websocket(context, request)` | `request` is borrowed. `true` hands the socket to `on_websocket`. With either callback NULL, no upgrade is accepted |
| `on_websocket(context, socket, request)` | Takes ownership of both `socket` (free with `soyokaze_websocket_free`) and `request`. Runs on its own blocking thread. A socket not closed on return is closed with 1000 |
| `websocket_any_origin` | `false` (default) answers `403` to a handshake whose `Origin` is not the host it was sent to. `true` leaves that to `accept_websocket`; see `soyokaze_websocket_origin_allowed` and `soyokaze_websocket_same_origin` |
| `on_connection(context, connection)` | Optional. Runs each connection itself in place of the default loop, on its own blocking thread, and owns `connection`: receive with `soyokaze_connection_receive`, answer with `soyokaze_connection_send` (over HTTP/2 and HTTP/3 with the request's stream set), then close and free it. `on_request` is then never called. The default loop's `100 Continue` and request events are the callback's to provide |

`context` is handed to every callback **from more than one thread at a time**, so
whatever it points to must be safe to share. The struct is copied by
`soyokaze_server_serve` and `soyokaze_server_run`.

Start from `soyokaze_handler_default()` rather than a struct literal, for the same
reason as the configuration structs: a field added later keeps its default.

`soyokaze_server_handle_port(handle)` is the first bound port,
`soyokaze_server_handle_close(runtime, handle, timeout_seconds)` stops the server
(0 takes `shutdown_timeout`, 30 s by default; negative waits as long as it
takes), and `soyokaze_server_run` is the multi-worker form returning a
`soyokaze_cluster_t`. A close whose timeout passes returns while callbacks may
still be running. None starts afterwards, so once
`soyokaze_callback_count_in_flight` reads zero on the count taken from
`soyokaze_server_handle_callbacks` (or `soyokaze_cluster_callbacks`) before the
close, what the callbacks use may be freed. A callback that runs long can poll for the close with a
`soyokaze_shutdown_t` from `soyokaze_server_handle_signal` (or
`soyokaze_cluster_signal`): `soyokaze_shutdown_signalled` turns true when
closing starts, and the handle outlives the server's own.

The server binds `127.0.0.1` unless `address` in `soyokaze_server_config_t`
names another address; `::` serves every interface.

### Interim responses

From inside `on_request`, `soyokaze_message_send_interim(runtime, request,
response, &sent, &error)` sends `response`, a 1xx other than 101 (a `103 Early
Hints`, say), ahead of the final response, and waits until it is written. The
response is consumed and the request only borrowed. `sent` is false where
there is nowhere to send one: an HTTP/1.0 request. `100 Continue` is sent by
the server itself the first time the body is read, unless the callback sent
one; a callback that answers without reading the body never invites it. See
[Server](server.md#interim-responses-and-100-continue).

### Tunnels

An `on_connection` callback serves `CONNECT` by sending a `2xx` and then
calling `soyokaze_connection_tunnel(connection, request, &tunnel, &error)`,
which takes the stream under the exchange; `soyokaze_tunnel_read`,
`soyokaze_tunnel_write` and `soyokaze_tunnel_shutdown` carry octets over it
(one thread may read while another writes), and `soyokaze_tunnel_free` closes
it. Over HTTP/2 and HTTP/3 only the request's stream is taken and the
connection handle stays usable; over HTTP/1.x the connection handle is
consumed by the call, whether it succeeds or not, and must not be used or
freed afterwards.

### Proxying UDP

Three fields at the end of `soyokaze_handler_t` make a server a UDP proxy
(RFC 9298; see [Server](server.md#proxying-udp)). `accept_udp_proxy(context,
request)` decides whether to take a request on. It gets a borrowed copy of
the request without its body, and runs on a blocking thread. `on_udp_proxy(context,
udp_request)` then owns a `soyokaze_udp_request_t`, also on a blocking
thread. `udp_proxy_template` is the path template, copied when the server
starts. An absent slice takes `soyokaze_udp_template_default()`, and a
template that breaks RFC 9298 §2 (see [Server](server.md#proxying-udp))
makes `soyokaze_server_serve` and `_run` answer `SOYOKAZE_INVALID`. With either callback NULL
no request is taken on, and the server answers as it does for any `CONNECT`.

`on_udp_proxy` answers once. `soyokaze_udp_request_accept` returns a
`soyokaze_udp_session_t`, `soyokaze_udp_request_refuse` takes a 4xx or 5xx,
and `soyokaze_udp_forwarder_serve` relays to the target within a policy
until the tunnel ends. All three consume the request, even when they fail:
`_accept` with a NULL `out` answers `SOYOKAZE_INVALID` and refuses the
request with `500`, and so does `_serve` with a NULL forwarder. A request
freed unanswered is refused with `500`. `soyokaze_udp_request_host`, `_port` and
`_message` read it first.

```c
static bool accept_udp(void *context, const soyokaze_message_t *request) {
    return authorized(request);
}

static void relay_udp(void *context, soyokaze_udp_request_t *request) {
    soyokaze_error_t *error = NULL;
    if (soyokaze_udp_forwarder_serve(context, request, &error) != SOYOKAZE_OK) {
        soyokaze_error_free(error);
    }
}

soyokaze_udp_policy_t *policy = soyokaze_udp_policy_internet();
soyokaze_udp_forwarder_t *forwarder = soyokaze_udp_forwarder_new(policy, 0); /* 0: 120 s idle */
soyokaze_udp_policy_free(policy); /* the forwarder keeps a copy */
handler.context = forwarder;
handler.accept_udp_proxy = accept_udp;
handler.on_udp_proxy = relay_udp;
```

`soyokaze_udp_policy_new` permits nothing. `soyokaze_udp_policy_add(policy,
deny, network, len)` adds an address or `address/prefix` to the allow list,
or to the deny list with `deny`. `soyokaze_udp_policy_set_allow_internal`
opens internal addresses, and `soyokaze_udp_policy_permits` and
`soyokaze_udp_address_internal` answer the questions the forwarder asks.
`soyokaze_udp_forwarder_new`'s `idle_timeout` follows the
[zero and negative rule](#zero-and-negative-numbers); infinity, or a value
too large for a timer, waits for ever too. NaN is refused with NULL. Free
the forwarder only after the server that uses it has closed.

`soyokaze_udp_forwarder_serve` refuses as the Rust forwarder does, with a
`Proxy-Status` field: `502` with `error=dns_error` when the target does not
resolve, `502` with `error=destination_ip_prohibited` when the policy
permits none of its addresses (earlier versions answered `403`), and `500`
with `error=proxy_internal_error` when no socket opens. It sends
unfragmented and returns `SOYOKAZE_IO` when the socket becomes unusable.

On a client, `soyokaze_client_udp_proxy(runtime, client, template, len,
host, len, port, &session, &error)` opens the tunnel. `template` is a
whole URI template. A payload is at most 65 527 octets: `_send` answers
`SOYOKAZE_INVALID` for a longer one, and `_receive` aborts the stream and
answers `SOYOKAZE_PROTOCOL` when the peer sends one (RFC 9298 §5). After
`_close`, or once the stream has been reset, `_send` answers
`SOYOKAZE_CLOSED` (RFC 9297 §2.1). A
session carries its runtime, like a WebSocket:
`soyokaze_udp_session_send` and `_receive` take none, and one thread may
receive while another sends. `_receive` takes a timeout in seconds, where 0
waits for ever and a negative number or NaN is `SOYOKAZE_INVALID`. It
answers `SOYOKAZE_TIMEOUT` when nothing came and `SOYOKAZE_CLOSED` once the
tunnel has ended. `_close` closes this end. `_interrupt_send` and
`_interrupt_receive` make a blocked call in that direction give up, which leaves
the other direction and `_close` working; `_interrupt` does so for every call, and
makes `_close` end the tunnel at once rather than wait for the peer to read. `_unreliable` says whether payloads may travel in QUIC
datagrams, which can be lost.

`soyokaze_capsule_encode`/`_decode`, `soyokaze_capsule_protocol_present`/`_announce`
and `soyokaze_udp_template_expand`/`_match` are the pieces underneath, for a
protocol of your own.

### Priorities

`soyokaze_priority_t {urgency, incremental}` is RFC 9218's pair.
`soyokaze_priority_default`, `_parse(value, len)`, `_merged(priority, value,
len)`, `_of(message)` and `_to_field(priority)` match `Priority::DEFAULT`,
`parse`, `merged`, `of` and `to_field`. A request asks for a priority with a
`priority` header field (`soyokaze_priority_to_field` builds the value).
`soyokaze_connection_prioritize(runtime, connection, stream_id, priority,
&sent, &error)` moves a response already on its way. A client sends
`PRIORITY_UPDATE` with it, and a server reorders its own responses. `sent`
says whether anything took effect. Over HTTP/1.x it answers
`SOYOKAZE_VERSION`. `h2_fair_share` in `soyokaze_limits_t` follows the zero
and negative rule: 0 takes 8 and a negative number turns it off.

### Server names, reloading and OCSP

`server_names`/`server_name_count` in the config are
`soyokaze_named_identity_t {name, identity}` pairs served by the TLS server
name; a name that matches none is served `identity`, or refused when there is
none. `soyokaze_server_reload(server, identity, names, count, &error)`
replaces them for handshakes that start afterwards, on every port and worker
of the server; it answers `SOYOKAZE_INVALID` for a server without TLS.
`soyokaze_identity_set_ocsp(identity, der, len)` staples an OCSP response to
an identity before it is handed to the config or to a reload. Identities are
borrowed by both calls.

### Behind proxies

- `soyokaze_trusted_proxies_new(networks, count, unix, &out, &error)` names
  the proxies whose `Forwarded`/`X-Forwarded-*` fields are believed, and
  `soyokaze_trusted_proxies_resolve(proxies, request)` works out who sent a
  request (`soyokaze_forwarded_client_address`, `_port`, `_proto`, `_host`,
  `_hops`). Only `X-Forwarded-*` is read unless
  `soyokaze_trusted_proxies_set_fields(proxies, SOYOKAZE_FORWARDING_FORWARDED)`
  says the proxies write `Forwarded` (see [Server](server.md)).
  `soyokaze_forwarded_parse` reads one `Forwarded` field.
- `proxy_protocol` in the config points at a `soyokaze_proxy_protocol_t`
  (start from `soyokaze_proxy_protocol_default()`; its `sources` is a
  trusted-proxies handle, copied by `soyokaze_server_new`) and makes every TCP
  and Unix socket connection begin with a PROXY protocol header, whose client
  address replaces the peer's. `soyokaze_proxy_header_parse`, `_new`,
  `_add_tlv` and `_encode` read and write a header by hand.

### Forms and multipart

`soyokaze_message_form(runtime, request, limits, &form, &error)` reads the
form a request carries (URL-encoded or `multipart/form-data`) and uses its
body up; `soyokaze_form_count` and `soyokaze_form_field(form, index,
property)` (0 name, 1 file name, 2 Content-Type, 3 value) read it.
`soyokaze_form_urlencoded` and `soyokaze_form_multipart` parse a body in hand,
and `soyokaze_multipart_parser_new`, `_push`, `_finish` and `_next_event`
read any multipart body a piece at a time. `soyokaze_multipart_limits_t`
bounds all of them; NULL takes the defaults.
`soyokaze_byte_ranges_parse` reads a `Range` field of several ranges.

### Observing

`observer` in the config is a `soyokaze_observer_t {context, on_event}`.
`on_event(context, event)` receives each `soyokaze_server_event_t`, borrowed
for the call: `kind` (1 connection opened, 2 closed, 3 request started, 4
finished), the connection ID, client address, version, stream (-1 for none),
method (-1 for none), target, status (0 for none), body octets each way
(`response_bytes` -1 for none), duration in seconds and error text. It is
called on the connection's own thread, from many threads at once, and must
return quickly and never block. It counts among the server's callbacks: the
callback and its context must stay valid until every server handle or cluster
that uses the config has been closed and its callback count reads zero.

## A client

[`examples/loopback.c`](../examples/loopback.c) is a complete program: it parses a
URL (`soyokaze_url_parse`), opens a connection (`soyokaze_client_open`), builds a
request (`soyokaze_message_request(method, target, version)`), exchanges it
(`soyokaze_client_request`), reads the body (`soyokaze_message_body`), and frees
every handle.

That example works at the connection level, where the request is framed in the
connection's version. The one-call forms are `soyokaze_client_get`,
`soyokaze_client_send` and `soyokaze_client_send_with`, which, as in Rust, use the
pool, the cookie jar and HSTS, and follow up to `max_redirects` redirects (a
field of `soyokaze_client_config_t`, 0 by default):

```c
#define LIT(s) ((const uint8_t *)(s)), strlen(s)

soyokaze_message_t *request = soyokaze_request_new(SOYOKAZE_GET, LIT("https://example.com/search"));
soyokaze_message_append_header(request, LIT("accept"), LIT("application/json"));
soyokaze_message_add_param(request, LIT("q"), LIT("soyokaze"));   /* ?q=soyokaze, encoded */

soyokaze_request_options_t options = soyokaze_request_options_default();
options.total_timeout = 60.0;   /* up to the last octet of the body */

soyokaze_message_t *response = NULL;
soyokaze_client_send_with(runtime, client, request, &options, &response, &error);
```

`soyokaze_request_new` frames the request as HTTP/1.1, as `Request::new` does;
the client replaces the version with the one it negotiates.
`soyokaze_message_request` takes the version, for the connection level.
A method other than the nine `soyokaze_method_t` names (any token of at most
`SOYOKAZE_METHOD_CAPACITY` octets, exactly as written, RFC 9110 §9.1) is sent
with `soyokaze_request_new_named(LIT("PROPFIND"), LIT(url))`; a message holding
one reports `SOYOKAZE_METHOD_OTHER` from `soyokaze_message_method`, and
`soyokaze_message_method_name` gives its name. Setting
`disable_content_codings` in the client's `soyokaze_limits_t` stops it adding
`Accept-Encoding` and decoding responses (see [Limits](limits.md#content-codings)).

### Client features

The fields at the end of `soyokaze_client_config_t` carry the
[client features](client.md#configuration). Each keeps its default at zero, so
the switches that are on by default are spelled as `disable_*`:

| Field | Rust |
|---|---|
| `identity` | `identity` (borrowed and copied) |
| `unix_sockets`, `unix_socket_count` | `unix_sockets`, as `soyokaze_origin_path_t {origin, path}` |
| `proxy`, `no_proxy`, `proxy_from_environment` | the same; a `proxy` that does not parse, or a `no_proxy` that is not UTF-8, makes `soyokaze_client_new` return NULL |
| `resolver`, `resolver_context` | `resolver` (see below) |
| `max_tls_sessions`, `disable_tls_resumption` | `max_tls_sessions` (0 takes 64; resumption off with the flag) |
| `disable_alt_svc` | `alt_svc = false` |
| `max_retries`, `retry_non_idempotent`, `retry_statuses`, `retry_status_count`, `retry_backoff`, `retry_max_backoff`, `retry_max_retry_after` | `retry` |
| `credentials`, `credential_count`, `basic_over_plaintext` | the same, as `soyokaze_origin_credentials_t {origin, username, password}` |
| `expect_timeout` | the same (0 takes 1 s, negative sends at once) |
| `redirect_policy`, `redirect_context` | `redirect_policy` (see below) |
| `role` | the same, a `soyokaze_role_t` (0, a user agent; `SOYOKAZE_ROLE_PROXY` neither adds `Accept-Encoding` nor decodes); a number naming no role makes `soyokaze_client_new` return NULL |

The two callbacks are called from the client's own threads, several at once,
with the context passed as given; it must stay valid while the client lives.

- `soyokaze_resolve_t` writes the addresses as IP literals, one per line, into
  the buffer it is handed (at most 4096 octets) and returns how many octets it
  wrote, or a negative number when the name does not resolve. It runs on a
  blocking thread, so it may block. A call cannot be cancelled: it can still be
  running after the request that made it gave up, and after
  `soyokaze_client_free`. Keep its context until
  `soyokaze_client_callbacks_in_flight()` is zero.
- `soyokaze_redirect_policy_t` gets the URLs (borrowed for the call), the
  status, the redirected request's method and the hop (1 for the first), and
  returns whether to follow. It runs on the runtime and must not block.

`soyokaze_client_websocket_with` adds request headers and subprotocols to the
handshake; `soyokaze_websocket_subprotocol` reads the one the server chose.
`permessage-deflate` is offered and accepted when `websocket_deflate` is set in
`soyokaze_limits_t`; `soyokaze_websocket_deflate` says whether a socket agreed
it (see [WebSocket](websocket.md#compression-permessage-deflate)).
`soyokaze_message_informational_count`/`_at` read the interim responses kept
on a final one (borrowed from it); `soyokaze_message_set_interim_callback`
on a request has each one handed to a callback as it arrives, ahead of the
final response (borrowed for the call, on the runtime: it must not block).
A request a server received passes them back to that server's client when
sent on, unless a NULL callback takes that off. And `soyokaze_message_peer_certificate` the
peer's certificate as DER. `soyokaze_client_alternative_count`,
`soyokaze_client_clear_alternatives` and `soyokaze_client_network_changed`
reach the `Alt-Svc` cache and the TLS session cache.

On the server, `client_auth_roots`, `client_auth_root_count` and
`client_auth_required` in `soyokaze_server_config_t` turn on mutual TLS; a
required client certificate with no roots makes `soyokaze_server_new` return
NULL.

On the server side, `soyokaze_message_path`, `soyokaze_message_query`,
`soyokaze_message_param` and `soyokaze_message_param_at` read the target's
pieces, decoded as `Request::path`, `query`, `param` and `params` do. The
`soyokaze_percent_*`, `soyokaze_form_*` and `soyokaze_punycode_*` calls are the
codecs underneath.

## Header values are octets

A header value goes in as a pointer and a length, and any octets are accepted:
`obs-text` (0x80 to 0xFF, RFC 9110 §5.5) is kept exactly. CR, LF and NUL are
refused when the message is written, not when it is appended. Reading has two
forms:

| Call | Answers |
|---|---|
| `soyokaze_message_header`, `soyokaze_headers_get`, `soyokaze_headers_get_all(_count)` | The value only when it is UTF-8; an absent slice (`data == NULL`) otherwise |
| `soyokaze_message_header_bytes`, `soyokaze_message_trailer_bytes`, `soyokaze_headers_get_bytes`, `soyokaze_headers_get_all_bytes(_count)` | Every value, as its exact octets |
| `soyokaze_message_header_value`, `soyokaze_headers_value` (by index) | Every value, as its exact octets |

An absent string slice does not mean the field is missing: when the first
value is not UTF-8, `soyokaze_headers_get` is absent while
`soyokaze_headers_get_bytes` is not. The `soyokaze_octets_*` calls expose the
crate's `Octets` type itself.

```c
static const uint8_t legacy[] = {'c', 'a', 'f', 0xe9};
soyokaze_message_append_header(request, LIT("x-legacy"), legacy, sizeof(legacy));
soyokaze_slice_t value = soyokaze_message_header_bytes(request, LIT("x-legacy"));
/* value.len == 4, and soyokaze_message_header(...) is absent */
```

## What else is exposed

The ABI mirrors the crate's modules: the message types and headers, URL, cookies,
HSTS, ready-made responses, TLS identities and ECH keys, WebSocket, the admission
gate, and the standalone codecs (Base64, Huffman, HPACK, QPACK, HTTP/1, HTTP/2 and
HTTP/3 frame and field handling including `PRIORITY_UPDATE` and the
`SETTINGS_NO_RFC7540_PRIORITIES` and `SETTINGS_H3_DATAGRAM` settings,
capsules, compression, SHA-1, MD5, SHA-256, text and scan helpers). The
header is the index.

A body fed a piece at a time (`soyokaze_message_set_body_channel`) can end
with a trailer section: `soyokaze_body_sender_set_trailers` copies one to
send after the last piece (see
[Trailers on a streamed body](messages.md#trailers-on-a-streamed-body)).

The Rust crate's `blocking` module has no C counterpart. Every C call already
blocks the calling thread until it is done.

## Parsers for a client of your own

The header also exposes the crate's standalone parsers that a client built on its
own sockets needs. None of them opens a connection: each one turns a field, a URL
or a body into values and back.

| Section of `soyokaze.h` | Rust module | What it holds |
|---|---|---|
| `md5`, `sha256` | `helpers::md5`, `helpers::sha256` | One-shot (`soyokaze_md5`, `soyokaze_sha256`) and incremental (`_new`/`_update`/`_finish`) hashes, in the same shape as `sha1` |
| auth | `auth` | `WWW-Authenticate` challenges, Basic credentials (RFC 7617) and Digest authentication (RFC 7616) |
| proxy | `proxy` | Proxy URLs, `no_proxy` lists, the `http_proxy` family of variables, and the host a proxy is asked for |
| altsvc | `altsvc` | The `Alt-Svc` field (RFC 7838) and a cache of what each origin advertised |
| sse | `sse` | A `text/event-stream` parser (HTML §9.2) |
| cookies | `cookies::BundledSuffixes` | The Public Suffix List built into the library |

A few points work differently from the rest of the ABI:

- **Passwords.** `soyokaze_credentials_password` and
  `soyokaze_proxy_credentials_password` hand the password back as a borrowed slice,
  because a C caller needs it to build its own header. The library never writes a
  password into an error message.
- **Digest.** `soyokaze_digest_from_challenge` reads a `Digest` challenge, and
  `soyokaze_digest_authorization` answers it with an owned buffer holding the
  `Authorization` value. Take the `cnonce` from `soyokaze_digest_cnonce`; it and `nc`
  are used only when the server offered `qop`. A `Digest` can only come from a
  challenge; there is no constructor for one.
- **Enumerations.** `soyokaze_digest_algorithm_t` and `soyokaze_proxy_scheme_t` are
  plain `int32_t` codes. A function that returns one returns `-1` when there is
  nothing to return.
- **The proxy environment.** `soyokaze_proxy_environment_read` reads the process
  environment. `soyokaze_proxy_environment_from_lookup` asks a
  `soyokaze_proxy_lookup_t` callback for each variable instead. The callback fills
  `*value` with a slice that must stay valid until the call returns, and returns
  whether the variable is set. The uppercase `HTTP_PROXY` is never asked for
  (httpoxy, CVE-2016-5385); `soyokaze_proxy_environment_variable` lists the names
  that are. `soyokaze_proxy_environment_select` returns a proxy borrowed from the
  environment, or NULL when the request goes direct.
- **No proxy tunnel.** The crate's `ProxyTunnel`, which writes `CONNECT` and SOCKS5
  handshakes onto a stream, is not in the ABI. Its methods are `async` over a Rust
  stream type, and a C caller holding its own socket needs the octets, not a Rust
  stream. Use `soyokaze_proxy_target_authority` and `soyokaze_proxy_authorization`
  to write a `CONNECT` request yourself.
- **Alt-Svc cache clock.** `soyokaze_altsvc_cache_learn`, `_lookup` and `_prune`
  read the monotonic clock themselves, so freshness (`ma`) counts from the call.
- **Events.** Feed `soyokaze_event_stream_push` what the body delivers, then call
  `soyokaze_event_stream_next_event` until it sets `*out` to NULL. A `LIMIT` status
  ends the stream.
- **Built-in suffix list.** `soyokaze_bundled_suffixes_available` is false when the
  library was built without the `psl` feature. In that case every other
  `soyokaze_bundled_suffixes_*` call answers as if only single labels were public.
  `soyokaze_bundled_suffixes_public_suffix` returns a slice borrowed from the domain
  you passed in.

```c
soyokaze_digest_t *digest = NULL;
soyokaze_challenge_t *challenge = soyokaze_challenges_get(challenges, 0);
if (soyokaze_digest_from_challenge(challenge, &digest, NULL) == SOYOKAZE_OK) {
    soyokaze_buffer_t cnonce, header;
    if (soyokaze_digest_cnonce(&cnonce, NULL) == SOYOKAZE_OK) {
        if (soyokaze_digest_authorization(digest, credentials, LIT("GET"), LIT("/dir/index.html"),
                                          1, cnonce.data, cnonce.len, &header, NULL) == SOYOKAZE_OK) {
            /* send "Authorization: " followed by header.data/header.len */
            soyokaze_buffer_free(header);
        }
        soyokaze_buffer_free(cnonce);
    }
    soyokaze_digest_free(digest);
}
soyokaze_challenge_free(challenge);
```

Tests for the ABI are in `tests/ffi.rs` (declaring the calls as C sees them) and
`tests/ffi.c` (compiled with `cc` in CI, against both the shared and the static
library).
