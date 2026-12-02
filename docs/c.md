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
pass them to the linker (as `.github/workflows/test.yml` does):

```bash
cargo rustc --release --lib --crate-type staticlib -- --print native-static-libs
```

A release archive for each supported platform holds `lib/` (shared, static),
`include/soyokaze.h`, the Python wheel, the README and the licence.

## Conventions

- **Status and errors.** A fallible call returns a `soyokaze_status_t`
  (`SOYOKAZE_OK`, `_CLOSED`, `_PROTOCOL`, `_LIMIT`, `_STREAM`, `_TIMEOUT`, `_TLS`,
  `_VERSION`, `_IO`, `_INVALID`, `_RUNTIME`) and writes its result through an out
  parameter. Pass a non-NULL `error` to receive a `soyokaze_error_t *` describing the
  failure, and free it with `soyokaze_error_free`. `_INVALID` is an argument the
  boundary refuses; `_RUNTIME` exists only at the C boundary.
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

## Runtime

The crate's async surface becomes blocking calls on a `soyokaze_runtime_t`:

```c
soyokaze_runtime_t *runtime = soyokaze_runtime_new(0);   /* 0: one worker per core */
```

Calls that wait on a peer take the runtime as their first argument and block the
calling thread until they finish.

## A server

```c
static soyokaze_message_t *greet(void *context, soyokaze_message_t *request) {
    soyokaze_message_free(request);              /* the callback owns the request */
    return soyokaze_plain_text_response((const uint8_t *)"hi", 2);
}

soyokaze_handler_t handler = {NULL, greet, NULL, NULL};   /* context, on_request, accept_websocket, on_websocket */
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

`context` is handed to every callback **from more than one thread at a time**, so
whatever it points to must be safe to share. The struct is copied by
`soyokaze_server_serve` and `soyokaze_server_run`.

`soyokaze_server_handle_port(handle)` is the first bound port,
`soyokaze_server_handle_close(runtime, handle, timeout_seconds)` stops the server,
and `soyokaze_server_run` is the multi-worker form returning a `soyokaze_cluster_t`.

## A client

[`examples/loopback.c`](../examples/loopback.c) is a complete program: it parses a
URL (`soyokaze_url_parse`), opens a connection (`soyokaze_client_open`), builds a
request (`soyokaze_message_request(method, target, version)`), exchanges it
(`soyokaze_client_request`), reads the body (`soyokaze_message_body`), and frees
every handle.

That example works at the connection level. The one-call forms are
`soyokaze_client_get` and `soyokaze_client_send`, which, as in Rust, use the pool,
the cookie jar and HSTS, and follow up to `max_redirects` redirects (a field of
`soyokaze_client_config_t`, 0 by default).

## What else is exposed

The ABI mirrors the crate's modules: the message types and headers, URL, cookies,
HSTS, ready-made responses, TLS identities and ECH keys, WebSocket, the admission
gate, and the standalone codecs (Base64, Huffman, HPACK, QPACK, HTTP/1, HTTP/2 and
HTTP/3 frame and field handling, compression, SHA-1, text and scan helpers). The
header is the index.

Tests for the ABI are in `tests/ffi.rs` (declaring the calls as C sees them) and
`tests/ffi.c` (compiled with `cc` in CI, against both the shared and the static
library).
