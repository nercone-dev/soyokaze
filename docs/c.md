# C

The crate builds as a C library (`libsoyokaze.so` / `.dylib` and
`libsoyokaze.a`), declared in [`include/soyokaze.h`](../include/soyokaze.h).
The Python bindings are built on the same calls. What each call does is
documented on the Rust side, in the `soyokaze::ffi` module.

## Building and linking

Against the shared library:

```bash
cargo build --lib
cc -std=c11 -Iinclude examples/loopback.c -Ltarget/debug -lsoyokaze -o loopback
LD_LIBRARY_PATH=target/debug ./loopback  # DYLD_LIBRARY_PATH=target/debug on macOS
```

Against the static library, which also needs the system libraries Rust links
(`cargo rustc` prints them):

```bash
cargo build --release --lib
cc -std=c11 -Iinclude examples/loopback.c target/release/libsoyokaze.a \
    $(cargo rustc --release --lib --crate-type staticlib -- --print native-static-libs 2>&1 | sed -n 's/^note: native-static-libs: //p' | tail -n1) -o loopback
```

## Conventions

- **Errors.** A fallible call returns a `soyokaze_status_t` (`SOYOKAZE_OK` on
  success) and writes its result through an out parameter. Pass a non-NULL
  `soyokaze_error_t **` to receive a description of the failure, and free it
  with `soyokaze_error_free`.
- **Text and octets** go in as a pointer and a length, never NUL-terminated.
  They come back either as a `soyokaze_slice_t`, borrowed from a handle and
  valid until that handle is freed or changed, or as a `soyokaze_buffer_t`,
  owned by you and freed with `soyokaze_buffer_free`.
- **Handles** are freed exactly once, with the `_free` call that matches the one
  that made them. A call documented as consuming a handle frees it itself. A
  NULL handle is treated as absent and never dereferenced.
- **Enumerations.** A value outside the ones the header names is refused, never
  taken for another value: the call answers as it would for an absent argument
  (false, zero, an absent slice, NULL, or `SOYOKAZE_INVALID`).

## Runtimes

Every call that waits takes a `soyokaze_runtime_t`, made with
`soyokaze_runtime_new(workers)` (zero means one thread per core). Work a call
leaves running, such as a server's accept loops, keeps running on that runtime
after the call returns, so the runtime must outlive it. `soyokaze_runtime_free`
stops whatever is still running on it, so close servers first.

## Threads

- A call that takes a handle through a non-const pointer may change it, so it
  must not run at the same time as any other call on that handle. Calls that
  take it through a const pointer may run together.
- A WebSocket is full duplex: one send and one receive may run at the same time
  on the same socket.
- `soyokaze_connection_interrupt` and `soyokaze_websocket_interrupt` may be
  called from any thread while another call on the same handle is running. The
  running call returns `SOYOKAZE_CLOSED`, and the connection can then only be
  closed. `soyokaze_websocket_interrupt_send` and `_receive` interrupt one
  direction only; after an interrupted receive you can still send, including
  the close.
- Freeing a handle while a call on it is running is a use after free, even
  after an interrupt.

## Servers

A handler is a `soyokaze_handler_t`, the C form of the Rust `Handler` trait:

```c
soyokaze_handler_t handler = {context, on_request, accept_websocket, on_websocket};
soyokaze_server_serve(runtime, server, &handler, ports, count, &handle, &error);
```

`soyokaze_server_serve` copies the struct, binds the ports and returns once
they are bound.

- `on_request(context, request)` is required. It takes ownership of the
  request (free it, or return it as the response) and returns the response,
  which the library takes over. Returning NULL answers with a bare `500`. The
  library frames the response in the request's version and stream. It runs on
  a blocking thread and may block.
- `accept_websocket(context, request)` decides whether to accept a WebSocket
  upgrade; `request` is borrowed for the call. A refused upgrade reaches
  `on_request` like any other request.
- `on_websocket(context, socket, request)` runs every accepted WebSocket; drive
  the socket and free it with `soyokaze_websocket_free`, and free the request
  with `soyokaze_message_free`. It runs on a thread of its own.
- With `accept_websocket` or `on_websocket` NULL, no upgrade is accepted.
- `context` is passed to every callback, from more than one thread.
- The request `on_request` receives carries no stream id: the library matches
  the response to its stream itself.

The ready-made responses have one constructor each, taking no version:
`soyokaze_plain_text_response`, `soyokaze_html_response`,
`soyokaze_markdown_response`, `soyokaze_json_response`,
`soyokaze_file_response` and `soyokaze_redirect_response`;
`soyokaze_response_new(status, body, len)` builds any other.

`soyokaze_server_handle_close(runtime, handle, timeout)` closes the server as
described in [Server](server.md#shutting-down); a negative `timeout` waits as
long as it takes. `soyokaze_server_run` is the multi-worker form and returns a
`soyokaze_cluster_t`; a `workers` of zero means one per core.

`soyokaze_server_handle_callbacks` and `soyokaze_cluster_callbacks` count the
callbacks still running for one server, so you know when the `context` can be
released after a close.

## Clients

`soyokaze_client_send(runtime, client, request, &response, &error)` sends a
request message whose target is the absolute URL to fetch, and consumes it;
`soyokaze_client_get(runtime, client, url, len, &response, &error)` is the
shorthand for a `GET`.

A message — a response a client receives, or a request a handler is given —
arrives as soon as its field section has, and a large body follows while it
is read. `soyokaze_message_next_body_piece(runtime, message, &piece, &ended,
&error)` takes the next piece, waiting for it, and sets `ended` once there is
no more, leaving the trailer section on the message;
`soyokaze_message_materialize` reads the whole body into memory instead.

```c
for (;;) {
    soyokaze_buffer_t piece;
    bool ended = false;
    if (soyokaze_message_next_body_piece(runtime, response, &piece, &ended, &error) != SOYOKAZE_OK)
        break;
    if (ended)
        break;
    fwrite(piece.data, 1, piece.len, stdout);
    soyokaze_buffer_free(piece);
}
```

## Configuration structs

Configuration structs (`soyokaze_server_config_t`, `soyokaze_client_config_t`,
`soyokaze_tls_config_t`, `soyokaze_limits_t`, ...) may grow fields at their end
between releases, and a field may be widened in place, which moves the fields
after it. Always rebuild against the header that matches the library, and start
from the matching `_default()` call rather than a struct literal so that new
fields keep their defaults. A zeroed struct also works: every field added later
takes its default at zero.
