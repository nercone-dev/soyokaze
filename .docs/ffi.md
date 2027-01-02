# The C ABI and the Python binding

The shared library built from the crate exports a C ABI (`src/ffi/`, declared in
`include/soyokaze.h`), and the Python package calls **only** that ABI through
`ctypes`. Python is deliberately a client of the C surface "the way any C caller
would reach it", which keeps the C ABI honest: anything Python can do, a C program
can do, and the Python test suite doubles as a test of the ABI.

User-facing description: [docs/c.md](../docs/c.md), [docs/python.md](../docs/python.md).

## Cargo features

`src/ffi/` is the `ffi` feature, which turns on `full` (every protocol and coding)
and tokio's multi-thread runtime, the one the C and Python layers drive their calls
on. The default features are `full` and `ffi`, so `cargo build` produces the library
C and Python expect, and **C and Python are built and tested with the default
features**. A build that leaves a feature out cannot leave out `ffi`'s code for it:
the header and the ctypes layouts are fixed, so every function and every struct field
stays, and what the feature would have done is refused at run time as
`SOYOKAZE_INVALID` (`Error::without`), exactly as in Rust. Building the
library with fewer features is therefore ABI-compatible, but not supported or tested:
`ffi` asks for `full`. Rejected: an `ffi` that follows the features, which would make
the same header mean different things in different builds.

## Layout

`src/ffi/` mirrors the crate module for module: `types`, `errors`, `cookies`, `hsts`,
`responses`, `finalizer`, `websocket`, `tls`, `auth`, `proxy`, `altsvc`, `sse`,
`api/{client,server,common,gate,cluster}`,
`versions/*`, `codecs/*`, `helpers/*`. What every module shares is in `ffi/mod.rs`:

- `Slice` (borrowed octets; `data == NULL` means **absent**, non-NULL with length 0
  means present and empty) and `Buffer` (owned by the caller, freed with
  `soyokaze_buffer_free`);
- `Runtime`, which turns the async surface into blocking calls;
- `Owned<T>`: a boxed handle on its way to or from C that is **freed if nobody takes
  it** (a closure queued on a runtime that shuts down, a task dropped under a
  deadline);
- `SendPtr<T>`: a raw pointer the crate does not own (a callback `context`), made
  `Send` on the strength of the C caller's promise that it may be reached from many
  threads.

The header's own preamble is the normative statement of the conventions; the rest
of this page records why they are what they are.

## Why the conventions are what they are

**Status plus out parameter, with an optional `error`.** A status is a small enum
that fits any return slot; the richer message is an opt-in handle so a caller that
only branches on status pays nothing. `Status::Ok` is zero and every failure
non-zero, so `if (call())` works. `_INVALID` (an argument the boundary refuses),
`_RUNTIME` (raised by the boundary itself, before the crate is reached, or for a
blocking call made inside the runtime) and `_PANIC` (a panic caught at the
boundary) are the statuses with no crate `Error` variant behind them.

**Pointer plus length, never NUL-terminated.** HTTP values may hold NUL; making the
caller copy to terminate would cost every call.

**Borrowed `Slice` versus owned `Buffer`.** Anything that lives inside a handle is
lent (no copy); anything freshly produced is handed over.

**A NULL pointer is "absent" and an enumeration out of range is refused.** Each call
reads the number it was given before it stands for anything, so a value outside the
named ones answers as an absent argument would (false, zero, absent slice, empty
buffer, NULL, `_INVALID`) rather than being taken for a value it is not.

**Safe `extern "C"` where the signature allows it.** A handle the call reads arrives
as `Option<&T>`, one it changes as `Option<&mut T>`, an out parameter as
`Option<&mut MaybeUninit<T>>` (C may hand over uninitialized memory). A function whose
arguments are all of these, or plain values, is a safe `extern "C" fn`; one that
still takes a raw pointer it dereferences is `unsafe` and documents `# Safety`.
Rust-side, this means the compiler checks what it can and every remaining
`unsafe` block carries a `SAFETY:` justification (see
[security/unsafe.md](security/unsafe.md)).

**Out parameters must not overlap anything else the call reads or writes**, except
two out parameters of one C type (kept raw for that reason: `uint64_t` and `size_t`
are one type on LP64 Linux, so a `u64` and a `usize` out parameter stay raw too).

**Inputs must not point into a handle the same call takes as `&mut`.** The `&mut`
asserts exclusivity; a slice into the same memory would alias it, and the change may
move or free it. Cores take their inputs in before changing anything where they can
(`Headers::set` copies the value before it drops the old fields), but the rule is what
makes the call sound.

**Concurrency is per handle.** A call through a non-const pointer may change the
handle and so must not overlap another call on it; const calls may overlap. The one
exception is `_interrupt`, callable from any thread, which is how a call waiting on a
peer is made to give up (how Python cancellation works).

**Configuration structs grow at the end, and start from `_default()`.** Adding a field
changes the struct's size, so callers must rebuild against the matching header; they
must not use struct literals, so new fields hold their defaults. A new field is
chosen so that **zero takes its default** (for example `accept_backoff_initial = 0`
takes 0.01, `ticket_rotation = 0` takes 48 hours), which means an old caller's zeroed
memory still means "default". A field is occasionally widened in place (the header
records `websocket_max_fragments` going from `uint16_t` to `uint32_t`), which moves
every field after it: that is an ABI break the header calls out.

Growth after 0.9.0: `soyokaze_limits_t` gained `websocket_deflate` and
`websocket_deflate_no_context_takeover` (both `bool`, `false` by default) at its
end, which moved every field of `soyokaze_client_limits_t` and
`soyokaze_server_limits_t` that comes after their embedded `soyokaze_limits_t`
by 8 octets (the bools plus padding); `soyokaze_websocket_limits_t` gained
`websocket_deflate`, `websocket_deflate_no_context_takeover` and
`deflate_level` at its end. The layout tests (`tests/ffi.rs`, `tests/ffi.c`,
the Python tests) pin the new offsets. New functions:
`soyokaze_websocket_deflate`, `soyokaze_trusted_proxies_set_fields`,
`soyokaze_client_callbacks_in_flight`.

Later, `soyokaze_limits_t` gained `h2_initial_window_size` and
`h2_max_send_frame_size` (both `uint32_t`, 0 taking the default) at its end,
which moved the fields of `soyokaze_client_limits_t` and
`soyokaze_server_limits_t` after their embedded `soyokaze_limits_t` by 8
more octets (`soyokaze_limits_t` is 368 octets); `soyokaze_h2_limits_t`, which
only carries values out, gained `initial_window_size`, `max_send_frame_size`
and `max_requests_per_connection` at its end.

Then `soyokaze_limits_t` gained `disable_content_codings` (`bool`, the Rust
`Limits::content_codings` inverted), placed in the padding after
`disable_grease`, so the struct stays 368 octets and nothing after it moves.
The out-only views gained `content_codings` at their end
(`soyokaze_h1_limits_t` to 160 octets, `soyokaze_h2_limits_t` to 224,
`soyokaze_h3_limits_t` in its padding at 213), and `soyokaze_server_event_t`
gained `method_name` (to 144 octets; the library writes it, so a caller built
against the older header reads the older prefix unchanged). New functions:
`soyokaze_request_finalizer_finalize_with`, `soyokaze_request_new_named`,
`soyokaze_message_method_name`, `soyokaze_message_set_method_name`.

**Extension methods.** `soyokaze_method_t` keeps its nine values and gains
`SOYOKAZE_METHOD_OTHER = 9` for any other method, whose name crosses
separately: a code cannot carry a name, and a fixed-size name in every call
that takes a method would change each of their signatures. So every call that
took a `soyokaze_method_t` still does: `soyokaze_method_parse` answers
`SOYOKAZE_METHOD_OTHER` for any other token of at most
`SOYOKAZE_METHOD_CAPACITY` octets (it was `-1`), `soyokaze_message_method`
answers it for a message holding one, and `soyokaze_method_is_safe` and
`_is_idempotent` answer false for it, which is right for every extension method.
Where a code is read as a kind of method (`soyokaze_message_opens_tunnel`,
`soyokaze_h1_body_length`), `SOYOKAZE_METHOD_OTHER` reads as an absent method,
which frames a response the same way. Where a code would be stored
(`soyokaze_request_new`, `soyokaze_message_request`,
`soyokaze_message_set_method`) it is refused, since it names no method; the
`_named` and `_method_name` calls take the name instead.
`soyokaze_message_set_method` used to clear the method for any value outside
the nine; it now refuses a value that names none, as the conventions above ask,
and still clears for a negative one. The redirect callback is told
`SOYOKAZE_METHOD_OTHER` without the name, since its signature is fixed; the name
is the request's own, as only a 303 changes an extension method (to `GET`).

**Callbacks that outlive the call that queued them.** A callback queued on a
blocking thread cannot be cancelled. The server's are counted per server
(`soyokaze_server_handle_callbacks`), the observer's calls included.
A close gives up on connections past its deadline, but aborting a tokio task only
stops it where it next awaits: an HTTP/2 stream's task may be in the observer, on
another thread, and would go on to call the handler. So every close **seals** the
count before it returns (`CallbackCount::seal`), and `InFlight::enter`, which every
callback goes through, refuses once it is sealed. That, and not waiting for every
task, is the guarantee: a task in a callback that never returns cannot be waited
for under a deadline. The observer is configured on the server but counted per serve,
so `CountedObserver::over` serves a copy of the server with its observer wrapped.
The seal has a function of its own too, `soyokaze_callback_count_seal`, for a caller
whose callbacks die before its servers do. An interpreter that exits with a server
open is one: a library thread entering Python as it is taken down crashes the
process. `Callbacks.silence`, registered with `atexit`, seals every count and waits
up to `Callbacks.patience` for those running. Considered: closing the servers there
(a close waits for connections, and for an event loop that has already stopped).
A client's resolver is counted
process-wide (`soyokaze_client_callbacks_in_flight`), since the client handle
is the crate's `Client` itself and has nowhere to keep a per-client count.
Python holds a freed client's ctypes callbacks in `Client.retired` until that
count is zero, as it holds a server's in `Callbacks`. They are retired from the
client handle's `free`, not from `Client.__del__`: `__del__` only lets go of the
handle, and a call still running on it (a `send` whose task was cancelled, say)
keeps it until it returns. Retiring them in `__del__` was tried first and
rejected, since the count is zero while such a call waits on the pool, before
it resolves, and the callbacks could be collected under it. `retired_guard` is
an `RLock` because collecting a retired callback can collect another client,
whose `free` retires again on the same thread. `Handle.offload` takes
`unstarted`, run when a call given up on never started, which is how a server
cancelled before `soyokaze_server_serve` ran lets go of its callbacks, and
`changed`, more handles the call has to itself (`Connection.tunnel` takes the
body out of the message, so the message is one).

**Integers are checked before they cross.** ctypes stores an int that does not
fit its field modulo the field's width, so a port of 70000 would be sent as 4464
and 2**32 connections would mean no limit. Every struct is an `ffi.Record`, which
checks its integer fields as they are set, and `Library.declare` wraps each function
that takes an integer to check its arguments (except a length right after its
octets). Both raise `InvalidError`. A `from_param` that checks would be the ctypes
way, but ctypes replaces whatever it raises with its own `ArgumentError`.

**Growth after 2.0.0.** Configuration structs grew at their end, so callers that use
them rebuild against the matching header, as the rule for configuration structs says.
`soyokaze_server_limits_t` gained `max_pending_handshakes_per_ip`, and
`soyokaze_limits_t` gained `h1_linger_timeout` (`double`, 0 taking the default), which
makes it 376 octets and moves the fields after it in `soyokaze_client_limits_t` (384)
and `soyokaze_server_limits_t` (432) by 8. The out-only view `soyokaze_h1_limits_t`
gained `linger_timeout` at its end (168).
Everything else is new functions, which cost a caller compiled against 2.0.0 nothing
and are preferred where they will do, since a struct is read and written through the
caller's own memory. New functions: `soyokaze_runtime_new_with`,
`soyokaze_server_run_with`, `soyokaze_connection_interrupter`,
`soyokaze_interrupter_raise`, `soyokaze_interrupter_free`,
`soyokaze_message_fields`, `soyokaze_callback_count_seal`,
`soyokaze_udp_session_interrupt_send`, `soyokaze_udp_session_interrupt_receive`,
`soyokaze_cookie_parse_bytes`, `soyokaze_headers_prepend`, `soyokaze_altsvc_aged`.

**Half an identity is no identity at all.** `soyokaze_server_new` refuses a
`certificate` without a `key`, and a `key` without a `certificate`. They used to be
taken as neither, and a server meant for TLS then served TCP in plaintext: a mistake
that must fail, not work.

**The blocking threads are shared out (`CallbackSlots`).** Callbacks hold a blocking
thread each until they return, and tokio reads files and resolves names on the same
ones, 512 by default. 512 idle WebSockets, or six HTTP/2 connections of a hundred
slow requests, used to stop both. A callback now takes a slot before it is queued,
and slots are seven eighths of the threads. A callback past them waits: failing it
would turn a burst into errors. The slots belong to the runtime, not the server,
since two servers may share one, and a cluster's are counted per worker. Considered:
a pool of our own for callbacks (a second pool to size, for the same threads), and
completing Python coroutines without a thread (the largest gain, but a second way for
a handler to answer, through a new callback type; left for its own change).

**An interrupt needs something to reach.** `soyokaze_connection_open_websocket`
consumes the connection's handle, and `soyokaze_connection_interrupt` reads the flag
in it. The handle is therefore freed as the call returns, not as it starts. A thread
still cannot know that the call has not just returned, so
`soyokaze_connection_interrupter` hands out the flag by itself, reference counted.
Python uses it for every connection.

**Input cut short is not a failure.** The frame decoders answer `SOYOKAZE_CLOSED` for
want of octets and write NULL through `error` (`ErrorHandle::incomplete`). They used
to leave it as it was, which a caller with an uninitialised pointer would then free.
A handle, as `soyokaze_capsule_decode` writes, would leak in callers written against
2.0.0, which had none to free.

**One rule for every number: zero is the default, negative is the Rust zero
(`ffi::Double`).** A `double` passed in through a struct (every timeout, delay
and rate) reads `0` as the documented default, a negative value (or NaN) as the
Rust zero (no bound, at once, no floor), and anything else as itself;
`Double::build` writes a Rust zero back as `-1`, so a struct from `_default()`
round-trips. A timeout argument whose Rust form is `Option<f64>`
(`soyokaze_server_handle_close`, `soyokaze_cluster_close`,
`soyokaze_request_options_t`) reads `0` as `None` (the configured value) and a
negative value as `Some(0.0)` (`Double::optional`). Booleans are named for the
non-default state (`disable_pool`, `disable_quic_retry`, `disable_grease`,
`disable_content_codings`) so that
zero is the default; Python keeps the Rust name and sense (`Limits.grease`, `Limits.content_codings`) and
inverts it at the boundary. Counts mean what Rust means unless a field says "0 takes N". Structs that
only carry values out (`soyokaze_websocket_limits_t`, `soyokaze_h*_limits_t`)
hold the Rust values as they are, since nothing reads a default into them.

Before this rule, each field had its own: a `soyokaze_limits_t` timeout of 0 meant
"wait forever", `quic_ack_hold` of 0 meant the default, `pool_idle_timeout` used
infinity for the Rust zero, and `soyokaze_cluster_close(0)` was documented as
closing at once while it waited forever. A caller had to read every field's
comment and still could not tell which zeros were safe to leave. Alternatives
considered:

- *Zero means the Rust zero everywhere, and a separate `has_` flag or sentinel
  marks "default".* Doubles the fields, and a zeroed struct from an older caller
  would turn every timeout off, the unsafe direction.
- *NaN or infinity as the marker for the Rust zero.* Infinity already reads
  naturally as "no bound" for a timeout but not for a delay or a rate ("send after
  an infinite delay" is not "at once"), and NaN is easy to produce by accident.
  One sign rule covers every kind of number.
- *Keep per-field rules and document them better.* That was the state it replaced.

The change made the `soyokaze_limits_t` timeouts read 0 as the default instead of
"forever": a C caller that zeroed a timeout to turn it off now writes `-1`. The
Python binding hides the encoding: its numbers keep the Rust meaning, and
`ffi.Double` translates in both directions, so Python and Rust read the same.

## Panics and blocking inside a runtime

A panic that unwinds out of an `extern "C"` function is undefined behavior, and
since Rust 1.81 aborts the process: one bug in the library, or one misuse a Rust
caller would get a panic for, takes the host program down with it. So **every**
`extern "C"` function runs its body under `Guard::run` (`src/ffi/mod.rs`), which is
`catch_unwind`, and answers a panic the way the function answers an absent argument:
the `Fallback` value of its return type (false, zero, -1 for a signed count, an
absent slice, an empty buffer, NULL, a zeroed plain struct). A function that returns
a status and takes an `error` out parameter runs under `Guard::status` instead, which
returns `SOYOKAZE_PANIC` and fills `error` with the panic's message. A new ABI
function is wrapped the same way; the `Fallback` impls are the list of what a
function may return.

- `AssertUnwindSafe` is sound here because nothing observes a broken invariant
  afterwards without being told: the caller learns of the panic, and the handles the
  call was given are documented as fit only to be freed.
- **Blocking inside the library's runtime.** tokio refuses `block_on` on a thread
  that is already driving a runtime (a handler or callback running on it) with a
  panic. `Runtime::block_on` re-raises that panic as `InsideRuntime`, which
  `Guard::status` maps to `SOYOKAZE_RUNTIME`, so the caller learns *what* it did
  wrong; a panic in the future being run is passed through unchanged and reported as
  `SOYOKAZE_PANIC`. Checking `Handle::try_current()` before the call was considered
  and not taken: blocking threads (`spawn_blocking`, where C callbacks run) carry a
  runtime context yet may call `block_on` legitimately, so the check would refuse
  calls that work.
- `soyokaze_body_sender_send` goes the same way: it tries to wait and answers
  `SOYOKAZE_RUNTIME` where it cannot. It used to check `Handle::try_current()`, and so
  refused callbacks. It is refused before the piece is counted against the body's
  length.
- **Freeing a runtime inside a runtime.** Dropping a tokio runtime from async
  context panics. `soyokaze_runtime_free` there calls `shutdown_background`, which
  stops the runtime without waiting for its tasks, rather than refusing the free and
  leaking it.

## Callbacks (the handler)

`soyokaze_handler_t` is the C form of the `Handler` trait: `on_request` required;
`accept_websocket` and `on_websocket` only both-or-neither (with either NULL no upgrade
is accepted).

- Callbacks run on **blocking threads** and may block. `context` is shared across
  them.
- `on_request` takes ownership of the request and returns the response (or NULL for a
  bare 500). `on_websocket` takes ownership of the socket and the request.
- `CallbackHandler` (the Rust `Handler` over the callbacks) implements `Send`/`Sync`
  with `unsafe impl` because of `context` alone, which the library never dereferences.
- A `CallbackCount` tracks how many of a server's callbacks are queued or running.
  `soyokaze_server_handle_callbacks`/`soyokaze_cluster_callbacks` hand a reference to
  it out so a language binding can learn when **no callback of that server can run
  any more**, which is later than `close` returns when `close` gave up under a
  deadline.
- `websocket_any_origin` is a flat boolean here (and in Python) rather than the Rust
  `Origins` list: it sets `limits.origins = None`, leaving the check to
  `accept_websocket` with `soyokaze_websocket_origin_allowed`/`same_origin`. It is
  `false` by default so a new binding is safe without being asked.

## Client callbacks and the fields added after 0.8.1

`soyokaze_client_config_t` grew by appending fields after `total_timeout`, and
`soyokaze_server_config_t` after `shutdown_timeout`, so a caller compiled against
the 0.8.1 header that starts from `_config_default()` keeps working. Zero keeps
every default, which is why the switches that are on by default are named
`disable_tls_resumption` and `disable_alt_svc` rather than `tls_resumption` and
`alt_svc`, and why retries are `retry_non_idempotent` (the Rust
`idempotent_only` inverted).

- `soyokaze_resolve_t` runs on a **blocking thread** (`spawn_blocking`), since a C
  resolver is most likely a blocking `getaddrinfo`-style call. It writes IP
  literals, one per line, into a buffer of `CallbackResolver::CAPACITY` (4096)
  octets: text rather than an array of `sockaddr` so the caller needs no
  platform-specific address structs (an IPv6 zone such as `%eth0` is not read). A
  negative return, a count past the buffer, or a line that is not an IP address
  fails the name.
- `soyokaze_redirect_policy_t` runs **on the runtime**, inside `send`, so it must
  not block; it gets the URLs borrowed for the call only.
- Both contexts travel in `api::client::Context`, `Send + Sync` by `unsafe impl`
  for the same reason as `CallbackHandler`.
- `soyokaze_client_websocket_with` takes a borrowed `soyokaze_headers_t` and an
  array of slices rather than a `soyokaze_websocket_options_t` handle: the
  options are two plain values, and a handle would need its own new/free pair.
- `soyokaze_message_informational_at` hands out a **borrowed** `const
  soyokaze_message_t *`, valid while the final response lives, so reading the
  interim responses allocates nothing.
- An invalid `proxy` URL makes `soyokaze_client_new` return NULL rather than going
  direct, which would silently bypass a proxy the caller relied on.

## Serving callbacks and structs beyond `on_request`

The server features described in [architecture.md](architecture.md) ("Serving
features beyond `on_request`") reach C and Python through these decisions.

- `on_connection` was appended to `soyokaze_handler_t`. NULL keeps the default loop
  (`Exchange::run`), so a 0.8.1 caller is unchanged. When set, it runs on a
  **blocking thread** for as long as the connection lives and takes ownership of the
  connection handle: it receives, answers, tunnels, then closes and frees it, like any
  connection handle a client opened. Ownership rather than a borrow, so the callback
  is the one place that decides when the connection ends. It exists so a C program can take over a
  `CONNECT` stream (`soyokaze_connection_tunnel`). A connection taken over this way
  skips what the default loop does: the deferred `100 Continue` and the observer's
  request events. That is documented in docs/c.md rather than half-emulated.
- `soyokaze_connection_tunnel` over HTTP/1.x **consumes** the connection handle (the
  socket becomes the tunnel), and over HTTP/2 and HTTP/3 borrows it (the tunnel is a
  stream). The asymmetry is the protocols': the alternative, always consuming, would
  end every other stream of an HTTP/2 connection to tunnel one.
- `soyokaze_observer_t` is `{context, on_event}`, one callback for every kind of
  event, with a `soyokaze_server_event_t` whose fields are zero when an event does
  not carry them. One callback per kind was rejected: every new kind would grow the
  struct and every binding. The callback runs on the connection's own runtime thread,
  synchronously, so it must return quickly and must not block; the borrowed strings in the event live only for the call.
- `soyokaze_named_identity_t` is a `{name, identity}` pair in an array with a count,
  appended to `soyokaze_server_config_t` together with `proxy_protocol` and
  `observer`. The identities are borrowed; the server copies them into credentials.
- `soyokaze_proxy_protocol_t` names its switches `disable_v1` and `disable_v2`, since
  both versions are accepted by default. `sources` is a borrowed
  `soyokaze_trusted_proxies_t` handle; NULL takes a header from any peer, as the Rust
  `None` does, which is only safe on a port nothing but the load balancer can reach.
  The config field `proxy_protocol` is a pointer, NULL for no PROXY protocol, so that
  zero keeps the 0.8.1 behaviour.
- `soyokaze_multipart_parser_next_event` is named so rather than `_next` to match the
  Rust `MultipartParser::next_event`, which avoids clippy's `should_implement_trait`
  and the suggestion that the parser is an `Iterator` (it is not: it needs `push` and
  `finish` between events).

In Python, `Handler.on_connection` is only wired to C when a subclass overrides it,
so the default loop (and its 100-continue and observer events) stays the default.
The observer's `CFUNCTYPE` is kept alive by the `Server`, like the handler's
callbacks; it runs Python on a library thread and takes the GIL for each event, so a
slow observer slows the server (docs/python.md says so).

## Priorities, capsules and UDP proxying

- `soyokaze_priority_t` is a two-octet plain struct passed **by value**, like
  `soyokaze_slice_t`: it is smaller than a pointer, and by value it needs no
  free and cannot dangle. `urgency` past 7 is taken as 7, as
  `Priority::new` does, rather than refused: RFC 9218 §4.1 has a receiver
  ignore an out-of-range value, and the C caller is the sender, so
  clamping gives what it most likely meant.
- `soyokaze_connection_prioritize` takes the connection handle any client or
  `on_connection` callback holds, so one call serves both roles, as
  `AnyConnection::prioritize` does.
- `soyokaze_capsule_decode` hands the value out as a slice **into the
  caller's buffer** with how many octets it read, so a capsule costs no
  allocation and no free. It answers `SOYOKAZE_CLOSED` while a capsule is
  incomplete, the same status the frame decoders use for "more octets".
- The handler gained three fields, appended: `accept_udp_proxy`,
  `on_udp_proxy` and `udp_proxy_template`. Zero keeps 0.8.1's behaviour
  (nothing is proxied). `accept_udp_proxy` gets a borrowed **copy** of the
  request's head, like `accept_websocket`, because the callback runs on a
  blocking thread while the request stays with the connection. A
  `soyokaze_udp_request_t` handed to `on_udp_proxy` is owned by the
  callback. Its `Drop` refuses it with 500 on the connection's runtime, so a
  callback that returns without answering does not leave the client
  waiting. `soyokaze_udp_request_message` lends the request **without** a
  way to take its body, since the body is the tunnel over HTTP/2 and HTTP/3.
- The server's limits reach the tunnel through `CallbackHandler`, which
  keeps `server.config.limits.message` for `udp_proxy_limits`. A Rust
  `Handler` has no view of its server's config, but a C or Python caller
  should not have to say the same limits twice.
- `soyokaze_udp_session_t` carries its runtime handle and an `Interrupt` for each
  direction, like a WebSocket, so `_send` and `_receive` take no runtime, one thread
  may block in `_receive` while another sends, and giving up on one leaves the
  other. One `Interrupt` for both was tried first: cancelling a Python `receive`
  then broke `send`, and `close` too, so the tunnel could not be ended properly.
  `_close` has a third, raised only by `_interrupt`, because it waits for the peer to
  read what is left of a capsule; given up on, it aborts the tunnel instead.
- `soyokaze_udp_policy_t` is a builder handle (`_new`, `_internet`, `_add`,
  `_set_allow_internal`) rather than a struct of arrays. Networks cross as
  text (`"10.0.0.0/8"`), which spares C callers `sockaddr` and prefix
  structs. `soyokaze_udp_forwarder_new` copies the policy, so the policy can
  be freed at once.
- `soyokaze_udp_forwarder_new`'s `idle_timeout` follows the ABI's zero and
  negative rule. NaN is refused with NULL rather than taken as a value
  `Duration` would panic on.

## The Python binding

`ports/python/src/soyokaze/` mirrors the crate's modules (`api/`, `codecs/`, `versions/`,
`cookies.py`, `tls.py`, ...), with `ffi.py` as the single place the ABI is declared
(mirroring `soyokaze.h`) and `library` as the loaded library.

### Finding the library (`Library.locate`)

The binding loads exactly one library, chosen in this order:

1. `SOYOKAZE_LIBRARY`, if set, and nothing else: a path the user named is never
   second-guessed by a fallback.
2. The copy bundled in the package (what a wheel ships).
3. Only when the package is imported from a checkout of this repository
   (`Library.checkout` finds `Cargo.toml` and `include/soyokaze.h` above it): the
   builds under `ports/python/target` and `target`, release and debug, **newest
   first** by modification time, so the build a developer just made is the one
   tested rather than a stale release build.

The system loader's search path (`ctypes.util.find_library`, `LD_LIBRARY_PATH`, the
current directory) is **not** searched. An installed package that picks up whatever
`libsoyokaze` happens to be on the path (another version, or a file planted in a
directory the process runs from) loads native code the user never chose; an ABI
mismatch there is memory corruption, not an error. Searching the checkout builds
only from a checkout keeps the developer convenience without giving an installed
package a path outside itself.

### Making blocking calls async (`runtime.py`)

- A **`Runtime`** is the crate's half: the tokio runtime the library drives its own
  work on. Asyncio's loop is the caller's half. **`Threads.offload`** joins them: the
  blocking call runs on a worker thread (**`Threads`**), and the loop is handed back
  until it returns. This is sound because `ctypes` releases the GIL for the length of
  a foreign call. **`Runtime.resolved`** is the mirror, for a handler the library
  calls on its own thread: a coroutine is handed to the caller's loop and waited for.
  Both are methods rather than module functions, as every function in the package is
  (see [conventions.md](conventions.md)).
- **`Handle`** keeps the three promises the ABI asks of a caller:
  1. A handle is **never freed while a call on it is in flight**: `release` frees at
     once if idle, otherwise leaves the free to the last call to finish.
  2. A call that changes a handle has it to itself: each is given a ticket and waits
     its turn, so mutating calls run one after another in the order asked.
  3. A handle handed to a consuming call is **never used again**: `take`/`consume`
     detach the pointer and later use is refused with `InvalidError`.
- **Cancellation**: cancelling the task awaiting a call on a connection or WebSocket
  calls `_interrupt`, so the call gives up and the connection is left fit only to be
  closed. A call on no connection (`Client.send`, reading a body) runs to completion
  and only the wait stops; the objects it uses are kept alive until then.
- **`Callbacks` / `Retained`**: ctypes frees the code behind a callback the moment
  the callback object is collected, and a server that calls it afterwards jumps into
  freed memory. A server's callbacks, and what they run on, are held from just before
  the server starts until its `CallbackCount` reports none queued or running, which
  is why holding is by *count*, not by *close*.
- **Closing a server** runs on a thread of its own (`Threads.single`), not on the
  shared pool: the calls holding the pool may be waiting for that close. The pointer
  stays in its `Handle` until the native call takes it, so a close cancelled before
  it began can be asked for again.
- **`Serialized`** is the base of every object over a native handle whose calls do not
  wait: encoders and decoders, hashes, `MultipartParser`, `Cookie`. ctypes
  releases the GIL for each call, so two threads would otherwise hold `&mut` to one
  handle. `ctypes.PyDLL`, which keeps the GIL, would be cheaper but protects nothing
  in a free-threaded build. A view into such an object (`dynamic_table()`) holds it
  and takes its lock.
- **Fork**: `Handle.generation` is raised in a forked child, and a handle of another
  generation refuses every call and frees nothing: its threads, and whoever held its
  locks, are in the parent. The shared runtime, pool and module locks are replaced
  (`os.register_at_fork`).
- **Handlers**: the library calls a handler on one of its own threads. A coroutine
  handler is scheduled **on the event loop `serve` was awaited from** and waited for;
  a plain function runs on the library's thread without the loop hearing of it. So the
  loop must stay alive for as long as the server.

### Keeping Python equal to Rust

`ports/python/tests/test_rust_parity.py` takes the crate's API as the specification: each
test states what the crate's signature or doc promises (required arguments,
conversions, error rendering, defaults) and checks the Python counterpart. Defaults
come from the library's `_default()` calls rather than being re-typed in Python, so a
Python-only default cannot drift. Error text is rendered **by the library**
(`soyokaze_error_stream`, `soyokaze_status_message`, ...), so it cannot diverge from
the crate's `Display`.

Where Python intentionally differs from Rust (and why):

| Python | Rust | Why |
|---|---|---|
| `JSONResponse(obj)` serializes with `json.dumps` | `JSONResponse::new(text)` | The crate has no serializer; Python has one in the standard library |
| `headers=` on a ready-made response replaces `Content-Type`/`Location` | `with_header` appends | Python has no `with_header`-style builder idiom on the constructors, and a duplicate `Content-Type` is never wanted |
| WebSocket has no `split()`, and so no `WebSocketWriter::drain` | `split()` into reader/writer | The Python socket is full duplex already: per-direction ordering is built in. The same holds for the C socket, and the server drains what its handlers leave |
| `versions.common.Fields` has no `join_cookies`, `check_length`, `check_host` or `content_length`, and neither has C | Associated functions of `Fields` | They are steps of reading and writing a section. `Fields.into_message` and a connection's `send` take them, so a binding never holds the state between |
| No `Client::release`, `Pool` or `checkout` | `Client::release(origin, connection, response)` | The pool is the client's own in both bindings: a request returns its connection by itself |
| `websocket_any_origin: bool` | `WebSocketLimits::origins: Option<Origins>` | The ABI carries a boolean; a list of `'static` strings does not cross it |
| `ClientConfig` pool as three arguments | `pool: PoolLimits` | Flattened for the keyword-argument style |
| `client.get(url, headers=, params=, timeout=, total_timeout=)`; `send(request, timeout=, total_timeout=)` | `client.get(url).header(..).params(..).timeout(..)`, `RequestBuilder`; `send_with(request, RequestOptions)` | Keyword arguments are Python's builder. A builder object would need its own awaitable class for no gain |
| `status_code=` on every ready-made response | `.with_status_code(..)` | As `headers=`: Python adjusts a constructor with keywords. `with_status_code` works too |
| `Method`, `Version`, `Compression`, `SameSite` equal and hash as their text, not their number | Distinct types | A handler compares `request.method == "POST"`; Python requires equal objects to hash alike, so a member cannot equal both its text and its number. The number is still `int(member)` |
| `Method` (nine members) and `ExtensionMethod` (a `str`) together | `Method` with `Other(ExtensionMethod)` | An enumeration member cannot hold a name of its own. `Method.parse`, `Request(name, ...)` and `Message.method` give whichever a name is; both equal and hash as the name |
| `Redirect.method` is `None` for an extension method | `Redirect::method` is the `Method` | The C redirect callback is told `SOYOKAZE_METHOD_OTHER`, not the name; the name is the request's own |
| `RequestFinalizer.finalize(role, message, content_codings=True)` | `finalize` and `finalize_with(role, content_codings, message)` | A keyword with a default is Python's overload; it calls `soyokaze_request_finalizer_finalize_with` |
| Constructors raise `TypeError` for a wrong argument type | Refused at compile time | The nearest equivalent of the compiler's check, raised where the mistake is made rather than when the message is sent |
| `AnyConnection` is `Connection` | `AnyConnection` (enum) and `Connection` (trait) | Python's `Connection` already is a connection of any version; both names are exported |
| `Headers` has no `first(name)`; `get_bytes(name)` answers it | `first` returns `&Octets` | A borrowed `Octets` cannot be handed out of a copied Python section; `get_bytes` gives the same octets as `bytes` |
| `headers[name]` raises `UnicodeDecodeError` for a value that is not UTF-8 | `get` returns `None` | `KeyError` would claim the field is missing; a mapping lookup has no `None` to return |
| `Compression.encode(input, settings=None)` and `Message.compress(accepted, settings=None)` | `encode` and `encode_with(input, &settings)`; `compress` and `compress_with(accepted, &settings)` | A keyword with a default is Python's overload; the C functions are the `_with` forms, with a null `settings` taking the defaults |
| `ClientConfig.compact()` keeps the pool's figures in `ClientConfig.POOL_COMPACT` | `ClientConfig::compact()` uses `PoolLimits::compact()` | The ABI flattens the pool into `soyokaze_client_config_t`, whose `limits` is a pointer, so there is no C struct for a compact config to come back in. `test_compact.py` reads `PoolLimits::compact` from `src/api/pool.rs` so the two cannot drift |
| `ServerHandle.close(timeout)` and `Cluster.close(timeout)` keep `timeout` required | `close(timeout: Option<f64>)` | Kept as the crate has it; `None` is the usual value and `async with` passes it |
| `Challenge`, `Credentials`, `ProxyCredentials`, `AltService`, `AltSvc`, `Event` are plain Python values | Owned Rust values | Each is small and read whole. A Python value needs no free, compares and prints as data, and is turned into a short-lived library object only for the call that needs one |
| `Challenge.preferred` returns one of the objects it was given | `Challenge::preferred` returns a reference into the slice | The same identity a reference has |
| `ProxyEnvironment.from_lookup(callable)` | `from_lookup(impl Fn(&str) -> Option<String>)` | The ABI takes a C callback (`soyokaze_proxy_lookup_t`). The Python function's exception is kept and re-raised after the call, since it cannot unwind through C |
| `priority=` keyword on `fetch` and the verbs | `RequestBuilder::priority` | As `headers=`: keywords are Python's builder |
| `Connection.prioritize(stream_id, priority)` takes a plain `int` | `StreamID` | Python has no newtype for it; the other stream IDs it hands out are `int` too |
| `UDPProxyRequest.request` has no body | `UDPProxyRequest::request` is the `Message` | Over HTTP/2 and HTTP/3 the body is the tunnel. Building a Python `Request` moves a stream body off the message (`Message.read_body`), which would end the tunnel before it opened, so the binding copies the head only |
| `UDPForwarder(policy, idle_timeout=None)` waits forever with `None` | `idle_timeout: f64`, 0 waits forever | `None` is the package's "no bound" for an optional timeout (as for `close`), and the C call takes a negative number for it |
| `WebSocketConnection.deflate` is a `bool` | `deflate()` returns `Option<&Deflate>` with the agreed parameters | The parameters only matter to the compressor inside the crate; whether compression was agreed is what a caller acts on, and one `bool` crosses the ABI (`soyokaze_websocket_deflate`) |
| `TrustedProxies(fields=ForwardingFields.X_FORWARDED)` | `TrustedProxies { fields, .. }` | Set through `soyokaze_trusted_proxies_set_fields` on the opaque handle, as `max_hops` is, so the handle's layout stays private |
| `Request.interim` is a function called with each interim `Response`; there is no `Interim` class | `Request::interim: Option<Interim>`, made with `Interim::hook(f)` or `Interim::channel()` | The C ABI takes a callback (`soyokaze_message_set_interim_callback`); a Python request is turned into a native message only when sent (`Message.from_request`), so a server's own `Interim` never reaches it. The callback is a number looked up by one static trampoline (`InterimHooks`), so a late call from a library thread after the request is gone finds nothing rather than a freed ctypes function. The number leads to the request, held weakly, and only the request holds the function: a registry of functions would keep for ever a request its own function refers to, and would need a lock that the collector can come back to on the same thread |
| `BodyStream.trailers`, an attribute | `BodySender::set_trailers` | Python's `BodyStream` owns its sender and feeds it itself; the attribute is handed to it as the source ends (or at once, when given up front). `BodySender.set_trailers` exists as well |
| No `soyokaze.blocking` | `soyokaze::blocking` | The package is `asyncio` throughout, and C calls already block; a second, synchronous Python API would double the surface for what `asyncio.run` gives |

Names the crate exports at its root and the package does not are listed, with
the reason, in `NOT_EXPORTED` in `test_rust_parity.py`; the test fails when the
crate gains a root name the package neither exports nor lists.

Anything else that differs is a bug in the binding; fix the binding.

## Standalone parsers for a client

The ABI binds the crate's parsers that a client built on its own sockets needs:
`helpers::md5` and `helpers::sha256` (shaped like `sha1`), `auth`, `proxy`,
`altsvc`, `sse`, and `cookies::BundledSuffixes`. In Python they are
`soyokaze.helpers.md5`, `soyokaze.helpers.sha256`, `soyokaze.auth`,
`soyokaze.proxy`, `soyokaze.altsvc`, `soyokaze.sse`, and
`soyokaze.cookies.BundledSuffixes`.

Choices made, and why:

- **`ProxyTunnel` is not bound.** Its `open`/`http`/`socks5` methods are `async`
  and work on a Rust `AsyncRead + AsyncWrite` stream. Binding them would mean
  either a second callback-driven I/O layer over a C socket or handing C a Rust
  stream type, and both are larger than what they would save. A C or Python
  client owns its socket; it needs the octets. `soyokaze_proxy_target_authority`
  and `soyokaze_proxy_authorization` give the pieces of a `CONNECT` request. The
  SOCKS5 encoding was considered too, but the crate exposes it only inside
  `ProxyTunnel`, and binding it would need new Rust API, which is out of the
  ABI's scope.
- **`EventStream::next_from` is not bound.** It reads from a Rust `Response`'s body. A C
  caller pushes octets with `soyokaze_event_stream_push` and pulls events with
  `soyokaze_event_stream_next_event`, which is the same loop.
- **`NoProxy` exposes only its count and `matches`.** Its entries are a Rust enum
  of names, addresses and CIDR blocks that no caller needs to walk. If one does,
  it can be added later.
- **A `Digest` comes only from `soyokaze_digest_from_challenge`.** Its fields are
  what the server sent; building one by hand has no use for a client.
- **Copies versus borrows.** Accessors on a handle return slices borrowed from it,
  as elsewhere in the ABI. `soyokaze_challenges_get` and
  `soyokaze_altsvc_cache_lookup` return owned copies: a challenge list is usually
  read once and freed, and a cache entry can be evicted by the next call.
  `soyokaze_proxy_environment_select` returns a borrow because the environment is
  not changed after it is built.
- **The lookup callback fills a borrowed slice.** It does not return an owned
  buffer, so the caller does not need the library's allocator. The value only has
  to stay valid until the callback returns, because the library copies it. A
  value that is not UTF-8 is read lossily, as `ProxyEnvironment::read` does with
  `var_os` and `to_string_lossy`. That way a stray byte reads as an unparsable proxy
  URL, which is then reported by name, rather than as an unset variable that
  would silently send the request direct.
- **The Alt-Svc cache reads `Instant::now()`.** The crate's `learn`, `lookup` and
  `prune` take a `now: Instant`, which has no C representation. A caller-supplied clock was not
  worth a second time type in the ABI.
- **Passwords cross the ABI.** `soyokaze_credentials_password` and
  `soyokaze_proxy_credentials_password` return them, since C has no other way to
  read a parsed proxy URL's password. They are kept out of every `Debug` and
  error rendering, and the Python `repr()` hides them.

## Adding or changing an ABI function

1. Implement it in `src/ffi/<module>.rs` next to its siblings, taking `Option<&T>` /
   `Option<&mut T>` / `Option<&mut MaybeUninit<T>>` wherever the signature allows, and
   writing `# Safety` for the rest. Every `unsafe` block needs a `SAFETY:` comment (the
   crate denies `clippy::undocumented_unsafe_blocks`).
2. Declare it in `include/soyokaze.h` in the matching section, with its ownership
   rules in a comment (who frees what, what is borrowed from what).
3. Declare it in `ports/python/src/soyokaze/ffi.py` and wrap it in the matching module.
4. Add it to `tests/ffi.rs` (declared as C sees it, raw pointers throughout) and, if it
   changes a convention, `tests/ffi.c`.
5. If it adds a field to a configuration struct: append at the end, make zero mean the
   default, update the `_default()` function, and mention the size change if needed.
6. Run `cargo test`, the C test, and `uv run pytest`.
