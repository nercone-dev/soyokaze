# Memory safety at the C ABI and in the Python bindings

This note records a set of memory-safety fixes to `src/ffi`, `include/soyokaze.h`
and `python/src/soyokaze`, what each one changed, and why it was done that way.
It is written for whoever next changes these layers: most of the rules below are
easy to break again by accident, and several of the obvious alternatives were
considered and rejected.

## The rules the C ABI now states

`src/ffi/mod.rs` and the header's convention list say:

1. A number that names no enumeration value is refused, wherever it appears —
   alone or inside an array or a struct. Nothing coming from C is ever held as a
   Rust enum until it has been read through a `from_code`/`parse` function.
2. A call taking a handle through a non-const pointer must not run alongside any
   other call on that handle; const calls may run together. Freeing a handle
   while a call on it runs is a use after free.
3. The single exception to 2 is an `_interrupt` call
   (`soyokaze_connection_interrupt`, `soyokaze_websocket_interrupt`), which may
   run from any thread while another call on the same handle is in flight.

The Python bindings are the main caller that has to keep rule 2, and
`soyokaze.runtime.Handle` is how they keep it (see below).

## Rust side

### Enums read from C (UB)

A Rust enum holding a value it has no variant for is undefined behaviour the
moment it is *created*, so checking it afterwards with `match` is too late.

- `Version::borrow_all` cast a `*const i32` array to `&[Version]`. It is replaced
  by `Version::read_all(*const i32, count) -> Option<Vec<Version>>`
  (`src/ffi/types.rs`), which reads each entry through `Version::from_code` and
  refuses the whole array if any entry names nothing. Used by
  `soyokaze_port_offers`, `soyokaze_alpn_wire/select/negotiated` and
  `soyokaze_quic_handshake_negotiated`. (`Version::parse_all`, which for a
  while delegated to it, has since been removed; `read_all` is the one reader.)
  Rejected: validating and then transmuting the slice. It saves one allocation
  but keeps a cast that is only sound because of a check two lines above it; the
  arrays are a handful of entries long.
- `soyokaze_h2_frame_type_streamed`, the `kind` field of
  `soyokaze_h2_frame_header_t` (`Header.kind`, now `i32`) and
  `soyokaze_h3_stream_kind_code` took the enum by value. They now take the number
  and read it through `Kind::parse`. The header keeps the enum type names: a C
  enum is `int`-sized, so the layout and ABI are unchanged and C callers need no
  edits. `soyokaze_h2_header_encode` returns an empty buffer for an unknown kind
  instead of silently encoding `DATA`.

### Frame lengths and varints (smuggling / panics)

- An HTTP/2 frame header has 24 bits of length (RFC 9113 §4.1). The core encoder
  writes `len as u32` and keeps only the low 24 bits, so a 16 MiB + 1 payload
  would go out with a length of 0 and its body would be parsed by the peer as
  further frames. Every `soyokaze_h2_frame_*` constructor that carries a payload
  now goes through `Frame::boxed(payload_len, ..)` (`src/ffi/versions/h2.rs`),
  which returns null past `Settings::MAXIMUM_FRAME_SIZE`, counting the fixed
  octets (`PUSH_PROMISE` +4, `GOAWAY` +8, `SETTINGS` 6 per pair).
  `soyokaze_h2_header_encode` refuses a `length` past 24 bits.
  **The core `Frame::encode_into` should also refuse** — the FFI check only
  covers frames built through the FFI.
- A QUIC varint holds at most 2^62-1 (RFC 9000 §16). `Varint::encode`
  `debug_assert`s that, so in a debug build any FFI caller could abort the
  process, and in release the top bits were silently overwritten.
  `soyokaze_varint_encode` now returns an empty buffer past the maximum, and the
  HTTP/3 frame constructors carrying numbers (`CANCEL_PUSH`, `SETTINGS`,
  `PUSH_PROMISE`, `GOAWAY`, `MAX_PUSH_ID`) return null
  (`Frame::boxed(numbers, ..)` in `src/ffi/versions/h3.rs`).

### Other reachable panics and double frees

- `soyokaze_qpack_encoder_queue` / `_decoder_queue` took ownership of each
  handle (`Box::from_raw`) while scanning, then returned `false` on finding a
  null — dropping the ones already taken, which the caller still owned and would
  free again. They now check every entry first and take nothing on refusal,
  which is what the documentation always promised.
- `soyokaze_h1_field_block_end` sliced `data[*searched..]`, panicking (and so
  aborting) when `searched > data_len`. A `searched` past the data cannot belong
  to it, so the search starts over from zero.
- `soyokaze_gate_new`, `soyokaze_h2_frame_settings` and
  `soyokaze_h3_frame_settings` ran `Vec::with_capacity(count)` before checking
  the pointer, so `(NULL, SIZE_MAX)` aborted on allocation. A null array now
  carries nothing whatever the count says, and the H2 count is bounded by what
  a frame can hold before anything is allocated.
- `soyokaze_headers_append_lowercase` reached a `debug_assert` on uppercase
  names; it now refuses them (a lookup could never find one anyway).
- `soyokaze_scan_holds_less` reached a `debug_assert` for `bound > 0x80`; it now
  marks nothing.
- `soyokaze_headers_with_capacity` was checked and found already safe: the core
  clamps to `Headers::MAXIMUM_CAPACITY`.

### Nullable callbacks

`OnRequest` crossed as a non-nullable `extern "C" fn`; a C caller passing `NULL`
created an invalid function pointer (UB). `soyokaze_server_serve` and
`soyokaze_server_run` take `Option<OnRequest>` and return `SOYOKAZE_INVALID` for
`NULL`. ABI is unchanged (`Option<fn>` is pointer-sized with null as `None`).

### Interrupting a call in flight

A blocking call holds its connection `&mut` for as long as it waits, so the
only way to make it give up from elsewhere must not touch the connection. The
handles therefore became small structs:

- `ConnectionHandle { connection: AnyConnection, interrupt: Interrupt }`
  (`src/ffi/api/client.rs`), replacing the bare `Box<AnyConnection>`;
- `WebSocket` gained an `interrupt: Interrupt` field (`src/ffi/websocket.rs`).

`Interrupt` (`src/ffi/mod.rs`) is an `AtomicBool` plus a `tokio::sync::Notify`.
`Interrupt::guard(work)` registers for notification *before* reading the flag
(no lost wake-up), then `select!`s the work against the notification; the
dropped work future is how the call gives up. Once raised the flag stays raised.

The fields are only ever reached apart, through raw-pointer place projections
(`ConnectionHandle::parts`, `::interrupt`, ...): the waiting call holds
`&mut (*h).connection`, the interrupting thread holds `&(*h).interrupt`, and
the two references never overlap. (A WebSocket handle no longer needs this:
every call takes `&WebSocket`, with each half behind its own lock; see
`websocket.md`.) **Never write
`handle.as_mut()` or `handle.as_ref()` on these types** — a reference to the
whole struct would overlap the other thread's and is undefined behaviour.

Rejected alternatives:
- a Python-only lock with no Rust-side cancellation: safe, but a `close()` or a
  cancelled task would then wait for the peer or for a read timeout before the
  connection could be released;
- interrupting by shutting down the socket underneath: not reachable without
  core changes, and not uniform across TCP/TLS/QUIC.

An interrupted connection may have stopped mid-message, so it is only fit to be
closed and freed; `soyokaze_connection_close` still runs on it.

### Knowing when a server's callbacks are done

A close under a deadline (`soyokaze_server_handle_close(.., timeout)`) can return
while callbacks queued with `spawn_blocking` are still running. A caller whose
callbacks are themselves freeable (ctypes thunks) needs to know when that has
ended. `CallbackHandler` now counts each callback with an `InFlight` guard,
created before `spawn_blocking` and dropped inside the closure after the C
function returns (or when an unrun closure is dropped), and
counts it twice: in the process-wide total `soyokaze_server_callbacks_in_flight()`
reports, and in a per-server `CallbackCount` (an `Arc<AtomicUsize>`) that the
handler and the handle share.

The per-server count is reached without changing the core `ServerHandle` or
`Cluster`: the FFI now hands out its own handle types, `CountedServerHandle`
and `CountedCluster` (`src/ffi/api/server.rs`, `cluster.rs`), each the core
handle plus its `Arc<CallbackCount>`. They stay opaque in the header
(`soyokaze_server_handle_t`, `soyokaze_cluster_t`), so the ABI of every
existing call is unchanged. Because a close consumes the handle but callbacks
may outlive the close, the count is reached through a separate reference:
`soyokaze_server_handle_callbacks` / `soyokaze_cluster_callbacks` return an
`Arc::into_raw` clone, read with `soyokaze_callback_count_in_flight` and
released with `soyokaze_callback_count_free`.

Rejected: changing `soyokaze_server_serve`/`_run` to take a caller-made counter
(an ABI break for every caller); keying counts by the `Server` pointer (a
freed and reallocated server would inherit another's count).

## Python side

### `runtime.Handle`

Every wrapper of a native handle that is used from worker threads
(`Message`, `Connection`, `WebSocketConnection`, `Client`, `Server`, `Runtime`)
now holds a `Handle` instead of a bare pointer. It keeps rule 2:

- `reserve()` is made on the caller's thread **when the call is asked for**, not
  when a worker starts it, and `settle()` when it ends. `release()` (what
  `__del__` calls) frees immediately if nothing is reserved, and otherwise the
  last `settle()` frees. So `del connection` while a receive is in flight is safe.
- A call that changes the handle gets a ticket at `reserve()` and waits in
  `turn(ticket)` for every earlier ticket. A plain `threading.Lock` was tried
  first and rejected: it is not FIFO, so `gather(send, send, receive, receive)`
  ran out of order. Every ticket must be `finish()`ed exactly once — including
  for a call that never starts (submission failed, or it was abandoned).
- `peek()` (what `.handle` properties use for synchronous calls on the loop
  thread) raises `InvalidError` while a changing call is queued or running,
  rather than blocking the event loop or racing the worker.
- `take()`/`consume()` detach the pointer for a consuming call; later use raises
  `InvalidError`.

`Handle.offload(call, exclusive=, shared=, owned=, interrupt=)` submits to the
pool itself and awaits through `asyncio.shield`, so cancelling the awaiting
task never cancels the concurrent future: the work always runs its `finally`
(settle, finish ticket, release owned handles). On cancellation a call that has
not started is marked abandoned and skipped; one that is running is
interrupted through `interrupt` when one was given. `owned` handles are for
arguments a call consumes (e.g. a message to send): they are taken from the
caller up front and freed afterwards unless the call consumed them, so an
abandoned send does not leak the message.

### State read without waiting

`Connection.version/role/id()/client()` and
`WebSocketConnection.role/id()/limits()` never change and are read once at
construction. `Connection.reusable()` and `WebSocketConnection.closing()` change
only during calls, so they are refreshed at the end of each call while it still
holds its turn, and read from that cache. This keeps `__aexit__` and similar
synchronous checks from ever waiting on, or racing, a call in flight.

### WebSocket full duplex

Done in the core: a WebSocket splits into a reader and a writer, and the C
handle holds the two behind separate locks, so a send and a receive run at
once and only same-direction calls wait for each other. The design and its
reasons are in `websocket.md`.

### Callback lifetime (`api.cluster.Callbacks`)

ctypes frees a callback's code when its `CFUNCTYPE` object is collected. The
callbacks lived only on `ServerHandle`/`Cluster`, so dropping the handle (which
the docs say leaves the server running) made the next request jump into freed
memory. `Callbacks.register()` now holds them (and the runtime the server runs
on) from before the server starts; `retire()` is called on the worker thread
*after* the native close has wholly returned — not when the awaiting task
resumes, which a cancellation can make happen earlier — and `prune()` drops
each retired entry once *its own* count reads zero (`Retained.idle`), so a
closed server's callbacks are released while another server is still busy.
`Server.serve`/`run` attach the count (`Callbacks.track`) on the worker thread
right after the native call succeeds; a server that failed to start never ran
a callback and is released at once.
A callback must never release its own entry: ctypes still uses the thunk after
the Python function returns.

### Smaller fixes

- `Headers` views borrowed from a `Message` hold no pointer: they ask the owner
  for one on every use (`Headers.borrowed(owner, section)`), so a view kept past
  `message.take()` raises `InvalidError` instead of reading freed memory.
- `Connection.open_websocket(limits=Limits())` passed `ctypes.byref` a non-ctypes
  object after detaching the connection, raising `TypeError` and leaking it.
  Arguments are now built first, and the handle is consumed inside the call.
- `Encoder.queue`/`Decoder.queue` (`codecs.qpack.Instructions.queue`) check
  every instruction (consumed, or listed twice) before handing any over, check
  the library's answer, and release the Python wrappers only on success.
- H2/H3 frame constructors raise `InvalidError` on a null return;
  `FrameHeader.encode` and `Varint.encode` raise on an empty one.
- `Text.from_verified_ascii[_lowercase]`, which skipped the UTF-8 check and
  made non-ASCII input UB, are gone from the library, the C ABI and Python
  alike; every `Text` constructor now checks (`from_utf8_lossy`,
  `from_ascii_lowercase`), so there is nothing left for a caller to get wrong.
- `Runtime` frees its native runtime on a thread of its own (dropping a runtime
  waits for its blocking callbacks, which may be waiting for the event loop the
  garbage collector is running on). `close()` joins that thread unless called
  on a thread running an event loop. A `WebSocketConnection` from a client now
  holds its `Runtime`, whose tokio handle it is driven on.

## Core changes made for the C ABI

- `crate::versions::h2::frames::FrameHeader::length_of` panics on a payload
  past 2^24-1 instead of truncating it, and `Varint::encode` checks its range
  in every build; the FFI wrappers refuse such input before either is reached.
- A WebSocket splits into read and write halves, which is what lets the C
  handle run a send and a receive at once; see `websocket.md`.

## Newer configuration fields (ABI)

`soyokaze_server_config_t` gained `address` (text slice), `ipv6_prefix`,
`accept_backoff_initial`, `accept_backoff_maximum` and `ticket_rotation`;
`soyokaze_client_config_t` gained `max_informational_responses`,
`request_timeout` and `connection_attempt_delay`; `soyokaze_tls_config_t`
gained `minimum_version` (the wire code). All are appended at the end, which
changes each struct's size: a C caller compiled against the old header and
linked against the new library would pass a struct too short for what the
library reads. This is a deliberate ABI change, stated in the header's
conventions; the crate is pre-1.0. To soften it:

- every new field reads **zero as its default** (an absent address binds every
  interface, prefix 0 is 64, zero pauses/periods/delays take their defaults,
  `max_informational_responses` 0 is 8, `minimum_version` 0 is TLS 1.2), so a
  caller that zero-initialises (`= {0}`), as `tests/ffi.c` does, keeps working
  once rebuilt;
- `soyokaze_server_config_default()` and `soyokaze_client_config_default()`
  were added beside the existing `soyokaze_tls_config_default()`, and the
  header asks callers to start from them.

The cost of "zero is default": the core's literal zero meanings — a prefix of
0 (every IPv6 peer one identity), an accept backoff of 0 (retry at once), an
attempt delay of 0 (start every attempt together), no 1xx allowed — are not
reachable from C. None of them is a setting a caller should want; Rust callers
still have them. Rejected: a version/size field at the head of each struct
(the struct-size convention of Win32) — more machinery for every caller than
a pre-1.0 library needs.

A bad address or a prefix past 128 makes `soyokaze_server_new` return NULL, as
an unknown version already did. Python's `ServerConfig`, `ClientConfig` and
`TLSConfig` take the same settings (`address`, `ipv6_prefix`,
`accept_backoff=(initial, maximum)`, `ticket_rotation`,
`max_informational_responses`, `request_timeout`, `connection_attempt_delay`,
`minimum_version`) and build their structs from the `_default()` calls.

## Graceful close through the callback handler

`CallbackHandler::on_connection` receives through `Shutdown::receive` and
finishes each response through `Shutdown::conclude`, like the core default
handler (`api.md`, "Graceful shutdown"), so
`soyokaze_server_handle_close(.., -1)` no longer waits on idle keep-alive
connections. A callback already running is still waited for (or abandoned
under a timeout); a C callback cannot be interrupted.

## Ownership, runtimes and cancellation (0.8)

- **One way to own a handle.** `ffi::Owned<T>` frees its box on drop, and
  `Owned::free` is what every `_free` function is. The callback handler
  carries a request, a socket and a handler's answer as `Owned`, so a closure
  that never runs — its runtime shut down first — frees them instead of
  leaking them, which a raw pointer carried across `spawn_blocking` did. A
  raw pointer is kept only for the caller's `context`, which the library does
  not own.
- **One way to finish a call.** `ErrorHandle::complete(out, error, result)`
  writes the result or reports the error, and `ErrorHandle::conclude` does
  the same for a call with no result; the ~30 copies of that match are gone.
- **A runtime is always `const`.** Every call takes `const soyokaze_runtime_t
  *`, and any number of calls may share one runtime at once. The header's
  rule that a non-const pointer means exclusive use is unchanged for every
  other handle; it was the runtime pointers that contradicted it, since
  Python and every realistic caller share one runtime across threads.
- **`soyokaze_server_handle_close` returns a status.** A null runtime or
  handle is refused with `SOYOKAZE_INVALID` and nothing is consumed. Before,
  a null runtime freed the handle without closing it, leaving a running
  server nobody could reach. `soyokaze_server_open` and
  `soyokaze_raw_socket_share` likewise refuse a null `out` before binding or
  duplicating anything, rather than closing what they made.
- **Layouts are checked.** `tests/ffi.rs` asserts the size, alignment and
  every field offset of each `#[repr(C)]` struct, and `tests/ffi.c` asserts
  the same numbers against the header at compile time, so a field added on
  one side only fails the build.
- **Python never leaks a result its caller stopped waiting for.** Every
  offloaded call wraps its own result on the worker thread, and
  `Handle.offload(..., abandon=)` hands a result produced after the awaiting
  task was cancelled to a cleanup that frees it (or closes a server or
  cluster). Before, a cancelled `Client.send`, `connect` or `Server.serve`
  left a native response, connection or running server behind.
- **Empty is not absent.** `Slice.of(b"")` points at a one-octet copy with
  length zero, so an empty value is no longer read as a missing one.
- **Bodies arriving as they are read.** `soyokaze_message_next_body_piece`
  takes one piece at a time on the caller's thread, waiting for it, and sets
  `*ended` at the end with the trailers on the message; see
  [streaming.md](../streaming.md#bindings).

## References in the signatures

Every `src/ffi` function used to take raw pointers and dereference them in
`unsafe` blocks: about 960 blocks, and every one of the 560 functions was an
`unsafe extern "C" fn`. Most of those blocks did nothing but turn a pointer the
caller had already promised was null-or-valid into a reference, so the places
where soundness actually depends on an argument were hard to find among them.
The ABI now states the promise in the Rust types instead.

### What changed

- **Arguments.** A handle the call only reads is `Option<&T>`, one it changes
  is `Option<&mut T>`. `Option<&T>` has the layout of `*const T` with null as
  `None` (guaranteed by the language), so the C declarations are unchanged.
- **Out parameters** are `Option<&mut MaybeUninit<T>>`, written with
  `MaybeUninit::write`. `error` is `Option<&mut MaybeUninit<*mut ErrorHandle>>`.
  The helpers `ErrorHandle::refuse/fail/complete/conclude` take that type, and
  the raw-pointer versions `ErrorHandle::raise/report` and
  `Limits::or_default` are gone.
- **Arrays** are read through `Slice::array(data, count)`, which returns
  `&[T]` and treats a null `data` as the empty array whatever `count` says
  (see "The array rule" below).
- **Safe functions.** A function whose parameters are all references,
  `Option`-references or plain values, and whose body has no `unsafe` left,
  is a safe `pub extern "C" fn` with no `# Safety` section: 498 functions now.
  276 remain `unsafe extern "C" fn`, each with a `# Safety` section saying
  what it needs.
- **Every remaining `unsafe` block has a `// SAFETY:` comment** saying why it
  is sound, enforced by `#![deny(clippy::undocumented_unsafe_blocks)]` at the
  top of `src/ffi/mod.rs` (an inner attribute there works and keeps the lint
  with the module; `src/lib.rs` is untouched). `unsafe impl Send/Sync` are
  covered by the same lint.
- `unsafe {` went from 960 to 406, `unsafe extern` from 560 to 276. Almost
  all that is left is `Slice::borrow`/`borrow_text` of a `(data, len)` octet
  run (≈230), `Owned::free`/`Box::from_raw` of a handle being freed or
  consumed (≈50), and the `ConnectionHandle`/`WebSocket` accessors (≈20).

### Why `MaybeUninit` for out parameters

C routinely passes an out parameter that points to uninitialised storage
(`soyokaze_buffer_t out; f(..., &out, ...)`). A `&mut T` must point to a valid
`T`: for `bool`, enums and references an uninitialised or arbitrary bit
pattern is undefined behaviour the moment the reference exists, and even for
plain integers the type would claim something the caller never promised.
`&mut MaybeUninit<T>` claims only "writable storage for a `T`", which is what
an out parameter is, and `MaybeUninit::write` writes without reading or
dropping the old contents. A function that reads its "out" parameter first
(`soyokaze_h1_field_block_end`'s `searched`) states that it must be
initialised.

### What stays raw, and why

- **Several out parameters of one type** (`soyokaze_h1_field_parse`,
  `_field_block_end`, `_chunk_parse_size`, `_chunk_decode`,
  `soyokaze_static_index_lookup`, `soyokaze_hpack_decoder_resolve`,
  `soyokaze_qpack_table_probe`, `_encoder_reference`, `_decoder_resolve`,
  `_encode`, `_encode_fields`, `soyokaze_civil_from_days`) and
  `soyokaze_message_move_body`. Nothing stops C from passing the same pointer
  for two of them (`f(..., &n, &n)`), and two `&mut` references to one place
  are undefined behaviour even if neither is used. Raw pointers written one
  after the other with `ptr::write` make that harmless. Out parameters of
  *different* types are converted: C passing one object as two unrelated
  types already breaks C's own aliasing rules. The header states the rule: an
  out parameter must not overlap anything else the call reads or writes, and
  two out parameters of the same type are the one exception.
- **`ConnectionHandle`.** A waiting call holds `&mut` to the connection while
  `soyokaze_connection_interrupt` reads the `Interrupt` beside it from another
  thread. A `&mut ConnectionHandle` (or `&ConnectionHandle`) to the whole
  struct would overlap the other thread's reference, so the handle stays
  `*mut`/`*const` and is only reached through `ConnectionHandle::parts`,
  `::connection` and `::interrupt`, which project to single fields (see
  "Interrupting a call in flight").
- **`WebSocket`.** Every call already takes `&WebSocket` (each half behind its
  own lock, every field `Sync`, checked at compile time in
  `src/ffi/websocket.rs`), so an `Option<&WebSocket>` signature would be
  sound. It stays raw, read through the one accessor `WebSocket::get`, to keep
  the two connection-like handles uniform; converting it later is safe and
  changes no ABI.
- **Handles being consumed or freed** (`*mut T` passed to `Box::from_raw`,
  `Owned::free`, `Arc::from_raw`), **octet runs** `(data, len)`, **arrays**
  `(pointer, count)`, and arrays written through `out.add(i)`: these are what
  `unsafe` is for, and each says so under `# Safety`.
- **Structs that carry raw pointers** (`Port`, `Field`, `ClientConfig`,
  `ServerConfig`, `ServerLimits`, `TLSConfig`, `ECHEntry`,
  `HandlerCallbacks`). A function taking one by reference stays `unsafe`: a
  safe Rust caller could build one with a dangling pointer, and the function
  would then dereference it. Whatever reads their pointers is an `unsafe fn`
  for the same reason (`Port::parse`, `Field::parse_all`, `TLSConfig::parse`,
  `ServerLimits::parse`, `ClientConfig::build`, `ServerConfig::build`,
  `CallbackHandler::of`).

### The array rule

`Slice::array` is the one way an array is read, and a null pointer is the
empty array whatever the count says. Before, each call decided for itself:
some refused `(NULL, n)`, some treated it as empty, and some could reach
`slice::from_raw_parts(NULL, n)`, which is undefined behaviour. One rule,
stated in `src/ffi/mod.rs` and the header, is easier to keep than a list of
exceptions. A call that needs at least one entry still refuses an empty
array. Behaviour that changed for `(NULL, n > 0)`:

- `Port::parse_all` (`soyokaze_server_serve`, `soyokaze_server_run`) used to
  refuse null; it is now the empty list. The core `Server::serve`/`run` refuse
  an empty port list with `Error::Invalid` (`Server::require_ports`), so both
  calls still return `SOYOKAZE_INVALID` and start nothing; `tests/ffi.rs`
  checks this for counts 0 and 3.
- `Version::read_all` (`soyokaze_port_offers`, `soyokaze_alpn_wire/select/
  negotiated`, `soyokaze_quic_handshake_negotiated`): an empty version list
  instead of `SOYOKAZE_INVALID`, so `_negotiated` now fails with
  `SOYOKAZE_VERSION` (nothing to agree on) instead.
- `Field::parse_all` (`soyokaze_hpack_encode`, `soyokaze_qpack_encode`):
  encodes an empty field section instead of refusing.
- `soyokaze_websocket_origin_allowed`: judged against an empty list of
  origins instead of refused.
- `soyokaze_qpack_encoder_queue` / `_decoder_queue`: queue nothing and
  return true instead of false.
- `soyokaze_identity_new(NULL, n, key)`: an identity with an empty
  certificate chain instead of NULL.
- `soyokaze_h2_frame_settings` / `soyokaze_h3_frame_settings`:
  `(non-NULL, 0)` and `(NULL, n)` are now both the empty list; the path that
  could reach `from_raw_parts(NULL, ..)` is gone.
- `soyokaze_cookiejar_learn(jar, url, NULL, n)`: learns nothing and returns
  true instead of false.

### Other behaviour changes

- `soyokaze_cookiejar_entry` with a null `storage` no longer writes `out`.
  The entry's slices point into the buffer handed back through `storage`;
  with nowhere to hand it, the buffer was freed before returning and `out`
  received dangling pointers. The call now only tests for the cookie.
- Out parameters that were already refused when null (`soyokaze_qpack_decode`,
  `soyokaze_qpack_encoder_set_max_capacity` / `_set_capacity_limit`,
  `soyokaze_message_next_body_piece`, `soyokaze_setcookie_build/parse`) are
  still refused; ones that were optional (`soyokaze_h2_header_decode`,
  `soyokaze_websocket_frame_head/decode`, `soyokaze_setcookie_max_age/age`,
  `soyokaze_qpack_decoder_on_encoder_instruction`) are still optional.

### Found in review

An independent review of the conversion found three things, all fixed:

- **An input pointing into the handle being changed.**
  `s = soyokaze_headers_get(h, "x"); soyokaze_headers_set(h, "x", s.data,
  s.len)` is a natural idiom, and it read freed memory: `Headers::set` dropped
  the old fields before it copied the value, so a heap value was freed under
  the copy (debug builds abort on the overlap check) and an inline one read the
  field shifted into its place. `Headers::set` now takes both arguments in
  before it changes anything. That alone does not make the call sound: with
  the handle arriving as `&mut`, any read through a pointer into it overlaps
  the reference. So the rule is now stated in the header and in
  `src/ffi/mod.rs`: text, octets and arrays passed in must not point into a
  handle the same call changes. Python always passes copies.
- **Two out parameters that are one C type on some platforms.**
  `soyokaze_varint_decode` and `soyokaze_integer_decode` write a `uint64_t`
  and a `size_t`, which are both `unsigned long` on LP64 Linux. The header lets
  two out parameters of one type share a pointer, so `f(d, n, &x, &x)` is valid
  C there, and two `Option<&mut MaybeUninit<_>>` to one place are undefined
  behaviour. Both are raw pointers again, written one after the other, and
  the rule now says "one C type as the platform sees it".
- **One pointer for both outputs of a QPACK encode.**
  `soyokaze_qpack_encode` / `_encode_fields` with `block == instructions` wrote
  the instructions over the block, losing (and leaking) a section the encoder
  had already counted as sent, and still returned true. They now refuse that
  before the encoder changes.

### Rejected alternatives

- **`&mut T` for out parameters**: undefined behaviour for uninitialised
  storage (above).
- **`Option<NonNull<T>>`**: has the same layout, but every use is still an
  `unsafe` dereference; it documents non-nullness, which these parameters do
  not have, and removes no `unsafe`.
- **Keeping every function `unsafe extern "C" fn`**: `unsafe` on a function
  that needs nothing from its caller beyond what its types say carries no
  information, and it hid the 276 that do. A Rust caller of a safe one no
  longer writes an `unsafe` block for it.
- **Converting the same-type out parameters too**, documenting "must not be
  the same pointer": the rule would sit in prose where the compiler cannot
  see it, and breaking it is undefined behaviour rather than a wrong answer;
  sequential raw writes cost nothing.
- **Converting `ConnectionHandle` to references**: unsound (above).
- **Putting the lint on `pub mod ffi` in `src/lib.rs`**: works equally, but
  the attribute belongs with the module it governs.

### Testing the C forms

The Rust tests call the functions as C does, with raw pointers. `tests/ffi.rs`
and `tests/fields.rs` declare the changed functions in a `mod c` as
`unsafe extern "C"` with their C types; `tests/cookies.rs` does the same for
the three jar calls it uses. They link against the same symbols, so a test
exercises exactly what a C caller reaches. `tests/ffi.c` builds against the
header and runs unchanged.
