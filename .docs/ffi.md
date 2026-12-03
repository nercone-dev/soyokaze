# The C ABI and the Python binding

The shared library built from the crate exports a C ABI (`src/ffi/`, declared in
`include/soyokaze.h`), and the Python package calls **only** that ABI through
`ctypes`. Python is deliberately a client of the C surface "the way any C caller
would reach it", which keeps the C ABI honest: anything Python can do, a C program
can do, and the Python test suite doubles as a test of the ABI.

User-facing description: [docs/c.md](../docs/c.md), [docs/python.md](../docs/python.md).

## Layout

`src/ffi/` mirrors the crate module for module: `types`, `errors`, `cookies`, `hsts`,
`responses`, `finalizer`, `websocket`, `tls`, `api/{client,server,common,gate,cluster}`,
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
non-zero, so `if (call())` works. `_INVALID` (an argument the boundary refuses) and
`_RUNTIME` (raised by the boundary itself, before the crate is reached) are the two
statuses with no crate `Error` variant behind them.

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

## The Python binding

`ports/python/src/soyokaze/` mirrors the crate's modules (`api/`, `codecs/`, `versions/`,
`cookies.py`, `tls.py`, ...), with `ffi.py` as the single place the ABI is declared
(mirroring `soyokaze.h`) and `library` as the loaded library.

### Making blocking calls async (`runtime.py`)

- A **`Runtime`** is the crate's half: the tokio runtime the library drives its own
  work on. Asyncio's loop is the caller's half. **`offload`** joins them: the blocking
  call runs on a worker thread (**`Threads`**), and the loop is handed back until it
  returns. This is sound because `ctypes` releases the GIL for the length of a foreign
  call.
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
| WebSocket has no `split()` | `split()` into reader/writer | The Python socket is full duplex already: per-direction ordering is built in |
| `websocket_any_origin: bool` | `WebSocketLimits::origins: Option<Origins>` | The ABI carries a boolean; a list of `'static` strings does not cross it |
| `ClientConfig` pool as three arguments | `pool: PoolLimits` | Flattened for the keyword-argument style |

Anything else that differs is a bug in the binding; fix the binding.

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
