# WebSocket: full duplex and the Origin check

How a WebSocket became usable from two tasks at once, and how a server can
refuse handshakes from other sites' pages. Why it was done this way, and what
was considered and not done. The code is in `src/websocket.rs`,
`src/ffi/websocket.rs` and `python/src/soyokaze/websocket.py`.

## Full duplex

### The problem

`WebSocketConnection::send` and `receive` both took `&mut self`. In Rust that
meant one task drove both directions; in C and Python every call on a socket
was serialised, so the most common pattern — task A awaits a message while
task B sends — deadlocked: B's send waited until something arrived for A,
which might be never. RFC 6455 is full duplex (§1.1, §5), so this was a defect
rather than a limitation.

### The design

`WebSocketConnection::split()` parts a connection into a `WebSocketReader`
and a `WebSocketWriter`. The unsplit `WebSocketConnection` is now just that
pair, and every method it had forwards to one of them, so its API and
behaviour are unchanged for existing callers.

- **The transport is split with `tokio::io::split`.** The transport is a
  `Box<dyn Transport>` that may be TCP, TLS, an HTTP/2 tunnel or an HTTP/3
  stream; only some of those have halves of their own, and none share an
  interface for it. `tokio::io::split` works for all of them. Its cost is a
  short lock taken inside each `poll_read`/`poll_write`, never held across an
  `await`.
- **The writer is a `FrameSink` behind a `tokio::sync::Mutex`, in an `Arc`.**
  `WebSocketWriter` is `Clone`; every clone sends through the same lock, and
  the lock is held for one whole frame, so frames from different tasks are
  never interleaved (RFC 6455 §5.4 lets control frames sit *between* the
  fragments of a message, never inside a frame).
- **The reader holds a writer clone of its own.** That is how it answers a
  ping and echoes a close while another task is sending: it waits for the
  frame in progress to finish, then writes its own.
- **`CloseState`** (two atomics: close sent, close received) is shared by
  both halves, so `closing()` can be read from either without waiting for a
  lock — the C `soyokaze_websocket_closing` relies on that.

Rejected:

- **A channel to a writer task.** The task would own the write half and
  serialise frames, but every send would then need a spawned task per socket
  (and a runtime to spawn it on), would lose the error of the write it caused
  (the caller only learns the frame was queued), and would need a bounded
  queue to keep back-pressure. The mutex gives all of that for free.
- **Two independent halves with no shared writer** (the reader returning
  pings to the caller to answer). Every caller would have to remember to
  answer pings and echo the close, and in C and Python the receive and the
  send would then have to coordinate across threads — the very thing being
  removed.
- **Keeping `&mut self` and documenting the deadlock.** That was the previous
  state; see `ffi.md`.

### Frames are atomic, even when a send is cut off

A send can be dropped part-way — cancelled by `select!`, by the FFI
`Interrupt`, by a timeout — while another task goes on using the socket. Half
a frame on the wire would make the peer read the next frame's octets as the
rest of it.

`FrameSink` encodes a frame into a buffer it keeps (`begin`) and writes it
from there (`finish`), counting the octets that went out. A write that is cut
off leaves the rest in the buffer, and the next holder of the sink — any
send, close, or reply — finishes it before beginning anything else. So the
wire always carries whole frames, and a cancelled send costs nothing but its
own frame going out a little later. Only a transport that *failed* (an I/O
error) leaves the sink refusing everything with `Error::Closed`.

The first version of this change marked the sink *broken* on any cut-off
write instead. A review showed what that cost: a receive cancelled while it
wrote a pong (`wait_for` around `receive_message`, a C
`soyokaze_websocket_interrupt_receive`) broke sending too, against the
documented promise that the other direction carries on; and every ping after
that made the receive fail. Resuming keeps both directions independent.

Rejected: spawning replies on the runtime so cancellation cannot cut them
(the writer is generic over its transport and would need `'static + Send`
and a runtime handle, and a spawned write still has to be ordered against
the application's), and a dedicated writer task (see above).

### Frames are checked on the way out

`Frame::verify_outgoing`, run by `FrameSink::begin`, refuses with
`Error::Protocol` what RFC 6455 forbids an endpoint to send and the module
documentation promised to enforce in both directions: a control frame that is
fragmented or over 125 octets (§5.5), a close payload that fails
`Frame::verify_close` (§5.5.1, §7.4 — 1005, 1006 and 1015 are never sent), and
a whole text message in one frame that is not UTF-8 (§5.6). A text frame that
is one fragment of a message is not checked: alone, it may end inside a code
point, and tracking the sender's fragments would make the writer stateful for
the sake of the caller's own data. A refused frame never reaches the wire and
a refused close does not begin the closing handshake.

### Replies owed by the receiver

A receiver that takes a ping or a close off the wire owes a pong (§5.5.2) or
a close echo (§5.5.1). The debt is written down in `Replies` (behind a plain
`std::sync::Mutex`, held only to read or change it) *before* anything is
awaited, so a receive cancelled while waiting loses nothing. It is paid by
`WebSocketWriter::settle`, which every holder of the sink runs first — finish
what is half-written, then each owed frame, taken only as it is begun.

The receiver sends with `try_flush_replies`: only if nobody else holds the
sink. Otherwise the holder pays after its own frame (`settle_left_over`, run
by every holder after letting go, which re-checks the debt and takes the sink
again if it is free). A receive therefore never waits behind a send stuck on
a peer that is not reading — which is what turned the HTTP/2 tunnel stall
below into a deadlock — and a failed or delayed reply is never the receive's
error: on a close, `receive_message` returns `(Close, payload)` whether or
not the echo went out. A later `close()` (Rust, C, Python) pays an owed echo
first and then sends nothing of its own, since the echo is this end's close.
Python's `__aexit__` and `finish()` therefore call the native close even when
the closing handshake has begun; it is a no-op once the socket is shut down.

### HTTP/2 tunnels relay each direction on its own

Found by the same review, by tracing the code. `H2Connection::drive` relays a
tunnel's octets through an in-memory duplex of `read_chunk_size` octets. It
used to `write_all` the peer's DATA into that duplex inside the branch that
had read the frame, without polling the branch that reads what the
application writes. With a full-duplex WebSocket on top: the receiving task
waits for the sink (to pong) while the sending task holds it, blocked on the
duplex towards the relay; the relay is blocked writing into the duplex
towards the receiving task, which is not reading. Deadlock.

`drive` now keeps the peer's octets in `outbound` and writes them in a
`select!` branch of their own, beside the branches reading frames and the
application's writes. Back pressure stays with HTTP/2 flow control: the
stream's body is drained — and its window replenished — only when `outbound`
is empty, so the peer can be at most one window ahead of the application and
nothing is buffered without bound. The HTTP/3 tunnel (`H3Stream`) already
uses separate bounded channels per direction and hands DATA over with
`try_send`, so it has no such cycle (a full channel resets the stream with
`EXCESSIVE_LOAD` instead, which is a separate matter).

### `write_timeout` is now enforced

`WebSocketLimits::write_timeout` existed but was never applied. Each frame
now gets `write_timeout` seconds (`Timeout::within`, so zero or a non-finite
value means no deadline, as everywhere else). A frame that times out is left
half-written and finished by the next holder of the sink, which is held to
the timeout in turn.

### The closing handshake

- Only one close frame is ever sent (`FrameSink::close_with` checks under the
  lock). The reader's echo and an application close racing each other used to
  be able to send two.
- After the close frame is begun nothing more is sent (RFC 6455 §5.5.1: no
  data frames after a Close). `send` returns `Error::Closed`; an owed pong is
  dropped. A ping that
  arrives after this end's close is not answered rather than failing the
  receive that is waiting for the peer's close.
- A close that arrives after this end sent one is the answer to it, and is
  not echoed.
- `WebSocketWriter::send_close` is only the sending half of the handshake;
  the reader returns the peer's answer from `receive_message`, or waits for it
  in `WebSocketReader::linger`. `WebSocketReader::close` (and the unsplit
  `close`) does both, then shuts the transport down, as before.
- `WebSocketLimits::linger()` turns `websocket_linger_timeout` into a `Duration`
  without panicking on a negative, NaN or infinite value
  (`Duration::from_secs_f64` panics on the latter two).

### C ABI

`WebSocket` holds `reader: tokio::sync::Mutex<SocketReader>`, the `writer`,
the cached `id`, and one `Interrupt` per direction. Every call reaches the
handle through `&WebSocket`, never `&mut`, so a send on one thread and a
receive on another never alias mutably; a compile-time assertion checks that
`WebSocket` is `Send + Sync`. Only `soyokaze_websocket_free` must have the
handle to itself. The previous `parts()` projection — which existed only to
keep `&mut connection` and `&interrupt` apart — is gone.

- `soyokaze_websocket_interrupt_send` / `_receive` give up one direction;
  `soyokaze_websocket_interrupt` does both, as before. Per direction, because
  cancelling a receive (a timeout around it, typically) should not stop the
  program from sending a close.
- `soyokaze_websocket_close` does not interrupt anything. It sends the close
  frame once a send in flight has finished, then waits — at most the linger
  timeout in all, *including* the wait for the reader lock — for the peer's
  answer. If a receive is running on another thread it holds the reader lock
  and takes the answer itself (returning opcode `0x8`); `linger` then sees
  `CloseState::received` and returns at once.

### Python

`WebSocketConnection` keeps `native` (the handle that frees the socket) and
adds two lanes, `sending` and `receiving`: `runtime.Handle`s over the same
pointer with no free function, used only for their FIFO tickets. A call is
offloaded with its lane as `exclusive` and `native` (plus the runtime) as
`shared`, so

- calls in one direction run one at a time in the order they were asked for;
- calls in different directions run at once;
- the socket is held by every call in flight and never freed under one (the
  promise `Handle` already kept).

The cancellation interrupt is routed through `native.interrupt`, which reads
the pointer under `native`'s guard, so it is never made on a freed socket
(lock order: lane guard, then native guard; nothing takes them the other way).

`close()` is queued on the sending lane (after the sends asked for before it)
and no longer interrupts a waiting receive first: that receive gets the
peer's answer to the close, which is what a task looping on
`receive_message` expects. Once the native close returns, any receive still
waiting is interrupted, so a peer that never answers cannot leave a task
hanging until the read timeout. `finish()` (the server callback's last word,
when the handler is done) still interrupts everything first, as before.

Rejected: one lane for both directions with a smarter scheduler (it is the
lock itself that must not be shared), and relying on the native locks alone
(a cancelled call that has not started could then only be cancelled by
interrupting the whole direction, including the call in flight).

The new C functions are declared in `websocket.py` rather than `ffi.py`
because this change did not own `ffi.py`; they belong beside the other
`soyokaze_websocket_*` declarations there.

## Failing the connection (RFC 6455 §7.1.7)

An Autobahn testsuite run found about fifty cases answered with the wrong
close code: on a protocol violation the reader returned `Error::Protocol`
without sending anything, and the handler then closed with 1000. RFC 6455
§7.1.7 has the endpoint that detects the fault *fail* the connection — send a
close frame naming it (§7.4.1) and drop the transport.

`WebSocketReader::fail(code, error)` does that and hands the error back: it
sends a close frame with `code` (unless one has gone out) and shuts the
transport down for writing, without waiting for the peer's answer. Every
violation `receive` and `receive_message` detect goes through it:

| Fault | Code |
|---|---|
| reserved bits or opcodes, a control frame over 125 octets or fragmented, a frame masked the wrong way, a continuation with no message, a message inside a message, a one-octet close payload, a close code that may not be sent | 1002 |
| text, or a close reason, that is not UTF-8 | 1007 |
| a frame or message past `max_message_size`, more fragments than `websocket_max_fragments` | 1009 |

A timeout, an I/O failure or the transport ending are not violations by the
peer, and send nothing. Once the transport is shut down (`CloseState::shut_down`),
`close()` — Rust, C and Python — does nothing, so a handler that closes with
1000 after an error does not overwrite the code, and does not wait out the
linger timeout on a peer that already broke the protocol.

The close code for a bad close payload comes from `Frame::verify_close`
itself, which returns `Err((CloseCode, Error))`: 1007 for a reason that is
not UTF-8, 1002 for everything else (a single octet, a code that may not be
sent — whatever follows it). `receive_message` used to work the code out by
reading the payload a second time, repeating the checks in a different order;
two copies of one rule are two chances for them to disagree.

Rejected: leaving it to the caller (each would have to map errors to codes,
and the Autobahn run shows the natural handler gets it wrong); a dedicated
error variant per fault (the code is decided where the fault is found, so
nothing above needs to tell them apart); lingering for the peer's close after
failing (§7.1.7 does not ask for it, and a peer that broke framing cannot be
read any further anyway).

### UTF-8 is checked as it arrives

RFC 6455 §8.1: an endpoint fails the connection *as soon as* text is not
valid UTF-8. The whole message used to be checked once reassembled, so a
message whose second fragment broke it was accepted until the last fragment
came (Autobahn 6.4.x "NON-STRICT"). `receive` now checks text — a `Text`
frame and the continuations of a text message — with a `UTF8Validator`:

- per frame, as each arrives;
- and within a frame still arriving: `FrameHead::peek` reads the header
  before the payload is whole, the newly arrived octets are copied into a
  reusable scratch buffer and unmasked there with `Frame::apply_mask_at`
  (the key rotated to the offset), and fed to the validator. The buffer itself
  is left masked, since `Frame::take` unmasks it when the frame is whole.

`UTF8Validator` carries up to three octets of a code point split at a
boundary; `std::str::from_utf8`'s `error_len()` tells "invalid" (`Some`) from
"incomplete at the end" (`None`). The standard library rejects at the first
octet that cannot lead to a valid sequence — `F4 90` (past U+10FFFF) and
`ED A0` (a surrogate) fail at their second octet — so failing is as early as
the encoding allows. `finish()` refuses text that ends mid-code-point.
Because the check lives in `receive`, raw-frame users get it too; text was
always required to be UTF-8.

### One way to read a whole frame

`Frame::take(&mut BytesMut)` is the only parser of a whole frame: it splits
the payload out of the buffer and unmasks it in place, with no copy.
`Frame::decode(&[u8])`, which copied the payload out of a slice, repeated
it line for line and was removed. Octets in a slice are read with
`FrameHead::decode`, which leaves the payload where it is (the C
`soyokaze_websocket_frame_decode` does that, unmasks one copy of the payload
for the caller, and kept its ABI — it used to copy the payload twice), or
copied into a `BytesMut` first (the tests and benchmarks).

Rejected: keeping both with a shared helper (still two entry points for one
job); keeping `decode` and dropping `take` (every receive would copy).

The message being reassembled is one `Option<(Opcode, BytesMut, usize)>` —
opcode, payload so far, frames so far — rather than the payload and a
separate `fragment_count` that had to be reset by hand in step with it.

Rejected: re-validating the reassembled buffer from the start on each
fragment (quadratic on many-fragment messages), and validating in place in
the receive buffer (it would have to be unmasked twice).

### `websocket_max_fragments` is `u32`

Autobahn 9.3.1 and 9.4.1 send 4 MiB in 64-octet fragments: 65 536 frames,
one more than a `u16` ceiling could ever allow. Refusing them with 1009 is a
legitimate answer (§10.4 lets an endpoint limit fragmentation), but a limit
that cannot be raised to fit a legitimate sender is a defect of the type,
not a policy. The field was first kept at `u16` to avoid an ABI change; once
that was accepted it was widened to `u32` in all four places — `Limits`
(`src/types.rs`), `WebSocketLimits`, the C mirrors `soyokaze_limits_t` and
`soyokaze_websocket_limits_t`, and the Python `ctypes` structures — with a
note in the header's conventions that a widened field moves the ones after
it.

The default stays 4096. The ceiling bounds per-fragment work a hostile peer
can cause (one header parse and one append per frame); memory is bounded by
`max_message_size` either way. `u64` was not chosen: four billion fragments
is already past any message size the crate can hold, and the narrower field
keeps the struct smaller.

## The Origin check

RFC 6455 §10.2: a browser sends the origin of the page that opened a socket,
and a server that relies on ambient credentials (cookies) must check it, or
any site can open a socket as the user (cross-site WebSocket hijacking).
§4.2.2 says to answer a refused origin with 403.

- `Handshake::origin_allowed(headers, allowed, absent)` is the check itself,
  usable on its own (and from C as `soyokaze_websocket_origin_allowed`). It
  takes the request's field section rather than a `Message`, so that it can
  be called on a `Request` inside `Handler::accept_websocket`.
- `Handler::accept_websocket(request)` decides, per request, whether an
  upgrade is accepted at all, and is `false` by default, so a handler that
  never meant to speak WebSocket never does. It is where an application checks
  `Origin` and cookies itself, in every language: the C handler struct
  (`soyokaze_handler_t`) carries an `accept_websocket` callback and the Python
  `Handler` the same method, which is what closed the gap that C and Python
  servers could not restrict the origin. See `.docs/api.md`.
- `Handshake::forbidden(request, version)` builds the 403, on the request's
  stream for HTTP/2 and HTTP/3.
- `Origins { allowed, absent, same_origin }` set as `WebSocketLimits::origins`
  is applied by `Handshake::answer` (403, and the connection keeps serving)
  and by `AnyConnection::accept_websocket` (403, then `Error::Protocol`). The
  default is `Origins::SAME_ORIGIN`; see "Same origin by default" below.

Choices:

- **Comparison** is of the whole serialised origin, ignoring ASCII case:
  RFC 6454 §6.2 serialises scheme and host in lower case, and §5 compares
  scheme, host and port. Default ports are not normalised — browsers omit
  them when serialising, so the list must too (`https://a.example`, not
  `https://a.example:443`).
- **More than one `Origin`** is refused: RFC 6454 §7.3 allows a user agent
  only one, and there is no telling which the server should believe.
- **No `Origin`** is accepted by default (`Origins::new`), configurable with
  `absent`. Browsers always send one (RFC 6455 §4.1 item 8); a client that
  does not is not a browser and could send any origin it liked, so refusing it
  adds no protection, while it would break non-browser clients.
- **`'static` list.** `WebSocketLimits` is `Copy`, and is copied where a
  connection is built (`src/ffi/api/server.rs` passes `self.limits` by
  value). A `Vec` or `Arc<[String]>` would end that. A list read at run time
  is leaked once at start-up. Rejected: a separate `accept_websocket_from`
  taking the list (every server loop would have to change to call it), and a
  callback (heavier, and not `Copy` either).
- The C `soyokaze_websocket_limits_t` does not carry the list: changing that
  struct would change the ABI and the Python mirror of it. C and Python
  servers get the same-origin default, and one that opts out with
  `websocket_any_origin` checks the origin in `accept_websocket` instead.

## Handshake and framing checks

All in `src/websocket.rs`.

- Close codes 1012–1014 (registered with IANA: Service Restart, Try Again
  Later, Bad Gateway) are accepted. Servers and proxies send them on a normal
  restart; rejecting them turned that into a protocol error.
- A frame whose header declares more than `max_message_size` (together with
  any pending fragments) is refused as soon as the length octets arrive, via
  `FrameHead::declared_length`, instead of after buffering up to the limit.
- `Handshake::refuse_extensions` fails a handshake whose answer selects an
  extension: none is offered and RSV bits are refused, so accepting one would
  only fail later (RFC 6455 §4.1 step 5).
- An HTTP/1.1 upgrade request must carry `Host` (RFC 6455 §4.2.1), and an
  extended CONNECT must offer `Sec-WebSocket-Version: 13` (RFC 8441 §5).

An `Origin` allowlist (`WebSocketLimits::origins`) was added later, at first
off by default since which origins are allowed is an application decision. It
is now same-origin by default; see "Same origin by default" below.

## Same origin by default

Before, `WebSocketLimits::origins` defaulted to `None`, so a server that
accepted WebSockets and trusted cookies was open to cross-site WebSocket
hijacking until someone configured an allowlist. Browsers protect `fetch`
without CORS by the same-origin policy, but not WebSocket (RFC 6455 §10.2
leaves the check to the server), so the library default was the weak point.
Now `WebSocketLimits::from(Limits)` (and so `WebSocketLimits::default()`)
sets `Some(Origins::SAME_ORIGIN)`: no list, `absent: true`,
`same_origin: true`.

`Handshake::same_origin(headers, secure)` decides "same":

- **Authority comparison.** The origin's text after `scheme://` against the
  request's `Host`, which also holds a received `:authority` (HTTP/2 and
  HTTP/3 decode it into `host`), ignoring ASCII case. A trailing `:443` /
  `:80` is dropped on each side by that side's scheme (the origin's own;
  the request's is `https` over TLS and, in plaintext, the origin's, because
  a TLS-terminating proxy may forward `Host: name:443`), because RFC 6454
  §6.2 omits the default port while a `Host` may carry it. A plaintext
  `Host: name:80` therefore does not match an `https` page.
- **DNS rebinding** is not covered: the attacker's name resolves to the
  server, so `Host` and `Origin` agree. No victim cookies are sent for the
  attacker's name, so cookie-based hijacking stays closed; servers that trust
  network position must check `Host`, as `docs/websocket.md` says.
- **Scheme only over TLS.** A request that arrived over TLS needs an `https`
  origin, closing the case of a plaintext page on the same host. A plaintext
  request accepts either, because a proxy that terminates TLS hands an
  `https` page's request on as plaintext; requiring `http` there would refuse
  every browser behind such a proxy, the most common deployment. Gorilla
  WebSocket's default `CheckOrigin` compares the host alone, for the same
  reason.
- **Refused shapes.** `null`, a non-`http(s)` scheme, a path, query, fragment
  or userinfo after the authority, a repeated `Origin`, and a request without
  exactly one `Host` are never the same origin. An absent `Origin` is not
  decided here; `absent` decides it, as before.
- **Combining.** `Origins::permits` is `origin_allowed(list) ||
  (same_origin && Handshake::same_origin(..))`. `Origins::new(list)` keeps
  `same_origin: false`, so an existing allowlist is not widened;
  `Origins::with_same_origin(list)` adds it.

C and Python servers get the same default through
`WebSocketLimits::from(Limits)`, which `soyokaze_server_serve`/`_run` pass to
the callback handler. `soyokaze_websocket_limits_t` cannot carry the policy
(see above), so the opt-out is `websocket_any_origin`, a field added at the
end of `soyokaze_handler_t` (zero keeps the default, as every later field
does) and a class attribute on the Python `Handler`. The check runs after
`accept_websocket` (it is in `Handshake::answer`), so a handler that opts out
does its own check there, with `soyokaze_websocket_same_origin` /
`Handshake.same_origin` and `soyokaze_websocket_origin_allowed`.

Considered and not done:

- **Comparing the scheme always.** Breaks every TLS-terminating proxy setup;
  see above.
- **Comparing against a configured public host** instead of `Host`. Needs
  configuration to work at all, which is what a default must not need. A
  proxy that rewrites `Host` is served by listing the public origin.
- **Refusing a missing `Origin`.** Adds no protection (a non-browser client
  can send any `Origin`) and breaks non-browser clients, as before.
- **Putting the flag on `soyokaze_server_config_t`.** The Rust `Server` takes
  WebSocket settings from the handler (`Handler::websocket_limits`), so the
  C handler struct is the symmetric place.

Open items are listed in `../open-issues.md`.

## The write buffer is given back (`FrameSink`)

`FrameSink::pending` grew to the largest frame ever sent and kept that
capacity for the life of the connection, while the read side already gave
memory back above `WebSocketLimits::idle_capacity`. A connection that sent one
large message therefore idled at that size for good.

**Change.** Once a frame is fully written and flushed, `finish` clears the
buffer and calls `Buffer::reclaim_octets` with the same `idle_capacity` the read
side uses (`FrameSink::with_idle_capacity`; `FrameSink::new` takes
`Limits::default().idle_capacity`). Nothing is done when `finish` is cancelled
or times out: the unwritten tail is still needed.

**Rejected.** A separate write-side limit: the read and write buffers are
sized by the same concern, and a second knob would only invite the two to
disagree.
