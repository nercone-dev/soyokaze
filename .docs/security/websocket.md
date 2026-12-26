# WebSocket

User-facing behavior: [docs/websocket.md](../../docs/websocket.md). The code is
`src/websocket.rs`; the tests are `tests/websocket.rs` and the Autobahn suite in CI.

## Cross-site WebSocket hijacking

A browser lets **any** page open a WebSocket to **any** server, with the user's cookies
attached. A server that authenticates a socket by cookie is therefore reachable by every
site the user visits, unless it checks `Origin` (RFC 6455 §10.2).

**Default: same-origin only.** `WebSocketLimits::origins` is
`Some(Origins::SAME_ORIGIN)`, so a handshake from a page on another host is answered
`403 Forbidden` (RFC 6455 §4.2.2) *after* `accept_websocket` returns `true`. No
configuration is needed to be safe; opening it up is the explicit act.

Same origin is `Handshake::same_origin`:

- The `Origin`'s host and port are compared with the request's `Host` (which also
  carries a received `:authority`), ignoring ASCII case, with a scheme-default port
  left out on either side.
- The scheme is compared **only when the request arrived over TLS**: a TLS request must
  come from an `https` page. A plaintext request may come from either, since a proxy
  that terminates TLS in front of the server hands an `https` page's request on as
  plaintext.
- An `Origin` that is absent, repeated, `null`, not an `http`/`https` origin, or a
  request without exactly one `Host`, is **never** the same origin.

`origin_allowed(headers, allowed, absent)` refuses more than one `Origin`: RFC 6454 §7.3
lets a user agent send only one, and there is no telling which the server should
believe.

A handshake with **no `Origin`** is accepted by default (`absent: true`). Browsers
always send one (RFC 6455 §4.1), so a handshake without comes from a non-browser client,
which can claim any origin anyway; the check protects browsers' users, not the server.
If a socket carries credentials some other way, authenticate in `accept_websocket`.

The allowed list is `&'static [&'static str]` so that `WebSocketLimits` stays a plain
`Copy` value copied wherever a connection is built. A list read at run time is leaked
once at startup with `Box::leak`.

C and Python expose this as one boolean (`websocket_any_origin`, default `false`),
which sets `origins = None` and leaves the checking to `accept_websocket`.

## Framing

Enforced in both directions, failing the connection with the matching close code:

| Rule | Code |
|---|---|
| A client **must** mask and a server **must not** (checked by the receiver against the peer's role) | 1002 |
| Masking keys come from BoringSSL's CSPRNG (`Frame::random`): they have to be unpredictable, since masking exists so a client cannot be tricked into putting attacker-chosen octets on the wire verbatim | |
| A reserved bit set that no agreed extension defines (RSV1 only with `permessage-deflate`, only on a message's first data frame), or a reserved opcode | 1002 |
| A control frame longer than 125 octets, or fragmented | 1002 |
| A 64-bit length with the high bit set | 1002 |
| Text not valid UTF-8 | 1007 |
| A close reason not valid UTF-8 | 1007 |
| A close code that may not appear on the wire (`CloseCode::permitted`) | 1002 |
| A message past `max_message_size`, compressed or once inflated | 1009 |
| More than `websocket_max_fragments` continuation frames in one message | `Error::Limit` |

Codes such as `1005` and `1006` stand for "no code was sent" and are never sent as one. A code is
permitted on the wire if it is a defined one, one of the IANA-registered `1012`–`1014`,
or in `3000`–`4999`.

### Fail early

- **A frame is refused on the strength of its header.** `Frame::declared_length` reads the
  declared length as soon as the length octets arrive, before the payload, so an
  oversized frame is refused without buffering it up to the limit first.
- **UTF-8 is validated incrementally**, octet by octet, across frames and within a frame
  still arriving, so text that stops being UTF-8 fails the connection at once (RFC 6455
  §8.1) and not only once the message is whole. That also bounds the work a malformed
  stream can cause.
- Fragmentation is the peer's choice, not the server's: the same payload delivered in a
  thousand pieces must not cost a thousand times the work. `benches/websocket.rs`
  measures it.

## Handshake

- HTTP/1.1: `GET` with `Upgrade`, `Connection`, `Sec-WebSocket-Version: 13` and a
  `Sec-WebSocket-Key` that is **sixteen base64-encoded octets** (checked). The answer's
  `Sec-WebSocket-Accept` is `base64(SHA-1(key + GUID))`, verified by the client.
- `Sec-WebSocket-Key`, `Sec-WebSocket-Version` (in a request, also over extended
  `CONNECT`) and `Sec-WebSocket-Accept` MUST NOT appear more than once (RFC 6455
  §11.3.1, §11.3.3, §11.3.5). A handshake that repeats one is refused even when the
  values agree (`Handshake::single`): reading only the first would let two parties
  in a chain read different keys out of the same request.
- HTTP/2 and HTTP/3: extended `CONNECT` (RFC 8441, RFC 9220) with `:protocol` naming
  `websocket`; no key.
- A handshake that does not check out is answered, and the connection goes on
  serving: `426 Upgrade Required` (with the `Sec-WebSocket-Version` to retry with) when it
  does not offer the version this end speaks, `400` when it does but is otherwise
  malformed, and `403` when it comes from an origin `origins` does not permit.
- The client generates its key from the CSPRNG and **verifies** the response: any
  status outside 2xx, an extension or subprotocol that was not offered, or a wrong
  accept token fails the handshake with `Error::Protocol`.
- Subprotocols: a server selects only from what it supports; a client fails the
  handshake if the server picks one it did not offer.

## Extensions

`permessage-deflate` (RFC 7692) is the one extension spoken. Nothing else is
offered or accepted; a client fails the handshake when a server answers with
anything it did not offer (§9.1).

### Why it was implemented

Many clients (every browser) offer it, and text-heavy traffic shrinks several
times over with it. Before, the crate refused every reserved bit, so a peer
that compressed against a server of this crate could not talk to it at all.
The cost and the risk below are why it is opt-in.

### Why it is off by default

- **Memory per connection.** A DEFLATE compressor with a 32 KiB window holds
  about 256 KiB, the decompressor about 40 KiB (plus up to 96 KiB of kept
  output, see BFINAL below), for as long as the connection
  lives with context takeover. A server holding many idle sockets would grow
  by gigabytes just from peers offering it. With
  `websocket_deflate_no_context_takeover` both are dropped after each message
  (about 45 KiB at rest), which is why `Limits::compact()` sets it.
- **Compression oracles.** A message that compresses a secret beside text an
  attacker chose leaks the secret through its size (CRIME, BREACH). With
  context takeover the window spans messages, so a secret sent once is
  exposed to every later attacker-chosen message on the connection. Whether
  that can happen depends on the application, so the application decides.

### Decisions in the implementation

- **The window is always 15 bits.** flate2's default API sets no other, and a
  smaller one is worth little (below). So the client never offers
  `client_max_window_bits` (offering it would let the server ask for fewer
  bits), and the server declines an offer whose `server_max_window_bits` is
  below 15 and goes on without the extension (§7.1.2.1 lets it decline). The
  zlib-rs backend flate2 is built with could take smaller windows; the memory
  they save `no_context_takeover` mostly gives already.
- **Negotiation is strict.** An offer with an unknown, repeated or invalid
  parameter is declined (§7.1); a response that names an extension not
  offered, has more than one `Sec-WebSocket-Extensions` field or element,
  carries an invalid parameter, or carries `client_max_window_bits` (never
  offered) fails the client's handshake. `server_no_context_takeover` asked
  for by a client is honoured; a client may always choose
  `client_no_context_takeover` itself.
- **Only whole messages are compressed.** `send_message`/`write` compress;
  `send` (frame by frame) never does, since a message's first frame carries
  RSV1 and the compressor's state would have to follow fragments sent by hand.
  `send` refuses a frame with a reserved bit set, so a caller cannot put RSV1
  on the wire without the compressor.
- **Reserved bits are checked against what was agreed.** RSV1 is accepted
  only when the extension was, only on the first frame of a text or binary
  message, never on a control frame or a continuation (§6.1); RSV2 and RSV3
  are always refused. Each fails the connection with 1002.
- **Decompression is bounded.** A message is inflated as it arrives, against
  what is left of `max_message_size`; one that would inflate past it fails
  the connection with 1009 before the excess is held. A compressed stream that
  stalls (no progress on input it has) is a 1002, and text that inflates to
  invalid UTF-8 is a 1007.
- **Ended streams are bounded apart from the size.** A peer can end a DEFLATE
  stream in two octets, and restarting replays up to 32 KiB of window, so a
  message may end 16 (`MessageInflater::RESTARTS`) and one more for each KiB it
  takes in and produces (`RESTART_COST`), counted over all its frames; past
  that it is a 1009. Charging each restart 32 KiB of `max_message_size` was the
  first design; it refused legal messages, every one with a `BFINAL` block when
  the limit was under 32 KiB and those near the limit otherwise.
- **Each message ends with a sync flush** whose `00 00 ff ff` is stripped
  (§7.2.1); an empty message is sent as one `00` octet. The receiver appends
  the four octets back (§7.2.2). A block with BFINAL set ends the DEFLATE
  stream (§7.2.3.4), but not the window: with context takeover the next
  message, or the rest of this one, may refer back into it (§7.2.2 keeps "the
  LZ77 sliding window" of the last message, whatever block ended it).
  `MessageInflater` keeps the last 32 KiB it produced (the farthest a
  DEFLATE back-reference reaches, RFC 1951 §2) and primes the restarted
  stream with them as one non-final stored block whose output is thrown
  away. `flate2::Decompress::set_dictionary` would be the direct route, but
  it exists only with some of flate2's backends, and the choice of backend
  should stay free (see [Content-coding settings](../architecture.md#content-coding-settings));
  a stored block is plain RFC 1951 that any decoder must handle the same way. Without context takeover the kept
  octets are dropped with the message.

Rejected alternatives: always on (memory and the oracle above, without the
application having asked), and a separate compression library or a
hand-written inflater (flate2 is already a dependency for `deflate`/`gzip`
content codings, and is fuzzed and widely used).

## Closing

- `close` sends one close frame at most, then waits `websocket_linger_timeout` for the
  peer's, so both ends agree the exchange ended; a peer that never answers cannot hold the
  connection open longer than that.
- A close the peer sends is echoed (through the reader's own writer), the transport is
  shut down for writing, and failures are swallowed since there is nobody to report them
  to.
- `CloseState` (shared between reader and writer halves) records whether a close has been
  sent or received, so either half can tell whether the closing handshake has begun
  without waiting for the other.
- After a protocol failure the connection is **failed** (`WebSocketReader::fail`): a close
  frame with the code goes out, and the transport is shut down. Nothing more is read.

## Tunnels over HTTP/2 and HTTP/3

Over HTTP/2 the whole connection becomes one tunnel's carrier; over HTTP/3 one stream is
tunnelled and the rest of the connection keeps serving. `tunnel_backlog` is how many
reads or writes a tunnel holds before it applies back pressure.

## Checking

- `tests/websocket.rs`: framing, masking, close handling, handshakes (all three
  versions), origins.
- Autobahn in `conformance.yml`: every case except 12.* and 13.* must end OK or
  INFORMATIONAL.
- `fuzz/corpus/*/ws-huge-length`: a huge declared length.
