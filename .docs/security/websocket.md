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
| A reserved bit set with no extension negotiated, or a reserved opcode | 1002 |
| A control frame longer than 125 octets, or fragmented | 1002 |
| A 64-bit length with the high bit set | 1002 |
| Text not valid UTF-8 | 1007 |
| A close reason not valid UTF-8 | 1007 |
| A close code that may not appear on the wire (`CloseCode::permitted`) | 1002 |
| A message past `max_message_size` | 1009 |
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

None are offered and none are accepted. permessage-deflate (RFC 7692) is not
implemented, so compression-ratio attacks against it do not apply; the Autobahn `12.*`
and `13.*` cases are excluded for that reason. If extensions are ever added, the
"reserved bit set with no extension negotiated" rule has to become "set and not
negotiated", and `max_decompressed_body_size`-style bounds must apply to message
decompression.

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
