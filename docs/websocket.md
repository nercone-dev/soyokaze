# WebSocket

WebSocket works over HTTP/1.1, HTTP/2 and HTTP/3, and your code is the same for
all three. The handshake differs by version and the framing does not:

| Version | Handshake | Transport |
|---|---|---|
| HTTP/1.1 | `Upgrade` | The connection's transport is given up outright |
| HTTP/2 | Extended `CONNECT` with `:protocol = websocket` | One stream is tunnelled; the rest of the connection keeps running |
| HTTP/3 | Extended `CONNECT` with `:protocol = websocket` | One stream is tunnelled; the rest of the connection keeps running |

You are handed a `WebSocketConnection` either way.

## Server

WebSockets are opted into per request through the `Handler`:

```rust
use soyokaze::websocket::CloseCode;
use soyokaze::{Handler, Request, Response, WebSocketConnection};

struct Echo;

impl Handler for Echo {
    async fn on_request(&self, _request: Request) -> Response {
        Response::new(404)
    }

    // Asked of every request that asks for an upgrade.
    async fn accept_websocket(&self, request: &Request) -> bool {
        request.path() == "/echo"
    }

    async fn on_websocket(&self, websocket: WebSocketConnection, _request: Request) {
        let mut websocket = websocket;

        while let Ok(Some(message)) = websocket.read().await {
            if websocket.write(message).await.is_err() {
                break;
            }
        }

        websocket.close(CloseCode::Normal, "").await;
    }
}
```

- `accept_websocket` is `false` by default, so a handler that does not mean to
  speak WebSocket never does. A refused upgrade goes to `on_request` like any
  other request (over HTTP/2 and HTTP/3 it arrives as a `CONNECT`).
- It is a future so the decision may look something up, a session for example.
  Authenticate here, before the upgrade.
- `request` in `on_websocket` is the request that asked for the socket, for its
  path, query and cookies.
- When `on_websocket` returns, the socket is closed if it is not already: a
  close frame `1000` is sent and the transport shut down for writing. Do not
  leave tasks using halves split off the socket behind; they stop working then.
- The default `on_websocket` closes with `1011`, since a handler that accepted a
  WebSocket without implementing it has nothing to say over it.

## Client

```rust
let mut websocket = Client::default().websocket("wss://example.com/echo").await?;
websocket.write("hello").await?;
let reply = websocket.read().await?;        // Option<WebSocketMessage>
websocket.close(CloseCode::Normal, "").await;
```

A server that speaks HTTP/2 or HTTP/3 but does not allow WebSocket over it is
dialled once more over HTTP/1.1; see [WebSocket in Client](client.md#websocket).

`ws` and `wss` URLs are used, and HSTS applies (`ws` is upgraded to `wss` for a
known host).

## Messages

`read()` returns `Ok(Some(message))`, or `Ok(None)` once the connection has
closed (a close from either end, and a connection already gone, both read as
`None`). A `WebSocketMessage` is `Text(String)` or `Binary(Bytes)`, and `write`
takes either, or a `&str`/`String`/bytes that converts. In Python they are `str`
and `bytes`.

Fragmented messages are reassembled for you, bounded by `max_message_size` and
`websocket_max_fragments`. `max_message_size` counts payload octets only, never
frame headers, so a message of exactly that size is received however its
octets arrive. Pings are answered and a close is echoed while
reading, so you do not handle control frames.

## Full duplex

`split()` parts a connection into a `WebSocketReader` and a `WebSocketWriter`,
so one task waits for messages while others send:

```rust
let (mut reader, writer) = websocket.split();
```

The writer can be cloned; every writer of one connection goes through the same
lock, so frames are never interleaved. The reader answers pings and echoes a
close through a writer of its own.

## Closing

`close(code, reason)` runs the closing handshake: it sends a close frame unless
one has gone out, then waits up to `websocket_linger_timeout` (10 s) for the
peer's, so both ends agree the exchange ended instead of the transport
vanishing. The reason is cut to what fits. The transport is shut down either way,
within `write_timeout`,
and failures are swallowed. Calling it again does nothing.

Close codes: `Normal` (1000), `GoingAway`, `ProtocolError`, `UnsupportedData`,
`InvalidPayload`, `PolicyViolation`, `MessageTooBig`, `MandatoryExtension`,
`InternalError`, and the rest of RFC 6455 §7.4. A code that may not appear on
the wire is refused.

## What is enforced

Framing is enforced in both directions: clients must mask and servers must not,
control frames must be short and unfragmented, text must be valid UTF-8, and
close codes must be ones that may appear on the wire. A peer that breaks them
gets a close with the matching code and the connection is failed.

## Origin checking (cross-site WebSocket hijacking)

By default **a handshake whose `Origin` is a page from another host is answered
`403 Forbidden`, even if `accept_websocket` returned true.** This is
`WebSocketLimits::origins = Some(Origins::SAME_ORIGIN)`: a page may open a socket
to the host that served it and to no other. A handshake with no `Origin` (not a
browser) is accepted by default; an `Origin` that is repeated is refused.

To accept other origins:

```rust
use soyokaze::websocket::{Origins, WebSocketLimits};

fn websocket_limits(&self) -> WebSocketLimits {
    WebSocketLimits {
        origins: Some(Origins::with_same_origin(&["https://app.example.com"])),
        ..WebSocketLimits::default()
    }
}
```

`Origins::new(&[...])` accepts exactly the list (the request's own host is not
added), and `origins: None` accepts any origin, in which case check it yourself
in `accept_websocket` with `Handshake::origin_allowed` / `Handshake::same_origin`.
Do that for any socket that trusts cookies.

The list is `'static` so `WebSocketLimits` stays a plain `Copy` value; one read
at run time is leaked once at startup with `Box::leak`.

Origin checking protects browser users; a non-browser client can claim any
origin.

## Subprotocols

`WebSocketLimits::subprotocols` lists the subprotocols this end speaks, most
preferred first. A client offers them all in `Sec-WebSocket-Protocol` and fails
the handshake if the server selects anything else; a server selects the first
the client offered. The result is `websocket.subprotocol()`.

## Limits

| Field | Default |
|---|---|
| `max_message_size` | 64 MiB |
| `websocket_max_fragments` | 4096 |
| `websocket_linger_timeout` | 10 s |
| `read_timeout` / `write_timeout` | 30 s |
| `read_chunk_size`, `idle_capacity` | 16 KiB, 64 KiB |
| `origins` | `Some(Origins::SAME_ORIGIN)` |
| `subprotocols` | none |

A `Limits` converts into `WebSocketLimits` (`self.config.limits.message.into()`),
so a handler that wants the server's configured ceilings passes them on from
`websocket_limits`. A server that does not override `websocket_limits` uses the
defaults above, not the `ServerConfig`'s.

## Compression (`permessage-deflate`)

`permessage-deflate` (RFC 7692) compresses each message with DEFLATE. It is
**off by default**, on both ends, and is turned on with
`Limits::websocket_deflate` (and so `WebSocketLimits::websocket_deflate`):

```rust
let limits = Limits { websocket_deflate: true, ..Limits::default() };
```

- A client offers it in `Sec-WebSocket-Extensions`; a server accepts the first
  offer it can honour. Neither end ever uses it unless both asked for it.
  `websocket.deflate()` says whether it was agreed and with what parameters
  (Python: `connection.deflate`, C: `soyokaze_websocket_deflate`).
- `write`/`send_message` compress whole text and binary messages. Frames sent
  one by one with `send` (fragments, control frames) are never compressed.
- A compressed message is inflated as it is read, and its inflated size is held
  to `max_message_size`: a message that inflates past it fails the connection
  with `1009 Message Too Big`, however small it was on the wire. One that ends
  far more DEFLATE streams (`BFINAL` blocks) than its size accounts for is
  refused the same way, since each costs work.
- `deflate_level` (0–9, 6 by default) sets how hard this end compresses.
- `websocket_deflate_no_context_takeover` makes each message compress on its
  own, without the window of the ones before. That costs ratio but releases the
  compressor's memory between messages, and is what `Limits::compact()` sets.

Why it is off by default:

- **Memory.** A connection that agreed keeps a compressor and a decompressor
  for its lifetime (about 300 KiB with context takeover, plus up to 96 KiB of
  decompressed output kept for a peer that ends a message with a final
  DEFLATE block; about 45 KiB at rest
  without). Ten thousand sockets that each agreed hold gigabytes.
- **Secrets.** Compressing a secret in the same message (or, with context
  takeover, the same connection) as text an attacker controls lets the
  attacker learn the secret from the compressed sizes (CRIME, BREACH). Only
  turn it on for traffic where that cannot happen, or with
  `websocket_deflate_no_context_takeover` and no secrets in messages that also
  carry attacker-chosen text.

Window sizes: the DEFLATE implementation this crate builds with always uses a
32 KiB window. So a client never offers `client_max_window_bits`, and a server
declines an offer that asks it to compress with a smaller window
(`server_max_window_bits` below 15); the connection then goes on without
compression. Any other extension is never offered or accepted.
