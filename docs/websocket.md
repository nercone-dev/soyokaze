# WebSocket

WebSocket (RFC 6455) works over every version: an HTTP/1.1 `Upgrade`, or
extended `CONNECT` over HTTP/2 (RFC 8441) and HTTP/3 (RFC 9220). The socket
type is the same whichever was used. permessage-deflate is not implemented, and
a handshake answer that selects any extension is refused.

## Accepting

The default `Handler::on_connection` hands every valid upgrade request to
`Handler::on_websocket`, and answers an invalid one with `426`. Override
`on_websocket` to run the socket:

```rust
use soyokaze::protocol::base::Transport;
use soyokaze::websocket::{CloseCode, WebSocketConnection};

struct Echo;

impl soyokaze::Handler for Echo {
    async fn on_websocket(&self, mut socket: WebSocketConnection<Box<dyn Transport>>) {
        while let Ok((opcode, payload)) = socket.receive_message().await {
            if socket.send_message(opcode, payload.to_vec()).await.is_err() {
                break;
            }
        }

        socket.close(CloseCode::Normal, "").await;
    }
}
```

A handler that overrides `on_connection` upgrades a request itself with
`Handshake::requested(&request)` and `Handshake::answer(connection, &request,
limits)`.

In Python, pass `on_websocket=` to `Server.serve` or `Server.run`; see
`python/examples/websocket_loopback.py`. In C, pass the WebSocket callback to
`soyokaze_server_serve`; see `examples/websocket_loopback.c`.

## Opening

```rust
let mut socket = client.websocket("wss://example.com/chat").await?;
socket.send_message(Opcode::Text, b"hello".to_vec()).await?;
let (opcode, payload) = socket.receive_message().await?;
socket.close(CloseCode::Normal, "").await;
```

`Client::websocket` applies HSTS to the URL, opens a connection as
[`Client::open`](client.md#which-version-is-used) does, and runs the handshake
that suits the negotiated version. `AnyConnection::open_websocket` does the
same on a connection you already hold.

## Full duplex

In Rust, `WebSocketConnection::split()` returns a `WebSocketReader` and a
`WebSocketWriter` for separate tasks; the writer can be cloned. The reader keeps
answering pings and echoing a close while another task sends. In C and Python a
send and a receive may run at the same time on one socket; two sends (or two
receives) wait for each other.

Frames are never interleaved: each send holds the connection's write lock for
one whole frame. A send that was cut off part-way through a frame (cancelled,
interrupted or timed out) is finished by the next send or close before anything
else goes out, so the peer never sees half a frame.

## Closing

- Only one close frame is ever sent, even when both ends close at once, and
  nothing is sent after it: a later `send` returns `Error::Closed`, and a ping
  that crosses the close is not answered.
- `close` waits up to `ws_linger_timeout` (10 s) for the peer to answer the
  close.
- When one task closes (`writer.send_close`, or `close()` in C and Python) while
  another is receiving, the receive returns the peer's answer as a close
  message. In Python, a receive still waiting when `close()` returns is made to
  give up.
- When the peer breaks the protocol, the socket sends the close code that names
  the fault before the receive returns its error: 1002 for broken framing or a
  forbidden close code, 1007 for text or a close reason that is not UTF-8, 1009
  for a message past the limits. The socket is then shut down, and a later
  `close()` does nothing.

## What is checked

- Frames RFC 6455 forbids are refused before anything is written: a control
  frame over 125 octets or fragmented, a close code that may not be sent (such
  as 1005), and a text message that is not UTF-8. The send returns a protocol
  error and the socket stays usable.
- Received text is checked as it arrives, fragment by fragment, so a message
  that stops being UTF-8 fails at once. A code point split across fragments is
  fine.

## Limits

`WebSocketLimits` holds a socket's ceilings. Its defaults come from
[`Limits`](limits.md):

| Field | Default |
|---|---|
| `max_message_size` | 64 MiB |
| `ws_max_fragments` | 4096 frames per message |
| `ws_linger_timeout` | 10 s |
| `read_timeout`, `write_timeout` | 30 s each; `write_timeout` applies to each frame |
| `origins` | `None` (any origin) |

A server sets them by overriding `Handler::websocket_limits`. To pass on the
limits the server was configured with, convert them:
`config.limits.message.into()`.

## Restricting the origin

A browser lets any page open a WebSocket to any server, and sends the page's
origin in `Origin` (RFC 6455 §10.2). If cross-site pages must not connect, set
`WebSocketLimits::origins`:

```rust
use soyokaze::websocket::{Origins, WebSocketLimits};

impl soyokaze::Handler for Chat {
    fn websocket_limits(&self) -> WebSocketLimits {
        WebSocketLimits { origins: Some(Origins::new(&["https://app.example"])), ..WebSocketLimits::default() }
    }
}
```

A handshake from any other origin is answered `403 Forbidden`.

- List origins as browsers send them: scheme, host, and a port only when it is
  not the default. Matching ignores ASCII case. `null` accepts the opaque origin
  a sandboxed page sends.
- A handshake without `Origin` comes from a non-browser client, which could
  claim any origin anyway. It is accepted unless `Origins::absent` is false.
- A handshake with more than one `Origin` is refused.

The default is no restriction.

The C and Python servers cannot restrict the origin yet: when a WebSocket
callback is given, `soyokaze_server_serve` / `Server.serve` accept every valid
upgrade before any of your code sees the request. Code that drives the
handshake itself can run the same check with
`soyokaze_websocket_origin_allowed` / `Handshake.origin_allowed` and build the
refusal with `soyokaze_websocket_forbidden` / `Handshake.forbidden`.
