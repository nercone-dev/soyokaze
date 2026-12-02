# WebSocket

WebSocket (RFC 6455) works over every version: an HTTP/1.1 `Upgrade`, or
extended `CONNECT` over HTTP/2 (RFC 8441) and HTTP/3 (RFC 9220). The socket
type is the same whichever was used. permessage-deflate is not implemented, and
a handshake answer that selects any extension is refused.

## Accepting

A `Handler` accepts a WebSocket in two steps: `accept_websocket(request)`
decides, and `on_websocket(websocket, request)` runs the socket. Upgrades are
refused by default, and a refused one reaches `on_request` like any other
request. `read()` returns the next whole message — text or binary — or nothing
once the socket has closed, and `write()` sends one:

```rust
use soyokaze::websocket::CloseCode;
use soyokaze::{Handler, Request, Response, WebSocketConnection};

struct Echo;

impl Handler for Echo {
    async fn on_request(&self, _request: Request) -> Response {
        Response::new(404)
    }

    async fn accept_websocket(&self, request: &Request) -> bool {
        request.path() == "/echo"
    }

    async fn on_websocket(&self, mut websocket: WebSocketConnection, _request: Request) {
        while let Ok(Some(message)) = websocket.read().await {
            if websocket.write(message).await.is_err() {
                break;
            }
        }

        websocket.close(CloseCode::Normal, "").await;
    }
}
```

```python
from soyokaze import Handler, Request, Response, WebSocketConnection

class Echo(Handler):
    async def on_request(self, request: Request) -> Response:
        return Response(404)

    async def accept_websocket(self, request: Request) -> bool:
        return request.path() == "/echo"

    async def on_websocket(self, websocket: WebSocketConnection, request: Request) -> None:
        while (message := await websocket.read()) is not None:
            await websocket.write(message)
```

A message is `WebSocketMessage::Text(String)` or `WebSocketMessage::Binary(Bytes)`
in Rust and `str` or `bytes` in Python. The frame-level calls
(`send_message(opcode, payload)`, `receive_message()`, `send(frame)`,
`receive()`) remain for code that needs the opcode or single frames.

`accept_websocket` is where to check the request's cookies and anything else
the application needs. Other sites' pages are already refused by default; see
[Restricting the origin](#restricting-the-origin). The socket is closed when
`on_websocket` returns, if it is not already.

In C, the handler is a `soyokaze_handler_t` whose `accept_websocket` and
`on_websocket` callbacks play the same parts; see
`examples/websocket_loopback.c`.

## Opening

```rust
let mut websocket = client.websocket("wss://example.com/chat").await?;
websocket.write("hello").await?;
let reply = websocket.read().await?;
websocket.close(CloseCode::Normal, "").await;
```

```python
websocket = await client.websocket("wss://example.com/chat")
await websocket.write("hello")
reply = await websocket.read()
await websocket.close(CloseCode.NORMAL, "")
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
- `close` waits up to `websocket_linger_timeout` (10 s) for the peer to answer the
  close.
- When one task closes (`writer.send_close`, or `close` in C and Python) while
  another is receiving, the receive returns the peer's answer as a close
  message. In Python, a receive still waiting when `close` returns is made to
  give up.
- A server socket that `Handler::on_websocket` returns without closing is
  closed then with 1000 and shut down. The peer's answering close is not
  waited for, since the handler took the receiving half with it.
- When the peer breaks the protocol, the socket sends the close code that names
  the fault before the receive returns its error: 1002 for broken framing or a
  forbidden close code, 1007 for text or a close reason that is not UTF-8, 1009
  for a message past the limits. The socket is then shut down, and a later
  `close` does nothing.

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
| `websocket_max_fragments` | 4096 frames per message |
| `websocket_linger_timeout` | 10 s |
| `read_timeout`, `write_timeout` | 30 s each; `write_timeout` applies to each frame |
| `origins` | `Origins::SAME_ORIGIN` (pages from the host the request was sent to) |
| `subprotocols` | none |

A server sets them by overriding `Handler::websocket_limits`. To pass on the
limits the server was configured with, convert them:
`config.limits.message.into()`.

## Restricting the origin

A browser lets any page open a WebSocket to any server, cookies included, and
sends the page's origin in `Origin` (RFC 6455 §10.2). Without a check, any
site a user visits can open a socket to your server as that user
(cross-site WebSocket hijacking).

**By default only the same origin is accepted.** A handshake whose `Origin`
is not the host it was sent to is answered `403 Forbidden`, even when
`accept_websocket` returned true. "The same origin" means:

- The origin's host and port equal the request's `Host` (or `:authority`),
  ignoring ASCII case; a port that is the scheme's default may be left out on
  either side.
- A request that arrived over TLS must come from an `https` page. One that
  arrived in plaintext may come from `http` or `https`, since a proxy that
  terminates TLS in front of the server passes an `https` page's request on
  as plaintext.
- A handshake without `Origin` comes from a non-browser client, which could
  claim any origin anyway, and is accepted.
- `null`, a repeated `Origin`, or a request without exactly one `Host` is
  never the same origin.

If the proxy in front of the server rewrites `Host`, the default refuses
every browser; list the public origin instead.

The check stops other sites' pages from using a user's cookies. It does not
stop DNS rebinding, where the attacker's own name points at your server, so
`Host` and `Origin` agree: a server that trusts the network position of its
clients (a tool on `localhost`, say) still has to check `Host` itself.

To admit other origins, set `WebSocketLimits::origins`:

```rust
use soyokaze::websocket::{Origins, WebSocketLimits};

impl soyokaze::Handler for Chat {
    fn websocket_limits(&self) -> WebSocketLimits {
        // The listed origins and the server's own; Origins::new(...) admits only the list.
        WebSocketLimits { origins: Some(Origins::with_same_origin(&["https://app.example"])), ..WebSocketLimits::default() }
    }
}
```

- List origins as browsers send them: scheme, host, and a port only when it is
  not the default. Matching ignores ASCII case. `null` accepts the opaque origin
  a sandboxed page sends.
- `Origins::absent` set to false refuses handshakes without `Origin` too.
- `origins: None` accepts any origin. Do that only when `accept_websocket`
  checks the origin itself, or when the socket trusts no cookie or other
  ambient credential.

In Python and C, the same default applies. A handler that is reached from
other origins sets `websocket_any_origin` (a class attribute on the Python
`Handler`, a field at the end of `soyokaze_handler_t`) and checks the origin
in `accept_websocket` with `Handshake.origin_allowed` /
`soyokaze_websocket_origin_allowed` and `Handshake.same_origin` /
`soyokaze_websocket_same_origin`; an upgrade it refuses reaches `on_request`,
which can answer `403`:

```python
class Chat(Handler):
    websocket_any_origin = True

    def accept_websocket(self, request):
        return Handshake.same_origin(request.headers, request.security.secure) or Handshake.origin_allowed(request.headers, ["https://app.example"], True)
```

## Subprotocols

`WebSocketLimits::subprotocols` lists the subprotocols this end speaks, most
preferred first (RFC 6455 §1.9). A client offers them all in
`Sec-WebSocket-Protocol` and fails the handshake if the server selects one it
did not offer (RFC 6455 §4.1). A server selects the first of its own list that
the client offered, or none. Both ends read the outcome from
`WebSocketConnection::subprotocol`. Names are compared exactly.

The C and Python handshake functions offer and select no subprotocol, so their
`verify_*_response` calls refuse an answer that names one.

## Refusals

A server answers a handshake it cannot accept with:

- 426 Upgrade Required and `Sec-WebSocket-Version: 13` when the request offers
  another WebSocket version, or none (RFC 6455 §4.2.2, §4.4);
- 400 Bad Request when it offers version 13 but is otherwise malformed, such as
  having no `Sec-WebSocket-Key` (RFC 6455 §4.2.1);
- 403 Forbidden for an origin `origins` does not permit.

## HTTP/2 and HTTP/3

A client sends the extended `CONNECT` only after the server's SETTINGS allow it
with `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 8441 §3, RFC 9220 §3). It waits up
to `read_timeout` for that, then fails with a protocol error (HTTP/2) or a
timeout (HTTP/3, when no SETTINGS arrived).
