# Server

A `Server` binds ports and hands each request it receives to a `Handler`.
Everything a server does is set in a `ServerConfig`; `Server::default()` takes
every default. The names below are the same in Rust and Python.

## Handlers

The simplest handler is a function that takes a `Request` and returns a
`Response`:

```rust
use soyokaze::{PlainTextResponse, Port, Request, Response, Server};

async fn hello(request: Request) -> Response {
    PlainTextResponse::new(format!("Hello, {}!", request.path()))
}

let handle = Server::default().serve(hello, &[Port::TCP(8080)]).await?;
```

```python
from soyokaze import PlainTextResponse, Port, Request, Response, Server

async def hello(request: Request) -> Response:
    return PlainTextResponse(f"Hello, {request.path()}!")

handle = await Server().serve(hello, [Port.TCP(8080)])
```

When a handler needs state, or speaks WebSocket, implement `Handler`. It has
three methods; only `on_request` must be written:

| Method | Default | What it does |
|---|---|---|
| `on_request(request)` | (required) | Answers one request with a `Response` |
| `accept_websocket(request)` | `false` | Whether to accept a WebSocket upgrade |
| `on_websocket(websocket, request)` | closes with `1011` | Runs one accepted WebSocket; see [WebSocket](websocket.md) |

```rust
use soyokaze::{Handler, JSONResponse, Request, Response};

struct Api {
    name: String,
}

impl Handler for Api {
    async fn on_request(&self, request: Request) -> Response {
        match request.path() {
            "/" => JSONResponse::new(format!(r#"{{"name":"{}"}}"#, self.name)),
            _ => Response::new(404),
        }
    }
}
```

```python
from soyokaze import Handler, JSONResponse, Request, Response

class Api(Handler):
    def __init__(self, name: str) -> None:
        self.name = name

    async def on_request(self, request: Request) -> Response:
        if request.path() == "/":
            return JSONResponse({"name": self.name})
        return Response(404)
```

Everything around `on_request` is the library's: reading requests off the
connection, framing each response in its request's version and stream,
keeping the connection open while it is reusable, and stopping when the server
closes. A handler is shared between every connection, so in Rust it takes
`&self` and must be `Send + Sync + 'static`. In Python each method may be a
coroutine or an ordinary function; a coroutine runs on the event loop
`serve` was awaited from.

A handler that fails answers with a bare `500` and never sends the error to
the peer: in Rust, a function handler may return `Result<Response, E>`; in
Python, a handler may raise (the traceback goes to stderr).

### Requests

| | Rust | Python |
|---|---|---|
| Method, target, version | `request.method`, `request.target`, `request.version` | the same attributes |
| Fields | `request.headers.get("accept")` | `request.headers.get("accept")`, `request.headers["accept"]` |
| Path and query | `request.path()`, `request.query()` | the same |
| Query parameters | `request.params()`, `request.param("q")` | the same |
| Cookies | `request.cookies().get("session")` | the same |
| Body | `request.bytes().await?`, `request.text().await?` (on a `mut` request) | `await request.bytes()`, `await request.text()`, `await request.json()` |
| Peer | `request.client`, `request.security` | the same |

`path()` is not percent-decoded, since `%2F` and `/` mean different things in
a path; `params()` decodes the query as a form (`+` is a space).

### Responses

| Type | Content-Type | Rust | Python |
|---|---|---|---|
| `Response` | none | `Response::new(204)` | `Response(204)` |
| `TextResponse` | as given | `TextResponse::new("text/csv; charset=utf-8", text)` | `TextResponse("text/csv; charset=utf-8", text)` |
| `PlainTextResponse` | `text/plain; charset=utf-8` | `PlainTextResponse::new("hi")` | `PlainTextResponse("hi")` |
| `HTMLResponse` | `text/html; charset=utf-8` | `HTMLResponse::new("<p>hi</p>")` | `HTMLResponse("<p>hi</p>")` |
| `MarkdownResponse` | `text/markdown; charset=utf-8` | `MarkdownResponse::new("# hi")` | `MarkdownResponse("# hi")` |
| `JSONResponse` | `application/json` | `JSONResponse::new(json_text)` | `JSONResponse(obj)` |
| `FileResponse` | from the extension | `FileResponse::new("index.html")` | `FileResponse("index.html")` |
| `RedirectResponse` | none; `307` | `RedirectResponse::new("/new")` | `RedirectResponse("/new")` |

Every one is an ordinary `Response` and can be adjusted further; the named
text responses are `TextResponse`s with their media type filled in. Another
status code is set with `with_status_code`. `with_header` appends; to replace a
field such as `Content-Type`, use `headers.set`:

```rust
PlainTextResponse::new("gone").with_status_code(410).with_header("cache-control", "no-store")
```

```python
PlainTextResponse("gone").with_status_code(410).with_header("cache-control", "no-store")
```

`response.set_cookie(&cookie)` adds a `Set-Cookie` field and
`response.delete_cookie(cookie)` one that removes the cookie. A body is not
compressed unless asked: `with_compression(Compression::Auto)` codes it in the
best coding the request's `Accept-Encoding` allows.

Rust's `JSONResponse::new` takes text that is already JSON, so that the crate
does not depend on a serializer; serialize with whichever one the program
uses. Python's takes the object.

### Files and streamed bodies

A body that is a file (`Body::File`, `FileResponse`, a `pathlib.Path` in
Python) or a stream (`Body::Stream`, `BodyStream` in Python) is never read
whole into memory. It is read a piece of at most `stream_chunk_size` octets
(64 KiB) at a time while the response is sent, and the peer's flow control
paces the reads, so serving a 10 GiB file costs about as much memory as
serving a 100 KiB one.

How the body is framed follows from what is known about it:

| Length | HTTP/1.1 | HTTP/1.0 peer | HTTP/2, HTTP/3 |
|---|---|---|---|
| Known (a file, or a stream given a length) | `Content-Length` | `Content-Length` | `content-length`, DATA frames |
| Unknown | `Transfer-Encoding: chunked` | closing the connection ends the body | DATA frames, the end of the stream ends the body |
| Coded (`with_compression`) | chunked | closing the connection | DATA frames |

A stream that fails, or ends before its declared length, never reaches the
peer as a complete message: an HTTP/1.1 connection is closed partway through
the body, and an HTTP/2 or HTTP/3 stream is reset with `INTERNAL_ERROR` while
the connection and its other streams carry on. (A close-delimited body to an
HTTP/1.0 peer cannot say that it was cut short; nothing in HTTP/1.0 can.)

A body produced over time — Server-Sent Events, a long report — is sent from
a channel. Each piece goes out as soon as it is produced: whenever the
producer has nothing ready, whatever is buffered (and, if the body is coded,
whatever the encoder holds) is flushed to the peer.

```rust
use soyokaze::{Body, BodyStream, Request, Response};

async fn events(_request: Request) -> Response {
    let (sender, stream) = BodyStream::channel(4, None);

    tokio::spawn(async move {
        for n in 0.. {
            // Err once the peer has gone away: stop producing.
            if sender.send(format!("data: {n}\n\n")).await.is_err() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    });

    Response::new(200).with_header("content-type", "text/event-stream").with_body(Body::Stream(stream))
}
```

```python
async def events(request):
    async def produce():
        n = 0
        while True:
            yield f"data: {n}\n\n".encode()
            n += 1
            await asyncio.sleep(1)

    return Response(200, headers={"content-type": "text/event-stream"}, body=BodyStream(produce(), None, BodyStream.CAPACITY))
```

`BodyStream::new(reader, length)` reads anything that implements
`tokio::io::AsyncRead`. Python's `BodyStream(source, length, capacity)` takes
an asynchronous iterable, an iterable of `bytes` or a binary file object, and
feeds it through a channel of `capacity` pieces (`BodyStream.CAPACITY` is 4);
its `BodySender` has the crate's `send` (awaited) and `blocking_send`. In C, `soyokaze_message_set_body_channel`
returns a sender that a thread of the caller's feeds with
`soyokaze_body_sender_send`. `BodySender::abort` (`soyokaze_body_sender_abort`)
cuts the body off so the peer sees it incomplete; dropping every sender ends
it normally.

A channel given a length never sends more than that length.
`BodySender::send` and `blocking_send` refuse a piece that would take the body
past it with `Error::Limit` and do not send it, so the producer always knows;
`soyokaze_body_sender_send` returns the limit status. In Python the piece
raises `LimitError` inside the stream's feeder, and the body is cut off there.
Once nothing will read the stream, `send` returns `Error::Closed`
(`ClosedError` in Python), and the Python feeder stops reading its source.

`Limits::send_timeout` (30 minutes by default) bounds the whole of one
response, streamed body included. Set it to zero on a server whose streams
are meant to stay open longer.

A connection answers its requests one at a time, so while a long streamed
response is going out, other requests on the same HTTP/2 or HTTP/3 connection
wait for it, and an HTTP/2 connection answers the peer's PINGs only between
pieces. Browsers put every request to an origin on one HTTP/2 connection, so
serve endless streams (Server-Sent Events) from an origin or port of their
own, or over HTTP/1.1, until this is lifted (see `.docs/open-issues.md`).

### Serving files

`FileResponse::new(path)` sends a file as it is. `FileResponse::serve(&request,
path)` (`await FileResponse.serve(request, path)` in Python,
`soyokaze_file_response_serve` in C) answers the way a static file server
does:

- `Content-Length`, `Last-Modified`, a strong `ETag` (made of the file's
  length and modification time) and `Accept-Ranges: bytes` on every answer.
- `If-None-Match` / `If-Modified-Since` give `304 Not Modified`, and
  `If-Match` / `If-Unmodified-Since` give `412 Precondition Failed`, evaluated
  in the order RFC 9110 §13.2.2 gives.
- One byte range in `Range` gives `206 Partial Content` with `Content-Range`,
  or `416 Range Not Satisfiable` when it starts past the end; `If-Range`
  falls back to the whole file once the file has changed. A request for
  several ranges is answered with the whole file, which RFC 9110 §14.2 allows
  and which keeps many tiny ranges from costing more than the file.
- `404` for a missing path or a directory, `403` for one that may not be
  read, `405` with `Allow: GET, HEAD` for any other method.

`serve` does not decide which paths may be served: join the request path onto
a directory yourself, after refusing `..` segments and anything else your
application must not expose.

### Concurrency

Over HTTP/2 and HTTP/3 every request on a connection is answered on a task of
its own: a slow handler, or a long streamed response such as Server-Sent
Events, holds up only its own stream. A WebSocket over HTTP/2 or HTTP/3
tunnels only its own stream, and the connection keeps serving the others.
HTTP/1.1 carries one exchange at a time, so its requests are answered in turn.

### Driving a connection yourself

`Handler::on_connection(self: Arc<Self>, connection)` is the loop described
above, and can be overridden in Rust to drive an `AnyConnection` directly with
`receive()` and `send()`, which carry the low-level `Message`. An override
must copy each request's `stream_id` onto its response, skip `Error::Stream`
(one stream failed; the connection carries on), and stop when `reusable()`
turns false; `connection.share()` hands out another handle to answer from
another task on HTTP/2 and HTTP/3. Most handlers never need this.

### Request bodies

A request is handed to the handler as soon as its field section has arrived.
A small body that arrived with it is already in memory; a larger one arrives
while the handler reads it, and the client is held back by flow control while
the handler does not. `request.bytes().await?` reads it in (the request must
be `mut`); `Message::next_body_piece` or `BodyStream::into_incoming` reads it
a piece at a time, and Python's `async for piece in request.body` does the
same. A body that the handler never reads is discarded, and over HTTP/2 the
client is asked to stop sending it once the response is complete.

A body that breaks a limit while it streams — longer than
`max_message_body_size`, say — is an error when it is read, and the
connection is closed (HTTP/1.1) or the stream reset (HTTP/2, HTTP/3). Over
HTTP/1.1 the server then answers the request itself, as it does a small body
refused before the handler sees it: `413` for a body past a limit, `400` for
one framed wrongly. Whatever the handler returns in that case is replaced
by the bare status, unless it is an error status (400–599) of its own, which
is sent as it is — return your own `413` with an explanation if you want one.
A response the handler sent before the body failed is not taken back.

A server never decodes a request body on its own. A request arrives with its
`Content-Encoding` intact; decode it in the handler when the decoded body is
wanted, with a limit that suits the endpoint (`Compression::decode`, or
`Message::decompress(limit)` on the low-level message). (A
client, by contrast, decodes responses automatically.) See
[Security](security.md#what-your-code-still-has-to-decide).

## Ports

A server listens on any number of `Port`s at once:

| Port | Carries |
|---|---|
| `Port::TCP(n)` | HTTP/1.1 and HTTP/2; TLS when the server has an identity, plaintext otherwise |
| `Port::QUIC(n)` | HTTP/3; needs an identity |
| `Port::UDS(path)` | HTTP/1.1 and HTTP/2 over a Unix domain socket, plaintext |

Each port offers the versions in `ServerConfig::versions` that its transport can
carry. On a TLS port the version is chosen by ALPN. On a plaintext port it is
chosen by looking at the first octets: the HTTP/2 connection preface selects
HTTP/2 (h2c with prior knowledge), anything else is read as HTTP/1.x.

A port of `0` lets the kernel choose; `ServerHandle::address()` returns what was
bound. TCP and QUIC ports bind to `ServerConfig::address`, which by default is
the IPv6 unspecified address with `IPV6_V6ONLY` cleared, so they accept IPv4 and
IPv6 on every interface. Set it to `127.0.0.1` or `::1` to serve loopback only.

To serve TLS and HTTP/3, give the server an identity (see [TLS](tls.md)):

```rust
use soyokaze::{Identity, Port, Server, ServerConfig};

let config = ServerConfig {
    identity: Some(Identity::new(vec![std::fs::read("cert.pem")?], std::fs::read("key.pem")?)),
    ..ServerConfig::default()
};
let server = Server::new(config);
let handle = server.serve(handler, &[Port::TCP(443), Port::QUIC(443)]).await?;
```

### QUIC ports

A QUIC port answers a new client with a Retry before it starts a handshake
(RFC 9000 §8.1): the client repeats its first packet with a token that proves
it can receive at the address it claims. This costs every new HTTP/3
connection one extra round trip, and in exchange a flood of packets with
forged source addresses — including one meant to make the server send
traffic at someone else — gets one small packet each and no handshake.
`ServerConfig::quic_retry` (default `true`; C `disable_quic_retry`, Python
`ServerConfig(quic_retry=...)`) turns this off where clients' addresses
cannot be forged, to save the round trip. Tokens are valid for
`Limits::handshake_timeout`.

Connections that have arrived but not yet been accepted wait in a queue of
`ServerLimits::backlog` (1024 by default), the same limit a TCP port passes to
`listen`; past it, new connections are dropped unanswered. Datagrams for one
connection that is not keeping up are dropped past 2048, and QUIC recovers
them as it would lost packets.

A packet for a connection the port had and has forgotten — closed by its
idle timeout while the client still uses it, say — is answered with a
Stateless Reset (RFC 9000 §10.3), so the client closes at once instead of
waiting out its own idle timeout. Each listener answers only connection IDs
it issued itself, under a key of its own: with `SO_REUSEPORT` a packet can
reach a worker other than the one holding its connection, and a reset from
there would close a live connection (RFC 9000 §21.11). A restarted server
has a new key, so its resets for the old process's connections are ignored
by clients.

### Unix sockets

A Unix socket is bound with mode `ServerConfig::uds_mode`, `0o660` by default:
the owner and the owner's group may connect, nobody else may. Put a reverse
proxy that runs as another user in that group. `0o666` lets every local user
in; `0` leaves the mode the process umask gives, which suits a socket kept in a
directory of its own.

The socket is created in a private directory beside the configured path, given
its mode there, and only then linked into place, so nobody can connect before
the mode is set and a planted link cannot redirect the mode change. A stale
socket file left by a crashed process is removed when nothing is listening on
it. Because of the temporary name, the path must be at least 20 octets shorter
than the platform limit (104 octets on macOS, 108 on Linux); with a `uds_mode`
of `0` the socket is bound at the path directly and this does not apply.

## Running on several cores

`Server::serve` runs on the current Tokio runtime and returns a
`ServerHandle` once every port is bound. `Server::run(handler, ports, workers)`
starts `workers` threads instead, each with its own runtime, and returns a
`Cluster` once every worker is ready, so a bind failure is reported there. In
Rust a `workers` of zero means one; in C and Python it means one per core
(`Cluster::cores()`).

With `ServerConfig::reuseport` on (the default) each worker opens its own
socket with `SO_REUSEPORT` and the kernel spreads connections between them.
That spreading happens on Linux; macOS hands every connection to one of the
sockets, so only one worker is busy. Turn `reuseport` off on macOS to have the
workers share one socket instead. A QUIC port needs `reuseport` to run on more
than one worker, since a QUIC connection's state lives on one worker.

A port that is the only socket on its port number (`serve`, or `run` with one
worker) is never opened with `SO_REUSEPORT`, whatever the setting says: it
would gain nothing, and on Linux it would let another process of the same user
bind the same port and take some of its connections.

Each worker thread gets an 8 MiB stack (`ServerLimits::worker_stack_size`),
since handlers run on it and deeply nested futures overflow the usual 2 MiB.

## Admission limits

`ServerConfig::limits` is a `ServerLimits`, which holds the per-connection
[`Limits`](limits.md) in `message` and the admission limits enforced when a
connection is accepted, before it negotiates:

| Field | Default | Meaning |
|---|---|---|
| `backlog` | 1024 | TCP listen backlog |
| `max_connections` | 4096 | Connections open at once, server-wide; 0 is unbounded |
| `max_connections_per_ip` | 256 | Connections open at once from one address; 0 is unbounded |
| `max_connection_rate` | none | `[(seconds, count), ...]`; every entry must hold |
| `max_connection_history` | 1024 | Addresses whose recent connections are remembered for the rate limit |

The limits are shared by every port and every worker of one server. An IPv6
peer is identified by its first `ServerConfig::ipv6_prefix` bits (64 by
default), since one host usually controls a whole /64.

The connection counts are bounded by default so that one peer cannot hold
every connection, silent ones included, and memory stays bounded. The
process's file descriptor limit (`ulimit -n`, commonly 1024 on Linux and 256
on macOS) still applies underneath; keep `max_connections` below it. 256 per
address is more than one browser ever opens (at most 6 per
host over HTTP/1.1, 256 in its whole pool), with room for dozens of users
behind one NAT. Raise it for a service many users reach through one address
(a large corporate proxy or carrier-grade NAT), and raise `max_connections`
on a machine sized for more; set either to 0 to lift it. Rates are not limited
unless `max_connection_rate` is set. Load tests from one address hit the
per-address ceiling first.

**Behind a reverse proxy or load balancer,** every connection comes from the
proxy's address, so the per-address ceiling caps the proxy at 256 upstream
connections, and requests past that fail at the proxy (nginx answers 502). Set
`max_connections_per_ip` to 0 there, or to what the proxy may open. A proxy
that connects over a Unix socket is not counted per address, but still counts
toward `max_connections`.

Other addresses that stand for many clients: the clients a NAT64 translator
in front of the server maps into `64:ff9b::/96` are counted by the IPv4
address they carry, as IPv4-mapped addresses are; link-local (`fe80::/64`)
and Teredo clients sharing a relay count as one /64.

`Limits::max_pending_handshakes` (256) and `Limits::handshake_timeout` (10 s)
bound connections that have been accepted but have not finished negotiating.

When `accept` fails because the process is out of a resource (for example file
descriptors), the server pauses for `ServerConfig::accept_backoff` (10 ms,
doubling up to 1 s) and keeps accepting; a port is never closed by a failed
accept.

## Shutting down

`ServerHandle::close(timeout)` (and `Cluster::close(timeout)`) stops every port
accepting, abandons handshakes still under way, and signals every connection to
finish:

- The request in progress is answered (over HTTP/1.x with
  `Connection: close`) and the connection closes. An idle keep-alive
  connection is closed at once; an HTTP/2 connection is sent `GOAWAY`.
- An `on_connection` override sees the signal through `Shutdown::current()`.
  `Shutdown::receive(&mut shutdown, &mut connection)` receives the next request
  unless the server is closing, and `Shutdown::conclude` marks a response as
  the last one. One that ignores the signal keeps its connection until it
  returns.
- `timeout` bounds the wait, in seconds; handlers still running when it passes
  are aborted. `None` waits for as long as it takes, which with a handler that
  never returns lasts as long as peers keep their connections, so pass a
  timeout unless every handler is known to finish.

Dropping a `ServerHandle` or `Cluster` without calling `close` leaves the server
running. `Cluster::close` blocks the calling thread, so do not call it from
inside an async task.

## Other settings

| Field | Default | Meaning |
|---|---|---|
| `versions` | HTTP/3, HTTP/2, HTTP/1.1 | Versions to offer; each port narrows this to its transport |
| `identity` | none | Certificate chain and key; see [TLS](tls.md) |
| `tls` | `TLSConfig::default()` | Cipher suites, groups, minimum version, tickets, early data |
| `ech` | none | Encrypted Client Hello keys |
| `hsts` | none | An `HSTSPolicy` to attach to every secure response |
| `ticket_rotation` | 48 hours | How long one session ticket key seals new tickets |
