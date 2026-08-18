# Server

A `Server` binds ports and hands each accepted connection to a `Handler`.
Everything a server does is set in a `ServerConfig`; `Server::default()` takes
every default.

## Handlers

`Handler` has three methods, all with defaults:

- `on_connection(connection)` runs one connection to completion. The default
  reads requests in a loop, answers each with a placeholder `200`, passes a
  valid WebSocket upgrade to `on_websocket`, answers an invalid upgrade with
  `426`, and stops when the server starts closing.
- `on_websocket(socket)` runs one accepted WebSocket. The default closes it
  with `1011`. See [WebSocket](websocket.md).
- `websocket_limits()` returns the ceilings a WebSocket accepted by this
  handler holds itself to. The default is `WebSocketLimits::default()`.

A handler is shared between every connection, so it takes `&self` and must be
`Send + Sync + 'static`.

The connection a handler receives is an `AnyConnection`, the same type for
HTTP/1.1, HTTP/2 and HTTP/3. Read requests with `receive()`, answer with
`send()`, and stop when `reusable()` turns false:

```rust
use soyokaze::Error;
use soyokaze::models::Message;
use soyokaze::protocol::base::{AnyConnection, Connection};

struct Greeter;

impl soyokaze::Handler for Greeter {
    async fn on_connection(&self, mut connection: AnyConnection) {
        loop {
            let request = match connection.receive().await {
                Ok(request) => request,
                // One stream failed; the connection's other streams carry on.
                Err(Error::Stream { .. }) => continue,
                Err(_) => break,
            };

            let mut response = Message::text("Hello!", connection.version());
            response.stream_id = request.stream_id;

            if connection.send(response).await.is_err() || !connection.reusable() {
                break;
            }
        }

        connection.close().await;
    }
}
```

Two rules a handler of your own must follow:

- **Copy the request's `stream_id` onto the response.** HTTP/2 and HTTP/3
  carry several requests at once on one connection, and the stream id is how a
  response is matched to its request. (The C and Python bindings do this for
  you.)
- **Do not end the connection on `Error::Stream`.** It means one stream failed
  (for example the peer reset it); the connection and its other streams are
  still usable. Skip it and keep receiving. Every other error ends the
  connection.

`Message::text`, `Message::html`, `Message::json` and `Message::redirect` build
common responses; `Message::response(status, version)` builds an empty one.

### Request bodies

A server never decodes a request body on its own. A request arrives with its
`Content-Encoding` intact; call `Message::decompress(limit)` in the handler
when the decoded body is wanted, with a limit that suits the endpoint. (A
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
| `max_connections` | 0 (unbounded) | Connections open at once, server-wide |
| `max_connections_per_ip` | 0 (unbounded) | Connections open at once from one address |
| `max_connection_rate` | none | `[(seconds, count), ...]`; every entry must hold |
| `max_connection_history` | 1024 | Addresses whose recent connections are remembered for the rate limit |

The limits are shared by every port and every worker of one server. An IPv6
peer is identified by its first `ServerConfig::ipv6_prefix` bits (64 by
default), since one host usually controls a whole /64. Nothing is limited by
default: a server limits only what it is asked to.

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

- The default handler answers the request in progress (over HTTP/1.x with
  `Connection: close`) and closes. An idle keep-alive connection is closed at
  once; an HTTP/2 connection is sent `GOAWAY`.
- A handler of your own sees the signal through `Shutdown::current()`.
  `Shutdown::receive(&mut shutdown, &mut connection)` receives the next request
  unless the server is closing, and `Shutdown::conclude` marks a response as
  the last one. A handler that ignores the signal keeps its connection until it
  returns.
- `timeout` bounds the wait, in seconds; handlers still running when it passes
  are aborted. `None` waits for as long as it takes, which with a handler that
  ignores the signal lasts as long as peers keep their connections, so pass a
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
