# Server

A `Server` binds ports, accepts connections, negotiates a version on each, and
hands the requests to a `Handler`.

```rust
let handle = Server::new(config).serve(handler, &[Port::TCP(8080)]).await?;
// ...
handle.close(Some(30.0)).await;
```

`Server::default()` is `Server::new(ServerConfig::default())`.

## Ports

A `Port` names both where to listen and the transport, and the transport decides
which HTTP versions can run on it.

| Port | Transport | Versions carried |
|---|---|---|
| `Port::TCP(n)` | TCP | HTTP/1.0, HTTP/1.1, HTTP/2 |
| `Port::UDS(path)` | Unix domain socket | HTTP/1.0, HTTP/1.1, HTTP/2 |
| `Port::QUIC(n)` | UDP | HTTP/3 |

A port of `0` lets the kernel choose; `ServerHandle::address()` and `addresses()`
say what was bound.

Pass several ports to serve several transports at once. The usual public server
is `[Port::TCP(443), Port::QUIC(443)]` with an identity configured, so one
configuration answers HTTP/1.1, HTTP/2 and HTTP/3.

`serve` refuses an empty list of ports with `Error::Invalid`: a server that
listens nowhere can never be reached.

### How a version is chosen

- **TCP with TLS** (an `identity` is configured): by ALPN.
- **TCP without TLS:** the first octets decide. The HTTP/2 connection preface
  selects HTTP/2 with prior knowledge (h2c); anything else is read as HTTP/1.x.
- **QUIC:** by ALPN, which QUIC settles when the endpoint is stood up. A QUIC
  port therefore offers only the most preferred version it carries, rather than
  offering several and turning away whichever a peer picks.

`ServerConfig::versions` is the list to offer in order of preference; each port
narrows it to what it carries. A port that offers nothing is an error.

### Unix sockets

A Unix socket is created with mode `0o660` (`ServerConfig::uds_mode`): owner and
group may connect, nobody else. Put a reverse proxy that runs as another user in
the socket's group. `0o666` lets every local user talk to the server; `0`
leaves the mode the process umask gave. A stale socket file left by a previous
run is removed, and one a server still holds is not, however busy that server is.

## Handlers

```rust
pub trait Handler: Send + Sync + 'static {
    async fn on_request(&self, request: Request) -> Response;

    // Optional: WebSocket (see websocket.md)
    async fn accept_websocket(&self, request: &Request) -> bool { false }
    async fn on_websocket(&self, websocket: WebSocketConnection, request: Request) { /* closes 1011 */ }
    fn websocket_limits(&self) -> WebSocketLimits { WebSocketLimits::default() }

    // Optional: proxying UDP (RFC 9298; see "Proxying UDP" below)
    async fn accept_udp_proxy(&self, request: &Request) -> bool { false }
    fn udp_proxy_template(&self) -> UDPTemplate { UDPTemplate::default() }
    fn udp_proxy_limits(&self) -> Limits { Limits::default() }
    async fn on_udp_proxy(&self, proxy: UDPProxyRequest) { /* refuses 501 */ }

    // Optional: take over the whole connection
    async fn on_connection(self: Arc<Self>, connection: AnyConnection) { /* the default loop */ }
}
```

`on_request` is the one method to write. Everything around it is
`on_connection`'s job, which has a default that does it: it reads requests off
the connection, hands each to `on_request`, frames the response in the
request's version and stream, keeps the connection open while it is reusable,
and stops when the server closes.

- **Multiplexed connections (HTTP/2, HTTP/3)**: each request is answered on a
  task of its own, so a slow handler or a long streamed response holds up only
  its own stream. At most `max_concurrent_streams` are answered at once: a
  stream the client resets counts until its handler returns, so resetting
  streams does not buy more work. The next request waits.
- **HTTP/1.x** carries one exchange at a time, so requests on a connection are
  answered in turn.
- The response's version is replaced with the request's; you never set it.
- A failure confined to one stream is skipped and the connection carries on; any
  other failure ends the connection.
- A handler that panics ends only its own stream.

### Things a handler is protected from

- A response the connection cannot frame, such as a header value containing a
  line break, is **not sent at all**: the connection is closed instead, so
  nothing you copy into a header can split the response.
- A `2xx` answer to a `CONNECT` request that `on_request` answers would open
  a tunnel the server cannot run, so it is replaced with `501 Not
  Implemented`. A request to proxy UDP that `accept_udp_proxy` takes on goes
  to `on_udp_proxy` instead, which has a tunnel to offer.
- A function handler may use `?`: `Result<Response, E>` converts to a bare
  `500 Internal Server Error` on error. The error text is never sent to the
  peer.
- A status code outside 100 to 599 cannot be sent (RFC 9110 §15), and a
  client reads one as a `5xx`, so a response carrying one goes out as
  `500 Internal Server Error`, with its fields and body as they are.
- A `1xx` returned as the answer would leave the client waiting for the final
  response (RFC 9110 §15.2), so it goes out as a bare `500`. Interim responses
  are sent with `request.send_interim`.
- A `205 Reset Content` goes out with no content whatever the handler gave
  it (RFC 9110 §15.3.6 forbids content in one): HTTP/1.1 says
  `Content-Length: 0`, HTTP/2 and HTTP/3 end the stream with the fields.
- `Date` is added to a response that has none only while the clock reads a
  plausible time (after 1970, before the year 10000). RFC 9110 §6.6.1 has a
  server without a reasonable clock send no `Date` rather than a wrong one,
  which caches would take for the truth.
- Over HTTP/1.x, a request that said `Connection: close` is the last one the
  connection reads, even if the client pipelined more after it (RFC 9112
  §9.6), and the response to it says `close` beside whatever `Connection`
  options the handler set.
- Over HTTP/1.x, any answer to a `CONNECT` other than a `2xx` closes the
  connection and says `close` (RFC 9931 §8). A client that did not wait for
  the answer has already sent what it meant for the tunnel, which would
  otherwise be served as its next requests. This includes a `407`, so a client
  authenticating to a proxy connects again; HTTP/2 and HTTP/3 are not affected.

### Overriding `on_connection`

Only to drive the connection directly. Answer each request with
`connection.respond(&request, response)`, which frames the response in the
connection's version and sends it on the request's stream (HTTP/2 and HTTP/3
cannot match the two up without it), and receive with `Shutdown::receive`, which
gives up once the server starts closing:

```rust
use std::sync::Arc;
use soyokaze::{AnyConnection, Connection, Handler, PlainTextResponse, Request, Response, Shutdown};

struct Raw;

impl Handler for Raw {
    async fn on_request(&self, _request: Request) -> Response {
        PlainTextResponse::new("raw")
    }

    async fn on_connection(self: Arc<Self>, connection: AnyConnection) {
        let mut connection = connection;
        let mut shutdown = Shutdown::current();

        while let Some(Ok(request)) = Shutdown::receive(&mut shutdown, &mut connection).await {
            if connection.respond(&request, PlainTextResponse::new("raw")).await.is_err() || !connection.reusable() {
                break;
            }
        }

        connection.close().await;
    }
}
```

A receive given up part way (a `select!`, a timeout around it) may have taken in
part of a message. Over HTTP/1.x the connection is then fit only to be closed:
`reusable()` is `false` and the next receive fails with `Error::Closed`. One
given up before a message began can be repeated. A send that failed or was given
up part way likewise ends the connection: later sends fail with `Error::Closed`,
since the peer would read them as the rest of the first message.

Over HTTP/3 `close` returns once the client has acknowledged everything it was
sent, since nothing more is sent on a QUIC connection once it has closed; it gives
up on a client that acknowledges nothing for `write_timeout`. While a stream is
still being answered it returns as soon as the client has been told (`GOAWAY`), as
over HTTP/2, and the connection closes when the streams are done.

An override that ignores the signal cannot hold a close open: what is still
running when `shutdown_timeout` passes is aborted.

An override that only sometimes drives the connection itself hands the rest to
`Exchange::run(handler, connection)`, the default loop.

What the default loop does for you and an override has to do itself:

- sending `100 Continue` when a request that asked for it has its body read
  (see [Interim responses](#interim-responses-and-100-continue));
- telling an [observer](#observing-a-server) about each request (it is still
  told when the connection opens and closes);
- refusing a `2xx` to `CONNECT`.

#### CONNECT tunnels

The default loop has no tunnel to offer, so serving `CONNECT` (RFC 9110
§9.3.6) means overriding `on_connection`: send the `2xx`, then take the stream
under the exchange with `connection.into_transport(&mut request)`. That hands
back the transport and any octets that already arrived past the request,
which come first. A `CONNECT` whose request carried a body has it read or
dropped first; `connection.finish_request(&mut request)` waits for its end. Over HTTP/2 and HTTP/3 only the request's stream is taken
(call it on a `connection.share()` handle and keep serving the others);
over HTTP/1.x the whole connection is.

From C it is `soyokaze_connection_tunnel` and `soyokaze_tunnel_read`,
`_write` and `_shutdown`; from Python, `Connection.tunnel()` and the
`Tunnel` it returns. Both run the connection from a `handler.on_connection`
callback (`Handler.on_connection` in Python).

## Interim responses and 100-continue

A handler sends an informational (1xx) response ahead of its final one with
`request.send_interim(response)`, typically `103 Early Hints` (RFC 8297) so a
browser can start fetching what the page will need:

```rust
async fn page(request: Request) -> Response {
    let hint = Response::new(103).with_header("link", "</style.css>; rel=preload; as=style");
    let _ = request.send_interim(hint).await;
    HTMLResponse::new(render())
}
```

It waits until the interim response is written and returns `Ok(true)`.
`Ok(false)` means there is nowhere to send one: an HTTP/1.0 request, which must
not get a 1xx (RFC 9110 §15.2), or a request a server did not receive.
`101` and anything outside 1xx are refused with `Error::Invalid`, and sending
after the final response has gone fails with `Error::Closed`. A body or
trailers on the interim response are dropped.

`request.interim` is where `send_interim` sends; `Interim::post` sends
without waiting, and whatever is still queued when the handler returns goes
out before the final response. A handler that proxies the request through a
`Client` with `interim` left on it has the next hop's interim responses
posted there as they arrive, so they reach the client while the next hop is
still working (see [Client](client.md)). Pseudo-header fields a response
received over HTTP/2 or HTTP/3 still carries are taken off.

`100 Continue` is handled for you. A request with `Expect: 100-continue` is
not invited to send its body until the handler first reads it, so a handler
that answers `401` or `413` without reading never makes the client upload the
body (RFC 9110 §10.1.1). A handler that wants to send `100` earlier calls
`send_interim(Response::new(100))`; it is sent at most once either way.

## Forms

`request.form(&MultipartLimits::default())` reads the form a request carries,
`application/x-www-form-urlencoded` or `multipart/form-data` (RFC 7578),
whichever `Content-Type` says, and uses the body up:

```rust
async fn upload(mut request: Request) -> Response {
    let Ok(form) = request.form(&MultipartLimits::default()).await else {
        return Response::new(400);
    };
    let title = form.text("title").unwrap_or_default();
    let file = form.get("file").map(|field| (field.filename.clone(), field.value.len()));
    PlainTextResponse::new(format!("{title}: {file:?}"))
}
```

Every field is kept in order, repeats included (`form.get_all(name)`). A file
field has `filename` and `content_type`; its `value` is the content.
`MultipartLimits` bounds the number of parts (128), one part's header
section (8 KiB) and content (16 MiB), and the whole body (64 MiB); past any of
them the read fails with `Error::Limit`. A body that is neither kind, or does
not parse, fails with `Error::Protocol`.

The form is held in memory. For an upload too large for that, read the body
with `MultipartParser`: push each piece as it arrives and take
`MultipartEvent::Part(headers)`, `Data(piece)`, `PartEnd` and `End` as they
come; no part is ever held whole. `MultipartParser::boundary(content_type,
"form-data")` reads the boundary to make it with.

## Several ranges

`FileResponse::serve` answers a `Range` field with several ranges as
`206 Partial Content` of `multipart/byteranges` (RFC 9110 §14.6), one part per
range, each with its own `Content-Type` and `Content-Range`. Ranges that
overlap or come within 80 octets of each other are merged, so asking for the
same octets many times costs no more than asking once, and the parts are sent
in the order the request named the ranges, as §14.6 asks (a merged range takes
the place of the earliest range it absorbed). A non-zero suffix range of an
empty file (`bytes=-5` on zero octets) is satisfiable under §14.1.1 but selects
nothing a `Content-Range` can describe, so the empty file is sent whole as
`200`. `Range`, `If-Range`, `If-Modified-Since` and `If-Unmodified-Since` each
carry one value: one sent on more than one field line is ignored (§13.1.3,
§13.1.4), and an `If-Range` so sent never matches, so the whole file is sent. More than
16 ranges (`FileResponse::MAX_RANGES`; `serve_ranges` takes another number) is
ignored and the whole file is sent, as §14.2 allows. To read a `Range` field
yourself, `ByteRange::parse_set(value, size, max)` returns the ranges to send,
`Unsatisfiable` (answer `416`), or `Ignored`.

## Shutdown

`ServerHandle::close(timeout)`:

1. every port stops accepting at once, and handshakes still under way are
   abandoned;
2. every connection gets the shutdown signal. The default handler finishes the
   exchange in progress and closes: HTTP/1.x answers with `Connection: close`,
   HTTP/2 sends `GOAWAY`; a connection waiting for its next request stops
   waiting. Every open WebSocket is sent a close frame with `1001 Going Away`
   (RFC 6455 §7.4.1), so a handler reading it sees the peer's answer and
   returns;
3. it waits up to `timeout` seconds for connections already handed to the
   handler, then aborts the rest.

`None` takes `ServerConfig::shutdown_timeout`, 30 seconds by default (the grace
period Kubernetes gives a pod before killing it). `Some(0.0)` waits as long as
it takes, which with a handler that ignores the signal lasts as long as its
peers keep their connections open. **Dropping a `ServerHandle` does not stop the
server.**

A handler that runs long without reading (a WebSocket that only pushes, say)
can watch for the close itself: `Shutdown::current()` inside the handler, or
`handle.signal()` / `cluster.signal()` from outside, whose `signalled()` turns
true when closing starts. C has `soyokaze_server_handle_signal` and
`soyokaze_shutdown_signalled`; Python has `handle.signal().signalled()`.

## Several worker threads

```rust
let cluster = Server::new(config).run(handler, &[Port::TCP(8080)], 4)?;
// blocks, so not from async context:
cluster.close(Some(30.0));
```

`run` starts `workers` threads, each with its own runtime (`Cluster::cores()`
gives the machine's count). It returns after every worker reports ready, so a
bind failure surfaces from `run` and not in a thread nobody watches.

- With `reuseport` (the default) each worker binds the port itself and the
  kernel spreads connections between them. On Linux the kernel balances; **on
  macOS it hands every connection to one worker**, so the others sit idle. Set
  `ServerConfig::reuseport = false` there so the workers share one socket and all
  accept from it. Sharing costs more CPU per request than one busy worker, which
  is why it is not the default.
- Where reuseport cannot apply (a Unix socket, or reuseport off), the descriptor
  is duplicated and the workers accept from the one socket. A QUIC port with
  several workers needs reuseport.
- A socket that is the only one on its port (`bind`, `serve`, or `run` with one
  worker) never uses `SO_REUSEPORT`, whatever the configuration says. On Linux
  it would let any other process of the same user bind the same port and take a
  share of the connections.
- The admission gate is shared, so connection limits apply to the cluster as a
  whole.
- Each worker's runtime starts at most 512 threads for work that blocks
  (`spawn_blocking`, files, name lookups). `run_with` takes another number.
- What a handler left running on those threads is waited for only until the close's
  timeout. With no timeout the close waits for all of it.
- Handlers run on the worker's runtime, so every future they nest is polled on
  the worker's stack. `ServerLimits::worker_stack_size` is 8 MiB by default,
  more than the platform's typical thread default.

## Sockets opened elsewhere

```rust
// In the process that binds:
let socket = Server::new(config.clone()).open(&Port::UDS("/run/app.sock".into()))?;
// ... hand its descriptor to a child process, which takes it up:
let socket = RawSocket::from_descriptor(TransportKind::Stream, descriptor)?;
let handle = Server::new(config).adopt(handler, vec![socket]).await?;
```

`open` binds a port without serving it, and `adopt` serves sockets already
open, the way `serve` serves the ports it binds. Between the two the socket
can cross a process boundary: several processes can then accept from one
Unix socket, which cannot be bound twice, or from one TCP port without
`SO_REUSEPORT`; a parent can bind a privileged port before its children drop
privileges; a service manager can hand over a socket it opened.

- `RawSocket::from_descriptor(transport, descriptor)` (Unix only) checks the
  socket against what it is to carry instead of trusting the caller: a
  `Stream` socket must be a TCP or Unix stream socket, a `QUIC` one a UDP
  socket, and anything else is `Error::Invalid`. Whether it is a Unix or a TCP
  socket comes from its address family. A stream socket that is not listening
  is refused where the platform reports it (`SO_ACCEPTCONN`: Linux and FreeBSD
  do, macOS does not, and there accepting fails later instead).
- The descriptor is duplicated, so it stays the caller's to close. The copy is
  made non-blocking, and since the two share one open file description, so is
  the caller's.
- Each socket serves the port `RawSocket::target` names. The configuration's
  `address`, `reuseport` and `uds_mode` shape binding, so they do not apply to
  `adopt`; everything else does.
- An empty list is `Error::Invalid`, as `serve` refuses no ports.
- In C: `soyokaze_raw_socket_from_descriptor` and `soyokaze_server_adopt`,
  which borrows the sockets. In Python: `RawSocket.from_descriptor(transport,
  descriptor)` and `await server.adopt(handler, sockets)`.

## Configuration

Every field of `ServerConfig` has a working default.

| Field | Default | Meaning |
|---|---|---|
| `versions` | HTTP/3, HTTP/2, HTTP/1.1 | Versions to offer, in order of preference |
| `limits` | see below | Ceilings for the server and each connection |
| `identity` | none | Certificate chain and key; without it TCP is plaintext and QUIC unservable |
| `tls` | defaults | Cipher suites, groups, minimum version, tickets, early data. See [TLS](tls.md) |
| `ech` | none | Keys to offer Encrypted Client Hello with |
| `hsts` | none | `Strict-Transport-Security` policy attached to secure responses |
| `server_header` | `true` | adds `Server: Soyokaze` to a response whose handler set no `Server`; `false` leaves the field out (behind a reverse proxy, or to keep the software unnamed). A `Server` the handler sets is sent either way |
| `reuseport` | `true` | Whether a shared port uses `SO_REUSEPORT` |
| `uds_mode` | `0o660` | Mode of a Unix socket |
| `address` | `127.0.0.1` | Address TCP and QUIC bind to. `::` serves every interface over IPv4 and IPv6 (`IPV6_V6ONLY` is cleared), `0.0.0.0` every IPv4 one. QUIC answers from whichever address the client reached |
| `ipv6_prefix` | 64 | How many bits of an IPv6 address name one peer for per-address limits |
| `accept_backoff` | 10 ms to 1 s | Pause after an accept fails for want of a resource |
| `ticket_rotation` | 48 hours | How long one session-ticket key seals new tickets |
| `quic_retry` | `true` | Validate client addresses with a Retry before a QUIC handshake |
| `shutdown_timeout` | 30 s | How long `close(None)` lets connections finish before aborting them; 0 waits as long as they take |
| `client_auth` | none | Ask clients for a certificate (mutual TLS); see below |
| `server_names` | none | Identities chosen by the name the client asks for (SNI); see below |
| `proxy_protocol` | none | Read a PROXY protocol header on every TCP and Unix socket connection; see below |
| `observer` | none | Told of each connection and exchange; see below |

The default address is loopback so that a server started to try something out
is not reachable from the network by accident; a server meant to be reached
names its address. In a container, where the port is published from outside
the container's own network namespace, that means `::` or `0.0.0.0`.

`ServerLimits`:

| Field | Default | Meaning |
|---|---|---|
| `message` | [`Limits::default()`](limits.md) | Ceilings each connection holds itself to |
| `backlog` | 1024 | Listen backlog (TCP), or QUIC connections waiting to be accepted |
| `max_connections` | 4096 | Open connections at once; 0 is unbounded |
| `max_connections_per_ip` | 256 | Open connections per address; 0 is unbounded |
| `max_connection_rate` | none | `[(period in seconds, count)]`; every entry must hold |
| `max_connection_history` | 1024 | Addresses whose connection history is remembered |
| `worker_stack_size` | 8 MiB | Stack of a `run` worker thread |
| `max_pending_handshakes_per_ip` | 0 | Handshakes one address may have under way on one port; see [Admission control](#admission-control). 0 is a quarter of `max_pending_handshakes` (64) while `max_connections_per_ip` is set, and unbounded otherwise |

### Small memory

`ServerConfig::compact()` is the default configuration with
`ServerLimits::compact()`, for a server that has to fit in little memory:

| Field | Default | Compact | Why |
|---|---|---|---|
| `message` | `Limits::default()` | `Limits::compact()` | see [Limits](limits.md#compact-limits) |
| `backlog` | 1024 | 128 | Linux's `somaxconn` before 5.4; each queued connection holds kernel memory until it is accepted |
| `max_connections` | 4096 | 1024 | What bounds the server's memory in the end: each connection costs at least its idle state |
| `max_connections_per_ip` | 256 | 64 | A sixteenth of the ceiling, as in the default |
| `max_connection_history` | 1024 | 256 | Addresses remembered for rate limits |

`worker_stack_size` stays at 8 MiB: a smaller stack would overflow on
handlers that nest futures deeply, and the size is address space reserved, of
which only the pages touched take memory.

```rust
let config = ServerConfig { address: "::".parse().unwrap(), ..ServerConfig::compact() };
```

In C, `soyokaze_server_limits_compact()` fills the limits; in Python,
`ServerConfig.compact()` and `ServerLimits.compact()`.

### Behind a reverse proxy

Every connection then comes from the proxy's address, so the per-address ceiling
caps the proxy's upstream connections at 256. Set `max_connections_per_ip` to
zero, or to what the proxy may open. Keep `max_connections` below the process's
file-descriptor limit (`ulimit -n`); when accepts fail for want of descriptors the
port pauses (`accept_backoff`) and recovers once connections close.

`request.client` is the proxy's address. The client's own is in `Forwarded`
(RFC 7239) or `X-Forwarded-For`, which anyone can write, so they are read only
through a `TrustedProxies` naming the proxies you run behind:

```rust
let proxies = TrustedProxies::parse(&["10.0.0.0/8", "::1"])?;
let origin = proxies.origin(&request);
// origin.address, origin.port, origin.proto ("https"), origin.host, origin.hops
```

The fields are read from the nearest hop outward, and only as far as each hop
was added by a trusted proxy: the first address that is not one of them is the
client, and anything further out, which that client could have written, is
ignored. A peer that is not trusted is the client itself, whatever its fields
say.

Only the fields your proxies write are read: `X-Forwarded-For`,
`X-Forwarded-Proto` and `X-Forwarded-Host` by default (what nginx, HAProxy,
Envoy and most load balancers write), or `Forwarded` with
`fields: ForwardingFields::Forwarded` (Python `fields=ForwardingFields.FORWARDED`,
C `soyokaze_trusted_proxies_set_fields`). A proxy passes every other field
through as the client wrote it, so reading both would let a client outrank its
proxy. Only the nearest `max_hops` entries (32) are read; when all of them are
trusted proxies, or the walk reaches an entry that does not parse, the address
is not known (`None`) rather than the proxy's. An entry nearer than that one is
read all the same, so nothing a client writes hides the address its proxy
added after it. The server never rewrites `request.client` from these fields: what was
forwarded is something a handler asks for, not something it is handed.

### PROXY protocol

A load balancer that passes TCP through (HAProxy, a cloud network load
balancer) can put a PROXY protocol header, version 1 or 2, before the
connection's octets. With `proxy_protocol: Some(ProxyProtocol { sources, .. })`
every connection to a TCP or Unix socket port must begin with one; the
client address it carries becomes `request.client` (and the connection's
address for the per-address limits and the observer), and the connection is
served as usual after it, TLS included. Until the header has been read, only
`max_connections` counts the connection: the balancer's own address stands for
every client, so it is held to no per-address limit.

| Field | Default | Meaning |
|---|---|---|
| `sources` | none | The load balancers believed (`TrustedProxies`). With a list, a connection from any other peer is closed before anything is read; `None` believes any peer, which is only safe on a port nothing else can reach |
| `timeout` | 5 s | How long a connection has to deliver its header; 0 leaves only `handshake_timeout` |
| `max_size` | 4096 | Longest version 2 header taken, records included |
| `v1`, `v2` | both on | Which forms are taken |

A header that relays nothing (`LOCAL`, `UNKNOWN`) leaves the peer's own
address, and the rest of it is ignored. The version 2 records (TLVs) of one that
relays a connection are checked (a `CRC32C` record has to match)
but not interpreted. QUIC ports do not read one: the protocol is defined over
streams. `ProxyHeader::parse` and `encode_v1`/`encode_v2` read and write a
header by hand.

### Admission control

A `Gate` is checked as a connection is accepted and before it negotiates, so a
refused connection costs an accept and nothing more, and a connection that never
speaks is counted like any other. IPv6 addresses count as their `/64` network by
default, the narrowest grouping that still treats one subscriber as one peer;
IPv4-embedded NAT64 addresses (`64:ff9b::/96`) are grouped by the embedded IPv4
address.

Handshakes run at most `max_pending_handshakes` at a time, and one address holds
at most `max_pending_handshakes_per_ip` of them, so one that opens connections and
never speaks leaves the rest to others. Its connections past that are not refused:
they wait until one of its own finishes, which a crowd behind one NAT barely
notices. Where `max_connections_per_ip` is 0 and so does not bound
them, at most `max_pending_handshakes` wait and more are refused. The default applies only while `max_connections_per_ip` does, so a
reverse proxy that limit was lifted for is not held to a share either.

### Plaintext vs TLS

Without `identity`, a TCP port is plaintext. This is correct for a port behind a
TLS-terminating proxy or on a Unix socket, and wrong everywhere else. See
[TLS and QUIC](tls.md) for configuring an identity.

### Server names and reloading

`server_names` serves a different identity by the name a client asks for in
its TLS `server_name` (RFC 6066 §3):

```rust
let config = ServerConfig {
    identity: Some(fallback),
    server_names: vec![NamedIdentity::new("example.com", example), NamedIdentity::new("*.example.net", wildcard)],
    ..ServerConfig::default()
};
```

A name matches exactly, ignoring case, or as `*.` followed by the rest, which
covers exactly one more label (`a.example.net`, not `a.b.example.net`). A
client that names none of them, or no name at all, is served `identity`; with
no `identity`, it is refused, with the alert `unrecognized_name` for a name and
`missing_extension` for none (RFC 6066 §3, RFC 8446 §9.2). The same applies on QUIC ports.

`server.reload(identity, server_names)` replaces the identities on every port
and worker the server serves or runs: handshakes that start afterwards see the
new ones, and connections already up keep theirs. Use it when a certificate is
renewed. It fails with `Error::Invalid` on a server configured without TLS,
and replaces nothing when any new identity is refused.

### OCSP stapling

`identity.with_ocsp(response)` staples a DER OCSP response (RFC 6960) to every
handshake whose client asks for one with `status_request` (RFC 6066 §8). The
library does not fetch or refresh it: fetch a new response from the
certificate's responder before the old one's `nextUpdate`, and hand it over
with `server.reload`. A response that is not a DER `SEQUENCE` is refused.

### Client certificates (mutual TLS)

`client_auth: Some(ClientAuth { roots, required })` makes the server ask every
client for a certificate (RFC 8446 §4.3.2) and accept one that chains to
`roots` (DER or PEM, the platform store is never used). With `required`, a
client that presents none fails the handshake; without it, the client is let
in and the handler decides. The certificate a client presented is
`request.security.peer_certificate` (DER), on TCP and QUIC alike. Requiring a
certificate with no roots to check it against is refused when the server is
built.

## Observing a server

`observer: Some(Arc::new(|event: &ServerEvent| ...))` is told when each
connection opens and closes and when each request starts and finishes. It is
where a logging, metrics or tracing library is attached; nothing is logged by
the library itself.

| Field | Meaning |
|---|---|
| `kind` | `ConnectionOpened`, `ConnectionClosed`, `RequestStarted` or `RequestFinished` |
| `connection_id`, `client`, `version` | The connection, the peer (after any PROXY header), its version |
| `stream_id` | The stream, for a request over HTTP/2 or HTTP/3 |
| `method`, `target` | The request, for request events |
| `status_code` | The final status sent (`RequestFinished`); none for an exchange a WebSocket took over, and one that failed |
| `request_bytes`, `response_bytes` | Body octets received, and sent (`RequestFinished`): as coded for a streamed body, before any coding for one held in memory |
| `duration` | Seconds the connection (`ConnectionClosed`) or exchange (`RequestFinished`) lasted |
| `error` | Why the exchange failed (`RequestFinished`): the response could not be sent, or the handler panicked or was aborted |

The observer is called on the connection's own task, in order, so it must
return quickly: count, or hand the event to a channel, rather than write a
file. A server without an observer reads no clock and counts nothing for it.
Request events come from the default connection loop; a handler that
overrides `on_connection` is still told of its connections. Every
`ConnectionOpened` is followed by exactly one `ConnectionClosed`, also for a
connection aborted when a shutdown's grace period runs out, and every
`RequestStarted` by one `RequestFinished`, also when the handler panics, so gauges
kept from the events return to zero.

## Keepalive

`Limits::keepalive_interval` (off by default) makes an HTTP/2 connection send
a `PING` frame (RFC 9113 §6.7) after that many seconds without hearing from
the peer, and an HTTP/3 one a QUIC `PING` (RFC 9000 §19.2); a peer that then
sends nothing at all for `keepalive_timeout` (20 s) is taken as gone and the
connection is closed. Anything heard counts as the answer, not only the
acknowledgement. It notices a peer that vanished without closing (a NAT that
dropped the mapping, a laptop that slept) long before an idle connection would
otherwise be let go, and keeps such a mapping alive. HTTP/1.x has nothing to
ask with; `read_timeout` and TCP apply. See [Limits](limits.md#timeouts).

## Priorities

Over HTTP/2 and HTTP/3 a server sends responses in the order RFC 9218 asks
for. A request's `Priority` field (`u=` urgency 0 to 7, default 3; `i` for
incremental) sets where its response stands, and a `PRIORITY_UPDATE` frame
from the client moves it later. Over HTTP/2 the server announces
`SETTINGS_NO_RFC7540_PRIORITIES = 1`, so clients know it uses this scheme and
not RFC 7540's.

- **Order.** Over HTTP/2, the connection's frames go to the most urgent
  response with data ready. At equal urgency a non-incremental response goes
  before an incremental one and is sent whole, lowest stream ID first.
  Incremental responses at the same urgency take turns, a frame each
  (RFC 9218 §10). Over HTTP/3 the urgency and the incremental flag are passed
  to QUIC's stream scheduler (quiche), which does the same.
- **No starvation.** A steady supply of urgent responses could hold a less
  urgent one back for good, and RFC 9218 §10 asks that none be starved. Over
  HTTP/2, one frame in `h2_fair_share` (8 by default; see
  [Limits](limits.md#priorities)) goes to the stream that has waited longest,
  whatever its urgency.
- **The handler can override.** A `Priority` field in the response replaces
  the parameters it names and keeps the client's for the rest (RFC 9218 §8).
  `PlainTextResponse::new(...).with_header("priority", "u=1")` moves that
  response ahead of others at the default urgency. The field is still sent to
  the client. A handler that drives the connection itself can also call
  `connection.prioritize(stream_id, priority)`.
- **Signals that do not parse are ignored.** A `Priority` value or a
  `PRIORITY_UPDATE` that is not a valid Structured Field leaves the current
  priority, as RFC 9218 §4 requires.
- **Tunnels share.** A `CONNECT` tunnel, `connect-udp` included, counts as
  incremental whatever its field says. It carries traffic whose needs the
  server cannot see and may never end, so it takes turns with the rest of
  its urgency instead of holding them back (RFC 9218 §11).
- **Bounded.** Over HTTP/2, a `PRIORITY_UPDATE` that arrives before its
  request is kept until the request opens, one entry per stream, and a later
  update replaces it. RFC 9218 §7.1 makes the count of such streams plus the
  open ones a MUST: it may not exceed `SETTINGS_MAX_CONCURRENT_STREAMS`, and
  one past it is a `PROTOCOL_ERROR`. Over HTTP/3, updates are kept only for
  streams the client may open now. One past that is dropped rather than
  closing the connection with `H3_ID_ERROR`, which §7.2 allows but does not
  require. An update that names stream 0 or a push (this server pushes
  nothing), or one that arrives at a client or on a request stream, is a
  connection error, as §7.1 and §7.2 require. An update for a stream that
  has already finished is discarded.

HTTP/1.x carries one response at a time, so there is nothing to order there.

## Proxying UDP

A server can act as a UDP proxy (RFC 9298, "connect-udp"). This is off
unless the handler turns it on, and it is two decisions: whether to take a
request on, and where it may send.

```rust
use soyokaze::{Handler, Request, Response, UDPForwarder, UDPProxyPolicy, UDPProxyRequest};

struct Proxy {
    forwarder: UDPForwarder,
}

impl Handler for Proxy {
    async fn on_request(&self, _request: Request) -> Response {
        Response::new(404)
    }

    async fn accept_udp_proxy(&self, request: &Request) -> bool {
        authorized(request)
    }

    async fn on_udp_proxy(&self, proxy: UDPProxyRequest) {
        let _ = self.forwarder.serve(proxy).await;
    }
}

let proxy = Proxy { forwarder: UDPForwarder::new(UDPProxyPolicy::internet()) };
```

1. A request to proxy UDP arrives as an HTTP/1.1 `GET` with
   `Upgrade: connect-udp`, or as an HTTP/2 or HTTP/3 extended `CONNECT` with
   `:protocol = connect-udp`. The server announces
   `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 8441, RFC 9220), and over HTTP/3
   `SETTINGS_H3_DATAGRAM` (RFC 9297 §2.1.1) when `enable_dgram` is on. A
   request that is malformed by RFC 9298 §3 is answered `400`. That includes
   one with `Content-Length`, `Content-Type` or `Transfer-Encoding`, which
   a message that starts the Capsule Protocol may not carry (RFC 9297
   §3.2).
2. `accept_udp_proxy` decides. The default `false` sends the request to
   `on_request` like any other `CONNECT`, where a `2xx` cannot open a tunnel
   (see above).
3. The path is read against `udp_proxy_template()`. The default is
   `/.well-known/masque/udp/{target_host}/{target_port}/`. A template is
   held to RFC 9298 §2: ASCII only, `{name,name}`, `{?name,name}` and
   `{&name,name}` expressions without modifiers, no fragment, and the two
   variables only in the path or query. Variables of its own are allowed;
   they expand to nothing and are ignored when a request is read. A template
   that breaks these rules makes `serve` fail. A path that does not fit, or
   a target that is not a host name or IP literal with a nonzero port, is
   answered `400`.
4. `on_udp_proxy` gets a `UDPProxyRequest`. `proxy.target()` is the host and
   port. `proxy.accept()` answers `2xx` and returns the `UDPProxySession`,
   and `proxy.refuse(status)` answers 4xx or 5xx;
   `proxy.refuse_with(status, headers)` adds fields such as `Proxy-Status`.
   A request dropped unanswered is refused with `500`.

`UDPForwarder` is an optional relay for step 4. It resolves the target,
keeps only the addresses its `UDPProxyPolicy` permits, and replies only once
it has a socket (RFC 9298 §3.1). A refusal carries a `Proxy-Status` field
(RFC 9209) naming the proxy by the request's host and saying why:

| Status | `Proxy-Status` error | When |
|---|---|---|
| `502` | `dns_error` | The name does not resolve |
| `502` | `destination_ip_prohibited` | The policy permits none of its addresses |
| `504` | `dns_timeout` | The name takes more than 10 seconds (`UDPForwarder::RESOLVE_TIMEOUT`) to resolve |
| `500` | `proxy_internal_error` | No socket opens to any permitted address |

Earlier versions answered `403` where the policy forbade the target; RFC
9209 recommends `502` for `destination_ip_prohibited`, so a client that
checked for `403` should check for `502` and the `Proxy-Status` error.

After that it relays until either side closes, nothing has passed for
`idle_timeout` seconds (120 by default, the least RFC 9298 §3.1 allows;
0, `f64::INFINITY` or any value too large for a timer waits for ever), or the socket becomes unusable. Datagrams
go out unfragmented, as RFC 9298 §3.1 requires: the forwarder sets the
Don't Fragment bit (`IP_MTU_DISCOVER`/`IPV6_MTU_DISCOVER` on Linux,
`IP_DONTFRAG`/`IPV6_DONTFRAG` on macOS and FreeBSD) where the system allows
it, and a datagram too big for the path is dropped, as a router would drop
it. Errors that leave the socket usable (an ICMP port or host unreachable
the target sent back, a full buffer) drop that one datagram and the relay
goes on; any other socket error ends the relay and closes the stream, and
`serve` returns it.

Payloads are UDP payloads, at most 65 527 octets (RFC 9298 §5).
`UDPProxySession::send` refuses a longer one with `Error::Invalid`, and
`receive` aborts the stream and fails with `Error::Protocol` when the peer
sends one.

**The default policy permits nothing.** `UDPProxyPolicy::internet()` permits
every public address. Without `allow_internal`, internal addresses are never
permitted, even if an `allow` network covers them: loopback, private,
link-local (which includes cloud metadata at 169.254.169.254), CGNAT,
documentation, benchmarking, multicast and reserved ranges, IPv6 ULA and
link-local, and NAT64. An IPv4-mapped IPv6 address is judged as the IPv4
address it carries. `deny` networks win over everything. An open UDP proxy
that can reach the proxy's own network is a server-side request forgery
hole, which is why a relay is something to configure on purpose. Writing
your own relay is fine; `UDPProxySession::send` and `receive` are all it
needs.

The tunnel's payloads are HTTP Datagrams with Context ID 0. Over HTTP/3
they travel in QUIC DATAGRAM frames when both ends have sent
`SETTINGS_H3_DATAGRAM = 1`, and otherwise in DATAGRAM capsules on the
stream. The forwarder does not fall back to a capsule for a datagram too
big for a QUIC DATAGRAM frame; it drops it, as RFC 9298 §6.1 advises. A
QUIC DATAGRAM frame for a stream that is not an extended `CONNECT` aborts
that stream with `H3_DATAGRAM_ERROR` (RFC 9297 §2), and one that arrives
after the stream's receive side has closed is dropped (§2.1). Over HTTP/1.1 and HTTP/2 they
are always capsules. Payloads with other Context IDs, and capsules of types
this server does not know, are dropped as RFC 9297 §3.2 and RFC 9298 §4
require. `udp_proxy_limits()` bounds datagram and capsule sizes and the
datagrams one tunnel queues. Its default is `Limits::default()`; override it
to pass on your `ServerConfig::limits`. The C and Python servers pass their
configured limits on themselves. See
[Limits](limits.md#http-datagrams-and-capsules).

## Not offered, and why

| Feature | Why not |
|---|---|
| Routing, middleware, ASGI, Tower | Framework features; they belong to a framework built on this library (Akikaze), which can choose its own shapes for them without this library choosing first |
| HTTP/2 server push | The major browsers have dropped it, RFC 9113 §8.4 lets any client turn it off, and HTTP/3 clients rarely allow it; `103 Early Hints` does its job without sending octets the client may already have |
| h2c via `Upgrade: h2c` | Removed by RFC 9113 §3.1; plaintext HTTP/2 with prior knowledge (the preface) is supported |
| RFC 7540 priorities | Deprecated by RFC 9113 §5.3.2; the frames are read and ignored. RFC 9218's scheme replaces them (see [Priorities](#priorities)) |
| WebTransport | Its drafts are still changing. HTTP Datagrams, capsules and extended CONNECT, which it would build on, are in place (see [Proxying UDP](#proxying-udp)) |
| Windows | Unix sockets, `SO_REUSEPORT` and the process model are POSIX; supporting Windows would mean a second set of each. Not planned; building for it is a compile error |
| `no_std` | The library needs a runtime, sockets and a TLS stack |

## Python

`Server`, `ServerConfig`, `ServerLimits`, `Handler` and `Cluster` have the same
names and fields; see [Python](python.md).
