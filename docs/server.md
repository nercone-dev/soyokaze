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
run is removed, and a live one is not.

## Handlers

```rust
pub trait Handler: Send + Sync + 'static {
    async fn on_request(&self, request: Request) -> Response;

    // Optional: WebSocket (see websocket.md)
    async fn accept_websocket(&self, request: &Request) -> bool { false }
    async fn on_websocket(&self, websocket: WebSocketConnection, request: Request) { /* closes 1011 */ }
    fn websocket_limits(&self) -> WebSocketLimits { WebSocketLimits::default() }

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
  its own stream.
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
- A `2xx` answer to any `CONNECT` request would open a tunnel the server cannot
  run, so it is replaced with `501 Not Implemented`.
- A function handler may use `?`: `Result<Response, E>` converts to a bare
  `500 Internal Server Error` on error. The error text is never sent to the
  peer.

### Overriding `on_connection`

Only to drive the connection directly. An override must send each response with
the request's `stream_id`, or HTTP/2 and HTTP/3 cannot match the two up, and
learns about shutdown through `Shutdown::current()`.

## Shutdown

`ServerHandle::close(timeout)`:

1. every port stops accepting at once, and handshakes still under way are
   abandoned;
2. every connection gets the shutdown signal. The default handler finishes the
   exchange in progress and closes: HTTP/1.x answers with `Connection: close`,
   HTTP/2 sends `GOAWAY`; a connection waiting for its next request stops
   waiting;
3. it waits up to `timeout` seconds for connections already handed to the
   handler, then aborts the rest.

`None` waits as long as it takes. With a handler that ignores `Shutdown`, that
lasts as long as its peers keep their connections open, so pass a timeout unless
every handler is known to finish. **Dropping a `ServerHandle` does not stop the
server.**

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
- **On Windows `run` starts one worker, whatever `workers` asks for.** Windows has no
  `SO_REUSEPORT`, and workers that accept from one shared socket there get stuck in
  `accept` now and then, which leaves `Cluster::close` waiting for ever. `Cluster::workers()`
  returns the number actually started.
- A socket that is the only one on its port (`bind`, `serve`, or `run` with one
  worker) never uses `SO_REUSEPORT`, whatever the configuration says. On Linux
  it would let any other process of the same user bind the same port and take a
  share of the connections.
- The admission gate is shared, so connection limits apply to the cluster as a
  whole.
- Handlers run on the worker's runtime, so every future they nest is polled on
  the worker's stack. `ServerLimits::worker_stack_size` is 8 MiB by default,
  more than the platform's typical thread default.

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
| `reuseport` | `true` | Whether a shared port uses `SO_REUSEPORT` |
| `uds_mode` | `0o660` | Mode of a Unix socket |
| `address` | `::` (dual stack) | Address TCP and QUIC bind to. `127.0.0.1` / `::1` for loopback only |
| `ipv6_prefix` | 64 | How many bits of an IPv6 address name one peer for per-address limits |
| `accept_backoff` | 10 ms to 1 s | Pause after an accept fails for want of a resource |
| `ticket_rotation` | 48 hours | How long one session-ticket key seals new tickets |
| `quic_retry` | `true` | Validate client addresses with a Retry before a QUIC handshake |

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

### Behind a reverse proxy

Every connection then comes from the proxy's address, so the per-address ceiling
caps the proxy's upstream connections at 256. Set `max_connections_per_ip` to
zero, or to what the proxy may open. Keep `max_connections` below the process's
file-descriptor limit (`ulimit -n`); when accepts fail for want of descriptors the
port pauses (`accept_backoff`) and recovers once connections close.

### Admission control

A `Gate` is checked as a connection is accepted and before it negotiates, so a
refused connection costs an accept and nothing more, and a connection that never
speaks is counted like any other. IPv6 addresses count as their `/64` network by
default, the narrowest grouping that still treats one subscriber as one peer;
IPv4-embedded NAT64 addresses (`64:ff9b::/96`) are grouped by the embedded IPv4
address.

### Plaintext vs TLS

Without `identity`, a TCP port is plaintext. This is correct for a port behind a
TLS-terminating proxy or on a Unix socket, and wrong everywhere else. See
[TLS and QUIC](tls.md) for configuring an identity.

## Python

`Server`, `ServerConfig`, `ServerLimits`, `Handler` and `Cluster` have the same
names and fields; see [Python](python.md).
