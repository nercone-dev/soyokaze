# Architecture

The crate is arranged in layers. Each layer is usable on its own, and a higher layer
drives a lower one exactly the way an outside caller would: there is no private
back door between layers. If a higher layer needs something the lower one does not
offer, the lower one is extended publicly.

```
          api            Client, Server, Gate, Cluster, Pool
           │
        versions         H1Connection, H2Connection, H3Connection, negotiation, QUIC seam
           │
 types ─ responses ─ cookies ─ hsts ─ finalizer ─ websocket ─ tls ─ body
           │
   codecs / helpers      huffman, hpack, qpack, fields, compression, base64, date, ...
```

`src/ffi/` wraps all of the above as a C ABI and is described in [ffi.md](ffi.md).

## `helpers` and `codecs`: nothing knows about connections

| Module | What it is |
|---|---|
| `helpers::text` | `Text`, the string field names and values are held in. Short strings (up to an inline limit) are held in the value and only longer ones reach the heap: a field section is mostly short strings, and allocating each costs more than the message |
| `helpers::scan` | Word-at-a-time (SWAR, eight octets) searching and class checking over raw octets; byte loop for the tail. Assumes no encoding |
| `helpers::sync` | `Lock` (a poisoned mutex is treated as an ordinary one), `Timeout`/`Elapsed`, drop guards |
| `helpers::sha1` | The digest the WebSocket handshake needs |
| `codecs::huffman` | HPACK/QPACK Huffman coding, as a general-purpose Huffman codec (not specific to either) |
| `codecs::fields` | The shared field vocabulary (`HeaderField`, validity rules, prefixed `Integer`s, `StringLiteral`s) used by both compression formats |
| `codecs::table` | Shared table machinery |
| `codecs::hpack`, `codecs::qpack` | Field compression for HTTP/2 and HTTP/3. Standalone libraries; they know nothing of frames or connections |
| `codecs::compression` | `zstd`, `br`, `gzip`, `deflate` as both token vocabulary and codec |
| `codecs::base64`, `percent`, `punycode`, `date` | Text encodings and the HTTP date |

The reason these are standalone is the design rule in [conventions.md](conventions.md):
no piece exists "only for internal use". HPACK and QPACK share a Huffman coder that
is a complete Huffman library, not a private helper, so it stays usable and testable
without either.

## `types` and the message-level modules

`types` is the vocabulary:

- `Message` is the one type every connection sends and receives. `Request` and
  `Response` are the application's views of it; `TryFrom<Message>` turns a
  message into either (it fails with `Error::Invalid` when it is not one).
- `Headers` keeps lowercase names, original order, a presence bitmask for
  well-known names (so a lookup of an absent name skips the walk), and never folds
  repeated fields.
- `Body` is `Data | Text | File | Stream`; only the first two are held in memory.
- `Limits` is the one list of ceilings; see [limits.md](../docs/limits.md).
- `Port`, `TransportKind` and `Version` are how transports and versions relate:
  **a port carries a version iff the transports agree** (`Port::carries`), and nothing
  keys on a version number (see [conventions.md](conventions.md#do-not-guess-the-version)).

Around it, one concern per module: `cookies`, `hsts`, `responses` (ready-made
responses, `FileResponse::serve`, status reasons), `finalizer` (the fields an
endpoint fills in for itself just before a message goes out: `Date`, `Server`, HSTS,
`Host`, `Accept-Encoding`), `body` (`IncomingBody`: bodies that arrive a piece at a
time with credit returned as they are read), `websocket`, `tls`, `errors`.

## `versions`

`versions::connection` defines what a connection is before any version makes it
concrete:

- `trait Connection`: send a `Message`, receive one, close; `version`, `role`, `id`,
  `reusable`, `security`, `client`.
- `trait Stream`: one stream within a multiplexed connection.
- `trait Transport`: `AsyncRead + AsyncWrite + Unpin + Send`, anything a connection can
  run over (TCP, Unix, TLS-wrapped, in-memory for tests).
- `enum AnyConnection { H1, H2, H3 }`: the one that was actually negotiated.

`H1Connection`, `H2Connection` and `H3Connection` implement it; **code is written
against `Connection`/`AnyConnection`**, so the three are drop-in replacements for each
other wherever the protocol does not force a difference.

`versions::common` holds what every version shares: `Buffer`, `Fields` (the
conversion between a `Message` and its fields in the version's framing, content
length handling), `Authority` and `StreamHasher`.

### HTTP/1 (`versions::h1`)

One message at a time per direction: start line, field section, body framed by
`Content-Length`, `Transfer-Encoding` or close (`BodyLength::of`). `H1Connection`
tracks pipelined requests so a response is matched to the request's method (a
response to `HEAD` has no body however it is labelled). Parsing is strict about what
request smuggling is built from (see [security/http1.md](security/http1.md)).

### HTTP/2 (`versions::h2`, `h2/frames.rs`)

Three parts:

- **`H2Session`** is the protocol and nothing else: it takes in the octets the peer
  sent, queues the octets owed back, and holds every stream's state and every flood
  counter. It **never waits on anything**, so nothing it does can be cut off half
  way. This is what makes it directly testable with scripted frames.
- **`H2Driver`** owns the transport and runs the session on a task of its own:
  reading, writing and taking commands as each becomes possible. PING and SETTINGS
  are answered as they arrive, whatever any stream is doing.
- **`H2Connection`** is the cheap-to-clone handle the rest of the crate holds; every
  clone sends and receives on the one connection, so the streams of one connection can
  be answered at once from as many tasks.

`h2/frames.rs` encodes and decodes frames and knows nothing of connections, exactly
as `codecs::hpack` does for field compression. Flow-control windows are `i64` rather
than `u32` because a `SETTINGS_INITIAL_WINDOW_SIZE` that shrinks mid-connection can
leave a window legitimately negative.

A message is handed over as soon as its field section has arrived; its body follows
through an `IncomingBody`, and a stream's credit is returned only as the body is
read, so a reader that stops reading stops the peer.

### HTTP/3 and QUIC (`versions::h3`, `versions::quic`)

QUIC supplies streams and flow control, so HTTP/3 keeps only frames inside a stream,
a control stream, and QPACK on its own pair of unidirectional streams. QUIC may
deliver streams out of order, so a field block can arrive before the QPACK insertions
it depends on, and a stream can sit *blocked* (bounded by `qpack_block_timeout`).

This is the one place the design differs from H1 and H2: the QUIC connection belongs
to its `QUICDriver`, which owns the read loop and calls into HTTP/3 through
`QUICApplication` callbacks, rather than HTTP/3 reading a transport of its own. The
work is therefore split: `H3Worker` runs inside those callbacks, `H3Connection` is the
handle callers hold (talking to the worker over channels), and `H3Session` holds the
protocol itself, shared by both.

`versions::quic` is the seam QUIC is consumed through: `QUICTransport` is the stream
surface an established connection offers, `QUICListener`/`QUICDialer` stand up an
endpoint, and `QUICApplication` is what an application written over QUIC implements.
It is the transport counterpart of `Transport`, and nothing in it knows which
application protocol runs on top. `quiche` is a state machine over buffers; everything
around it (UDP sockets, routing each datagram to its connection by destination CID,
timers, handshake deadline, address validation, Version Negotiation, Retry, Stateless
Reset) is this crate's, in `quic/endpoint.rs`, `token.rs`, `reset.rs`, `initial.rs`
and `udp.rs` (Linux UDP segmentation offload). Each connection runs in a task of its
own, so connections spread over the runtime's threads, and the listener does nothing
per datagram but parse a header and look up a table.

### Negotiation (`versions::negotiation`)

An `Incoming` is what a listener's socket hands over: a stream transport (TCP or
Unix) or a QUIC connection. `Negotiation` settles the version and builds the
`AnyConnection`:

- by ALPN over TLS;
- by sniffing the HTTP/2 preface on a plaintext port;
- by ALPN again for QUIC, **verified** in `QUICApplication` once the handshake
  completes.

Every transport is bridged the same way, so the server above never cares which
one a connection arrived over.

## `api`

| Module | Role |
|---|---|
| `api::common` | `VERSIONS`, the default offered list (`[V3_0, V2_0, V1_1]`; HTTP/1.0 is a known `Version` but is not offered by default) |
| `api::client` | `Client`, `ClientConfig`, `ClientLimits`: dialling (Happy Eyeballs, QUIC, TLS), `send`, redirects, cookies, HSTS |
| `api::pool` | `Pool`: idle connection reuse per origin |
| `api::server` | `Server`, `ServerConfig`, `ServerLimits`, `Handler`, `ServerHandle`, listeners, sockets, `Shutdown` |
| `api::gate` | `Gate`, `Permit`: admission control |
| `api::cluster` | `Cluster`: `Server::run`'s worker threads |

### Request flow on the server

```
accept (Listener) → Gate::admit (Permit held for the connection's life)
  → Negotiation → AnyConnection → Handler::on_connection
      → receive Message → (H2/H3: spawn a task per stream) → Exchange::answer
          → Handler::on_request / accept_websocket + on_websocket
          → ResponseFinalizer → AnyConnection::send
```

The `Permit` is held from the accept right through the handshake so the count stays
honest: a connection that never finishes negotiating is exactly what a ceiling is for.

### Shutdown

`ServerHandle::close` flips a `watch` channel. `Shutdown::current()` is a task-local
the default connection loop reads, so a connection waiting for its next request stops
waiting, and one mid-exchange answers it with `Connection: close` (H1) or sends
`GOAWAY` (H2/H3). Overriding `on_connection` must observe `Shutdown::current()` or
shutdown will hang until the timeout aborts the task.

### Workers (`Server::run`)

Each worker is a thread with its own runtime and (by `SO_REUSEPORT`) its own socket.
The `Gate` and the ticket keys are shared across workers. Where one socket must be
shared, `RawSocket::share` duplicates the descriptor. On macOS the kernel does not
balance reuseport sockets, which is why `reuseport = false` exists (see
[docs/server.md](../docs/server.md#several-worker-threads)).

**Windows runs one worker.** Windows has no `SO_REUSEPORT`, so the workers would share
one duplicated listener, and that hangs. Found through the benchmark (the Windows
x86_64 job of the 0.8.0 release ran into its 90 minute timeout in `benches/load.rs`):
with the debugger attached, a worker thread sat in `ws2_32!accept`, which blocked the
thread that also drives its runtime, so no timer and no shutdown ran and
`Cluster::close` never returned. What was tried, in order:

- `RawSocket::share` sets the duplicate non-blocking, because a socket duplicated with
  `WSADuplicateSocket` starts out blocking and tokio's `from_std` does not change that.
  This was a real bug and is kept, but the hang remained, less often.
- Closing a duplicate while other workers run does not flip the others to blocking:
  holding every duplicate until all workers had ended gave the same rate of hangs.
- A standalone program (tokio and socket2 only, no soyokaze) with 40 rounds per worker
  count, 64 clients opening and dropping connections, then stopping the workers:
  1 worker never got stuck, 2 workers 2 rounds, 4 workers 6 rounds, 8 workers did not
  finish. It is therefore Windows's accept on a shared listener (mio on Windows
  included), not anything in this crate.
- Not done: one accepting thread that hands each connection to the workers. It would
  keep the cores busy on Windows but is a second accept path to maintain for a
  platform that is best-effort; the priority order (safety before speed) picked the
  single worker. The QUIC port already needed one worker there.

## Cross-cutting decisions

- **`Error` is graded.** `Stream` costs one stream; every other variant costs the
  connection; `Invalid` is the caller's fault and never reported as the peer's. A
  flood counter's failure is `Limit` and tears the connection down.
- **Timeouts are `f64` seconds with 0 = forever.** The same representation crosses the
  C ABI and Python unchanged.
- **Bodies stream.** `Body::File` and `Body::Stream` are read in `stream_chunk_size`
  pieces while sending, and a `Body` is not `Clone`.
- **`Message` is stamped by the connection**: `security`, `client`, `connection_id`,
  `stream_id` are set by the receiving connection, so handlers never need to ask the
  transport.
- **The response's version is replaced by the request's** at send time.
- **Panics in handlers are contained to their stream** (an armed guard ends the stream
  if the task ends without answering).
