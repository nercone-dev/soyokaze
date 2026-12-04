# Conformance and performance

This page says what Soyokaze is checked against, how its speed is measured, and
what the numbers do and do not mean. No figures are quoted here: shared CI
runners are too noisy for a fixed threshold, so results are produced per run (see
[Where the results are](#where-the-results-are)) rather than promised.

## Conformance

The `Conformance` workflow runs on every push to `main` and every pull request
(through `Test`), and gates releases.

| Suite | What it checks | How |
|---|---|---|
| **h2spec** | HTTP/2 and HPACK, over TLS (ALPN `h2`) and over plaintext h2c | `examples/bench_server` against h2spec, any failure or error fails the job |
| **Autobahn testsuite** | WebSocket (RFC 6455) | `examples/ws_echo_server` against Autobahn's fuzzing client; every case must end `OK` or `INFORMATIONAL`, in behaviour and in how it closed |
| **curl** | HTTP/1.1, h2c, HTTP/2 and HTTP/3 against a Soyokaze server | Checks the status and the negotiated version for each; HTTP/3 only where curl was built with it |
| **nginx** | Soyokaze's client against nginx over HTTP/1.1, HTTP/2 and HTTP/3 | Every request must succeed |

Interoperability runs on Linux x86_64 and macOS AArch64. Beyond the suites, the
test crate checks the RFCs directly (see [.docs/testing.md](../.docs/testing.md)).

### Accepted exceptions

Every exception is deliberate and recorded by name, so any other failure fails the
build.

- **Autobahn `13.3.*` and `13.5.*`** are excluded: their client asks the
  server to compress with an 8-bit window (`server_max_window_bits=8`), which
  the DEFLATE backend Soyokaze builds with cannot do, so the server declines
  the extension, as RFC 7692 §7.1.2.1 allows. Every other compression case
  (`12.*`, `13.*`) runs. See [WebSocket](websocket.md#compression-permessage-deflate).
- **h2spec `http2/3.5` "Sends invalid connection preface" over h2c** is
  allowed. The plaintext port serves HTTP/1.1 as well as HTTP/2 with prior
  knowledge, so a preface that does not begin like HTTP/2's is read, correctly, as a
  malformed HTTP/1.1 request rather than an invalid HTTP/2 preface. It is accepted
  on that port and nowhere else: the TLS run, where ALPN has already chosen HTTP/2,
  has no exception.

### Fuzzing

`fuzz/` holds cargo-fuzz targets (`huffman`, `hpack`, `qpack`, `frames`,
`everything`) with a seed corpus of the shapes that have mattered: endless HPACK
integers, Huffman EOS padding, QPACK blocked references, HTTP/2 padding and SETTINGS,
a short HTTP/3 frame, a huge WebSocket length. The fuzz crate is its own workspace
because it needs a nightly toolchain and sanitizer flags the library does not.
`tests/fuzz.rs` runs a seeded, deterministic version of the same on stable as part
of `cargo test` (`SOYOKAZE_FUZZ_CASES` sets the count, 2000 by default).

```bash
cargo +nightly fuzz run hpack    # from fuzz/
```

## Performance

### Method

`cargo bench` runs a harness in `benches/` (not Criterion). A benchmark is a group
of cases, and each case is measured the way that answers its question:

| Method | Answers |
|---|---|
| time | How long does one call take? |
| throughput | How fast does it get through octets? (tells a codec that is fast because its input was short from one that is fast per octet) |
| footprint | What does it cost the allocator: calls, and octets asked for? |
| growth | Does it stay bounded as input grows? |
| contention | What survives many threads (alone vs together, on every thread count)? |
| load | What does the whole stack come to over a real socket? |

| Benchmark | Covers |
|---|---|
| `codecs` | Huffman, HPACK, QPACK, Base64, compression, dates, percent coding, punycode |
| `types` | `Headers`, `Message`, `URL`, cookies, HSTS, finalization, as lookups at a request's real size and as curves over growth |
| `versions` | HTTP/1, HTTP/2, HTTP/3 framing alone; a whole request cycle over an in-memory transport; the same cycle on a connection that has already served very many (where a leak shows) |
| `websocket` | Framing, masking, handshakes, fragmentation (a thousand pieces must not cost a thousand times the work) |
| `security` | What a connection costs before it carries a request: reading certificates and keys, building contexts, parsing ECH configs |
| `api` | The admission `Gate` on the shapes a flood has (one address opening everything, many addresses opening one each, a history full of departed addresses), and standing a `Cluster` up |
| `allocations` | What a request costs the allocator (a separate binary with a counting global allocator, so counting does not bias other timings) |
| `concurrency` | The shared parts (gate, cookie jar, HSTS store, date cache) when every worker reaches for them at once |
| `load` | A real server on a loopback port driven by real clients: per version, per transport, connection held vs dialled per request, number of connections, depth, body size, workers, fixed offered rate |

```bash
cargo bench                                 # everything
cargo bench --bench codecs -- hpack          # one benchmark, filtered
SOYOKAZE_BENCH_TIME=2 cargo bench --bench versions
```

Environment variables:

| Variable | Sets |
|---|---|
| `SOYOKAZE_BENCH_TIME` | Seconds each case is measured for |
| `SOYOKAZE_BENCH_FORMAT` | `table` or `json` |
| `SOYOKAZE_BENCH_ONLY` | Which groups and cases run |
| `SOYOKAZE_BENCH_THREADS` | Thread counts a contention sweep runs at |
| `SOYOKAZE_LOAD_TIME` | Seconds each load run lasts |
| `SOYOKAZE_LOAD_SCALE` | Multiplier on every load run's clients |

### Reading the numbers

- **Load runs are on loopback**: no propagation delay, no loss, no reordering. Their
  latencies are a floor, not a forecast.
- **A load run is bound by syscalls and the runtime**, not by what a codec does.
  A per-request improvement shown by `versions` or `allocations` is not expected to
  move load numbers. Use load for comparison between versions, transports, shapes
  of load, and revisions of the library.
- `allocations` separates `calls` (how many times the allocator was reached, the part
  that does not shrink when a body does) from `octets` (how much was asked for,
  where a body's size lands).
- Load columns: `requests` (answered requests a second, the headline), `body`
  (response body octets a second), `p50`/`p99`/`worst` (answer time), `failed` (share
  of offered requests that never came back).

### The comparison server

`examples/bench_server.rs` answers every request with the same body, on three
ports: `PORT` (plaintext TCP, HTTP/1.1 and h2c), `PORT + 1` (TLS over TCP, HTTP/1.1
and HTTP/2) and `PORT + 1` over UDP (QUIC, HTTP/3). It writes a self-signed
certificate for `localhost` as `cert.pem` and `key.pem`, so another server can be
given the same one.

```bash
cargo run --release --example bench_server -- 8080 4 13 /tmp/bench
#                                          port workers body-bytes out-dir
```

`.github/scripts/load.sh LABEL PLAIN_PORT TLS_PORT CERT OUT` drives a running server
with `h2load` and `oha` where installed, and always with the crate's own client
(`examples/bench_client.rs`), so the same script gives comparable numbers on every
platform. In CI, nginx runs under identical load on the same runner (Linux and
macOS), configured by `.github/scripts/nginx.conf`.

### Measuring by hand: CPU per request and memory per connection

Requests a second say how fast a machine was, not what a request cost. Two
figures compare across machines and against other servers far better, and
both need only `ps`:

- **CPU per request**: the server's CPU time (user plus system, summed over
  its threads) spent during a run, divided by the requests the run completed.
  Read the server's CPU time with `ps -o time= -p PID` just before and just
  after the run. The load generator's own CPU does not count, so it may run
  on the same machine.
- **Memory per idle connection**: the server's resident size (`ps -o rss=`)
  with N connections open and idle, less its size before they opened,
  divided by N. Open enough (10 000 is a good number; raise `ulimit -n` on
  both ends) that the allocator's own slack is lost in the average, and wait a
  few seconds after the last one opens, so every connection has finished its
  first exchange and given its read buffer back.

To compare with nginx:

1. Start the comparison server with **one worker**, so the figure is one
   core's work and nothing is shared between workers:

   ```bash
   cargo run --release --example bench_server -- 8080 1 13 /tmp/bench
   ```

2. Start nginx with `.github/scripts/nginx.conf`, `worker_processes 1` and the
   certificate the comparison server wrote, on its own ports, with the same
   13-octet body. Stop the other server while one is measured, so they do not
   compete for cores.

3. Drive each in turn for ten seconds, reading the server's CPU time around
   each run:

   ```bash
   h2load --h1 -c 64 -D 10 http://127.0.0.1:8080/      # HTTP/1.1
   h2load -c 64 -m 10 -D 10 http://127.0.0.1:8080/     # h2c, 10 streams each
   cargo run --release --example bench_client -- https://localhost:8081/ 3 64 10 /tmp/bench/cert.pem   # HTTP/3
   ```

   `h2load` has HTTP/3 only when built with ngtcp2, so HTTP/3 goes through
   `bench_client` for both servers. Being the same client either way keeps the
   comparison fair, but its requests run one at a time per connection, so its
   rates are lower than h2load's.

4. For memory, open idle connections (an HTTP/1.1 request answered and the
   connection kept, or an HTTP/2 preface and SETTINGS exchanged with no
   stream), and read the resident size as above.

Repeat each run a few times and take the median; a run on a laptop moves by
ten percent with its temperature. When a second worker is added, compare
`reuseport` (one socket per worker) with a shared socket, since they behave
differently: workers on one socket wake for the same connections.

### Where the results are

The `Bench` workflow runs by hand and on release, on Linux and macOS (x86_64 and
AArch64) and, best-effort, on Windows. It writes results to the job summary and as
artifacts. **Nothing in it gates a merge**; a benchmark that panics (a regression in
what it exercises) fails its job.

## Resource behavior you can rely on

- A file or stream body is held to about one `stream_chunk_size` piece in memory at a
  time, however large it is.
- HTTP/2 and HTTP/3 return flow-control credit only as a body is read, so a slow
  consumer slows the peer rather than growing a buffer.
- An idle connection gives its read buffer back while it waits, and buffers
  above `idle_capacity` back once it is idle.
- What compressing one body may hold is bounded by the content-coding settings;
  see [Limits](limits.md#what-an-encoder-holds).
- Memory per connection is bounded by [`Limits`](limits.md), and total connections by
  `ServerLimits`.
