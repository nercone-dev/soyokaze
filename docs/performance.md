# Performance and conformance

How soyokaze compares with nginx, and how it does on the conformance suites,
measured on one machine. Numbers vary between machines and runs; what is worth
keeping is the comparison, and the method, so it can be repeated.

## Method

- Machine: Apple M5 (10 cores), macOS, everything over loopback.
- Servers: `examples/bench_server.rs` with 4 workers, and nginx 1.31.10 with
  `worker_processes 4`, `reuseport`, `access_log off`, both answering every
  request with the same 13-octet body, over the same self-signed certificate.
- Load: h2load 1.71 (`-t 4`, 8 s) and oha 1.17 for new-connection-per-request
  runs. Neither can drive HTTP/3 as installed, so HTTP/3, and the
  "client" rows, use `examples/bench_client.rs` — this crate's own client,
  the same against both servers.
- Conformance: h2spec 2.6.0 (HTTP/2, HPACK), the Autobahn testsuite
  `fuzzingclient` (WebSocket, all cases but 12.* and 13.*, which test
  permessage-deflate, an extension this crate does not implement), and curl
  8.23 for HTTP/1.1, h2c, HTTP/2 and HTTP/3 interoperability.

```bash
cargo run --release --example bench_server -- 18080 4 13 /tmp/bench
h2load --h1 -t 4 -c 100 -D 8 http://127.0.0.1:18080/
cargo run --release --example bench_client -- https://localhost:18081/ 3 16 8 /tmp/bench/cert.pem
```

macOS hands every connection to one of several `SO_REUSEPORT` sockets, so
both servers ran each transport on one busy worker in these runs. On Linux the
kernel spreads them. To spread connections over the workers on macOS, set
`ServerConfig::reuseport` to `false` so they share one socket; in these runs
that used every worker but cost more CPU per request, so it is not the default.

## Results (requests per second)

| Case | soyokaze | nginx |
|---|---:|---:|
| HTTP/1.1, 100 connections, keep-alive | 192k | 179k |
| HTTP/1.1, new connection per request (50) | 36.7k | 26.9k (3% errors) |
| h2c, 100 connections, 1 stream each | 221k | 199k |
| h2c, 16 connections × 100 streams | 1.48M | 200k (errors) |
| TLS HTTP/1.1, 100 connections | 162k | 163k |
| TLS HTTP/2, 50 connections × 10 streams | 819k | 317k |
| TLS, new connection per request (50) | 7.6k | 7.2k |
| HTTP/3, 16 connections (this crate's client) | 72k | 105k |

The HTTP/3 row was taken before the change below; on another machine, after
it, soyokaze served 83k requests per second to nginx's 74k.
| HTTP/2 client, 16 connections | 139k | 136k |
| HTTP/1.1 client, 16 connections | 214k | 216k |

Latency follows throughput: at 100 HTTP/1.1 connections the median was 486 µs
against nginx's 528 µs, with the same p99 (about 1.0 ms). On h2c the median is
lower than nginx's and the spread wider (p99 about 0.7 ms against 0.53 ms).

Memory: about 33 MiB resident at idle for both; with 1000 open connections
soyokaze grew by about 8 KiB per connection, nginx by less.

### HTTP/3

Both servers run QUIC on one worker at full CPU, so HTTP/3 is CPU per
request, and most of it goes to sending and receiving datagrams. QUIC
(quiche) acknowledges every packet at once, so each request used to cost
two datagrams out — an acknowledgement, then the response — where nginx
sends one. A server now holds the acknowledgement of a request for up to
`Limits::quic_ack_hold` (1 ms) so it leaves with the response, which took
one-worker throughput from 63k to 83k requests per second on the machine it
was measured on, ahead of nginx's 74k there. Batching QPACK decoder feedback
had taken it from 63k to 72k on the machine above. The details are in
[`.docs/performance/h3.md`](../.docs/performance/h3.md).

An HTTP/3 connection is wound down with GOAWAY after
`Limits::max_requests_per_connection` (10 000) requests, since QUIC keeps a
trace of every stream it has closed; a client then reconnects. The few failed
requests in an HTTP/3 run are requests sent across that GOAWAY, which were
never processed and are safe to retry.

## Conformance

| Suite | soyokaze | nginx |
|---|---|---|
| h2spec, HTTP/2 over TLS | 146 / 146 | 116 / 146 |
| h2spec, h2c on a port that also serves HTTP/1.1 | 145 / 146 | 115 / 146 |
| Autobahn WebSocket (fuzzingclient, 301 cases) | 298 OK, 3 informational | — |

The one h2c case is an invalid preface that does not start like HTTP/2, which
a port also serving HTTP/1.1 reads, correctly, as a malformed HTTP/1.1 request
(nginx does the same). Autobahn runs against `examples/ws_echo_server.rs`,
which raises the message and fragment ceilings past the suite's largest
cases (4 MiB in 65 536 fragments); with the defaults those cases are refused
with 1009, as RFC 6455 §10.4 allows.

## In CI

The same checks run in GitHub Actions (details in [`.docs/ci.md`](../.docs/ci.md)):

- `conformance.yml`, on every push and pull request and before a release:
  h2spec over TLS and h2c, the Autobahn testsuite, and curl and nginx
  interoperability over HTTP/1.1, h2c, HTTP/2 and HTTP/3.
- `bench.yml`, before each release and on demand: `cargo bench` and
  the load runs above on Linux, macOS and Windows, each on x86_64 and AArch64,
  with nginx alongside on Linux and macOS. Results are in each job's summary
  and in its artifacts. Windows is supported only in part (Linux and macOS
  are the supported platforms): its jobs are marked "[partial support]", and
  one that fails does not fail the workflow.
