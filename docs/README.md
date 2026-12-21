# Soyokaze documentation

For people who use Soyokaze: from Rust, from C, or from Python. If you want to
change Soyokaze itself, read [.docs/](../.docs/README.md) instead.

Soyokaze is an HTTP/1.1, HTTP/2 and HTTP/3 implementation. One set of types
(`Request`, `Response`, `Headers`, `Handler`, `Client`, `Server`) is used for
every version, so code written once runs over all three, and the Rust crate,
the C library and the Python package expose the same names and shape.

## Where to start

| I want to... | Read |
|---|---|
| Run a first server and client | [Getting started](getting-started.md) |
| Serve requests: handlers, ports, shutdown, workers | [Server](server.md) |
| Send requests: redirects, cookies, HSTS, connection reuse | [Client](client.md) |
| Build requests and responses, send files and streams | [Messages](messages.md) |
| Use WebSockets | [WebSocket](websocket.md) |
| Serve or dial over TLS, use ECH or QUIC | [TLS and QUIC](tls.md) |
| Prioritize responses (RFC 9218) | [Client](client.md#priorities), [Server](server.md#priorities) |
| Proxy UDP over HTTP (RFC 9298) | [Client](client.md#proxying-udp), [Server](server.md#proxying-udp) |
| Use the client or server without `async` | [Client](client.md#blocking-api) |
| Tune ceilings and timeouts | [Limits](limits.md) |
| Use the Python package | [Python](python.md) |
| Use the C library | [C](c.md) |
| Know what has been verified and how fast it is | [Conformance and performance](performance.md) |
| Fetch URLs from the command line, with curl's options | [soyocurl](soyocurl.md) |
| Run a server, reverse proxy or gateway from a configuration file | [soyox](soyox.md) |

## What Soyokaze does

- **One API for every version.** The version a connection negotiated never has
  to be named by the code using it. A handler is called with a `Request` and
  returns a `Response`; the connection frames it as HTTP/1.1, HTTP/2 or HTTP/3.
- **Client and server**, WebSocket over all three versions (with
  `permessage-deflate` when it is turned on), cookies, HSTS, and zstd, Brotli,
  gzip and deflate content codings.
- **Priorities and UDP proxying.** RFC 9218 priorities over HTTP/2 and
  HTTP/3, and HTTP Datagrams, capsules and `connect-udp` (RFC 9297, RFC 9298)
  over all three versions, with QUIC datagrams on HTTP/3.
- **Bodies are not held whole.** Files and produced bodies are sent a piece at a
  time. `FileResponse::serve` answers `Range` and conditional requests like a
  static file server.
- **TLS** through BoringSSL (the `boring` crate), including Encrypted Client
  Hello, and **QUIC** through `quiche`.
- **Safe defaults.** Every ceiling has a default meant to be usable on a public
  server (see [Limits](limits.md)), and the parsers are strict about what
  request smuggling and flood attacks rely on.

## Supported platforms

Linux on x86_64, AArch64 and RISC-V 64 (`riscv64gc`), and macOS on x86_64 and
AArch64. Building the Rust crate or the C library needs Rust 1.95 or newer, CMake
and a C/C++ toolchain (BoringSSL is built from source); cross-compiling needs the
C++ compiler for the target as well as the C one. The Python package needs Python
3.10 or newer and ships the compiled library inside its wheel; there are wheels for
x86_64 and AArch64 only.

Windows is not supported, and support is not planned. Building for it stops with a
compile error.

## Other references

- [docs.rs/soyokaze](https://docs.rs/soyokaze/) is the API reference for the
  Rust crate. Every public item is documented there, and these pages link to
  concepts rather than repeating it.
- [`include/soyokaze.h`](../include/soyokaze.h) is the C header, with the calling
  conventions at the top.
- [`examples/`](../examples/) and [`ports/python/examples/`](../ports/python/examples/) hold
  complete programs that need no network or certificate.
