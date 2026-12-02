# soyokaze documentation

soyokaze is an HTTP/1.1, HTTP/2 and HTTP/3 library written in Rust, usable from
Rust, from C through `include/soyokaze.h`, and from Python through the
`soyokaze` package. These pages are for people using the library. Notes for
people working on the library itself are in [`.docs/`](../.docs/README.md).

The API reference for the Rust crate is on [docs.rs](https://docs.rs/soyokaze/);
these pages explain how the pieces fit together and what the library does on
its own, and leave the full list of fields and methods to the reference.

## Pages

| Page | What it covers |
|---|---|
| [Getting started](getting-started.md) | Installing, and a first server and client in Rust, C and Python |
| [Server](server.md) | Handlers, ports, workers, admission limits, Unix sockets, shutting down |
| [Client](client.md) | One-off requests, holding a connection, version selection, timeouts, cookies and HSTS |
| [WebSocket](websocket.md) | Accepting and opening WebSockets, full duplex, limits, the `Origin` check |
| [TLS](tls.md) | Certificates, TLS settings, ECH, session tickets, early data |
| [Limits](limits.md) | The per-connection ceilings and timeouts, and their defaults |
| [C](c.md) | Conventions of the C ABI: ownership, threads, interrupting a call |
| [Python](python.md) | The async bindings: finding the library, handlers, cancellation |
| [Security](security.md) | What the library refuses on its own, and what is left to your code |
| [Performance](performance.md) | Measurements against nginx, and conformance results |
| [Upgrading](upgrading.md) | What changed incompatibly between releases, and what to do about it |

## Supported platforms

Linux and macOS, on x86_64 and AArch64. Windows builds are exercised in the
benchmark workflow only and are not supported.
