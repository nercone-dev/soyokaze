# soyokaze.rs
HTTP/1/2/3 Library Crate

## Overview

An HTTP/1.1, HTTP/2 and HTTP/3 implementation written in Rust, usable from Rust,
C and Python.

- `Request`, `Response`, `Headers`, ready-made responses (`PlainTextResponse`,
  `JSONResponse`, ...) and a `Handler` with the same names and shape in Rust
  and Python, and code written once works over HTTP/1.1, HTTP/2 and HTTP/3.
- Client and server, WebSocket over all three versions (with opt-in
  `permessage-deflate`), cookies, HSTS, and zstd/Brotli/gzip/deflate content
  codings.
- RFC 9218 priorities over HTTP/2 and HTTP/3, and HTTP Datagrams, capsules and
  `connect-udp` (RFC 9297, RFC 9298).
- A blocking API beside the async one, and behind-proxy support: `Forwarded`
  and `X-Forwarded-*` from trusted proxies, and the PROXY protocol.
- Files and produced bodies (Server-Sent Events, say) are sent a piece at a
  time, never held whole, and `FileResponse::serve` answers `Range` and
  conditional requests the way a static file server does.
- TLS through [`boring`](https://github.com/cloudflare/boring/) (BoringSSL),
  with ECH, and QUIC through [`quiche`](https://github.com/cloudflare/quiche/).
- Hardened against request smuggling, HTTP/2 and HTTP/3 flood attacks and
  other known attack classes; passes h2spec and the Autobahn WebSocket suite
  (see [Performance](docs/performance.md#accepted-exceptions) for the cases
  excluded and why).

## Requirements

- Linux (x86_64, AArch64, RISC-V 64) / macOS (x86_64, AArch64)
- Rust crate and C library: Rust 1.95+, CMake and a C/C++ toolchain (for building BoringSSL)
- Python package: Python 3.10+

## Installation

```bash
cargo add soyokaze
```

```bash
uv add soyokaze
```

## Usage

The same program in Rust and Python:

```rust
use soyokaze::{Client, PlainTextResponse, Port, Request, Response, Server};

async fn hello(request: Request) -> Response {
    PlainTextResponse::new(format!("Hello from {}!", request.path()))
}

let handle = Server::default().serve(hello, &[Port::TCP(8080)]).await?;

let mut response = Client::default().get("http://127.0.0.1:8080/soyokaze").await?;
let text = response.text().await?;
println!("{} {text}", response.status_code);
```

```python
from soyokaze import Client, PlainTextResponse, Port, Request, Response, Server

async def hello(request: Request) -> Response:
    return PlainTextResponse(f"Hello from {request.path()}!")

handle = await Server().serve(hello, [Port.TCP(8080)])

response = await Client().get("http://127.0.0.1:8080/soyokaze")
print(response.status_code, await response.text())
```

See [Getting started](docs/getting-started.md) for complete programs in Rust, C
and Python.

## Links
- [docs/](docs/README.md): Documentation for Users
- [.docs/](.docs/README.md): Documentation for Developers/Contributors
- [crates.io](https://crates.io/crates/soyokaze/) - Rust crate
- [pypi.org](https://pypi.org/project/soyokaze/) - Python package
- [docs.rs](https://docs.rs/soyokaze/) - API reference
- [deepwiki.com](https://deepwiki.com/nercone-dev/soyokaze/) - Documentation; Automatically generated.
