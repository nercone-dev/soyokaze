# soyokaze
HTTP/1/2/3 Library Crate

## Overview

An HTTP/1.1, HTTP/2 and HTTP/3 implementation written in Rust, usable from Rust,
C and Python.

- One `Message` type and one `Connection` trait across every version, so code
  written once works over HTTP/1.1, HTTP/2 and HTTP/3.
- Client and server, WebSocket over all three versions, cookies, HSTS, and
  zstd/Brotli/gzip/deflate content codings.
- TLS through [`boring`](https://github.com/cloudflare/boring/) (BoringSSL),
  with ECH, and QUIC through [`quiche`](https://github.com/cloudflare/quiche/).
- Hardened against request smuggling, HTTP/2 and HTTP/3 flood attacks and
  other known attack classes; passes h2spec and the Autobahn WebSocket suite.

## Requirements

- Linux / macOS (x86_64, AArch64)
- Rust crate and C library: Rust 1.88+, CMake and a C/C++ toolchain (for building BoringSSL)
- Python package: Python 3.10+

## Installation

```bash
cargo add soyokaze
```

```bash
uv add soyokaze
```

## Usage

```rust
let client = soyokaze::Client::default();
let response = client.get("https://example.com/").await?;
```

```rust
struct Hello;
impl soyokaze::Handler for Hello {}

let server = soyokaze::Server::default();
let handle = server.serve(Hello, &[soyokaze::Port::TCP(8080)]).await?;
```

See [Getting started](docs/getting-started.md) for complete programs in Rust, C
and Python.

## Links
- [`docs/`](docs/README.md): Documentation for Users
- [`.docs/`](.docs/README.md): Documentation for Developers/Contributors
- [crates.io](https://crates.io/crates/soyokaze/) - Rust crate
- [pypi.org](https://pypi.org/project/soyokaze/) - Python package
- [docs.rs](https://docs.rs/soyokaze/) - API reference
- [deepwiki.com](https://deepwiki.com/nercone-dev/soyokaze/) - Documentation; Automatically generated.
