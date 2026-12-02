# Getting started

## Requirements

| | Platform | Toolchain |
|---|---|---|
| Rust crate | Linux, macOS (x86_64, AArch64) | Rust 1.88 or later, CMake and a C/C++ toolchain to build BoringSSL |
| C library | Linux, macOS (x86_64, AArch64) | As for the crate, plus a C11 compiler |
| Python package | Linux, macOS (x86_64, AArch64) | Python 3.10 or later |

BoringSSL is built from source by the [`boring`](https://github.com/cloudflare/boring)
crate. The CI installs `cmake`, `clang`, `libclang-dev`, `golang-go` and `perl`
on Linux, and `cmake` and `go` through Homebrew on macOS; that set is known to
work.

## Installing

Rust:

```bash
cargo add soyokaze
```

```bash
cargo add tokio --features macros,rt-multi-thread
```

Python:

```bash
uv add soyokaze
```

C: build the library from a checkout and link against it. `cargo build --lib`
produces `libsoyokaze.so` (`.dylib` on macOS) and `libsoyokaze.a` under
`target/debug` (or `target/release` with `--release`); the declarations are in
`include/soyokaze.h`.

```bash
cargo build --release --lib
```

## A first request

Rust:

```rust
#[tokio::main]
async fn main() -> Result<(), soyokaze::Error> {
    let client = soyokaze::Client::default();
    let mut response = client.get("https://example.com/").await?;

    let text = response.text().await?;
    println!("{} {text}", response.status_code);
    Ok(())
}
```

Python:

```python
import asyncio
import soyokaze

async def main():
    client = soyokaze.Client()
    response = await client.get("https://example.com/")
    print(response.status_code, await response.text())

asyncio.run(main())
```

## A first server

A handler takes a `Request` and returns a `Response`. The names are the same
in both languages:

```rust
use soyokaze::{PlainTextResponse, Port, Request, Response, Server};

async fn hello(request: Request) -> Response {
    PlainTextResponse::new(format!("Hello from {}!", request.path()))
}

#[tokio::main]
async fn main() -> Result<(), soyokaze::Error> {
    let handle = Server::default().serve(hello, &[Port::TCP(8080)]).await?;

    tokio::signal::ctrl_c().await.ok();
    handle.close(Some(5.0)).await;
    Ok(())
}
```

(`tokio::signal` needs tokio's `signal` feature.)

```python
import asyncio
from soyokaze import PlainTextResponse, Port, Request, Response, Server

async def hello(request: Request) -> Response:
    return PlainTextResponse(f"Hello from {request.path()}!")

async def main():
    async with await Server().serve(hello, [Port.TCP(8080)]):
        await asyncio.Event().wait()

asyncio.run(main())
```

A handler that keeps state or speaks WebSocket implements `Handler`; see
[Server](server.md#handlers).

## Examples

The examples run a server and a client in one process over loopback TCP, so
they need no network access and no certificate.

| Example | Run with |
|---|---|
| HTTP, Rust | `cargo run --example loopback` |
| WebSocket, Rust | `cargo run --example websocket_loopback` |
| HTTP, C | see the comment at the top of `examples/loopback.c` |
| WebSocket, C | see the comment at the top of `examples/websocket_loopback.c` |
| HTTP, Python | `uv run examples/loopback.py` in `python/` |
| WebSocket, Python | `uv run examples/websocket_loopback.py` in `python/` |

`examples/bench_server.rs`, `examples/bench_client.rs` and
`examples/ws_echo_server.rs` are the programs used for
[performance and conformance runs](performance.md).

## Where to go next

- [Server](server.md) to write a real handler, serve TLS and HTTP/3, and run
  on several cores.
- [Client](client.md) to hold a connection open, pick versions and set
  timeouts.
- [Security](security.md) for what the library already refuses, and what your
  handler still has to decide.
