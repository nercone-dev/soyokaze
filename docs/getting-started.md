# Getting started

Each program below starts a server and fetches from it over loopback TCP. They
need no network access and no certificate. The same programs are in
[`examples/`](../examples/) and [`ports/python/examples/`](../ports/python/examples/), and
each can be run as is.

## Rust

```bash
cargo add soyokaze tokio --features tokio/macros,tokio/rt-multi-thread
```

Everything is built by default. To leave out what a program does not use, turn the
default features off and name the ones it needs:

| Feature | Brings |
|---|---|
| `tls` | TLS (BoringSSL): TLS ports, `https` URLs |
| `http3` | HTTP/3 over QUIC (quiche); turns on `tls` |
| `gzip`, `deflate`, `brotli`, `zstd` | Each content coding |
| `full` | All of the above |
| `ffi` | The C ABI the C and Python bindings use; turns on `full` |

```bash
cargo add soyokaze --no-default-features --features gzip   # HTTP/1.1 and h2c, plaintext, gzip
```

With no features at all, the crate serves and fetches HTTP/1.1 and HTTP/2 in
plaintext and needs no C compiler. Asking for something a build left out — an
identity, a QUIC port, an `https` URL, a coding — fails with `Error::Invalid`
naming the feature; nothing is ever served or sent in a weaker form instead. A
coding left out is not offered in `Accept-Encoding` and is never chosen
automatically.

```rust
use soyokaze::{Client, PlainTextResponse, Port, Request, Response, Server};

// A handler is an async function from a request to a response. The server
// frames the response in whichever version the connection negotiated.
async fn greet(request: Request) -> Response {
    let name = request.path().trim_start_matches('/');
    let name = if name.is_empty() { "World" } else { name };

    PlainTextResponse::new(format!("Hello, {name}!"))
}

#[tokio::main]
async fn main() -> Result<(), soyokaze::Error> {
    // A port of zero lets the kernel choose one.
    let handle = Server::default().serve(greet, &[Port::TCP(0)]).await?;
    let address = handle.address().expect("the server bound no address");

    let client = Client::default();
    let mut response = client.get(&format!("http://{address}/soyokaze")).await?;
    let text = response.text().await?;
    println!("{} {text}", response.status_code);

    // Waits up to five seconds for open connections to finish.
    handle.close(Some(5.0)).await;
    Ok(())
}
```

```bash
cargo run --example loopback
```

Things to notice:

- `serve` returns once the ports are bound. The server keeps running in the
  background, and **dropping the handle does not stop it**; call
  `ServerHandle::close`.
- A server binds `127.0.0.1` unless `ServerConfig::address` says otherwise, so
  it answers this machine only. Set it to `::` (every interface, IPv4 and
  IPv6) or `0.0.0.0` to serve the network.
- Timeouts and durations are `f64` seconds throughout, and `0.0` means "no
  bound" wherever it appears, a `Limits` field included. Where a timeout is
  an `Option` (Rust) or `Optional` (Python), `None` takes the configured
  value: `close(None)` waits up to the server's `shutdown_timeout`, 30 seconds
  by default, and `close(Some(0.0))` as long as it takes. C has no `None`, so
  there a zero takes the default and a negative number means "no bound"; see
  [C](c.md#zero-and-negative-numbers).
- Errors are one type, `soyokaze::Error`, graded by how much they cost; see
  [Errors](#errors).

### Without async

A program that does not use `async` can use `soyokaze::blocking`. It has the
same client and server, and each call waits for its answer. It needs no
feature and no Tokio setup of your own:

```rust
use soyokaze::blocking::{Client, Server};
use soyokaze::{PlainTextResponse, Port};

fn main() -> Result<(), soyokaze::Error> {
    let server = Server::default();
    let handle = server.serve(|_request| PlainTextResponse::new("Hello!"), &[Port::TCP(0)])?;
    let address = handle.address().expect("the server bound no address");

    let text = Client::default().get(&format!("http://{address}/")).send()?.text()?;
    println!("{text}");

    handle.close(Some(5.0))?;
    Ok(())
}
```

A blocking call made from a task of an async runtime returns
`Error::Invalid` instead of stalling the runtime (from `spawn_blocking` it
is allowed). See [Client](client.md#blocking-api).

```bash
cargo run --example blocking_loopback
```

## Python

```bash
uv add soyokaze
```

```python
import asyncio
from soyokaze import Client, PlainTextResponse, Port, Request, Response, Server

async def greet(request: Request) -> Response:
    name = request.path().lstrip("/") or "World"
    return PlainTextResponse(f"Hello, {name}!")

async def main() -> None:
    handle = await Server().serve(greet, [Port.TCP(0)])

    response = await Client().get(f"http://127.0.0.1:{handle.port}/soyokaze")
    print(response.status_code, await response.text())

    await handle.close(5.0)

asyncio.run(main())
```

```bash
uv run ports/python/examples/loopback.py
```

Everything that waits on a peer is a coroutine; everything that only reads or
builds what is already in hand is an ordinary call. See [Python](python.md).

## C

```bash
cargo build --lib
cc -std=c11 -Iinclude examples/loopback.c -Ltarget/debug -lsoyokaze -o loopback
LD_LIBRARY_PATH=target/debug ./loopback   # DYLD_LIBRARY_PATH on macOS
```

[`examples/loopback.c`](../examples/loopback.c) is the complete program. Its
shape: create a runtime, a server and a client; serve a handler (start from
`soyokaze_handler_default()` and set `on_request`, the one callback required);
parse a URL, open a connection, send a request and read the response;
free every handle with the `_free` call that matches the call that made it.
See [C](c.md).

## Serving a type instead of a function

A function is a handler when all it does is answer requests. To also accept
WebSockets or hold state, implement `Handler`:

```rust
use soyokaze::{Handler, PlainTextResponse, Request, Response};

struct Counter {
    served: std::sync::atomic::AtomicU64,
}

impl Handler for Counter {
    async fn on_request(&self, _request: Request) -> Response {
        let n = self.served.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        PlainTextResponse::new(format!("request {n}"))
    }
}
```

A handler is used from many tasks at once, so it takes `&self` and must be
`Send + Sync`. See [Server](server.md).

## Errors

`soyokaze::Error` has these variants, from cheapest to most expensive:

| Variant | Meaning | Cost |
|---|---|---|
| `Stream` | One stream failed (for example the peer reset it) | That stream only |
| `Closed` | The peer closed, or the connection was closed under you | The connection |
| `Protocol` | The peer broke the protocol | The connection |
| `Limit` | The peer went past a ceiling in [`Limits`](limits.md) | The connection |
| `Timeout` | An operation ran past its deadline | The connection |
| `TLS` | The handshake failed, or a TLS object could not be built | The connection |
| `Version` | No usable HTTP version could be agreed | The connection |
| `IO` | The transport failed | The connection |
| `Invalid` | The caller asked for something that cannot be done | Nothing; it is a bug in the caller |

`Invalid` is kept apart from `Protocol` so a mistake in your own code is never
reported as the peer's fault. In Python each variant is an exception class under
`soyokaze.Error`.

## Next

[Server](server.md), [Client](client.md), [Messages](messages.md).
