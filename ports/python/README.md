# soyokaze.py
Python bindings for Soyokaze, an HTTP/1, HTTP/2 and HTTP/3 library written in Rust.

## Requirements

- Linux / macOS (x86_64, AArch64)
- Python 3.10+

## Installation

```bash
uv add soyokaze
```

The bindings locate the shared library through, in order: the `SOYOKAZE_LIBRARY` environment variable, the copy bundled with the package, and the crate's own `target/{release,debug}` directory when run from within the repository, the newer build of the two.

## Usage

The names and shape are the Rust crate's: `Request`, `Response`, `Headers`, `PlainTextResponse` and the other ready-made responses, a `Handler`, a `Server` and a `Client`.

```python
import asyncio
from soyokaze import Client, PlainTextResponse, Port, Request, Response, Server

async def hello(request: Request) -> Response:
    return PlainTextResponse(f"Hello from {request.path()}!")

async def main():
    async with await Server().serve(hello, [Port.TCP(8080)]) as handle:
        response = await Client().get(f"http://127.0.0.1:{handle.port}/soyokaze")
        print(response.status_code, await response.text())

asyncio.run(main())
```

See the [Python guide](https://github.com/nercone-dev/soyokaze/blob/main/docs/python.md) for handlers, WebSockets, cancellation and errors.

## Examples

[`examples/`](examples/) holds a server and a client in one process over loopback TCP, which needs no network access and no certificate, and its WebSocket counterpart:

```bash
uv run examples/loopback.py
```

```bash
uv run examples/websocket_loopback.py
```

## Links
- [crates.io](https://crates.io/crates/soyokaze/) - Rust crate
- [pypi.org](https://pypi.org/project/soyokaze/) - Python package
- [docs.rs](https://docs.rs/soyokaze/) - Documentation (for the Rust crate)
- [deepwiki.com](https://deepwiki.com/nercone-dev/soyokaze/) - Documentation; Automatically generated.
