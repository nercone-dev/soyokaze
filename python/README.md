# soyokaze.py
Python bindings for Soyokaze, an HTTP/1, HTTP/2 and HTTP/3 library written in Rust.

## Requirements

- Linux / macOS (x86_64, AArch64)
- Python 3.10+

## Installation

```bash
uv add soyokaze
```

The bindings locate the shared library through, in order: the `SOYOKAZE_LIBRARY` environment variable, the copy bundled with the package, the crate's own `target/{release,debug}` directory when run from within the repository, and the system loader.

## Usage

```python
import asyncio
import soyokaze

async def main():
    client = soyokaze.Client()
    response = await client.get("https://example.com/")
    print(response.status_code)

asyncio.run(main())
```

```python
async def hello(request):
    return soyokaze.Message.text("Hello!", request.version)

async def main():
    server = soyokaze.Server()
    async with await server.serve(hello, [soyokaze.Port.TCP(8080)]):
        await asyncio.Event().wait()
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
