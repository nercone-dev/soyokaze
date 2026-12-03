# Python

The Python package is a binding over the same shared library the C API exposes,
reached through `ctypes`. The names and shape are the Rust crate's: `Request`,
`Response`, `Headers`, the ready-made responses, `Handler`, `Server`, `Client`,
`WebSocketConnection`, `Limits`, `Port` and the rest. Read the Rust pages for what
each does; this page is what differs.

```bash
uv add soyokaze
```

Python 3.10 or newer; Linux or macOS on x86_64 or AArch64. The wheel contains the
compiled library.

## Where the library is found

In order: the `SOYOKAZE_LIBRARY` environment variable, the copy bundled with the
package, the repository's `target/release` or `target/debug` when run from a
checkout, and the system loader.

## Async model

The library's own surface is async but reaches Python through a C ABI that
blocks the calling thread. The bindings make it async anyway: a call that waits
on a peer is run on a worker thread (`ctypes` releases the GIL for the length of
a foreign call) and the event loop is handed back until it returns, so nothing
else awaiting is held up.

- **Everything that waits on a peer is a coroutine.** Everything that only reads
  or builds what is already in hand is an ordinary call. `Request.path()` is a
  call; `Client.get()` and `response.text()` are awaited.
- Library worker threads are `soyokaze.Threads`; a runtime is `soyokaze.Runtime`.
  One default of each serves the process. Most code never touches either.

## Serving

```python
import asyncio
from soyokaze import Handler, PlainTextResponse, Port, Request, Response, Server

class Hello(Handler):
    async def on_request(self, request: Request) -> Response:
        return PlainTextResponse(f"Hello, {request.path()}!")

async def main() -> None:
    async with await Server().serve(Hello(), [Port.TCP(8080)]) as handle:
        await asyncio.Event().wait()

asyncio.run(main())
```

- A coroutine function taking a request is a handler too.
- Each `Handler` method may be a coroutine or an ordinary function. A method that
  waits for nothing may stay an ordinary function and then runs on the library's
  thread **without the event loop hearing of it**.
- **A coroutine handler runs on the event loop that `serve` was awaited from, so
  that loop has to keep running for as long as the server does.** Awaiting
  `handle.close(...)` at the end of the program is what keeps it running.
- Raising from `on_request` answers with a bare `500`, and the traceback goes to
  stderr. The exception text is never sent to the peer.
- A refused WebSocket upgrade arrives in `on_request` like any request; over HTTP/2
  and HTTP/3 as a `CONNECT`, which a `2xx` would turn into a tunnel, so answer it
  with a `4xx`.
- `handle.port` is the first bound port (useful with `Port.TCP(0)`), `handle.ports`
  and `handle.addresses` all of them, and `await handle.close(timeout)` stops the
  server. Use `async with` to close on exit.
- `await Server().run(handler, ports, workers=0)` runs several worker threads
  (0 means one per core) and returns a `Cluster`. Every worker's callbacks reach
  the **one** event loop `run` was awaited from, so a CPU-bound Python handler is
  still bound by the GIL and the loop; workers help the library's I/O, not your
  handler code.

Configuration is `ServerConfig(...)` and `ServerLimits(...)` with the Rust fields as
keyword arguments (`address` is text, `accept_backoff` a `(initial, maximum)`
tuple). `certificate=` and `key=` are shorthand for an identity of one chain
entry; `identity=Identity(...)` is the general form. Unset arguments take the
library's defaults.

## Requests and responses

```python
from soyokaze import Request, Response, JSONResponse, FileResponse, Headers

Request("POST", "/items", headers={"content-type": "application/json"}, body=b"{}")
Response(404, headers={"x-reason": "gone"}, body="not here")
JSONResponse({"ok": True})           # serialized with json.dumps; Rust takes JSON text
FileResponse("public/index.html")     # path or pathlib.Path; streamed, never held whole
```

A body is `None`, `bytes`, `str`, a `pathlib.Path` (streamed from disk), a
`BodyStream`, or a native body handed over by the library. `headers` takes a
`Headers`, a mapping, or an iterable of pairs; a ready-made response's `headers=`
**replaces** `Content-Type` (and `Location` on `RedirectResponse`) instead of
appending a second.

Reading: `await response.text()`, `await response.bytes()`.

### Produced bodies

```python
import asyncio
from soyokaze import BodyStream, Response

async def events():
    for n in range(10):
        yield f"data: {n}\n\n".encode()
        await asyncio.sleep(1)

Response(200, headers={"content-type": "text/event-stream"},
         body=BodyStream(events(), None, BodyStream.CAPACITY))
```

`BodyStream(source, length, capacity)`: `source` is an async iterable of `bytes`
(iterated on the event loop), an iterable of `bytes`, or a binary file object
(both read on a thread of their own). `length` `None` means chunked over HTTP/1.1
and ended by the stream over HTTP/2 and HTTP/3. A source that raises, or yields
past `length`, cuts the body off so the peer sees an incomplete message. A stream
can be sent once.

## Client

```python
from soyokaze import Client, ClientConfig

client = Client(ClientConfig(max_redirects=5, roots=[open("ca.pem", "rb").read()]))
response = await client.get("https://example.com/")
await client.post("https://example.com/items", b"...")
```

`ClientConfig` has the Rust fields, with the pool as three arguments:
`pool_idle_per_origin` (8; 0 turns reuse off), `pool_idle_total` (64) and
`pool_idle_timeout` (30 s). `client.jar` and `client.store` are the cookie jar and
HSTS store.

## WebSocket

```python
from soyokaze import CloseCode, Error, Handler, Request, Response, WebSocketConnection

class Echo(Handler):
    async def on_request(self, request: Request) -> Response:
        return Response(404)

    async def accept_websocket(self, request: Request) -> bool:
        return request.path() == "/echo"

    async def on_websocket(self, websocket: WebSocketConnection, request: Request) -> None:
        try:
            while (message := await websocket.read()) is not None:
                await websocket.write(message)
        except Error:
            pass
        await websocket.close(CloseCode.NORMAL, "")
```

- `read()` returns `str`, `bytes`, or `None` once closed. `write()` takes `str` or
  `bytes`. `receive_message()` is the same read; `receive()` reads one frame where
  you want frame-level control.
- The socket is **already full duplex**: one task can await `read()` while another
  `write()`s. Calls in the same direction run one after another in the order
  asked, and frames never interleave. There is no `split()` in Python.
- It is an async context manager: `async with await client.websocket(url) as ws:`
  runs the closing handshake on exit.
- **Origin checking is a single switch in Python and C:** `Handler.websocket_any_origin`
  is `False` by default, and the library then answers `403` to every handshake
  whose `Origin` is not the host it was sent to, even one `accept_websocket`
  accepted. Set it to `True` on a handler reached from other origins, and check the
  origin in `accept_websocket` with `Handshake.origin_allowed` and
  `Handshake.same_origin`. (Rust offers an `Origins` list through
  `websocket_limits`; see [WebSocket](websocket.md).)

## Cancellation

Cancelling the task that awaits a call **on a connection or a WebSocket**
interrupts the call: it gives up, and the connection is left fit only to be
closed, since it may have stopped partway through a message. A cancelled
WebSocket receive leaves sending working and vice versa; the direction given up
on is fit only for `close()`.

A call that works on no connection (`Client.send`, reading a body) runs on until
the library returns, and only the waiting stops; the objects it uses are kept
alive until then.

Cancelling therefore does not abort a request on the wire the way it does in some
other clients. If you need a hard deadline, set `request_timeout`.

## Errors

Every failure is an exception under `soyokaze.Error`, with the Rust variants'
names: `ClosedError`, `ProtocolError`, `LimitError`, `StreamError`, `TimeoutError`,
`TLSError`, `VersionError`, `IOError`, `InvalidError`, plus `RuntimeError` for the
statuses only the C boundary raises. `str(error)` reads exactly as the crate's
`Display` renders the same failure; `error.reason` is the payload, and a
`StreamError` has `id` and `code`.

Note that `TimeoutError`, `IOError` and `RuntimeError` **have the names of builtin
exceptions**, so importing them by name shadows the builtins. Import `soyokaze`
and write `soyokaze.TimeoutError` where both are in play.

## Everything else

The package mirrors the crate's modules, so `soyokaze.codecs.hpack`,
`soyokaze.versions.h2`, `soyokaze.cookies`, `soyokaze.tls`, and so on, hold the
same standalone pieces as `soyokaze::codecs::hpack` etc. `soyokaze.version` is
the library's version. Every test in `ports/python/tests/test_rust_parity.py` pins a
Python name to what the crate's signature or documentation promises, so a
drifted default is caught.

Examples to run: [`ports/python/examples/loopback.py`](../ports/python/examples/loopback.py),
[`ports/python/examples/websocket_loopback.py`](../ports/python/examples/websocket_loopback.py).
