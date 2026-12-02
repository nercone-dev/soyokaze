# Python

The `soyokaze` package calls the library's [C ABI](c.md) through `ctypes`. Its
modules mirror the crate: `soyokaze.types`, `soyokaze.api`, `soyokaze.tls`,
`soyokaze.websocket`, `soyokaze.cookies`, `soyokaze.hsts` and
`soyokaze.helpers`, with the common names re-exported from `soyokaze`.

## Finding the library

The package looks for the shared library in this order:

1. the path in the `SOYOKAZE_LIBRARY` environment variable;
2. the copy shipped inside the installed package;
3. the crate's own `target/release` and `target/debug` directories, when the
   package is run from inside the repository;
4. the system loader.

## Async

Everything that waits on a peer (a request, a response, a frame, a server
shutting down) is a coroutine; everything that only reads or builds a value
already in hand is an ordinary call.

The library's calls block the calling thread, so each one runs on a worker
thread (`soyokaze.runtime.Threads`) while the event loop carries on. A call
holds its thread for as long as it waits, so the `Limits` timeouts are what
bound how long; a call still waiting keeps the interpreter from exiting.

## The same API as Rust

`Headers`, `Request`, `Response`, the ready-made responses, `Handler`, `Client`
and `WebSocketConnection` have the crate's names, methods and defaults, so a
program reads the same in either language. Where Python does it differently,
it is because the language does:

| | Rust | Python |
|---|---|---|
| A body | `Option<Body>`: `Data`, `Text`, `File` | `None`, `bytes`, `str`, `pathlib.Path` |
| A ready-made response | `PlainTextResponse::new("hi")` returns a `Response` | `PlainTextResponse("hi")` is a `Response` subclass |
| Status and fields at construction | `.with_status_code(404).with_header(...)` | `status_code=404, headers={...}` (the `with_` methods work too) |
| JSON | `JSONResponse::new(text)`; no `json()` | `JSONResponse(obj)`; `await request.json()` |
| A WebSocket message | `WebSocketMessage::Text` / `Binary` | `str` / `bytes` |
| `Message` from a request | `Message::from(request)` | `Message.from_request(request)` |
| A request from a `Message` | `Request::try_from(message)` | `Request.from_message(message)` |
| A field section | methods only | methods, plus `headers["name"]`, `in`, `del` |

`Request` and `Response` are plain Python objects; they cross into the
library only when a request is sent or a response returned.

## Servers

A handler is a `Handler` subclass, or a function that takes a `Request` and
returns a `Response`. Every method may be a coroutine; it then runs on the
event loop that `Server.serve` was awaited from, so serve from the loop the
program keeps running.

```python
from soyokaze import PlainTextResponse, Port, Request, Response, Server, ServerConfig

async def hello(request: Request) -> Response:
    return PlainTextResponse(f"Hello, {request.path()}!")

server = Server(ServerConfig(certificate=cert_pem, key=key_pem))
async with await server.serve(hello, [Port.TCP(8443), Port.QUIC(8443)]) as handle:
    ...
```

- The server frames the response in the request's version and stream; a
  handler never sets either.
- A handler that raises, or returns something that is not a `Response`,
  answers with a bare `500`, and the traceback is printed to stderr.
- WebSockets: see [WebSocket](websocket.md#accepting).
- `ServerHandle` is an async context manager; leaving it awaits `close()`.
  `handle.port` is the port the first listener bound, which is how to learn a
  port the kernel chose.
- `await Server.run(handler, ports, workers)` runs on several threads and
  returns a `Cluster`; a `workers` of zero means one per core.

See [Server](server.md) for everything a request and a response carry.

## Clients

```python
client = soyokaze.Client()
response = await client.get("https://example.com/")
print(response.status_code, await response.text())

response = await client.send(soyokaze.Request("POST", "https://example.com/items", body=b"..."))
```

To hold a connection open, work one level down with `Message`:

```python
async with await client.open(soyokaze.URL("https://example.com/")) as connection:
    request = soyokaze.Message.request(soyokaze.Method.GET, "/", connection.version)
    response = await client.request(connection, request)
```

### Bodies that are still arriving

A request reaches its handler, and a response its client, as soon as its
field section has arrived. A body still arriving is a `NativeBody`: read it a
piece at a time as it arrives, or read it in whole with `await
request.bytes()`, which keeps what it read and puts any trailer section in
`request.trailers`.

```python
async def upload(request: soyokaze.Request) -> soyokaze.Response:
    size = 0
    if isinstance(request.body, soyokaze.NativeBody):
        async for piece in request.body:
            size += len(piece)
    return soyokaze.PlainTextResponse(f"{size} octets")
```

A body that ends short, or whose stream the peer reset, raises when it is
read rather than looking complete.

## Concurrency and cancellation

- Calls on one connection or message run one at a time, in the order they were
  made. A WebSocket is full duplex: a send runs while a receive waits, and only
  calls in the same direction wait for each other.
- Cancelling the task that awaits a call on a connection or WebSocket (for
  example with `asyncio.wait_for`) interrupts the call. The connection can then
  only be closed, since it may have stopped part-way through a message. For a
  WebSocket only the cancelled direction is affected: after a cancelled receive
  you can still send, including the close.
- A call that works on no connection, such as `Client.send` or reading a body,
  runs on until the library returns; only the waiting stops.
- Native handles are freed only when every call using them has finished, so
  letting an object be garbage-collected while a call is in flight is safe.

## Errors

Every failure raises a subclass of `soyokaze.Error`: `ClosedError`,
`ProtocolError`, `LimitError`, `StreamError`, `TimeoutError`, `TLSError`,
`VersionError`, `IOError` and `InvalidError` (`TimeoutError` and `IOError`
shadow the built-in names), plus `soyokaze.errors.RuntimeError`, which is not re-exported
from `soyokaze`. `StreamError` means one stream failed and the connection is still
usable.
