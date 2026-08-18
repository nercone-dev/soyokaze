# Python

The `soyokaze` package calls the library's [C ABI](c.md) through `ctypes`. Its
modules mirror the crate: `soyokaze.models`, `soyokaze.api`, `soyokaze.tls`,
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

## Servers

A handler is a function that takes a `Message` and returns one. It may be a
coroutine function; it then runs on the event loop that `Server.serve` was
awaited from, so serve from the loop the program keeps running.

```python
async def handler(request):
    return soyokaze.Message.text("Hello!", request.version)

server = soyokaze.Server(soyokaze.ServerConfig(certificate=cert_pem, key=key_pem))
async with await server.serve(handler, [soyokaze.Port.TCP(8443), soyokaze.Port.QUIC(8443)]) as handle:
    ...
```

- The response does not need a stream id; the library copies the request's.
- A handler that raises answers with a bare `500`, and the traceback is printed
  to stderr.
- `on_websocket=` takes a function that runs each accepted WebSocket. The socket
  is closed and freed when it returns. Without `on_websocket`, upgrade requests
  reach the handler like any other request.
- `ServerHandle` is an async context manager; leaving it awaits `close()`.
  `handle.port` is the port the first listener bound, which is how to learn a
  port the kernel chose.
- `await Server.run(handler, ports, workers)` runs on several threads and
  returns a `Cluster`; a `workers` of zero means one per core.

## Clients

```python
client = soyokaze.Client()
response = await client.get("https://example.com/")
body = await response.body()

async with await client.open(soyokaze.URL("https://example.com/")) as connection:
    request = soyokaze.Message.request(soyokaze.Method.GET, "/", connection.version)
    response = await client.request(connection, request)
```

## Concurrency and cancellation

- Calls on one connection or message run one at a time, in the order they were
  made. A WebSocket is full duplex: a send runs while a receive waits, and only
  calls in the same direction wait for each other.
- Cancelling the task that awaits a call on a connection or WebSocket (for
  example with `asyncio.wait_for`) interrupts the call. The connection can then
  only be closed, since it may have stopped part-way through a message. For a
  WebSocket only the cancelled direction is affected: after a cancelled receive
  you can still send, including the close.
- A call that works on no connection, such as `Client.fetch` or reading a body,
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
