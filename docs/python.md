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
compiled library, and the package ships `py.typed`, so mypy and other type
checkers read its annotations.

## Where the library is found

`SOYOKAZE_LIBRARY`, when set, is the only place looked at: point it at the
library to use. Otherwise the copy bundled with the package is loaded.

When the package runs from a checkout of the repository (recognised by
`Cargo.toml`, `include/soyokaze.h` and `ports/python/pyproject.toml` around it,
not merely by how deep it sits), the builds in `target/{release,debug}` and
`ports/python/target/{release,debug}` are candidates too, and the **newest file
wins**, so a release build left over from yesterday does not shadow the debug
build you just made. Nothing else is searched: an installed package never looks
in a directory derived from where it was installed (which for a system install
could be `/usr/target/release`), nor on the system loader's path.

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
  `Threads.offload(call, *arguments)` awaits a blocking call of your own on those
  threads, and `Runtime.resolved(value, loop)` waits on `loop` for what a
  handler produced when it is awaitable.
- A call that waits holds one of `Threads`' 1024 threads, a WebSocket with nothing to
  read included; past that, calls queue. `Threads.configure(workers)` before the
  first awaited call sets another number.
- **`os.fork` starts over.** A child has none of its parent's threads, so it gets
  a default runtime and pool of its own on first use, and a client, server,
  connection or message made before the fork raises `InvalidError` there. Make new
  ones in the child. `multiprocessing` with the `fork` start method is the same case.
- An encoder, a decoder, a hash, a multipart parser or a cookie shared between threads
  is used by one of them at a time, and the others wait. A `Message` is not guarded so:
  keep one to a single thread, or to the event loop.
- An integer that does not fit the C type it crosses as raises `InvalidError`.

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
- `handle.port` is the first bound port (useful with `Port.TCP(0)`), `handle.ports()`
  and `handle.addresses()` all of them, and `await handle.close(timeout)` stops the
  server. As in Rust, `timeout` is required: `None` takes `shutdown_timeout`
  (30 s by default) and `0` waits as long as it takes. Use `async with` to close
  on exit, which closes with `None`. Every open WebSocket is closed with `1001`
  then, and a handler still running when the timeout passes is cancelled; that
  cancellation is not printed as a failure.
- `handle.signal()` (and `cluster.signal()`) is a `Shutdown` whose `signalled()`
  turns true when closing starts, for a long-running handler to poll.
- The server binds `127.0.0.1` unless `ServerConfig(address=...)` says
  otherwise; `"::"` serves every interface.
- Each call of a handler holds one of the runtime's threads for blocking work until
  it returns, a coroutine's included, and a WebSocket's or an `on_connection`'s for
  as long as it lives. `Runtime(blocking_threads=...)`, passed to `serve`, and
  `run(..., blocking_threads=...)`, for each worker, set how many there are, 512 by
  default. One in eight is kept for reading files and resolving names, so 448 calls
  run at once and the next waits.
- A close whose timeout passes returns while handlers may still be running, but none
  is called afterwards. Cancelling `close` does not stop
  one that has begun; one that has not is never made, and can be asked for again.
- A server left open when the interpreter exits stops calling its handler then. The
  exit waits for handlers still running, one second at most.
- `await Server().run(handler, ports, workers=0)` runs several worker threads
  (0 means one per core) and returns a `Cluster`. Every worker's callbacks reach
  the **one** event loop `run` was awaited from, so a CPU-bound Python handler is
  still bound by the GIL and the loop; workers help the library's I/O, not your
  handler code.

Configuration is `ServerConfig(...)` and `ServerLimits(...)` with the Rust fields as
keyword arguments (`address` is text, `accept_backoff` a `(initial, maximum)`
tuple). `certificate=` and `key=` are shorthand for an identity of one chain
entry, and one without the other raises `InvalidError`; `identity=Identity(...)` is
the general form. Unset arguments take the
library's defaults. `ServerConfig.compact()`, `ServerLimits.compact()`, `Limits.compact()`,
`ClientConfig.compact()` and `ClientLimits.compact()` are the presets for small
memory ([Limits](limits.md#compact-limits)). The content-coding settings are
`Limits` fields too, and `soyokaze.codecs.compression.EncoderSettings` holds them
on their own for `Compression.encode(input, settings)` and
`Message.compress(accepted, settings)`.

### Beyond answering requests

The features in [Server](server.md) are all here, under the same names:

- `await request.send_interim(Response(103, headers=[("link", "</a.css>; rel=preload")]))`
  sends an interim response ahead of the final one and returns whether it went
  (`False` for HTTP/1.0). `100 Continue` is sent for you when the body is
  first read.
- `await request.form(MultipartLimits(...))` reads a URL-encoded or
  `multipart/form-data` form into a `Form` of `FormField`s (`name`, `value`,
  `filename`, `content_type`); `Form.urlencoded`, `Form.multipart` and
  `MultipartParser` (`push`, `finish`, `next_event`) parse a body in hand.
  `ByteRanges.parse_set(value, size, max)` reads a `Range` field.
- `TrustedProxies(["10.0.0.0/8"]).resolve(request)` is who sent a request a
  server received, from `X-Forwarded-*` (or, with
  `fields=ForwardingFields.FORWARDED`, `Forwarded`) believed only from those
  networks; `Forwarded.parse` reads one field.
- `ServerConfig(proxy_protocol=ProxyProtocol(TrustedProxies([...])))` reads a
  PROXY protocol header on every TCP and Unix socket connection; `ProxyHeader`
  reads and writes one by hand.
- `ServerConfig(server_names=[("example.com", identity), ("*.example.net", other)])`
  picks the identity by the TLS server name, `server.reload(identity,
  server_names)` replaces them while the server runs, and
  `identity.set_ocsp(der)` staples an OCSP response.
- `server.open(port)` binds a port without serving it, and
  `RawSocket.from_descriptor(TransportKind.STREAM, descriptor)` takes up a
  socket handed over by descriptor (from a parent process, say); `await
  server.adopt(handler, sockets)` serves such sockets as `serve` serves ports
  (see [Server](server.md#sockets-opened-elsewhere)).
- `ServerConfig(observer=function)` calls `function(event)` with a
  `ServerEvent` as connections open and close and requests start and finish.
  It runs on the library's threads while the connection waits, so hand the
  event on (`loop.call_soon_threadsafe`, a `queue.Queue`) rather than doing
  work in it.
- `Limits(keepalive_interval=30.0)` pings idle HTTP/2 and HTTP/3 connections.
- A `Handler` that overrides `on_connection(self, connection)` runs each
  connection itself: `await connection.receive()`, `await
  connection.send(Message.from_response(...))`, and for `CONNECT`, after a
  `2xx`, `tunnel = await connection.tunnel(request_message)` with
  `await tunnel.read()`, `await tunnel.write(data)` and `await
  tunnel.shutdown()`. Its connections are driven from the runtime `serve` was
  given (from `Runtime.default()` under `run`).
- A `Handler` proxies UDP (RFC 9298; see [Server](server.md#proxying-udp))
  when it overrides `accept_udp_proxy(self, request) -> bool` and
  `on_udp_proxy(self, proxy)`. `udp_proxy_template` is a class attribute
  (`None` takes the well-known path). `proxy.target` is the `UDPTarget`, and
  `proxy.request` is the request without its body, which is the tunnel.
  Answer with `await proxy.accept()` (a `UDPProxySession`), `await
  proxy.refuse(403)`, or `await forwarder.serve(proxy)`, where `forwarder =
  UDPForwarder(UDPProxyPolicy.internet())`. `UDPProxyPolicy(allow=[...],
  deny=[...], allow_internal=False)` permits nothing by default, and
  `UDPForwarder(policy, idle_timeout=None)` (or `math.inf`) relays without
  an idle limit. The forwarder refuses with `502` or `500` and a
  `Proxy-Status` field saying why, as the Rust one does; earlier versions
  answered `403` to a target the policy forbids. A template that breaks RFC
  9298 §2 raises `InvalidError` when the `UDPTemplate` is made.
- A response's `priority` header field overrides the client's priority for
  that response (RFC 9218 §8; see [Server](server.md#priorities)).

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

Header values are octets: `append`, `set` and `headers=` take `str` (sent as
UTF-8) or `bytes` (sent as they are, `obs-text` included, RFC 9110 §5.5). The
`str` readers decode **strictly** as UTF-8, as the crate's do:
`headers.get(name)` is `None` when the first value is not UTF-8, `get_all` and
iteration pass such a value over, `get_all_utf8` is `None` if any value is not
UTF-8, and `headers[name]` raises `UnicodeDecodeError` (and `KeyError` when the
field is missing). `get_bytes`, `get_all_bytes`, `iter_bytes` and
`message.header_bytes(name)` see every value exactly. A decoded HPACK or QPACK
`HeaderField.value` is `bytes`.

```python
headers = Headers([("x-legacy", b"caf\xe9")])
headers.get("x-legacy")        # None: not UTF-8, and nothing is replaced
headers.get_bytes("x-legacy")  # b"caf\xe9"
```

Reading: `await response.text()`, `await response.bytes()`, or a piece at a
time with `await response.chunk()`, which returns `None` at the end.

Every ready-made response takes `status_code=` and `headers=`:
`JSONResponse({"error": "not found"}, status_code=404)`. `RedirectResponse`
defaults to 307. A constructor given an argument of the wrong type (a `dict`
body, a `str` status code) raises `TypeError` at once.

`Method`, `Version`, `Compression` and `SameSite` members equal the text they are
written as and hash as it: `request.method == "POST"`,
`response.version == "HTTP/2"`. The comparison is exact; `Method.parse` reads
other spellings. A member does not equal its number (`int(member)` gives that),
since equality has to agree with the hash.

Any other token is a method too (RFC 9110 §9.1) and is an `ExtensionMethod`, a
`str` equal to its name: `Method.parse("PROPFIND")`, `Request("PROPFIND", url)`
and `await client.fetch("PROPFIND", url, body=...)` take one, and
`request.method` is one for such a request. It is at most
`ExtensionMethod.CAPACITY` (32) octets, neither safe nor idempotent, and never
one of the nine `Method` names.

Query parameters: `request.params()`, `request.param(name)`, and
`request.with_params(pairs)` / `add_params(pairs)` to add them, encoded.
`soyokaze.codecs.percent` (`Percent`, `Form`) and `soyokaze.codecs.punycode`
(`Punycode`) are the codecs underneath.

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
can be sent once. Its `trailers` attribute, a `Headers` set before the stream
is sent or by the source before it is done, is the trailer section the body
ends with; see
[Trailers on a streamed body](messages.md#trailers-on-a-streamed-body). The
crate's `BodySender::set_trailers` is `BodySender.set_trailers`. Over HTTP/2 and HTTP/3, `Client.send` returns a response that
arrives before a streamed request body has ended. The rest of the body is still
sent; see [Responses that arrive before the request body ends](client.md#responses-that-arrive-before-the-request-body-ends).

## Client

```python
from soyokaze import Client, ClientConfig

client = Client(ClientConfig(max_redirects=5, roots=[open("ca.pem", "rb").read()]))
response = await client.get("https://example.com/search", headers={"accept": "application/json"}, params={"q": "soyokaze"}, timeout=10.0)
await client.post("https://example.com/items", b"...", total_timeout=60.0)
await client.send(request, timeout=5.0)
```

The verbs take the Rust `RequestBuilder`'s settings as keyword arguments:
`headers=`, `params=` (added after the URL's own query), `timeout=` (overrides
`request_timeout`) and `total_timeout=` (overrides `total_timeout`, which runs to
the last octet of the body). `None` takes the client's value and `0` sets no
bound.

`ClientConfig` has the Rust fields, with the pool as three arguments:
`pool_idle_per_origin` (8; 0 turns reuse off), `pool_idle_total` (64) and
`pool_idle_timeout` (30 s). Every number keeps the Rust meaning, zero included:
`request_timeout=0` waits forever, as in Rust; the binding translates to the C
encoding itself. `client.jar` and `client.store` are the cookie jar and HSTS
store.

The [client features](client.md#configuration) are keyword arguments of
`ClientConfig` with the Rust names, except where Python has a simpler form:

```python
from soyokaze import ClientConfig, RetryPolicy
from soyokaze.auth import Credentials

config = ClientConfig(
    identity=Identity([chain_pem], key_pem),                 # mutual TLS
    unix_sockets={"http://docker": "/var/run/docker.sock"},
    proxy="socks5h://user:pass@127.0.0.1:1080", no_proxy="localhost, .internal",
    resolver=lambda host, port: ["192.0.2.10"],                # IP literals
    retry=RetryPolicy(max_retries=3),
    credentials={"https://api.example": Credentials("user", "pass")},
    redirect_policy=lambda redirect: redirect.target.startswith("https://"),
)
```

- `resolver` is a plain callable `(host, port) -> [address, ...]`; it runs on a
  worker thread, and raising fails the name.
- `redirect_policy` takes a `Redirect` whose `origin` and `target` are the
  absolute URLs as text, with `status`, `method` and `hop`; raising refuses the
  redirect. `method` is `None` for an extension method, which the redirect
  keeps unless it is a 303.
- `ClientLimits(Limits(content_codings=False))` makes the client's connections
  add no `Accept-Encoding` and hand every response over as it was coded (see
  [Limits](limits.md#content-codings)).
- `tls_resumption=False` (or `max_tls_sessions=0`) turns resumption off;
  `alt_svc=False` stops following `Alt-Svc`.
- `client.websocket(url, headers=..., protocols=[...])` offers subprotocols;
  `socket.subprotocol` is the one chosen.
- `response.informational` lists the interim responses, and
  `response.security.peer_certificate` is the server's certificate as DER.
  `request.interim = callback` has `callback(response)` called with each
  interim response as it arrives, ahead of the final one, on one of the
  library's threads; it must not block.
- `ClientConfig(role=Role.PROXY)` makes the client's connections act as a
  proxy: no `Accept-Encoding` added, nothing decoded (see
  [Client](client.md)).
- `client.network_changed()`, `client.clear_alternatives()` and
  `client.alternative_count()` reach the `Alt-Svc` and session caches.
- `ServerConfig(client_auth_roots=[ca_pem], client_auth_required=True)` asks
  clients for a certificate; a request's `security.peer_certificate` holds it.
- `priority=Priority(1, incremental=True)` on `fetch` and the verbs asks for
  the response at that priority (RFC 9218; see
  [Client](client.md#priorities)), and `await connection.prioritize(stream_id,
  priority)` moves one already on its way. `Priority.parse`, `Priority.of`,
  `merged` and `to_field` match the Rust calls.
- `session = await client.udp_proxy(template, host, port)` opens a UDP
  proxying tunnel (see [Client](client.md#proxying-udp)). Use `await
  session.send(payload)`, `await session.receive(timeout)` (which returns
  `None` once the tunnel has closed) and `await session.close()`. `send`
  raises `InvalidError` for a payload over 65 527 octets, and `receive`
  raises `ProtocolError` after aborting the stream when the peer sends one.
  After `close()`, or once the stream is reset, `send` raises `ClosedError`
  (RFC 9297 §2.1).
  `session.unreliable` says whether payloads may travel in QUIC datagrams.
  `Capsule`, `CapsuleProtocol` and `UDPTemplate` are the pieces underneath.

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

Cancelling the task that awaits a call **on a connection, a WebSocket or a UDP
tunnel**
interrupts the call: it gives up, and the connection is left fit only to be
closed, since it may have stopped partway through a message. A cancelled
receive on a WebSocket or a UDP tunnel leaves sending working and vice versa; the
direction given up on is fit only for `close()`.

A call that works on no connection (`Client.send`, reading a body) runs on until
the library returns, and only the waiting stops; the objects it uses are kept
alive until then.

Cancelling therefore does not abort a request on the wire the way it does in some
other clients. If you need a hard deadline, set `request_timeout`.

## Errors

Every failure is an exception under `soyokaze.Error`, with the Rust variants'
names: `ClosedError`, `ProtocolError`, `LimitError`, `StreamError`, `TimeoutError`,
`TLSError`, `VersionError`, `IOError`, `InvalidError`, plus `RuntimeError` and
`PanicError` (in `soyokaze.errors`) for the statuses only the C boundary raises.
`PanicError` means the library panicked during the call, which is a bug in the
library; the objects the call was given may be left half-changed. `str(error)` reads exactly as the crate's
`Display` renders the same failure; `error.reason` is the payload, and a
`StreamError` has `id` and `code`.

Note that `TimeoutError`, `IOError` and `RuntimeError` **have the names of builtin
exceptions**, so importing them by name shadows the builtins. Import `soyokaze`
and write `soyokaze.TimeoutError` where both are in play.

## Parsers for a client of your own

These modules hold the crate's standalone parsers. None of them opens a
connection. Import them as submodules, for example `from soyokaze.proxy import
Proxy`.

| Module | Holds |
|---|---|
| `soyokaze.helpers.md5`, `soyokaze.helpers.sha256` | `MD5.digest(data)` / `SHA256.digest(data)` and the incremental `MD5` / `SHA256`, shaped like `soyokaze.helpers.sha1` (`SHA1.digest(data)`, `SHA1`) |
| `soyokaze.auth` | `Challenge.parse_all(value)`, `Challenge.preferred(challenges)`, `Credentials(username, password).basic()`, `DigestAlgorithm`, `Digest.from_challenge(challenge).authorization(credentials, method, uri, nc, cnonce)`, `Digest.cnonce()` |
| `soyokaze.proxy` | `Proxy.parse(url)`, `ProxyScheme`, `ProxyCredentials`, `NoProxy(list)`, `ProxyEnvironment.read()` / `.from_lookup(callable)` / `.select(scheme, host, port)`, `ProxyTarget(host).authority(port)` |
| `soyokaze.altsvc` | `AltSvc.parse(value)`, `AltService`, `AltSvcCache(limits).learn(origin, field)` / `.lookup(origin, protocol)` / `.forget(origin, service)`, `AltSvcLimits` |
| `soyokaze.sse` | `EventStream(limits)` with `push(chunk)`, `next_event()`, `finish()`, `last_event_id()`, `retry()`; `Event`, `EventLimits`, `EventStream.MEDIA_TYPE` |
| `soyokaze.cookies` | `BundledSuffixes.SOURCE`, `.DATE`, `.SHA256`, `.AVAILABLE`, `.public_suffix(domain)`, `.is_public_suffix(domain)` |

```python
from soyokaze.auth import Challenge, Credentials, Digest

challenge = Challenge.preferred(Challenge.parse_all(www_authenticate))
digest = Digest.from_challenge(challenge)
header = digest.authorization(Credentials("Mufasa", "Circle of Life"), "GET", "/dir/index.html", 1, Digest.cnonce())
```

Things to know:

- `repr()` of `Credentials`, `ProxyCredentials`, and anything holding them never
  shows the password. The `password` attribute still holds it.
- `Challenge`, `Credentials`, `ProxyCredentials`, `AltService`, `AltSvc`, `Event`
  and the limits classes are plain Python values that compare by content.
  `Proxy`, `ProxyTarget`, `NoProxy`, `ProxyEnvironment`, `Digest`, `AltSvcCache`
  and `EventStream` wrap a library object.
- `ProxyEnvironment.http`, `.https`, `.all` and `.select(...)` return copies, so
  changing them does not change the environment. `ProxyEnvironment.from_lookup`
  calls your function with each variable name and takes `None` as unset. An
  exception it raises comes out of `from_lookup`. The uppercase `HTTP_PROXY` is
  never asked for (httpoxy).
- `EventStream` takes one call at a time, so it is safe to share between threads.
  A `LimitError` from `next_event()` ends the stream.
- The crate's `ProxyTunnel` (the `CONNECT` and SOCKS5 handshake) is not bound;
  see [C](c.md#parsers-for-a-client-of-your-own) for why. `ProxyTarget.authority`
  and `Proxy.authorization` give what a `CONNECT` request needs.

## Everything else

The package mirrors the crate's modules, so `soyokaze.codecs.hpack`,
`soyokaze.versions.h2`, `soyokaze.cookies`, `soyokaze.tls`, and so on, hold the
same standalone pieces as `soyokaze::codecs::hpack` etc. `soyokaze.version` is
the library's version. The crate's `soyokaze::blocking` module has no
Python counterpart, since the package is `asyncio` throughout. Every test in `ports/python/tests/test_rust_parity.py` pins a
Python name to what the crate's signature or documentation promises, so a
drifted default is caught.

Examples to run: [`ports/python/examples/loopback.py`](../ports/python/examples/loopback.py),
[`ports/python/examples/websocket_loopback.py`](../ports/python/examples/websocket_loopback.py).
