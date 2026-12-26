# Messages: requests, responses, headers and bodies

The same types are used by the client and the server, and by every HTTP version.

## Request

```rust
let request = Request::new(Method::POST, "/items?x=1")
    .with_header("content-type", "application/json")
    .with_body(r#"{"name":"soyokaze"}"#);
```

| Member | Meaning |
|---|---|
| `method`, `target`, `version`, `headers`, `body`, `trailers` | The fields themselves |
| `path()` | The target without the query |
| `query()` | The raw query string, if any |
| `params()` / `param(name)` | Decoded query parameters |
| `with_params(&[(name, value)])` / `add_params` | Add query parameters after the target's own, encoded |
| `cookies()` | The parsed `Cookie` field |
| `is_websocket()` | Whether it asks for a WebSocket upgrade |
| `client` | The peer's socket address, when it has one |
| `security` | What TLS settled for the connection; see [TLS](tls.md) |
| `bytes().await` / `text().await` | Read the whole body |
| `chunk().await` | Read the next piece of the body |

### Methods

`Method` has a variant for each of `GET`, `HEAD`, `POST`, `PUT`, `DELETE`,
`CONNECT`, `OPTIONS`, `TRACE` and `PATCH`, and `Method::Other` for any other
method. RFC 9110 §9.1 makes a method any token, case-sensitive, from an open
set, so `"PROPFIND".parse::<Method>()` gives `Method::Other` holding an
`ExtensionMethod`, and `"get"` is a method of its own rather than `GET`. A name
that is not a token is refused.

- An `ExtensionMethod` holds its name inline, so `Method` stays `Copy` and
  allocates nothing. The name is at most `ExtensionMethod::CAPACITY` (32)
  octets; the longest registered method, `UPDATEREDIRECTREF`, is 17. A longer
  one is refused with `Error::Limit`, and an HTTP/1.x server answers it `501`
  (RFC 9112 §3); over HTTP/2 and HTTP/3 it is a malformed request.
- An extension method is neither safe nor idempotent (`is_safe`,
  `is_idempotent`): this end does not know what it does (RFC 9110 §9.2). It
  may carry content, and its response is framed like any other.
- A server hands every method that is a token to the handler; whether it is
  implemented is the handler's to say (RFC 9110 §9.1 recommends `501` for one
  it does not recognise). `FileResponse::serve` answers an extension method
  `501`.
- In Python, `Method` holds the nine members and `ExtensionMethod`, a `str`,
  any other; `Method.parse(name)` and `Request(name, ...)` give whichever the
  name is. In C an extension method is `SOYOKAZE_METHOD_OTHER`, with its name
  read by `soyokaze_message_method_name` and set by
  `soyokaze_request_new_named` or `soyokaze_message_set_method_name`.

When a request is sent through `Client::send`, `target` is the absolute URL. On
a server, `target` is what the peer sent, and `path()` and `query()` are what you
normally want.

## Response

```rust
let response = Response::new(200)
    .with_header("cache-control", "no-store")
    .with_body("hello");
```

`with_status_code`, `with_header` (**appends**: use `headers.set` to replace),
`with_body`, `with_compression`; `is_success()`, `is_redirection()`,
`is_client_error()`, `is_server_error()` and `reason()` to read one;
`set_cookie(&SetCookie)` and `delete_cookie(SetCookie)` to add `Set-Cookie`
fields.

### Ready-made responses

Each builds a `Response` with its `Content-Type` set, so a handler answers in a
line. The result is an ordinary `Response` that can be adjusted further.

| Type | Content-Type |
|---|---|
| `PlainTextResponse::new(text)` | `text/plain; charset=utf-8` |
| `HTMLResponse::new(html)` | `text/html; charset=utf-8` |
| `MarkdownResponse::new(markdown)` | `text/markdown; charset=utf-8` (RFC 7763 requires the `charset`) |
| `JSONResponse::new(json_text)` | `application/json` (no `charset`: RFC 8259 §11 defines none) |
| `TextResponse::new(content_type, text)` | the type you give; the base of the text responses |
| `FileResponse::new(path)` | by file extension |
| `RedirectResponse::new(location)` | `307` by default (keeps the method); `with_status_code(301/302/303/308)` for the others |

```rust
PlainTextResponse::new("Not Found").with_status_code(404)
RedirectResponse::new("/new").with_status_code(308)
```

- The Rust `JSONResponse::new` takes **JSON text already serialized**; the crate
  has no serializer, and nothing checks the text is valid JSON. The Python
  `JSONResponse` takes the object and serializes it with `json.dumps`.
- `Content-Type` and `Location` carry a single value. To send another media type,
  replace the field: `response.headers.set("content-type", "text/csv; charset=utf-8")`.
  `with_header` would add a second one. (The Python `headers=` argument of a
  ready-made response does the replacing for you.)
- In Python, every ready-made response also takes `status_code=`:
  `JSONResponse({"error": "not found"}, status_code=404)`. A constructor given
  an argument of the wrong type (a `dict` body on `Response`, a non-`int`
  status code) raises `TypeError` at once rather than when the response is sent.
- In Python, `Method`, `Version`, `Compression` and `SameSite` members equal the
  text they are written as (`Method.GET == "GET"`, `Version.V1_1 == "HTTP/1.1"`)
  and hash as it, so a member and its text find each other in a set or a
  dictionary. The comparison is exact (methods are case-sensitive, RFC 9110
  §9.1); `Method.parse` reads other spellings. A member no longer equals its
  number, since equality must agree with the hash; `int(member)` still gives it.

## Headers

Names are stored lowercase and compared case-insensitively. Order is preserved
and a name may repeat (`set-cookie` in particular must never be folded
together).

| Call | Behavior |
|---|---|
| `get(name)` | The first value as `&str`; `None` when absent **or** when that value is not UTF-8 |
| `get_bytes(name)` / `first(name)` | The first value as its exact octets |
| `get_all(name)` | Every value that is UTF-8, in order (others are passed over) |
| `get_all_bytes(name)` | Every value, as its exact octets, in order |
| `get_all_utf8(name)` | Every value as `&str`, or `None` if any of them is not UTF-8 |
| `append(name, value)` | Adds a field; `value` is `&str`, `String`, `&[u8]`, `Vec<u8>`, `Octets`, ... |
| `set(name, value)` | Replaces every field of that name |
| `remove(name)` | Removes every field of that name |
| `contains(name)` / `absent(name)` | Presence |
| `iter()` | `(name, value)` pairs whose value is UTF-8 |
| `iter_bytes()` | Every `(name, value)` pair, the value as its exact octets |

### Field values are octets

A field value is held as the octets that were received or given, in an
[`Octets`](../src/helpers/octets.rs): up to 30 octets inline, longer ones
behind a shared pointer. RFC 9110 §5.5 allows `obs-text` (octets 0x80 to 0xFF)
in a value and asks a recipient to treat it as opaque, so nothing is decoded,
replaced or normalised. A value carrying `caf\xe9` (Latin-1) arrives, is handed
to a handler, and is sent on as exactly those four octets, over HTTP/1.1, HTTP/2
and HTTP/3 alike; two values differing in one octet stay different.

The `&str` accessors are a convenience for the common case and are never
lossy: a value that is not UTF-8 has no string view, so `get` answers `None`
for it rather than a replacement character, and `get_all` and `iter` pass it
over. `get` never falls through to a later field with the same name. Code that
must see every value (a proxy, a logger, anything security-relevant) reads
`get_bytes`, `get_all_bytes` or `iter_bytes`.

```rust
use soyokaze::Headers;

let mut headers = Headers::new();
headers.append("x-legacy", &b"caf\xe9"[..]);
assert_eq!(headers.get("x-legacy"), None);
assert_eq!(headers.get_bytes("x-legacy"), Some(&b"caf\xe9"[..]));
```

Field **names** are tokens (RFC 9110 §5.1) and so always ASCII; they stay
`Text`, a string. An HPACK or QPACK block whose literal name is not UTF-8 is
refused (`Error::InvalidName`) rather than altered.

What a value may not carry is unchanged: CR, LF and NUL are refused (RFC 9110
§5.5), as is leading or trailing whitespace. Appending such a value is not an
error by itself; a message carrying one is refused when it is written, so it
never reaches the wire. The fields the library itself acts on
(`Content-Length`, `Transfer-Encoding`, `Connection`, `Host`, `Expect`,
`Origin`, `Sec-WebSocket-Protocol`, `Content-Encoding`, `If-Range`) are read as
octets, so a value there that is not UTF-8 is refused, never ignored.

On the wire, HTTP/1.x writes names in title case (`Content-Type`) and HTTP/2 and
HTTP/3 in lowercase, as the versions require (`HeaderCase::from_version`).

A message whose field values cannot be framed safely (a value holding a CR or
LF, for example) is never sent; see [.docs/security/messages.md](../.docs/security/messages.md).

## Bodies

```rust
pub enum Body {
    Data(Bytes),      // octets in memory
    Text(String),     // UTF-8 in memory
    File(String),     // a path, read a piece at a time as the body is sent
    Stream(BodyStream), // octets produced as the body is sent
}
```

`String`, `&str`, `Vec<u8>`, `&[u8]` and `Bytes` convert into a `Body`.

**`File` and `Stream` are never held whole.** They are read while being sent, in
pieces of at most `Limits::stream_chunk_size` (64 KiB by default), so serving a
multi-gigabyte file costs about one piece of memory.

A `Body` is not `Clone`: a stream can be read only once. `try_clone()` returns
`None` for a stream. This matters to the client, which can only retry or follow
a redirect that needs the body again when the body can be copied.

### Streams: Server-Sent Events and other produced bodies

```rust
let (sender, stream) = BodyStream::channel(8, None);
tokio::spawn(async move {
    for n in 0..10 {
        if sender.send(format!("data: {n}\n\n")).await.is_err() {
            break; // the peer went away
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    // dropping the sender ends the body normally
});
Response::new(200)
    .with_header("content-type", "text/event-stream")
    .with_body(Body::Stream(stream))
```

- `capacity` is how many pieces the channel holds before `send` waits for the
  connection to take one. That is what keeps a fast producer from running ahead of
  a slow peer. Cancelling a pending `send` leaves the remaining length available
  for another send.
- With no length, the body is chunked over HTTP/1.1 and closed by the end of the
  stream over HTTP/2 and HTTP/3. With a length (`channel(8, Some(n))` or
  `BodyStream::with_length`), it is framed with `Content-Length` and must deliver
  exactly that many octets: ending early fails the send, and `send` refuses
  octets past the length with `Error::Limit`.
- `sender.send` returns `Error::Closed` once the stream is gone, so a producer
  knows to stop.
- `sender.abort(reason)` wakes a waiting reader even if another sender is
  still alive. The peer sees a reset stream or a connection closed partway
  through a chunked body.
- `BodyStream::new(reader, length)` wraps any `AsyncRead`.

### Reading a received body

`response.bytes().await` and `.text().await` read the whole body, bounded by
the limits. To process a large body as it arrives, read it with `chunk()`,
which hands over one piece at a time and `None` at the end:

```rust
let mut response = client.get("https://example.com/large").await?;
let mut total = 0;
while let Some(piece) = response.chunk().await? {
    total += piece.len();
}
```

```python
while (piece := await response.chunk()) is not None:
    total += len(piece)
```

A body held in memory (`Body::Data`, `Body::Text`, a file) comes whole, as one
piece. Once a body arriving from the peer has ended, the trailer section it
ended with is in `trailers`. A small body may arrive whole, with its trailer
section already in `trailers`; one still arriving brings its own at its end.
Code that passes a message on takes both, `body` and `trailers`.

Cancelling a Rust `chunk()`, `bytes()` or `text()` call loses nothing: what it
had read stays in the message, and the next call carries on from there, so each
can sit in a `select!` or under a timeout. A body that ended short fails that
call and every later one; `None` and an empty result only ever mean that the
whole body has been read. To collect a stream,
`Body::read_in(max)` checks the limit as the pieces arrive and returns any
trailers on success, including trailers set by a channel producer.

### Trailers on a streamed body

A trailer section (RFC 9110 §6.5) follows the content, so a body produced
as it is sent may only know its trailers at the end: a digest of what was
sent, a gRPC status. `BodySender::set_trailers` gives a `BodyStream::channel`
its trailer section, and the connection sends it after the last piece: as
the chunked coding's trailer section over HTTP/1.1, and as a trailing
HEADERS over HTTP/2 and HTTP/3. It follows the message's own `trailers`,
which go out first.

```rust
let (sender, stream) = BodyStream::channel(4, None);
tokio::spawn(async move {
    sender.send(chunk).await?;
    sender.set_trailers(Headers::from_iter([("grpc-status", "0")]))
});
response.body = Some(Body::Stream(stream));
```

```python
stream = BodyStream(pieces(), None, BodyStream.CAPACITY)
stream.trailers = Headers([("grpc-status", "0")])
```

A body arriving from a peer and sent on as it arrives (`BodyStream::incoming`,
which is what a received message's streamed body is) takes its trailer
section with it the same way, so a proxy forwards trailers without holding
the body. Such a body is read to the end its own framing gives it, even
once its declared length has arrived, so that what follows the last octet
is in hand.

Set the trailers before the stream ends: before the last sender is dropped,
or, for a stream with a length, before its last piece is sent, since such a
stream ends as soon as its length has been read. A field RFC 9110 §6.5.1
forbids in a trailer (framing, routing, authentication, `Content-Type` and
the like) is refused with `Error::Invalid`, and so is a second section.
HTTP/1.1 has a place for trailers only in a chunked body, so an HTTP/1.1
message whose own `trailers` are set is chunked even when its length is
known; a stream's trailers after a body sent with `Content-Length`, and any
trailers to or from HTTP/1.0, are dropped. The body is used up as it is read, so `bytes()`
after `chunk()` finds only what is left. In C, `soyokaze_message_next_body_piece`
does the same.

On HTTP/2 and HTTP/3, a stream's flow-control credit is returned only as its
body is read, so a reader that stops reading stops the peer instead of the
connection buffering everything it sends. Dropping the body tells the
connection so the stream can be stopped rather than drained into nowhere.
`BodyReader` adapts a body to `AsyncRead` for code that wants one.

`bytes()`, `text()` and `chunk()` take `&mut self`, because a body still
arriving is read into the message. So the result must be bound before the
message is read from again in the same expression:

```rust
// error[E0502]: `response` is borrowed mutably and immutably at once
// println!("{} {}", response.status_code, response.text().await?);
let text = response.text().await?;
println!("{} {text}", response.status_code);
```

A `text(self)` that consumed the response would not help here either: it
would move the response while `status_code` is still to be read (E0505).

## Serving files

```rust
async fn files(request: Request) -> Response {
    FileResponse::serve(&request, "public/index.html").await
}
```

`FileResponse::serve` answers like a static file server, judged from one open
file so the answer describes a single version of it:

- Only `GET` and `HEAD`; another of the nine `Method` variants is `405` with `Allow: GET, HEAD`, and an extension method (`Method::Other`) is `501`, as RFC 9110 §9.1 asks for a method the server does not recognise.
  A missing path or a non-regular file is `404`, an unreadable one `403`, any
  other failure to open it `500`. A FIFO or a device is refused at once,
  never waited on.
- `Last-Modified`, a strong `ETag` (from length and modification time),
  `Accept-Ranges: bytes` and `Content-Length`; the content is streamed.
- Preconditions in RFC 9110 §13.2.2's order: `If-Match`, `If-Unmodified-Since`
  (`412`), `If-None-Match`, `If-Modified-Since` (`304`). A date condition sent
  on more than one field line, or as a list, is ignored (§13.1.3, §13.1.4).
- A single byte range in `Range` on a `GET` is `206` with `Content-Range`,
  unless an `If-Range` no longer matches (then the whole file is sent). An
  `If-Range` on more than one field line never matches. A range starting past
  the end is `416` with `Content-Range: bytes */length`; a non-zero suffix
  (`bytes=-5`) of an empty file is satisfiable but selects nothing, so the
  empty file is sent as `200`.
- Several ranges are answered as `multipart/byteranges`, merged where they
  overlap and in the order the request named them; see
  [server.md](server.md#several-ranges). A `Range` that does not parse, or
  that asks for more than 16 ranges, is ignored and the whole file is sent, as
  RFC 9110 §14.2 allows.

`serve` does not decide *which* file a request means. **You** must map the
request path to a filesystem path, and you must reject path traversal (`..`,
absolute paths, symlinks out of the root) before calling it. `FileResponse::new(path)`
is the unconditional form: the file is opened when the response is sent, so a
missing file surfaces then.

## Compression

Codings: `zstd`, `br` (Brotli), `gzip`, `deflate`, and `Auto`.

- **Received:** a client (`Role::UserAgent`) adds `Accept-Encoding: zstd, br, gzip, deflate` unless
  the request has one, and hands the response over decoded. A connection in
  `Role::Proxy` does neither: it forwards what its own client asked for and hands
  the response on as the origin coded it, since undoing a coding is a
  transformation RFC 9110 §7.7 forbids a proxy under `Cache-Control: no-transform`. Decoding is held to
  `Limits::max_decompressed_body_size` (64 MiB by default). Decoding past
  this limit returns `Error::Limit` even when reading one piece at a time. **Only a user agent decodes what it
  receives.** A server hands a request body over still coded (check
  `Content-Encoding`), and a handler that decodes it chooses its own ceiling: convert
  with `Message::from(request)`, call `message.decompress(max)`, and convert back with
  `Request::try_from`.
- **Sent:** set `response.compression` (or `with_compression`). `Auto` picks the
  best coding the request's `Accept-Encoding` allows and adds
  `Vary: Accept-Encoding`; an explicit coding is applied whatever the peer said.
  A coded response's strong `ETag` is made weak (`W/`) and its `Accept-Ranges`
  taken off: both describe the uncoded octets, and a client that resumed a coded
  download with a range of those would end up with a damaged file. A body
  produced over time is flushed out of the encoder whenever its source pauses,
  so each event of a compressed event stream arrives when it is sent.
  Nothing is done to a body that already has a `Content-Encoding`, an empty body,
  a `1xx`/`204`/`304`, or a partial (`206`) response. A client request with `Auto`
  is sent as is, since there is no exchange to consult.

## Versions

`Request` and `Response` carry a `version`. You never set a response's: it is
replaced by the request's. `Version` is `V1_0`, `V1_1`, `V2_0`, `V3_0`;
`as_str()` gives `HTTP/1.1`, `HTTP/2`, `HTTP/3`, and `alpn()` the ALPN token.
