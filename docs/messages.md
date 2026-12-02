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
| `cookies()` | The parsed `Cookie` field |
| `is_websocket()` | Whether it asks for a WebSocket upgrade |
| `client` | The peer's socket address, when it has one |
| `security` | What TLS settled for the connection; see [TLS](tls.md) |
| `bytes().await` / `text().await` | Read the whole body |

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

## Headers

Names are stored lowercase and compared case-insensitively. Order is preserved
and a name may repeat (`set-cookie` in particular must never be folded
together).

| Call | Behavior |
|---|---|
| `get(name)` | The first value |
| `get_all(name)` | Every value, in order |
| `append(name, value)` | Adds a field |
| `set(name, value)` | Replaces every field of that name |
| `remove(name)` | Removes every field of that name |
| `contains(name)` / `absent(name)` | Presence |
| `iter()` | `(name, value)` pairs |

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
  a slow peer.
- With no length, the body is chunked over HTTP/1.1 and closed by the end of the
  stream over HTTP/2 and HTTP/3. With a length (`channel(8, Some(n))` or
  `BodyStream::with_length`), it is framed with `Content-Length` and must deliver
  exactly that many octets: ending early fails the send, and `send` refuses
  octets past the length with `Error::Limit`.
- `sender.send` returns `Error::Closed` once the stream is gone, so a producer
  knows to stop.
- `sender.abort(reason)` cuts the body off rather than ending it: the peer sees
  a reset stream or a connection closed partway through a chunked body, not a
  message that looks complete but is not.
- `BodyStream::new(reader, length)` wraps any `AsyncRead`.

### Reading a received body

`response.bytes().await` and `.text().await` read the whole body. To process
large bodies incrementally use `BodyReader`. On HTTP/2 and HTTP/3, a stream's
flow-control credit is returned only as its body is read, so a reader that stops
reading stops the peer instead of the connection buffering everything it sends.
Dropping the body tells the connection so the stream can be stopped rather than
drained into nowhere.

## Serving files

```rust
async fn files(request: Request) -> Response {
    FileResponse::serve(&request, "public/index.html").await
}
```

`FileResponse::serve` answers like a static file server, judged from one open
file so the answer describes a single version of it:

- Only `GET` and `HEAD`; anything else is `405` with `Allow: GET, HEAD`.
  A missing path or a non-regular file is `404`, an unreadable one `403`, any
  other failure to open it `500`.
- `Last-Modified`, a strong `ETag` (from length and modification time),
  `Accept-Ranges: bytes` and `Content-Length`; the content is streamed.
- Preconditions in RFC 9110 §13.2.2's order: `If-Match`, `If-Unmodified-Since`
  (`412`), `If-None-Match`, `If-Modified-Since` (`304`).
- A single byte range in `Range` on a `GET` is `206` with `Content-Range`,
  unless an `If-Range` no longer matches (then the whole file is sent). A range
  starting past the end is `416` with `Content-Range: bytes */length`.
- A `Range` that does not parse, **or that asks for several ranges, is ignored**
  and the whole file is sent, as RFC 9110 §14.2 allows. That keeps a request for
  many small ranges from costing more than the file.

`serve` does not decide *which* file a request means. **You** must map the
request path to a filesystem path, and you must reject path traversal (`..`,
absolute paths, symlinks out of the root) before calling it. `FileResponse::new(path)`
is the unconditional form: the file is opened when the response is sent, so a
missing file surfaces then.

## Compression

Codings: `zstd`, `br` (Brotli), `gzip`, `deflate`, and `Auto`.

- **Received:** a client adds `Accept-Encoding: zstd, br, gzip, deflate` unless
  the request has one, and hands the response over decoded. Decoding is held to
  `Limits::max_decompressed_body_size` (256 MiB), because a compressed body is
  small on the wire and can be enormous decoded; decoding past it is
  `Error::Limit` and the decoded body is never held. **Only a client decodes what it
  receives.** A server hands a request body over still coded (check
  `Content-Encoding`), and a handler that decodes it chooses its own ceiling: convert
  with `Message::from(request)`, call `message.decompress(max)`, and convert back with
  `Request::try_from`.
- **Sent:** set `response.compression` (or `with_compression`). `Auto` picks the
  best coding the request's `Accept-Encoding` allows and adds
  `Vary: Accept-Encoding`; an explicit coding is applied whatever the peer said.
  Nothing is done to a body that already has a `Content-Encoding`, an empty body,
  a `1xx`/`204`/`304`, or a partial (`206`) response. A client request with `Auto`
  is sent as is, since there is no exchange to consult.

## Versions

`Request` and `Response` carry a `version`. You never set a response's: it is
replaced by the request's. `Version` is `V1_0`, `V1_1`, `V2_0`, `V3_0`;
`as_str()` gives `HTTP/1.1`, `HTTP/2`, `HTTP/3`, and `alpn()` the ALPN token.
