# Client

A `Client` dials origins and makes requests. It holds the configuration, a
cookie jar, an HSTS store, and the idle connections it reuses. The names below
are the same in Rust and Python.

## One-off requests

`get`, `head`, `delete` and `options` take a URL; `post`, `put` and `patch`
take a URL and a body. Each makes one request — on an idle connection to the
same origin if the client has one, on a new one otherwise — and returns a
`Response`:

```rust
let client = soyokaze::Client::default();
let mut response = client.get("https://example.com/").await?;
let text = response.text().await?;
println!("{} {text}", response.status_code);
```

```python
client = soyokaze.Client()
response = await client.get("https://example.com/")
print(response.status_code, await response.text())
```

For anything more — fields, another method — build a `Request` whose target is
the absolute URL and pass it to `send`:

```rust
use soyokaze::{Method, Request};

let request = Request::new(Method::POST, "https://example.com/items")
    .with_header("content-type", "application/json")
    .with_body(r#"{"name":"soyokaze"}"#);
let response = client.send(request).await?;
```

```python
from soyokaze import Method, Request

request = Request(Method.POST, "https://example.com/items", headers={"content-type": "application/json"}, body=b'{"name":"soyokaze"}')
response = await client.send(request)
```

Before dialling, `send` upgrades the URL to `https`/`wss` if the HSTS store
says the host requires it, and fills in `Cookie` from the jar unless the
request carries one. After the response arrives, `Set-Cookie` and
`Strict-Transport-Security` are taken into the client's state, from every
response a redirect passes through as well as the last.

### Redirects

Redirects are not followed unless you ask: by default the response is
returned as it came, and `response.is_redirection()` and
`response.headers.get("location")` say where it points. Set
`ClientConfig::max_redirects` (Python: `max_redirects=`) to follow up to that
many. Following one does what RFC 9110 §15.4 describes:

- `Location` is resolved against the URL that was requested, and only
  `http` and `https` targets are followed.
- A `303` is followed with `GET` (a `HEAD` stays `HEAD`), and so is a `301`
  or `302` that answered a `POST`; the body goes, with `Content-Type`,
  `Content-Length` and the other content fields. Every other redirect —
  `307`, `308`, and a `301`/`302` to any other method — sends the same
  method and body again. A body that cannot be sent twice (a stream) cannot
  be, and that redirect is returned instead.
- To another origin (scheme, host or port), `Authorization`,
  `Proxy-Authorization`, `Cookie` and `Host` you set are dropped; the cookie
  jar fills in the cookies that belong there.
- Past `max_redirects`, the last redirect is returned rather than an error.

### Connection reuse

A connection `send` used goes back into `Client::pool` when the exchange is
over, and the next request to the same origin (scheme, host and port) takes
it instead of dialling. Over HTTP/1.1 a connection goes back only once its
response body has been read or dropped, and never after `Connection: close`.
Each connection carries one `send` at a time, so requests made at once to one
origin each get a connection of their own; share one yourself
(`AnyConnection::share`) to multiplex them over HTTP/2 or HTTP/3.

| Setting (`ClientConfig::pool`) | Python | Default | Meaning |
|---|---|---|---|
| `per_origin` | `pool_idle_per_origin` | 8 | Idle connections kept per origin; 0 turns reuse off, so every request dials and closes its own |
| `total` | `pool_idle_total` | 64 | Idle connections kept in all; past it the oldest is closed |
| `idle_timeout` | `pool_idle_timeout` | 30 s | How long a connection may sit idle before it is closed; 0 keeps it until the caps or the server close it |

A server may close an idle connection at any time. An idle HTTP/1.1
connection is checked before it is reused, and one the server has closed, or
written anything to, is not. If the server closes it anyway while the request
is on its way, the request fails before `send` returns a response; it is then
sent again on a new connection — but only if its method is idempotent (`GET`,
`HEAD`, `OPTIONS`, `TRACE`, `PUT`, `DELETE`) and its body is not a stream,
the conditions RFC 9112 §9.3.1 sets for retrying on its own. A `POST` that
fails this way returns the error, since the server may have acted on it.

The response body is decoded from its `Content-Encoding` (zstd, Brotli, gzip,
deflate) automatically, up to `Limits::max_decompressed_body_size` (256 MiB by
default). The response then carries no `Content-Encoding`, and
`response.compression` names the coding that came off. A body too long to
arrive with the response head is decoded as you read it, so `Content-Length`
is taken off too, and a body that will not decode, or that decodes past the
limit, is an error from the read rather than from `send`.

### Uploading files and streams

A request body that is a file (`Body::file(path)`, a `pathlib.Path`) or a
stream (`Body::Stream`, `BodyStream`) is read a piece at a time while it is
sent, never whole, exactly as a response body is on a server (see
[Server](server.md#files-and-streamed-bodies)). A file goes out with
`Content-Length`; a stream of unknown length is chunked over HTTP/1.1.
HTTP/1.0 has no way to end a request body of unknown length, so on an
HTTP/1.0 connection such a stream is read into memory and measured first.

```rust
let request = Request::new(Method::PUT, "https://example.com/upload").with_body(Body::file("backup.tar"));
```

```python
request = Request(Method.PUT, "https://example.com/upload", body=pathlib.Path("backup.tar"))
```

A response body is still received whole, up to
`Limits::max_message_body_size` (64 MiB by default); raise it for large
downloads.

## Holding a connection open

To send several requests over one connection, open it yourself and use
`Client::request`, which works one level down, with the `Message` every
connection carries:

```rust
use soyokaze::{Message, Method, URL};
use soyokaze::versions::connection::Connection;

let url = URL::parse("https://example.com/")?;
let mut connection = client.open(&url).await?;

for target in ["/a", "/b"] {
    let request = Message::request(Method::GET, target, connection.version());
    let response = client.request(&mut connection, request).await?;
}

connection.close().await;
```

`request` reads past informational (1xx) responses, up to
`ClientConfig::max_informational_responses` (8), and returns the final one.
Over HTTP/1.1, after `request` returns an error the exchange is left
unfinished: close the connection rather than send another request over it.

Over HTTP/2 and HTTP/3 each request goes out on a stream of its own and only
that stream's response answers it, so several can be in flight at once.
`connection.share()` hands out another handle on the same connection for
another task:

```rust
let other = connection.share().expect("HTTP/2 and HTTP/3 connections can be shared");
let (first, second) = tokio::join!(
    async { let mut connection = connection; connection.request(Message::request(Method::GET, "/a", version), 8).await },
    async { let mut connection = other; connection.request(Message::request(Method::GET, "/b", version), 8).await },
);
```

### Response bodies

A response is returned as soon as its field section has arrived. A small body
that arrived with it is already in memory; a larger one, or one the server is
still producing, arrives while you read it. `response.bytes().await?` and
`response.text().await?` read it in and keep it, putting any trailer section
in `response.trailers`; they take `&mut self`, so bind the response with `let
mut`. To handle the body as it arrives instead, take the stream apart:

```rust
use soyokaze::Body;

if let Some(Body::Stream(stream)) = response.body.take()
    && let Ok(mut body) = stream.into_incoming()
{
    while let Some(piece) = body.next().await {
        let piece = piece?;
        // ...
    }
    let trailers = body.trailers();
}
```

A body that ends short of its length, or whose server reset the stream, is an
error when it is read, never a body that merely looks complete. A response in
a content coding streams the same way, decoded a piece at a time
(each piece at most `Limits::stream_chunk_size`); one whose coding is cut off
before its end is an error at the end of the body.

`Client::connect(host, port)` dials a `Port` directly instead of a URL, and
`connect_stream` builds a connection over a transport you already have.

## Which version is used

| Dial | Version |
|---|---|
| `http://` URL, or a plaintext `connect` | HTTP/1.1, or the one version pinned in `ClientConfig::versions` (for example HTTP/2 alone for h2c) |
| `https://` URL over TCP | HTTP/2 or HTTP/1.1, negotiated by ALPN |
| `https://` URL with `versions` set to HTTP/3 only | HTTP/3 over QUIC |
| `connect` with `Port::QUIC` | HTTP/3 |

The default `versions` list includes HTTP/3, but an `https://` URL is dialled
over TCP unless HTTP/3 is the only version offered: the client does not
discover HTTP/3 through `Alt-Svc`. A version the caller pinned is never
silently exchanged for another; if it cannot be spoken over the chosen
transport, the dial fails with `Error::Version`.

## Timeouts

| Setting | Default | Bounds |
|---|---|---|
| `ClientLimits::connection_timeout` | 10 s | Establishing one connection, TLS handshake included |
| `ClientConfig::request_timeout` | 300 s | One whole `request`, from sending to the final response's head; 0 waits forever. Raise it for uploads or long polls that take longer |
| `ClientConfig::connection_attempt_delay` | 250 ms | How long one address is tried before the next is also tried |
| `Limits::read_timeout`, `write_timeout`, `receive_timeout`, `send_timeout` | see [Limits](limits.md) | Each read, write and message |

When a host resolves to several addresses, the client races them as RFC 8305
("Happy Eyeballs") describes: the addresses are interleaved by family, and each
further attempt starts once `connection_attempt_delay` passes or the previous
attempt fails. The first to succeed wins. This matters most over QUIC, where an
address nobody listens on never refuses the packet. Zero starts every attempt
at once.

## TLS

By default the client trusts the certificates in BoringSSL's default locations
(the system CA file and directory, as OpenSSL would find them); on macOS this is
not the Keychain. Set
`ClientConfig::roots` to trust specific certificates instead (each entry is DER
or PEM; one PEM bundle may hold several). `ClientConfig::tls` sets cipher
suites, groups and the minimum version, and `ClientConfig::ech` gives the ECH
configuration to use per host. See [TLS](tls.md).

## Cookies and HSTS

`ClientConfig::cookies` and `ClientConfig::hsts` (both on by default) keep a
`CookieJar` in `Client::jar` and an `HSTSStore` in `Client::store`. Both live in
memory only.

The jar follows RFC 6265 and its current revision: `Secure` cookies are only set
and overwritten over secure connections, `__Secure-` and `__Host-` prefixes are
enforced, cookies are capped at 4096 octets and a lifetime of 400 days.

### Public suffixes

A cookie whose `Domain` is a public suffix (such as `co.uk` or `github.io`) must
be refused. The library carries no Public Suffix List and downloads none: a
bundled list goes stale, and which copy to trust is for you to decide. Without
one, only a single-label domain (`Domain=com`) counts as a public suffix. Load
a copy of the list ([public_suffix_list.dat](https://publicsuffix.org/list/public_suffix_list.dat))
and refresh it as you see fit:

- Rust: `jar.set_suffixes(Arc::new(PublicSuffixList::load(path)?))`, or
  `CookieJar::with_suffixes`. Implement `PublicSuffixes` to use a source of
  your own.
- C: `soyokaze_cookiejar_set_public_suffixes(jar, text, len)`; the client's jar
  is `soyokaze_client_jar(client)`.
- Python: `jar.load_public_suffixes(path)` or `jar.set_public_suffixes(text)`.

Cookies stored before the list was set are kept.

## URLs

`URL::parse` refuses anything two URL parsers might read differently; the list
is in [Security](security.md#urls). A host outside ASCII must be given in its
`xn--` form. Only `http`, `https`, `ws` and `wss` are accepted. The fragment is
never sent to the server.
