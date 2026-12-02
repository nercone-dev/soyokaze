# Client

```rust
let client = Client::default();
let mut response = client.get("https://example.com/").await?;
let text = response.text().await?;
```

`Client::default()` is `Client::new(ClientConfig::default())`. A client is meant
to be created once and shared: it holds the connection pool, the cookie jar and
the HSTS store.

## Sending requests

| Call | Purpose |
|---|---|
| `get`, `head`, `delete`, `options` | A request with no body, from a URL string |
| `post`, `put`, `patch` | A request with a body (`impl Into<Body>`) |
| `send(Request)` | Any method, headers and body. `request.target` is the absolute URL |
| `websocket(url)` | Opens a WebSocket (see [WebSocket](websocket.md)) |
| `open(&URL)` / `connect(host, Port)` | A connection you drive yourself |
| `request(&mut connection, message)` | One exchange on a connection from `open` |

```rust
use soyokaze::{Client, Method, Request};

let request = Request::new(Method::POST, "https://example.com/items")
    .with_header("content-type", "application/json")
    .with_body(r#"{"name":"soyokaze"}"#);
let mut response = Client::default().send(request).await?;
```

The scheme decides the transport: `http` dials plain TCP, `https` dials TLS over
TCP, or QUIC when the client offers only HTTP/3. The version is negotiated by
ALPN, so you do not name it.

A `Response` body is read a piece at a time. `response.text()` and
`response.bytes()` collect it, bounded by the limits; for large bodies read the
`BodyReader`/`BodyStream` instead of collecting (see [Messages](messages.md)).

## What `send` does for you

- **HSTS** is applied to the URL first (`http` becomes `https`, `ws` becomes
  `wss`, port 80 becomes 443) when the store knows the host.
- **Cookies**: `Cookie` is filled in from the jar unless the request already has
  one; `Set-Cookie` on the response is learned.
- **`Host`/`:authority`** is filled in from the connection.
- **Connection reuse**: an idle connection to the same origin is taken from the
  pool and returned after the exchange (for HTTP/1.x, once the response body has
  been read or dropped). A run of requests to one origin pays for one handshake.
- **Retry on a stale pooled connection**: if the server closed a pooled
  connection meanwhile and the failure came before any response, the request is
  sent again on a fresh connection, but only when that is safe: the method is
  idempotent (RFC 9110 §9.2.2) and the body can be sent again (not a
  `Body::Stream`).
- **Redirects** are followed up to `max_redirects` times (see below).
- **Compression**: `Accept-Encoding: zstd, br, gzip, deflate` is added unless the
  request has one (never on `CONNECT`), and a compressed response is handed to
  you decoded, within `Limits::max_decompressed_body_size`.

## Redirects

`max_redirects` is **0 by default**: every response, redirects included, comes
back as it came, with `response.is_redirection()` and
`response.headers.get("location")` to tell you where it points. Set it to follow.

When following, a 301, 302, 303, 307 or 308 with a `Location` is resolved
against the current URL and followed only to `http` or `https`. The request is
rewritten as RFC 9110 §15.4 describes:

- a 303 becomes `GET` (a `HEAD` stays `HEAD`), and so does a 301 or 302 answering
  a `POST`; the body and content fields go with it;
- otherwise the method and body are sent again, which needs a body that can be
  copied. **A streamed body cannot, so that redirect is not followed;**
- sent to another origin, `Authorization`, `Proxy-Authorization`, `Cookie` and
  `Host` are removed. The jar fills in `Cookie` again for wherever the request
  goes.

Past `max_redirects`, or for a redirect that cannot be followed, the redirect
response is returned.

## Configuration

| Field | Default | Meaning |
|---|---|---|
| `versions` | HTTP/3, HTTP/2, HTTP/1.1 | Versions offered, in order of preference. Exactly one entry pins the version; `V3_0` alone makes `open` dial QUIC |
| `limits` | see below | Ceilings for each connection |
| `secure` | `true` | Whether `connect` wraps a stream transport in TLS (`open` and `send` decide from the URL scheme) |
| `roots` | platform store | Certificates to trust instead (DER or PEM; a bundle can be one entry) |
| `tls` | defaults | Cipher suites, groups, minimum version, tickets, early data |
| `ech` | none | Per-host ECH config lists; the host `*` applies where no exact entry matches |
| `cookies` | `true` | Keep a `CookieJar` across requests |
| `hsts` | `true` | Keep an `HSTSStore` across requests |
| `max_informational_responses` | 8 | 1xx responses read past before giving up on a final one |
| `request_timeout` | 300 s | Whole time from sending to the final response's head. 0 waits forever. The body is read after that, held to the per-read timeouts |
| `connection_attempt_delay` | 0.25 s | RFC 8305 Happy Eyeballs delay between attempts on a host's addresses |
| `pool` | 8 per origin, 64 total, 30 s idle | Idle connections kept for reuse. `per_origin = 0` turns reuse off |
| `max_redirects` | 0 | Redirects followed |

`ClientLimits` holds `message` (the [`Limits`](limits.md) each connection holds
itself to) and `connection_timeout` (10 s: establishing one connection, TLS
handshake included).

### Uploads that take longer than five minutes

`request_timeout` bounds the sum of the per-step timeouts. `Limits::send_timeout`
allows 30 minutes, which is more than `request_timeout`, so an upload that takes
longer than five minutes needs `request_timeout` raised.

### Dialling

A host that resolves to several addresses is dialled the Happy Eyeballs way:
addresses are interleaved by family, one attempt starts, and each further one
starts when `connection_attempt_delay` passes or the attempt before it fails.
The first success wins and the rest are abandoned. This is what keeps an
unreachable IPv6 address, over QUIC above all (where nothing refuses the packet),
from holding the dial for the whole handshake timeout. Zero starts every attempt
at once.

### Trust

By default the platform trust store is used. `roots` replaces it: a client with
`roots` set trusts exactly those certificates. To trust a private CA or a
self-signed test certificate, give its PEM.

## Cookies and HSTS

`client.jar` and `client.store` are the live `CookieJar` and `HSTSStore` (both
`Option<Arc<_>>`; `None` when turned off).

- A `CookieJar` holds at most `max_cookies` (3000) cookies overall and
  `max_cookies_per_domain` (50) per domain, evicting beyond that. Which domains a
  cookie may be scoped to is decided by a `PublicSuffixes`: `SingleLabel` (the
  default, which only refuses a single-label domain) or a `PublicSuffixList`
  built from the Public Suffix List you supply. **Soyokaze does not bundle the
  list**, so to stop cookies being set for `co.uk`-style suffixes, load one with
  `PublicSuffixList::load(path)` (or `parse`) and hand it to
  `client.jar`'s `set_suffixes`.
- An `HSTSStore` remembers at most `max_hsts_entries` (4096) hosts. A policy is
  learned only from a response received over a secure transport.

On the server side, `Response::set_cookie(&SetCookie)` and `delete_cookie` build
`Set-Cookie` fields (a `SetCookie` carries `Domain`, `Path`, `Max-Age`, `Secure`,
`HttpOnly` and `SameSite`), and `request.cookies()` parses the `Cookie` field.
`ServerConfig::hsts` attaches a `Strict-Transport-Security` policy to every
secure response.

## Driving a connection yourself

`open(&url)` returns an `AnyConnection`, and `request(&mut connection, message)`
runs one exchange on it, bypassing the pool, cookie jar and redirects. Use it
when you need to hold one connection, send many requests on it, or inspect its
negotiated version (`connection.version()`).
