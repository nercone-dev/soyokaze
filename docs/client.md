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

Most programs need only these calls. Each verb returns a `RequestBuilder`, which
is awaited to send the request; before that, it takes fields, query
parameters, a body and timeouts:

```rust
use soyokaze::Client;

let client = Client::default();
let mut response = client
    .get("https://example.com/search")
    .header("accept", "application/json")
    .params(&[("q", "soyokaze"), ("page", "2")])
    .timeout(10.0)
    .await?;
println!("{}", response.text().await?);
```

| Call | Purpose |
|---|---|
| `get`, `head`, `delete`, `options` | A request with no body, from a URL string |
| `post`, `put`, `patch` | A request with a body (`impl Into<Body>`) |
| `fetch(method, url)` | A request of any `Method`, an extension method such as `PROPFIND` included; `.body(..)` gives it content |
| `send(Request)` | Any method, headers and body. `request.target` is the absolute URL |
| `send_with(Request, RequestOptions)` | `send` with per-request timeouts |
| `websocket(url)` | Opens a WebSocket (see [WebSocket](websocket.md)) |

| `RequestBuilder` | Effect |
|---|---|
| `.header(name, value)` | Adds a field, keeping any already under the name |
| `.params(&[(name, value)])` | Adds query parameters after the URL's own, encoded as `application/x-www-form-urlencoded` (`Form::extend`) |
| `.body(body)` | Sets the body |
| `.timeout(seconds)` | Overrides `request_timeout` for this request; 0 sets no bound |
| `.total_timeout(seconds)` | Overrides `total_timeout` for this request; 0 sets no bound |
| `.priority(Priority)` | Asks for the response at that priority with the `Priority` field (RFC 9218); see [Priorities](#priorities) |

A request built by hand goes through `send`:

```rust
use soyokaze::{Client, Method, Request};

let request = Request::new(Method::POST, "https://example.com/items")
    .with_header("content-type", "application/json")
    .with_params(&[("dry_run", "1")])
    .with_body(r#"{"name":"soyokaze"}"#);
let mut response = Client::default().send(request).await?;
```

Python takes the same settings as keyword arguments:

```python
response = await client.get(url, headers={"accept": "application/json"}, params={"q": "soyokaze"}, timeout=10.0)
response = await client.send(request, total_timeout=60.0)
```

Any token is a method (RFC 9110 §9.1), sent exactly as written: parse the name
(`"PROPFIND".parse::<Method>()`) and pass it to `fetch` or `Request::new`. A
method other than the nine `Method` has variants for is `Method::Other`, is
never retried on its own (it is not known to be idempotent), and keeps itself
across a 301, 302, 307 or 308 redirect; only a 303 turns it into `GET`. Python
passes the name (`await client.fetch("PROPFIND", url, body=...)`); C builds the
request with `soyokaze_request_new_named`.

C builds the request with `soyokaze_request_new` and
`soyokaze_message_add_param`, and sends it with `soyokaze_client_send_with` and a
`soyokaze_request_options_t` (see [C](c.md#a-client)).

The scheme decides the transport: `http` dials plain TCP, `https` dials TLS over
TCP, or QUIC when the client offers only HTTP/3. The version is negotiated by
ALPN, so you do not name it.

A `Response` body is read a piece at a time. `response.text()` and
`response.bytes()` collect it, bounded by the limits; for large bodies read it
with `response.chunk()` instead of collecting (see
[Messages](messages.md#reading-a-received-body)).

### Timeouts

| Timeout | Default | Bounds |
|---|---|---|
| `request_timeout` | 300 s | Each exchange, from sending to the final response's head |
| `total_timeout` | none (0) | The whole request, redirects included, up to the last octet of the body |
| `ClientLimits::connection_timeout` | 10 s | Establishing one connection, TLS handshake included |
| `Limits` read and write timeouts | see [Limits](limits.md#timeouts) | Each read and write |

`total_timeout` is off by default because a download's size is not known in
advance, and a bound that suits a JSON reply cuts a large file short. When it is
set, a body still arriving when it passes fails to read with
`Error::Timeout`, so the bound holds even though `send` has already returned.

`websocket` and `udp_proxy` are held to `request_timeout` for the handshake and
to `total_timeout` for the dial and the handshake together; neither bounds the
session that follows.

The calls in [Driving a connection yourself](#driving-a-connection-yourself)
(`open`, `connect`, `request`) are building blocks: they skip the pool,
cookies, HSTS and redirects. They go through the configured proxy as `send`
does.

## What `send` does for you

- **HSTS** is applied to the URL first (`http` becomes `https`, `ws` becomes
  `wss`, port 80 becomes 443) when the store knows the host.
- **Cookies**: `Cookie` is filled in from the jar unless the request already has
  one; `Set-Cookie` on the response is learned.
- **`Host`/`:authority`** is filled in from the connection. Over HTTP/1.x a
  target in absolute form (`http://host/path`) or a `CONNECT`'s `host:port` names
  its own authority, which replaces any `Host` given (RFC 9112 §3.2 asks `Host` to
  be identical to it). An HTTP/1.1 request on a connection built over your own
  transport, with no `Host` and no authority to take one from, is refused with
  `Error::Invalid` rather than sent without one.
- **An empty `POST`, `PUT` or `PATCH`** says `Content-Length: 0` (RFC 9110 §8.6);
  other methods with nothing to send say nothing.
- **Connection reuse**: an idle connection to the same origin is taken from the
  pool and returned after the exchange (for HTTP/1.x, once the response body has
  been read or dropped). A run of requests to one origin pays for one handshake.
- **Retry on a stale pooled connection**: if the server closed a pooled
  connection meanwhile and the failure came before any response, the request is
  sent again on a fresh connection, but only when that is safe: the method is
  idempotent (RFC 9110 §9.2.2) and the body can be sent again (not a
  `Body::Stream`).
- **Retry of a request the server did not process**: an HTTP/2 or HTTP/3 server
  that closes a connection, or has no stream to spare, says which requests it
  never processed (`GOAWAY`, `REFUSED_STREAM`, `H3_REQUEST_REJECTED`). Such a
  request is sent again on a fresh connection whatever its method, since it
  cannot act twice (RFC 9113 §8.7, RFC 9114 §5.2), at most
  `Client::MAX_RESENDS` (2) times and only if its body can be sent again.
- **A response that only the close ends** (neither `Content-Length` nor
  chunks) is whole over TLS only if the server sent its closure alert first
  (RFC 9112 §9.8). Without the alert, which anyone who can cut the connection
  can bring about, the pieces that arrived can be read with `chunk()`, and then
  the body fails with `Error::Closed` instead of ending. `text()` and
  `bytes()` fail. There is no switch for it: a caller that accepts what such a
  server sent reads the pieces and decides at the error.
- **Redirects** are followed up to `max_redirects` times (see below).
- **Retries**, when a `RetryPolicy` asks for them (none by default; see
  [Retries](#retries)).
- **Authentication**: a `401` from an origin listed in `credentials` is
  answered once with Basic or Digest (see [Authentication](#authentication)).
- **Interim responses** (1xx) are kept on the final response as
  `response.informational`, up to 16 of them, `103 Early Hints` included.
  To act on them as they arrive, before the final response, give the request
  an `interim`: an `Interim::hook` is called with each one on the task
  reading the connection (it must not block), and an `Interim::channel`
  queues them for its receiver. A request a server received keeps its own
  `interim`, so a handler that sends it on through a `Client` passes the
  next hop's interim responses back to its client as they come, as
  RFC 9110 §15.2 asks of a proxy. C uses
  `soyokaze_message_set_interim_callback`; Python sets `request.interim` to a
  function:

  ```rust
  let mut request = Request::new(Method::GET, "https://example.com/");
  request.interim = Some(Interim::hook(|hint| preload(hint.headers.get_all("link"))));
  let response = client.send(request).await?;
  ```

  ```python
  request = Request("GET", "https://example.com/")
  request.interim = lambda hint: print(hint.headers.get("link"))
  response = await client.send(request)
  ```
- **`Alt-Svc`** from a secure response is learnt, and later connections to
  the origin try HTTP/3 (see [HTTP/3 through Alt-Svc](#http3-through-alt-svc)).
- **Compression**: `Accept-Encoding: zstd, br, gzip, deflate` is added unless the
  request has one (never on `CONNECT`), and a compressed response is handed to
  you decoded, within `Limits::max_decompressed_body_size`. Setting
  `Limits::content_codings` to `false` (in `ClientLimits::message`) turns
  both off for every connection the client makes: nothing is added, an
  `Accept-Encoding` you wrote is sent as written, and the response comes back
  as it was sent, with its `Content-Encoding` and coded body, so it is yours to
  decode, store or pass on. C sets `disable_content_codings` in
  `soyokaze_limits_t`; Python `Limits(content_codings=False)`:

  ```rust
  let mut limits = ClientLimits::default();
  limits.message.content_codings = false;
  let client = Client::new(ClientConfig { limits, ..ClientConfig::default() });
  ```

  ```python
  client = Client(ClientConfig(limits=ClientLimits(Limits(content_codings=False))))
  ```
- **Acting as a proxy**: `ClientConfig::role` is `Role::UserAgent` by
  default. `Role::Proxy` is for a gateway or reverse proxy that forwards its
  own clients' requests: its connections never add `Accept-Encoding` and
  never decode a response, whatever `content_codings` says, since coding or
  decoding on a client's behalf would transform the content it asked for
  (RFC 9110 §7.7). Cookies, HSTS, `Alt-Svc` and redirects keep their own
  settings, which a proxy usually turns off. A role that sends no requests
  (`Origin`, `Gateway`, `Tunnel`) fails every connection with
  `Error::Invalid`. C sets `role` in `soyokaze_client_config_t`; Python
  `ClientConfig(role=Role.PROXY)`.

## Redirects

`max_redirects` is **0 by default**: every response, redirects included, comes
back as it came, with `response.is_redirection()` and
`response.headers.get("location")` to tell you where it points. Set it to follow.

When following, a 301, 302, 303, 307 or 308 with a `Location` is resolved
against the current URL and followed only to `http` or `https`. The request is
rewritten as RFC 9110 §15.4 describes:

- a 303 becomes `GET` (a `HEAD` stays `HEAD`), and so does a 301 or 302 answering
  a `POST`; the body and content fields go with it, and so does `Expect`,
  since `100-continue` may not be sent without content (RFC 9110 §10.1.1);
- otherwise the method and body are sent again, which needs a body that can be
  copied. **A streamed body cannot, so that redirect is not followed;**
- sent to another origin, `Authorization`, `Proxy-Authorization`, `Cookie` and
  `Host` are removed. The jar fills in `Cookie` again for wherever the request
  goes.

Past `max_redirects`, or for a redirect that cannot be followed, the redirect
response is returned.

`redirect_policy` decides redirect by redirect. It is called with a
`Redirect` holding `from` and `to` (both absolute URLs), the `status`, the
`method` of the request that was redirected, and `hop` (1 for the first
redirect of a request). `false` hands the redirect back as the response.
Credentials and cookies are stripped from a cross-origin redirect whatever
the policy says.

```rust
let config = ClientConfig {
    max_redirects: 10,
    // Stay on the same host.
    redirect_policy: Some(Arc::new(|redirect: &Redirect<'_>| redirect.to.host == redirect.from.host)),
    ..ClientConfig::default()
};
```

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
| `request_timeout` | 300 s | Each exchange, from sending to the final response's head. 0 waits forever. The body is read after that, held to the per-read timeouts |
| `total_timeout` | 0 (none) | The whole request up to the last octet of the body, redirects included. 0 sets no bound |
| `connection_attempt_delay` | 0.25 s | RFC 8305 Happy Eyeballs delay between attempts on a host's addresses. 0 tries every address at once |
| `pool` | 8 per origin, 64 total, 30 s idle | Idle connections kept for reuse. `per_origin = 0` turns reuse off |
| `max_redirects` | 0 | Redirects followed |
| `redirect_policy` | none (follow) | Asked before each redirect |
| `identity` | none | Client certificate and key for mutual TLS |
| `unix_sockets` | none | Origin → Unix socket path |
| `proxy` / `no_proxy` | none | Proxy every request tunnels through, and the hosts it skips |
| `proxy_from_environment` | `false` | Read `http_proxy`, `https_proxy`, `all_proxy`, `no_proxy` |
| `resolver` | `SystemResolver` | What turns a host name into addresses |
| `max_tls_sessions` | 64 | TLS sessions kept to resume with; 0 turns resumption off |
| `alt_svc` / `alt_svc_limits` | on; 256 origins, 8 each | Follow `Alt-Svc` to HTTP/3 |
| `retry` | 0 retries | `RetryPolicy` |
| `credentials` | none | Origin → `Credentials` for `401` challenges |
| `basic_over_plaintext` | `false` | Let Basic go over plain `http` |
| `expect_timeout` | 1 s | How long `Expect: 100-continue` waits for `100 Continue` (HTTP/1.1) |
| `role` | `Role::UserAgent` | What connections act as; `Role::Proxy` neither adds `Accept-Encoding` nor decodes |

`ClientLimits` holds `message` (the [`Limits`](limits.md) each connection holds
itself to) and `connection_timeout` (10 s: establishing one connection, TLS
handshake included).

`ClientConfig::compact()` is the default configuration for small memory:
`ClientLimits::compact()` (each connection held to
[`Limits::compact()`](limits.md#compact-limits), still with no floor on body
rate) and `PoolLimits::compact()`, which keeps at most 2 idle connections per
origin and 8 in all. Two per origin is the persistent-connection limit RFC
2616 §8.1.4 once set, and still lets a request go out while another's
connection is busy.

A request that times out, or whose future is dropped, is cancelled: over HTTP/2
and HTTP/3 its stream is reset, so the server stops working on it and the
connection goes on carrying others. So is one whose response body is dropped
before its end.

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
`roots` set trusts exactly those certificates. An empty list trusts nothing,
and a secure dial then fails with `Error::TLS`. To trust a private CA or a
self-signed test certificate, give its PEM.

### Mutual TLS

`identity` is the certificate chain and key the client presents when a
server asks for one (RFC 8446 §4.4.2), over TCP and QUIC alike. Build it with
`Identity::new(chain, key)` or `Identity::from_pkcs12`. The certificate the
server presented is `response.security.peer_certificate` (DER).

### Unix sockets

`unix_sockets` maps an origin to the socket that reaches it:

```rust
let mut config = ClientConfig::default();
config.unix_sockets.insert("http://docker".into(), "/var/run/docker.sock".into());
let response = Client::new(config).get("http://docker/v1.47/info").send().await?;
```

The URL stays as written, so `Host`, cookies, HSTS and redirects see the
origin, not the socket, and an `https` origin runs TLS over the socket with
the certificate checked against the URL's host. Neither a proxy nor HTTP/3
is used for it. A `ws` or `wss` URL uses the socket listed for the `http` or
`https` origin of the same host and port, since its handshake is an HTTP
request to that origin (RFC 6455 §3); the same holds for `credentials`. A
`http+unix://` URL scheme was not chosen: it puts a path where the host goes,
which breaks `Host`, cookies and redirects.

### Proxies

`proxy` takes a `Proxy::parse("http://proxy:3128")`; the schemes are `http`,
`https` (TLS to the proxy itself), `socks5` (the client resolves the name) and
`socks5h` (the proxy resolves it). Credentials go in the URL's userinfo
(`http://user:pass@proxy:3128`) and are sent as `Proxy-Authorization: Basic`
or as SOCKS5 username/password (RFC 1929).

Every request is **tunnelled**: an HTTP proxy gets `CONNECT host:port` (RFC
9110 §9.3.6), a SOCKS5 proxy a SOCKS `CONNECT` (RFC 1928), and TLS runs end to
end through it, for `http` URLs as much as `https` ones. A proxy never sees the
request itself, so it cannot read or cache it. HTTP/3 is never used through a
proxy, and `connect` refuses a QUIC port one applies to with `Error::Invalid`.
With `socks5`, a name that resolves to several addresses is tried one address
after another while the proxy answers that it cannot reach the one before.

`no_proxy` lists the hosts that go direct, in the usual syntax (`localhost,
.internal, 10.0.0.0/8, *`). `proxy_from_environment` reads `http_proxy`,
`https_proxy`, `all_proxy` and `no_proxy` once, when the client is made; it
is **off by default**, so a program goes through a proxy only when asked to.
Only the lowercase `http_proxy` is read, since `HTTP_PROXY` can be set by a
request header in CGI (httpoxy).

### Resolver

`resolver` is any `Resolver` (an async `resolve(host, port)` that returns
addresses); `SystemResolver`, the default, asks the platform. An IP literal
in the URL is never handed to it. A resolver that fails fails the request:
nothing falls back to the platform behind its back.

### TLS session resumption

The client keeps up to `max_tls_sessions` TLS sessions (two per origin, each
used once, as RFC 8446 Appendix C.4 asks) and resumes later handshakes with
them, over TCP and QUIC. 0-RTT early data is never sent: a replayed request is
the server's problem to detect, and most servers do not. Call
`client.network_changed()` when the machine moves to another network; it
forgets the sessions and the learnt `Alt-Svc` alternatives, and stops reusing
the pooled connections, whose paths may be gone.

### HTTP/3 through Alt-Svc

With `alt_svc` on (the default) and HTTP/3 in `versions` beside a TCP version,
an `h3` alternative a server advertises over a secure connection is remembered
for its `ma` (RFC 7838). The next connection to that origin tries QUIC first
and starts TCP too once `connection_attempt_delay` passes; whichever connects
first carries the request. An alternative that fails, or loses the race, is
forgotten, so a network that blocks UDP costs one delay, not one per request.
The certificate is always checked against the origin's host. Every request
over a connection that reached an alternative carries `Alt-Used: host:port`
naming it (RFC 7838 §5), so the server can tell. `Alt-Svc: clear` forgets the
origin's alternatives. A `421 (Misdirected Request)` from an alternative
forgets it too, and the request is sent once more, to the origin, if its body can
be (RFC 7838 §6).

### Retries

```rust
config.retry = RetryPolicy { max_retries: 3, ..RetryPolicy::default() };
```

A request is retried after an I/O error, a closed connection, a timeout or a
server's refusal to process it, and after a response whose status is in `statuses` (429 and 503). Only idempotent
methods are retried (RFC 9110 §9.2.2) unless `idempotent_only` is off, and
never a streamed body. The wait before retry *n* is `backoff · 2ⁿ` capped at
`max_backoff`, half of it random (0.1 s and 10 s by default). A `Retry-After`
(seconds or a date) is honoured up to `max_retry_after` (60 s); a longer one
hands the response back instead of waiting. `max_retries` is 0 by default, so
nothing is retried unless asked for.

### Authentication

```rust
config.credentials.insert("https://api.example".into(), Credentials::new("user", "pass"));
```

A `401` from that origin is answered once with Digest (RFC 7616, SHA-256
preferred over MD5, `qop=auth`) or Basic (RFC 7617), whichever its
`WWW-Authenticate` offers, Digest first. What answered is then sent with later
requests to the origin (a Basic answer to the whole origin, not only the path
that was challenged). Credentials never go to another origin, a redirect's
included. Basic sends the password as it is, so it is only sent over TLS unless
`basic_over_plaintext` is set. A request that already has `Authorization` is
left alone. A `401` that refuses what was sent unprompted, with the same challenge
as before, is returned as it is (RFC 9110 §15.5.2); a Digest challenge with a
new nonce is answered. A request with a streamed body cannot be sent again, so its
`401` is returned as it is, but the challenge is remembered and the next request
carries the answer.

### Expect: 100-continue

A request carrying `Expect: 100-continue` over HTTP/1.1 sends its head, then
waits up to `expect_timeout` for `100 Continue`. A final response instead
(say `401` or `413`) is returned without the body being sent, and the
connection is closed rather than reused. HTTP/2 and HTTP/3 send the body at
once, which RFC 9110 §10.1.1 allows.

### Responses that arrive before the request body ends

A server may answer before it has read the whole request (RFC 9113 §8.1,
RFC 9114 §4.1, RFC 9112 §9.5). `send` returns the response as soon as it
arrives, over every version, even when a streamed request body (`Body::Stream`,
`Body::File`) has not all been sent. A request body that never ends therefore
does not hold the response back.

The rest of the body goes on being sent on a task of its own, since a stream
carries both ways at once and RFC 9114 §4.1 has a client keep sending unless
the server asks it to stop. It stops when:

- the body ends, which ends the request normally;
- the server asks for no more (`RST_STREAM` with `NO_ERROR` on HTTP/2,
  `STOP_SENDING` with `H3_NO_ERROR` on HTTP/3), which leaves the response as
  it is. This is noticed even while the body's source has nothing to give;
- over HTTP/1.1, which has no such signal, the response is not a 2xx and says
  `Connection: close`, or the server closes the connection once its response is
  complete, or you let go of the response body before its end;
- the stream is reset, or the connection closes;
- `Limits::send_timeout` (30 minutes by default) passes, from when the response
  was handed over over HTTP/2 and HTTP/3, which resets the stream, and from when
  the body began to go out over HTTP/1.1, which closes the connection.

A body that fails, or ends short of its declared length, after the response was
handed over still resets the stream, and reading the response body then fails.
Until the rest of the body has been sent, the connection stays open even if
every handle to it has been dropped. Drop or end your body's source to stop
sending.

Over HTTP/1.1 the connection carries nothing else until the body has gone out,
so other requests use other connections meanwhile. A server that answers and
closes without reading the rest usually makes the upload fail; `send` then
returns the response it sent rather than the failure. Only a body that is
streamed, or held in memory and larger than `Limits::inline_body_size`
(64 KiB), is sent while the response is watched for; a smaller one goes out with
the head.

### HTTP/2 connection sharing

An HTTP/2 connection in the pool is shared: requests to its origin are
multiplexed on it, up to the server's `SETTINGS_MAX_CONCURRENT_STREAMS`, and
a new connection is dialled only when it is full. Requests that start
together before any connection exists each dial their own. HTTP/3
connections are pooled one request at a time.

A connection on which a request times out waiting for its response is not used
for new requests: its server may be gone, and a dead path says nothing by
itself. Nor is a shared connection that has answered nothing for the pool's
`idle_timeout` while requests waited on it, which covers requests the caller
gave up on. Requests already on either go on, and a response to one puts the
connection back in use.

## WebSocket

`client.websocket(url)` opens a WebSocket over whichever version is
negotiated. A server that negotiates HTTP/2 or HTTP/3 without allowing
WebSocket on it (RFC 8441 §3, RFC 9220 §3; many do not) is dialled once more
offering HTTP/1.1 alone, if `versions` includes it; listing only
`Version::V1_1` saves that first connection where the server is known.
`udp_proxy` does the same. `client.websocket_with(url, &WebSocketOptions { headers,
protocols })` adds request fields and offers subprotocols (RFC 6455 §4.1),
most preferred first. The handshake carries the jar's cookies and the
origin's credentials like any request. The fields the handshake sets itself
(`Sec-WebSocket-Key`, `Upgrade` and the rest) are refused in `headers`. The
subprotocol the server chose is `socket.subprotocol`; a server that names one
that was not offered fails the handshake.

## Cookies and HSTS

`client.jar` and `client.store` are the live `CookieJar` and `HSTSStore` (both
`Option<Arc<_>>`; `None` when turned off).

- A `CookieJar` holds at most `max_cookies` (3000) cookies overall and
  `max_cookies_per_domain` (50) per registrable domain (`example.com` and every
  host under it share one allowance). Past the first, the oldest cookie of
  that registrable domain gives way; past the second, the oldest cookie of
  whichever registrable domain holds the most. A site with wildcard DNS can
  make up any number of host names, but they all count against it, so it
  cannot push other sites' cookies out. Cookies follow RFC 6265bis: a
  `Set-Cookie` with no `=` sets a nameless cookie, sent back as its bare value
  (one whose value begins with `__Secure-` or `__Host-` is refused), and a
  host-only cookie and a `Domain` cookie of the same name and path are two
  cookies. Which domains a
  cookie may be scoped to is decided by a `PublicSuffixes`. With the `psl`
  feature (in `full` and the default), a new jar uses `BundledSuffixes`, the
  Public Suffix List built into the library, so a cookie for `co.uk` or
  `github.io` is refused (RFC 6265 §5.3 step 5). Without it the default is
  `SingleLabel`, which only refuses single-label domains. A newer list can be
  loaded at run time with `PublicSuffixList::load(path)` (or `parse`) and
  handed to the jar's `set_suffixes`. Which copy is built in, and how to
  refresh it, is in [Limits](limits.md#the-public-suffix-list).
- An `HSTSStore` remembers at most `max_hsts_entries` (4096) hosts. A policy is
  learned only from a response received over a secure transport.

On the server side, `Response::set_cookie(&SetCookie)` and `delete_cookie` build
`Set-Cookie` fields (a `SetCookie` carries `Domain`, `Path`, `Max-Age`, `Secure`,
`HttpOnly` and `SameSite`), and `request.cookies()` parses the `Cookie` field.
`ServerConfig::hsts` attaches a `Strict-Transport-Security` policy to every
secure response.

## Server-Sent Events

`EventStream` parses `text/event-stream` (the WHATWG HTML "Server-sent
events" section). Feed it a response's body with `next_from`:

```rust
let mut response = client.get(url).header("accept", "text/event-stream").send().await?;
let mut events = EventStream::new(EventLimits::default());
while let Some(event) = events.next_from(&mut response).await? {
    println!("{}: {}", event.event, event.data);
}
```

Reconnecting is left to the caller, with `events.last_event_id()` for
`Last-Event-ID` and `events.retry()` for the delay the server asked for.

## Priorities

RFC 9218 lets a client say how urgent a response is and whether it is useful
a piece at a time. `Priority { urgency, incremental }` holds the two: an
urgency from 0 (most urgent) to 7, default 3, and `incremental`, default
`false`. `.priority(Priority::new(1, true))` on a request sends
`Priority: u=1, i`; the default priority sends nothing, since it is what a
server assumes anyway.

```rust
use soyokaze::{Client, Priority};

let client = Client::default();
let mut page = client.get("https://example.com/").priority(Priority::new(0, false)).await?;
let mut image = client.get("https://example.com/hero.avif").priority(Priority::new(5, true)).await?;
```

To change the priority of a response that is already on its way, hold the
connection ([Driving a connection yourself](#driving-a-connection-yourself))
and call `connection.prioritize(stream_id, priority)` with the request's
stream ID. Over HTTP/2 and HTTP/3 this sends a `PRIORITY_UPDATE` frame. It
returns `false` and sends nothing when an HTTP/2 server has not set
`SETTINGS_NO_RFC7540_PRIORITIES` to 1, since such a server may not
understand the frame (RFC 9218 §2.1), and for a stream that has finished.
HTTP/1.x has no streams, so it returns `Error::Version` there.

A priority is a hint. The server weighs it against its own view and may
ignore it. `Priority::parse` reads a field value, `Priority::of(&headers)`
reads a message's fields, and `to_field` writes one. A parameter that is
missing, of the wrong type or out of range is ignored, as RFC 9218 §4
requires. A value that does not parse leaves the default.

## Proxying UDP

`client.udp_proxy(template, host, port)` opens a tunnel for UDP to
`host:port` through a proxy (RFC 9298, "connect-udp"). `template` is the
proxy's URI template, a whole URI with `{target_host}` and `{target_port}`
in it. The usual one is
`https://proxy.example/.well-known/masque/udp/{target_host}/{target_port}/`.
The request goes as an HTTP/1.1 `Upgrade` or as an HTTP/2 or HTTP/3
extended `CONNECT`, whichever the connection to the proxy negotiates. A
template that breaks RFC 9298 §2, or one that is only a path, fails with
`Error::Invalid` before anything is sent. A `2xx` answer that could not
start the Capsule Protocol (a `204`, `205` or `206`, or one with
`Content-Length`, `Content-Type` or `Transfer-Encoding`) is malformed by
RFC 9297 §3.2: the tunnel is dropped and the call fails with
`Error::Protocol`. A refusal also fails with `Error::Protocol`. A proxy
that refuses usually says why in a `Proxy-Status` field (RFC 9209); to read
it, build the request with `ConnectUDP::request` and send it on a
connection of your own (see
[Driving a connection yourself](#driving-a-connection-yourself)).

```rust
let session = client
    .udp_proxy("https://proxy.example/.well-known/masque/udp/{target_host}/{target_port}/", "192.0.2.53", 53)
    .await?;
session.send(&query).await?;
let answer = session.receive().await?; // None once the tunnel has closed
session.close().await?;
```

Each payload is an HTTP Datagram with Context ID 0 (RFC 9298 §5), and at
most 65 527 octets, the most a UDP datagram carries. `send` refuses a
longer one with `Error::Invalid`; one the proxy sends makes `receive` abort
the stream and fail with `Error::Protocol`, as §5 requires. After
`session.close()`, or once the stream has been reset or stopped, `send`
fails with `Error::Closed`: RFC 9297 §2.1 forbids sending a datagram for a
stream whose send side is not open. `receive` goes on until the proxy's
side ends. Over HTTP/3 a
payload goes in a QUIC DATAGRAM frame when both ends have sent
`SETTINGS_H3_DATAGRAM = 1` (which this end does only with `enable_dgram`
on) and it fits, and may be lost, as UDP may. `session.unreliable()` says
whether that can happen. Otherwise payloads go in DATAGRAM capsules on the
request stream (RFC 9297 §3.5), and arrive in order and without loss.
Datagrams with any other Context ID are dropped, since none other is
defined. The ceilings on datagram size, on queued datagrams and on capsule
size are in [Limits](limits.md#http-datagrams-and-capsules).

`UDPTemplate` expands and matches templates on its own. A target host that
is an IPv6 literal has its colons percent-encoded, as RFC 9298 §2 requires.
Variables other than `target_host` and `target_port` are allowed, as §2
permits, and expand to nothing.
`Capsule` and `CapsuleProtocol` encode and decode capsules and the
`Capsule-Protocol` field for a protocol of your own over a tunnel.

## Blocking API

`soyokaze::blocking` is the client and server for code that does not use
`async`. `blocking::Client` has the same calls as `Client`, and each call
blocks the calling thread until it is done:

```rust
use soyokaze::blocking::Client;

let client = Client::default();
let text = client.get("https://example.com/").send()?.text()?;
```

Underneath is a runtime of its own: a single-threaded Tokio runtime driven
by a thread it owns. Connections stay alive between calls (an HTTP/2
connection's driver, a pooled connection's keepalive), and the calling
thread only waits. Dropping the last client or server that uses the runtime
stops that thread; a name lookup or handler still running then is waited for
at most 5 seconds (`Runtime::SHUTDOWN_TIMEOUT`). To let handlers finish, close
the server with `ServerHandle::close` first. `Client::default()` panics if the runtime cannot be
started; `Client::new(config)` returns the error instead.
`blocking::Response` implements `std::io::Read`, so a body can be copied
with `std::io::copy`. `blocking::WebSocket` wraps a WebSocket the same way,
and `blocking::Server::serve` takes a plain `Fn(Request) -> Response` that
runs on Tokio's blocking pool.

A blocking call made from a task of an async runtime is refused with
`Error::Invalid` instead of blocking. A task that blocks its worker thread
stalls every other task on it, and on a single-threaded runtime it would
wait for itself forever. Tokio itself draws the line, and it is the same one
the C library draws: a `spawn_blocking` closure may wait, so async code that
has to call blocking code calls it there. A `blocking::Server` handler runs
on such a thread too, so it may use a `blocking::Client`. A thread that has
only entered a runtime with `Handle::enter`, without driving it, may wait as
well.

Tokio gives no way to ask whether the current thread is driving a runtime,
so the refusal is found by trying: Tokio panics when it is asked to block in
such a thread, and the panic is caught and turned into the error. Two things
follow. The default panic hook still prints Tokio's message to stderr, and
a program built with `panic = "abort"` aborts instead of getting the error.
Neither happens to a thread outside any runtime, where the check is not
needed and the call goes straight through.

`blocking::ServerHandle::close` waits for every request still being
handled. Called from the server's own handler it waits for itself, until
the timeout aborts the connection (with a timeout of 0, which waits as long
as it takes, it never returns). A handler that wants to stop the server
signals another thread to close it.

The module needs no
Cargo feature, since it adds no dependency. The C and Python bindings have
no counterpart: every C call already blocks, and Python is `asyncio`.

## Driving a connection yourself

`open(&url)` returns an `AnyConnection`, and `request(&mut connection, message)`
runs one exchange on it, bypassing the pool, cookie jar and redirects. Use it
when you need to hold one connection, send many requests on it, or inspect its
negotiated version (`connection.version()`).
