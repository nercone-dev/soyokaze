# Upgrading

What changed incompatibly between releases, newest first, and what to change
in code that used it. Changes that keep existing code working are not listed.

## After 0.7.0: HTTP/3 0-RTT, stateless resets, held acknowledgements

| If you | Then |
|---|---|
| Set `TLSConfig::early_data` on a server that also serves HTTP/3 | 0-RTT is now accepted over QUIC too; check `Message::security.early_data` there as over TCP ([TLS](tls.md#early-data-0-rtt)) |
| Share `Server::tickets` between servers | With early data on, give them the same limits as well |
| Built a `QUICConfig`, `Limits`, `H3Session` or `H3Connection` as a struct literal | Add `stateless_resets` and `ack_hold` (`QUICConfig`), `quic_ack_hold` (`Limits`), `going_away` (`H3Session`, `H3Connection`) and `early_streams` (`H3Session`), or start from the defaults or `H3Connection::pair` |
| Use the C ABI | `soyokaze_limits_t` grew `quic_ack_hold` at its end, which moves every field after a `soyokaze_limits_t` in `soyokaze_client_limits_t` and `soyokaze_server_limits_t`; rebuild against the new header. Zero takes the default (1 ms), a negative value turns the hold off |
| Kept Retry tokens across an upgrade | Tokens now begin with a format mark; ones issued before are answered with a Retry, as tokens never issued are |
| Implemented `QUICApplication` | Nothing to do; `early_data_arrived` and `awaiting_answer` have defaults. A wrapper around another application should pass both on, as `ALPNCheckedApplication` does |
| Relied on a QUIC server's connection IDs being wholly random | Their last four octets are now a MAC under the listener's reset key, so it can tell its own IDs |

## After 0.7.0: the client reuses connections

`Client::send` now keeps idle connections and reuses them for the next
request to the same origin (see [Client](client.md#connection-reuse)), and
can follow redirects when asked (`max_redirects`, off by default).

| If you | Then |
|---|---|
| Relied on each `send` opening a fresh connection | Set `ClientConfig::pool.per_origin` to 0 (Python: `pool_idle_per_origin=0`; C: `disable_pool = true`) |
| Built a `ClientConfig` or `Client` as a struct literal | Add `pool` and `max_redirects` (`ClientConfig`) or `pool` (`Client`), or start from `..ClientConfig::default()` |
| Use the C ABI | `soyokaze_client_config_t` grew `max_redirects`, `disable_pool`, `pool_idle_per_origin`, `pool_idle_total` and `pool_idle_timeout` at its end; zero takes each default |
| Count on `request_timeout` covering a compressed body | It now ends at the response head, as for any body; the body is held to the per-read timeouts |

## After 0.7.0: coded responses stream

A client now decodes a response's content coding as the body is read instead
of reading the body in first. See [Client](client.md).

| If you | Then |
|---|---|
| Expected a coded response's body to be `Body::Data` | Read it as any streamed body (`next_body_piece`, `read_in`, `Response::bytes`); short bodies are still `Body::Data` |
| Relied on `send`/`receive` failing for a body that will not decode or decodes past `max_decompressed_body_size` | That failure now comes from reading the body when the body streams |
| Read `Content-Length` of a decoded response | It is removed when the body is decoded as it streams, since the decoded length is not known |
| Called `Compression::drain` or `Compression::ended` | Use `Compression::decode_into`, or `codecs::compression::Decoder` to decode in pieces |
| Decoded `br` bodies using the large-window extension | They are refused: RFC 7932 does not define them |
| Called `Message::decompress` on a message whose body is still arriving | It now decodes that body as it is read, where it used to leave it coded |
| Read a C/Python response with `soyokaze_message_materialize` / `body()` only when it was small | A large coded response is now a streamed body like any other large one |

## After 0.7.0: safe TLS lists by default

`TLSConfig` no longer falls back on BoringSSL's lists. With no change to your
code, every context now allows only TLS 1.2/1.3, the suites
`TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256` and
`ECDHE-ECDSA-AES256-GCM-SHA384`, the post-quantum groups and P-384/P-256,
and ECDSA signatures; and `prefer_server_ciphers` is on. See
[TLS](tls.md#tls-settings).

| If you | Then |
|---|---|
| Serve an RSA certificate, or dial servers that have only one | Switch to an ECDSA certificate, or widen `ciphers` and `signature_algorithms` as [TLS](tls.md#what-the-defaults-rule-out) shows |
| Need ChaCha20-Poly1305 or plain X25519 | List them in `ciphers` / `groups` |
| Relied on the client's suite order | Set `prefer_server_ciphers: false` (Python: `prefer_server_ciphers=False`) |
| Passed a `ciphers` list with a name BoringSSL does not know | It now fails when the context is built instead of skipping the name; fix the name |
| Passed a `ciphers` list with TLS 1.3 names | They now restrict and order TLS 1.3, which they did not before |
| Passed a `ciphers` list with only TLS 1.3 names | Set `minimum_version` to TLS 1.3 as well |
| Built a `QUICConfig` from `QUICConfig::default()` | `idle_timeout` and `handshake_timeout` are now 30 s and 10 s instead of 0 (forever); set 0 to keep the old behaviour |
| Called `TLSConfig::implemented_groups()` | Ask about one name with `TLSConfig::implements_group(name)` |

C: `soyokaze_tls_config_default()` returns `prefer_server_ciphers = true`,
and an absent list slice now means the safe default list.

## After 0.7.0: connection ceilings and a request deadline by default

| Default | Before | Now |
|---|---|---|
| `ServerLimits::max_connections` | 0 (unbounded) | 4096 |
| `ServerLimits::max_connections_per_ip` | 0 (unbounded) | 256 (an IPv6 /64 counts as one address) |
| `ClientConfig::request_timeout` | 0 (forever) | 300 s |

A server that expects more connections, or many users behind one address,
raises the ceilings or sets them to 0. **A server behind a reverse proxy or
load balancer** sees every connection from the proxy's address: set
`max_connections_per_ip` to 0 there, or the proxy is held to 256 upstream
connections. A client that sends uploads taking more
than five minutes raises `request_timeout` or sets it to 0. Load tests that
dial from one address should lift the per-address ceiling. C: the values come
from `soyokaze_server_limits_default()` and `soyokaze_client_config_default()`;
a zero-initialised struct still means unbounded and forever.

## After 0.7.0: WebSocket same-origin by default

A WebSocket handshake whose `Origin` is not the host it was sent to is now
answered `403 Forbidden` by default, in Rust, C and Python alike, even when
`accept_websocket` accepts it. Handshakes without `Origin` (non-browser
clients) are still accepted. See [WebSocket](websocket.md#restricting-the-origin).

| If you | Then |
|---|---|
| Serve pages from one origin and the socket from another | Rust: `origins: Some(Origins::with_same_origin(&["https://pages.example"]))`. Python/C: set `websocket_any_origin` and check in `accept_websocket` |
| Sit behind a proxy that rewrites `Host` | List the public origin, as above |
| Relied on `WebSocketLimits::default().origins` being `None` | Set `origins: None` explicitly |
| Built `Origins { allowed, absent }` as a literal | Add `same_origin: false` (or use `Origins::new`) |

C: `soyokaze_handler_t` gained a field at the end, `websocket_any_origin`; a
zero keeps the default. Code built against an older header must be rebuilt.
`soyokaze_websocket_same_origin(request)` is new.

## After 0.7.0: QUIC without `tokio-quiche`

The crate now drives [`quiche`](https://github.com/cloudflare/quiche) itself
instead of through `tokio-quiche`. The build loses about 190 dependencies,
among them every crate the security advisories against 0.7.0 were filed on
(`foundations`, `opentelemetry_sdk`, `chrono`, `humantime`, `yaml-rust`).
HTTP/3 behaves as before; code that only uses `Server`, `Client`, `Port::QUIC`
and `AnyConnection` needs no change.

### Rust

Only code that reached into `soyokaze::versions::quic` or `versions::h3`
directly is affected.

| Before | After |
|---|---|
| `QUICApplication`, `QUICConnection`, `QUICHandshake`, `QUICError`, `QUICOutcome` re-exported from `tokio-quiche` | The crate's own: `QUICApplication` is a trait with the same five methods; `QUICConnection` is `quiche::Connection`; `QUICHandshake` is a struct with `started` and `elapsed` |
| `QUICGuard`, `H3Connection::guard`, `H3Connection::with_guard`, `H3Stream::guard` | Removed: the handle never kept the connection alive. Drop the calls |
| `H3Stream::new(id, writes, reads, guard)` | `H3Stream::new(id, writes, reads)` |
| `QUICListener::bind(udp, &config, Arc<hook>)` | `QUICListener::bind(udp, &config, &QUICServerTLS { .. })`; or `QUICListener::new` and `run` to spawn the task yourself |
| `QUICIncomingStream` yielding `io::Result<QUICIncoming>` | Yields `QUICIncoming`; `start(application)` returns nothing |
| `QUICDialer::connect(name, udp, &config, Arc<hook>, app)` returning `tokio_quiche::QuicConnection` | `QUICDialer::connect(name, udp, &config, &QUICClientTLS { .. }, app)` returning `()` |
| `QUICServerTLS`, `QUICClientTLS` as `ConnectionHook`s | Plain structs with `context()` |
| `QUICConfig::settings()`, `QUICConfig::placeholder_certificate()` | `QUICConfig::quiche(tls)` builds the `quiche::Config`; `QUICConfig::handshake_deadline(started)` |
| `QUICConfig { versions, idle_timeout, handshake_timeout, max_streams_bidi, enable_dgram }` | Also `backlog`, `datagram_backlog`, `address_validation`; add `..QUICConfig::default()` |

A QUIC dial whose handshake runs past `Limits::handshake_timeout` now fails
with `Error::Timeout` instead of `Error::TLS`.

New: `ServerConfig::quic_retry` (default `true`); `ServerLimits::backlog` now
also bounds a QUIC port's accept queue. See [Server](server.md#quic-ports).

### C

`soyokaze_server_config_t` gained a field at the end, `disable_quic_retry`, so
its size changed (144 to 152 octets on 64-bit platforms). Rebuild against the
new header. A struct obtained from `soyokaze_server_config_default()`, or
zeroed, keeps QUIC address validation on.

### Python

`ServerConfig` takes `quic_retry` (default `True`). Nothing else changed.
