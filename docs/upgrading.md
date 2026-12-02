# Upgrading

What changed incompatibly between releases, newest first, and what to change
in code that used it. Changes that keep existing code working are not listed.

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
