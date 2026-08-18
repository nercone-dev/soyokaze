# Open issues

Known gaps that were found while working on the crate and left for later. Each
entry says where the gap is and what fixing it would involve. Remove an entry
when it is fixed, and record the decision in the matching note under
`security/` or `performance/`.

## C and Python servers cannot restrict the WebSocket origin

`soyokaze_server_serve` / `soyokaze_server_run` (`src/ffi/api/server.rs`), and
so the Python `Server`, accept every valid WebSocket upgrade when an
`on_websocket` callback is given, before any caller code sees the request.
`WebSocketLimits::origins` takes `&'static` strings, and the C half of
`WebSocketLimits` has no field for it.

Fix: let the server config carry an allowlist, and set
`WebSocketLimits::origins` from it (leaking the strings once per server to get
the `'static` lifetime). See `security/websocket.md`, "The Origin check".

## A WebSocket's write buffer is never given back

`FrameSink::pending` (`src/websocket.rs`) keeps whatever capacity the largest
frame needed. The read side gives memory back above
`WebSocketLimits::idle_capacity` (`Buffer::reclaim_octets` in
`src/protocol/common.rs`); the write side could do the same once a frame is
fully written.

## Two definitions of a valid authority

`URL::is_authority` (`src/models.rs`, used when sending) only refuses empty
values and non-visible octets, while `Fields::is_authority`
(`src/protocol/common.rs`, used when receiving) follows RFC 3986 and refuses
`@`, `/`, `?` and `#`. A value this crate would refuse to receive can be
sent. Using the stricter check on both sides would make them agree.

## The HTTP/2 flood threshold is fixed

`H2Connection::PROGRESS_OCTETS` (`src/protocol/h2.rs`, 1024) decides how much
payload counts as progress when charging `Limits::max_idle_frames`. It is a
constant; an `H2Limits`/`Limits` field would make it configurable.

## `Limits` has no field for the HTTP/2 linger timeout

`H2Limits::linger_timeout` can only be set by building `H2Limits` directly:
`From<Limits>` always takes `H2Limits::DEFAULT_LINGER_TIMEOUT` (1 s), so a
`Server` or `Client` cannot change it. See `security/h2.md`, "HTTP/2 findings
from h2spec 2.6.0".

## HTTP/3 0-RTT

0-RTT is refused over QUIC because the HTTP/3 layer cannot mark a request as
early data (`Security::early_data`). It can be enabled once the QUIC stack
reports it per request. See `security/api.md`, "0-RTT is off for QUIC".

## HTTP/3 throughput behind nginx

HTTP/3 serves about 70% of nginx's requests per second on one worker. The rest
of the gap needs delayed acknowledgements in quiche, which this crate does not
patch. See `performance/h3.md`.
