# Limits

`Limits` is what one connection may spend on the peer's behalf. Every field is a
ceiling: exceeding one produces `Error::Limit` and, for the counters that exist
to blunt floods, tears the connection down. The defaults are meant to be usable
as they stand for a public-facing server.

- Sizes are in bytes, timeouts are in **seconds** (`f64`), and **a timeout of zero
  means wait forever** in Rust and Python. In C a zero takes the default and a
  negative number means wait forever, since a C struct has no `Option`; see
  [C](c.md#zero-and-negative-numbers).
- `ServerLimits::message` and `ClientLimits::message` hold a `Limits`;
  `WebSocketLimits`, `CookieLimits` and `HSTSLimits` are built from one
  (`Limits` converts into each).

```rust
let limits = Limits { max_message_body_size: 8 * 1024 * 1024, ..Limits::default() };
let config = ServerConfig { limits: ServerLimits { message: limits, ..ServerLimits::default() }, ..ServerConfig::default() };
```

## Message size

| Field | Default | Meaning |
|---|---|---|
| `max_message_size` | 64 MiB | Total size of one received message. HTTP/2 and HTTP/3 count compressed field sections, including interim responses and trailers, plus DATA payloads across all reads |
| `max_message_body_size` | 64 MiB | Body of one received message, as it arrived |
| `max_decompressed_body_size` | 64 MiB | A received **response** body once its content coding is undone (only a user agent decodes what it receives; a proxy hands responses on, and a server hands request bodies over, still coded). Separate because a compressed body is small on the wire and enormous decoded. See below |
| `max_start_line_size` | 8 KiB | Request or status line |
| `max_headers_size` | 64 KiB | The whole header (or trailer) block. Over HTTP/2 and HTTP/3 it is advertised as the field section ceiling, and a section that decodes past it costs only its stream: a server answers `431`, a client fails that one request. Over HTTP/2 a block whose *compressed* octets pass it fails the connection, since it has to be held whole to be decoded |
| `max_header_count` | 100 | Header fields in one block |
| `max_chunk_header_size` | 128 B | Chunk-size line of chunked transfer coding |

## Buffering

| Field | Default | Meaning |
|---|---|---|
| `read_chunk_size` | 16 KiB | Room each transport read is given. Reads start at a fraction and ramp up while they keep coming back full |
| `stream_chunk_size` | 64 KiB | Target piece size for a file or stream. Reader buffers are capped at 64 MiB and the streaming decoder uses at most 64 KiB of output scratch space |
| `idle_capacity` | 64 KiB | Buffer size above which an idle connection gives memory back |
| `inline_body_size` | 64 KiB | HTTP/1: body size up to which head and body go out as one write |
| `output_high_water` | 64 KiB | Buffered output size at which a body write flushes rather than growing. HTTP/2 stops reading once answers to what it read (PING, SETTINGS) take the output to about twice this |

## Timeouts

| Field | Default | Meaning |
|---|---|---|
| `handshake_timeout` | 10 s | One connection's negotiation: the TLS handshake, or the wait for the first octets on a plaintext port. Shorter than `read_timeout` on purpose: a peer that has not begun speaking has not earned the patience of one that has |
| `read_timeout` | 30 s | One read waiting for the peer to deliver more. Over HTTP/2 a tunnel (`CONNECT`, a WebSocket, UDP proxying) with nothing arriving does not count, since it owes nothing; whoever runs the tunnel bounds its silence, or `keepalive_interval` finds a peer that is gone. Over HTTP/1.x also the whole time spent reading past the rest of a body nobody reads any more |
| `write_timeout` | 30 s | One write waiting for the peer to accept more. It starts again whenever the peer accepts some, so a slow peer that keeps reading is bounded by `send_timeout` alone. Over HTTP/1.x also how long closing may wait for the peer. Over HTTP/3, how long a connection that is closing waits, with nothing moving, for the peer to acknowledge what it was sent |
| `receive_timeout` | 60 s | One whole message head arriving (start line and fields, plus over HTTP/1.x a body small enough to arrive with them), the answer to a WebSocket handshake or a tunnel request included. Over HTTP/2 and HTTP/3 the wait for the next message counts too. 60 s is nginx's `client_header_timeout` |
| `send_timeout` | 1800 s | One whole message being sent |
| `min_body_rate` | 500 B/s (server), off (client) | Octets per second a body being received must keep up once its grace is spent; 0 sets no floor. Not applied by a client to an HTTP/1.1 response that began before the request was out, since the server may be waiting for the rest of it. See below |
| `body_rate_grace` | 20 s | How long a body's reader may wait before `min_body_rate` applies |
| `keepalive_interval` | off (0) | Seconds without hearing from the peer after which an HTTP/2 connection sends a `PING` and an HTTP/3 one a QUIC `PING`. HTTP/1.x has nothing to ask with |
| `keepalive_timeout` | 20 s | How long the connection then waits to hear anything at all before closing as dead; 0 waits as long as it takes |

### Slow bodies

`read_timeout` alone does not bound a body: a peer that sends one octet just
before each read would give up keeps the connection for as long as it likes.
`min_body_rate` closes that gap. The body may be waited on for
`body_rate_grace` seconds, and every octet that arrives earns `1 /
min_body_rate` seconds more. Only time the reader spends **waiting** counts,
so a handler that is slow to read is never blamed on the peer. A body that
falls behind ends with `Error::Timeout`:

- over HTTP/1.x the connection is closed, since the rest would arrive just as
  slowly;
- over HTTP/2 and HTTP/3 the rest is discarded and the peer is asked to stop
  sending it once the response has gone, as when a handler drops a body.

The defaults are Apache `mod_reqtimeout`'s (`body=20,MinRate=500`). Tunnels
(`CONNECT`, WebSocket over HTTP/2 and HTTP/3) are not held to the floor.
`ClientLimits` turns the floor off by default (`min_body_rate: 0`): a client
chose its server, and responses that trickle on purpose (server-sent events,
streamed generation) are common. Set it on a client that talks to servers it
does not trust.

### Compressed bodies

A user agent applies `max_decompressed_body_size` to the cumulative decoded
output. This includes responses read with `chunk()`. Streaming reduces the
memory needed to hold the output. The limit still applies across pieces, and
exceeding it returns `Error::Limit`. The default is 64 MiB. Lower it if you
expect small responses.

`ClientConfig::request_timeout` (300 s) bounds each exchange up to the response
head, and `ClientConfig::total_timeout` (off by default) the whole request up to
the last octet of the body; see [Client](client.md#timeouts).

## Flood protection

| Field | Default | Meaning |
|---|---|---|
| `max_pending_handshakes` | 256 | Connections a listener may negotiate at once (slow-handshake floods). One address may hold `ServerLimits::max_pending_handshakes_per_ip` of them; see [Server](server.md#admission-control) |
| `max_concurrent_streams` | 100 | Streams a peer may have open at once (HTTP/2, HTTP/3) |
| `max_connection_buffer_size` | 64 MiB | Unread message data one connection may hold across all streams |
| `max_premature_resets` | 1000 | Streams that may end early: reset by the peer before a response was sent (rapid reset), or reset by this end over something the peer sent on them (MadeYouReset). Counted the same way on HTTP/2 and HTTP/3. It is a balance: each stream that finishes normally gives one back, so a long-lived connection that cancels now and then never runs out |
| `max_idle_frames` | 1000 | HTTP/2 frames a peer may send without advancing a stream (PING and SETTINGS floods). Over HTTP/3, interim (1xx) responses. Ten a second are given back, one for every final field section, and one for every `h2_progress_octets` of payload |
| `h2_progress_octets` | 1024 | HTTP/2 and HTTP/3 payload that buys back one frame of `max_idle_frames` |
| `h1_linger_timeout` | 10 s | HTTP/1.x server: how long a close keeps reading and discarding what the client still sends, once the server has closed its own side (RFC 9112 §9.6). Without it, a client still uploading a body nobody reads would have the response cut off by a reset. Applies only when something the client sent was not read, and ends when the client closes or has sent nothing for a second. 0 does not linger. In C, 0 takes the default and a negative value does not linger |
| `h2_linger_timeout` | 10 s | HTTP/2: the same after the last frame, so a reset cannot overtake the GOAWAY or the end of the last response. 0 does not linger |
| `h2_initial_window_size` | 1 MiB | HTTP/2: the flow-control window each stream gives the peer (`SETTINGS_INITIAL_WINDOW_SIZE`), so how much of one body can be in flight before its reader takes any. Go's HTTP/2 server gives each stream 1 MiB too; 64 KiB caps an upload 100 ms away at about 650 KB/s. Held to 1..2^31-1. A value below 65,535 applies once the peer acknowledges it (RFC 9113 §6.9.3). In C, 0 takes the default |
| `h2_max_send_frame_size` | 16 384 | HTTP/2: the largest frame this end sends, below whatever the peer's `SETTINGS_MAX_FRAME_SIZE` allows. A frame goes out whole before any other stream's, so a larger one delays every other stream and sits whole in the output buffer; 16 384 is what every peer accepts (RFC 9113 §4.2). 0 is read as 1. In C, 0 takes the default |
| `max_requests_per_connection` | 10 000 | Streams a peer may open over a connection's life before a server winds it down with GOAWAY (HTTP/2 and HTTP/3); 0 serves forever. Streams already taken are served; later ones are refused so the peer retries them elsewhere |
| `max_encoder_table_size` | 64 KiB | Largest HPACK/QPACK encoder table this end keeps, whatever the peer allows |

Per-address and total connection limits are `ServerLimits`; see [Server](server.md).

## HTTP/3 and QUIC

| Field | Default | Meaning |
|---|---|---|
| `max_peer_uni_streams` | 32 | Unidirectional streams a peer may open at once |
| `max_outstanding_sections` | 512 | Unacknowledged QPACK field sections tracked before the encoder stops referencing the dynamic table |
| `max_blocked_streams` | 16 | Streams that may wait QPACK-blocked (`SETTINGS_QPACK_BLOCKED_STREAMS`) |
| `qpack_block_timeout` | 5 s | How long to wait for a blocking QPACK reference before failing the connection |
| `qpack_feedback_delay` | 2 ms | QPACK decoder feedback is batched this long so many requests share one packet. 0 sends at once |
| `qpack_feedback_timeout` | 100 ms | Longest feedback is held when no stream data arrives to carry it |
| `quic_ack_hold` | 1 ms | How long a QUIC connection that just handed a request to its handler may hold its acknowledgement so it leaves with the response (capped at 5 ms; 0 sends at once) |
| `tunnel_backlog` | 32 | Reads or writes a tunnel holds before applying back pressure; 0 is read as 1. Over HTTP/3 a tunnel also stops reading at two `stream_chunk_size` of unread octets, which count against `max_connection_buffer_size` |
| `command_backlog` | 256 | Commands queued between a connection handle and its worker, and those the worker holds until the peer takes more |
| `grease` | on | Send a reserved setting of no meaning, `0x1f * N + 0x21` with a random `N` and value, in HTTP/3 SETTINGS, as RFC 9114 §7.2.4.1 recommends, so a peer that gives unknown settings meaning is found out. Off only for a peer that fails on one. In C and Python's ABI struct it is `disable_grease`, so that zero keeps the default |

The bodies of complete messages the connection has handed to its handle and the
caller has not yet received count against `max_connection_buffer_size` until they
are received. For streamed messages the unread octets count until the caller
reads them or drops the body, even after FIN or a stream reset. Field sections
waiting for QPACK instructions also count toward this connection limit.

### QUIC transport (`QUICConfig`)

These are fields of `QUICConfig`, which a `QUICListener` or `QUICDialer` is built
from. A `Server` or `Client` fills it from its own limits and keeps these at their
defaults.

| Field | Default | Meaning |
|---|---|---|
| `max_data` | 10 000 000 | Connection-level flow control credit granted at the start (`initial_max_data`, RFC 9000 §18.2). At most 2^30 - 1 |
| `max_stream_data` | 1 000 000 | Per-stream credit granted at the start, every kind of stream. At most 2^30 - 1 |
| `max_connection_window` | 24 MiB | How far connection-level credit may grow as the peer's sending rate shows it is needed |
| `max_stream_window` | 16 MiB | How far per-stream credit may grow |
| `max_udp_payload` | 1350 | Largest UDP payload sent or accepted. Held between 1200 (RFC 9000 §14) and 16 383. A connection sends 1200 until the path has carried a probe of a larger size (RFC 9000 §14.2), so a path with a smaller MTU, a VPN for one, works without setting this; 1200 turns the search off |
| `active_connection_id_limit` | 2 | Connection IDs kept active towards the peer. Held between 2 (RFC 9000 §18.2) and 63 |
| `retired_for` | 30 s | How long a listener remembers a retired connection ID, so a packet still on its way is dropped rather than answered with a Stateless Reset |
| `max_retired` | 65 536 | The most retired IDs a listener remembers; the oldest goes first |
| `read_error_pause` | 10 ms | How long a listener pauses after a socket read fails for no known reason |

The upper bounds keep the transport parameters within the 128 octets `quiche`
encodes them into; see `.docs/architecture.md`.

## Priorities

| Field | Default | Meaning |
|---|---|---|
| `h2_fair_share` | 8 | HTTP/2: one frame in this many goes to the stream that has waited longest, whatever its priority, so urgent responses cannot starve the rest (RFC 9218 §10). 0 leaves the order to priority alone. In C, 0 takes the default and a negative number turns it off |

Each turn costs the urgent streams one frame in `h2_fair_share`. A lower
number is fairer and follows the client's priorities less closely. HTTP/3
leaves this to QUIC's own stream scheduler.

## HTTP Datagrams and capsules

| Field | Default | Meaning |
|---|---|---|
| `max_datagram_size` | 65 535 B | Largest HTTP Datagram payload sent or accepted (RFC 9297), in a QUIC DATAGRAM frame or a DATAGRAM capsule. One received that is larger is dropped, which RFC 9297 §5 permits for any datagram; one this end is asked to send is refused, and one a UDP proxying relay reads from its target is dropped. 65 535 holds the largest UDP proxying datagram, a Context ID and a 65 527-octet payload |
| `max_queued_datagrams` | 32 | Received datagrams one stream may hold unread before newer ones are dropped. Datagrams are unreliable by design, so dropping them is their back pressure, rather than flow control |
| `max_capsule_size` | 65 600 B | Longest capsule accepted on a stream that uses the Capsule Protocol (RFC 9297 §3.2), type and length included. A capsule is read whole before it is acted on, so this bounds what one stream holds; a longer one, of any type, is skipped as it arrives without being held (RFC 9297 §3.2, §3.5). The default fits a DATAGRAM capsule with the largest datagram |

A server takes these for a UDP proxying tunnel from
`Handler::udp_proxy_limits` (see [Server](server.md#proxying-udp)), and a
client from `ClientLimits::message`.

A UDP proxying payload has a ceiling of its own that no setting moves:
65 527 octets, the most a UDP datagram carries (RFC 9298 §5). A longer one
is refused when sent and aborts the stream when received, whatever
`max_datagram_size` allows. A UDP proxying relay's idle timeout is
`UDPForwarder::idle_timeout`, 120 s by default (see
[Server](server.md#proxying-udp)).

## Content codings

How a body this end sends is compressed, when it is compressed at all (see
[Messages](messages.md)). Each value is brought into range when it is used, so
no setting can fail a message.

| Field | Default | Range | Meaning |
|---|---|---|---|
| `zstd_level` | 3 | -7 to 19 | zstd level. Levels above 19 are not offered, since RFC 9659 caps the window a zstd body may need at 8 MiB |
| `brotli_quality` | 5 | 0 to 11 | brotli quality |
| `brotli_window` | 22 (4 MiB) | 10 to 24 | Base-2 log of the largest brotli window. A body whose size is known is given only the window it needs (but at least 17 at qualities 5 to 9; see below) |
| `deflate_level` | 6 | 0 to 9 | gzip and deflate level, and the WebSocket `permessage-deflate` level; 0 stores without compressing |
| `content_codings` | on | | Whether a client connection negotiates content codings on its own. On, a user agent's request gets `Accept-Encoding` naming every coding the crate decodes unless it carries one, and a coded response is handed over decoded. Off, neither: a request goes out with the fields it was given (an `Accept-Encoding` the caller wrote included), and every response arrives as it was sent, `Content-Encoding` and coded body together, whatever the request asked for. For a client that stores, forwards or checks a digest of the coded representation, or decodes for itself. It changes nothing on a server (which never decodes a request on its own) or a proxy. In C and Python's ABI struct it is `disable_content_codings`, so that zero keeps the default |

`Limits::encoder()` returns the four as an `EncoderSettings`, which
`Compression::encode_with` and `Message::compress_with` also take directly.
Without a setting, `Compression::encode` and `Message::compress` use
`EncoderSettings::default()`, the values above.

### What an encoder holds

The encoder state is the largest per-message allocation compression makes,
and it is spent once for every body being sent at once. Peak memory one
encoder held, measured on macOS arm64 with brotli 9.1, zstd 0.14 (libzstd
1.5) and flate2 over zlib-rs 0.6; the figures move with those versions:

| Setting | 4 KiB body | 64 KiB body | 1 MiB body | Streamed, any size |
|---|---|---|---|---|
| brotli quality 5, window 22 (default) | 1.2 MB | 2.4 MB | 10 MB | up to 44 MB |
| brotli quality 4, window 18 (compact) | 0.6 MB | 1.9 MB | 7.8 MB | up to 3.7 MB |
| brotli quality 9 | 34 MB | 35 MB | 44 MB | up to 74 MB |
| brotli quality 11, window 24 | 0.9 MB | 7 MB | 54 MB | up to 218 MB |
| zstd level 1 | 0.1 MB | 0.6 MB | 1.4 MB | 1.4 MB |
| zstd level 3 (default) | 0.3 MB | 2 MB | 4 MB | 4.2 MB |
| zstd level 9 | 0.3 MB | 2 MB | 15 MB | 15.5 MB |
| zstd level 19 | 0.3 MB | 2 MB | 94 MB | 94 MB |
| gzip or deflate, any level | 0.4 MB | 0.4 MB | 0.4 MB | 0.4 MB |

A body held in memory is encoded whole (its size is known); a stream or file
body is encoded a piece at a time, its size unknown, so the window is the
whole of `brotli_window` and zstd sizes itself for its level.

- At brotli qualities 5 to 9, a window of 64 KiB or less makes the encoder
  choose a match finder that holds some 32 MiB whatever the body's size, so
  a known size never narrows the window below 17 (128 KiB) there. Quality 9
  costs about 32 MiB at any window.
- Brotli above quality 9 roughly doubles its memory with each window bit.
- zstd allocates through the C allocator, so a Rust allocator never sees it.

To bound what compression can cost, multiply the worst figure for your
settings by the bodies that may be sent at once: `max_concurrent_streams` per
HTTP/2 or HTTP/3 connection, times the connections. A server short of memory
lowers the levels, or uses `Limits::compact()`.

## Compact limits

`Limits::compact()` is a set of defaults for small memory: an embedded board,
a container with a few hundred megabytes, many idle connections. It lowers
ceilings and never raises one, and keeps every minimum a specification
requires; the one recommendation it relaxes is explained below. The timeouts,
the flood counters, the cookie and HSTS ceilings and the WebSocket limits
keep their defaults, as does every field not in the table.

| Field | `default()` | `compact()` |
|---|---|---|
| `max_message_size` | 64 MiB | 1 MiB |
| `max_message_body_size` | 64 MiB | 1 MiB |
| `max_decompressed_body_size` | 64 MiB | 1 MiB |
| `max_headers_size` | 64 KiB | 16 KiB |
| `read_chunk_size` | 16 KiB | 4 KiB |
| `stream_chunk_size` | 64 KiB | 16 KiB |
| `idle_capacity` | 64 KiB | 16 KiB |
| `inline_body_size` | 64 KiB | 16 KiB |
| `output_high_water` | 64 KiB | 16 KiB |
| `max_pending_handshakes` | 256 | 64 |
| `max_concurrent_streams` | 100 | 32 |
| `max_connection_buffer_size` | 64 MiB | 1 MiB |
| `h2_initial_window_size` | 1 MiB | 65 535 |
| `max_encoder_table_size` | 64 KiB | 4 KiB |
| `max_outstanding_sections` | 512 | 64 |
| `tunnel_backlog` | 32 | 8 |
| `command_backlog` | 256 | 32 |
| `max_queued_datagrams` | 32 | 8 |
| `zstd_level` | 3 | 1 |
| `brotli_quality` | 5 | 4 |
| `brotli_window` | 22 | 18 |
| `websocket_deflate_no_context_takeover` | `false` | `true` |

RFC 9113 §5.1.2 recommends allowing at least 100 concurrent streams. 32 is
below that on purpose: each stream can hold an encoder and a buffer, and the
recommendation is a SHOULD, which a constrained server may weigh against its
memory. A peer that needs more waits for a stream to finish.

`ServerLimits::compact()`, `ServerConfig::compact()`,
`ClientLimits::compact()` and `ClientConfig::compact()` build on it; see
[Server](server.md#configuration) and [Client](client.md). All four are in C
(`soyokaze_limits_compact`, `soyokaze_server_limits_compact`,
`soyokaze_client_limits_compact`) and Python (`Limits.compact()` and so on).

## WebSocket and client state

`websocket_deflate` turns on `permessage-deflate` (RFC 7692). It is off by
default for memory (a compressor and a decompressor per connection that agreed,
about 300 KiB, or 45 KiB at rest with `websocket_deflate_no_context_takeover`)
and for secrecy (compressing secrets beside attacker-chosen text leaks them
through sizes; CRIME, BREACH). See [WebSocket](websocket.md#compression-permessage-deflate).

| Field | Default |
|---|---|
| `websocket_linger_timeout` | 10 s |
| `websocket_max_fragments` | 4096 |
| `websocket_deflate` | `false`: `permessage-deflate` is neither offered nor accepted |
| `websocket_deflate_no_context_takeover` | `false` |
| `max_cookies` | 3000 |
| `max_cookies_per_domain` | 50, per registrable domain (RFC 6265 §6.1's minimum per domain) |
| `max_hsts_entries` | 4096 |

### What a client keeps

These bound what a client remembers or reads past on the server's word. They
are constants or fields of the types named, not part of `Limits`.

| What | Bound | Where |
|---|---|---|
| Interim (1xx) responses kept on a final response | 16 (read past: `max_informational_responses`, 8) | `Message::MAX_INFORMATIONAL` |
| TLS sessions kept to resume with | 64 in all, 2 per origin, each used once | `ClientConfig::max_tls_sessions` |
| `Alt-Svc` origins remembered, alternatives per origin | 256, 8 | `AltSvcLimits` |
| Alternatives read from one `Alt-Svc` field | 16 | `AltSvc::MAX_ALTERNATIVES` |
| Freshness of an alternative | `ma`, 24 hours without one, at most 365 days | `AltService::MAX_AGE`, `AltSvcCache::MAX_AGE` |
| Challenges, and parameters per challenge, read from `WWW-Authenticate` | 16, 32 | `Challenge::MAX_CHALLENGES`, `MAX_PARAMS` |
| A proxy's answer to `CONNECT` | 16 KiB | `ProxyTunnel::MAX_HEAD` |
| Entries in `no_proxy` | 1024 | `NoProxy::MAX_ENTRIES` |
| An SSE line, and one event's data | 64 KiB, 1 MiB | `EventLimits` |
| Addresses a C resolver callback may write | 4096 octets | `CallbackResolver::CAPACITY` |

## The Public Suffix List

With the `psl` feature (in `full` and the default) the Public Suffix List is
built into the library as `BundledSuffixes` and is what a new `CookieJar`
uses. It is stored compactly: three sorted, newline-joined blobs (rules,
wildcards, exceptions) searched by binary search, about 150 KiB of read-only
data and no allocation at start-up or per lookup.

`BundledSuffixes::SOURCE`, `DATE` and `SHA256` (in C,
`soyokaze_bundled_suffixes_*`; in Python, `BundledSuffixes`) say which copy
was built in: the list from publicsuffix.org dated 2026-12-03 (its `VERSION`
line, 2026-12-03_12-11-11_UTC). Suffixes registered after the copy are
missing until it is refreshed: a cookie for one of them is still accepted, as
it would be with no list at all. A program that must know newer suffixes
before a release of Soyokaze carries them loads a current list itself:

```rust
jar.set_suffixes(Arc::new(PublicSuffixList::load("public_suffix_list.dat")?));
```

To refresh the bundled copy, download `https://publicsuffix.org/list/public_suffix_list.dat`
(the only place the list's maintainers ask it to be taken from) and run

```sh
python3 -I tools/public_suffix_list.py public_suffix_list.dat --source "https://publicsuffix.org/list/public_suffix_list.dat (VERSION ...)" --date YYYY-MM-DD
```

which rewrites `src/data/public_suffix_list.rs`. The list is under the Mozilla
Public License 2.0, so that file is too, whatever the license of the code
around it. The crate's `license` in `Cargo.toml` stays `MIT`: the MPL applies
file by file, and the file's own header says so. Without the `psl` feature nothing is built in, the default is
`SingleLabel`, and `BundledSuffixes::AVAILABLE` is `false`.

## Choosing values

- **Uploads:** raise `max_message_body_size` and `max_message_size` for the sizes
  you expect, and keep `max_decompressed_body_size` in proportion.
- **Slow clients:** raise `read_timeout` and `receive_timeout`, or lower
  `min_body_rate`, but remember each slow connection costs a slot of
  `ServerLimits::max_connections`. A link slower than 500 B/s (4 kbit/s)
  needs `min_body_rate` lowered to upload at all.
- **Tight memory:** start from `Limits::compact()`, or lower
  `max_connection_buffer_size`, `max_concurrent_streams`, `read_chunk_size` and
  the content-coding levels yourself; an idle connection already shrinks
  buffers above `idle_capacity`.
- Lowering a ceiling is always safe for the server; raising a flood counter
  (`max_premature_resets`, `max_idle_frames`, `max_pending_handshakes`) makes it
  easier to exhaust.
