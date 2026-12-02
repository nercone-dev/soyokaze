# Limits

`Limits` is what one connection may spend on the peer's behalf. Every field is a
ceiling: exceeding one produces `Error::Limit` and, for the counters that exist
to blunt floods, tears the connection down. The defaults are meant to be usable
as they stand for a public-facing server.

- Sizes are in bytes, timeouts are in **seconds** (`f64`), and **a timeout of zero
  means wait forever.**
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
| `max_message_size` | 64 MiB | Total size of one received message |
| `max_message_body_size` | 64 MiB | Body of one received message, as it arrived |
| `max_decompressed_body_size` | 256 MiB | A received **response** body once its content coding is undone (only a client decodes what it receives; a server hands request bodies over still coded). Separate because a compressed body is small on the wire and enormous decoded |
| `max_start_line_size` | 8 KiB | Request or status line |
| `max_headers_size` | 64 KiB | The whole header (or trailer) block |
| `max_header_count` | 100 | Header fields in one block |
| `max_chunk_header_size` | 128 B | Chunk-size line of chunked transfer coding |

## Buffering

| Field | Default | Meaning |
|---|---|---|
| `read_chunk_size` | 16 KiB | Room each transport read is given. Reads start at a fraction and ramp up while they keep coming back full |
| `stream_chunk_size` | 64 KiB | Largest piece a file or stream body is read and sent in; also about the most of such a body held in memory at once |
| `idle_capacity` | 64 KiB | Buffer size above which an idle connection gives memory back |
| `inline_body_size` | 64 KiB | HTTP/1: body size up to which head and body go out as one write |
| `output_high_water` | 64 KiB | Buffered output size at which a body write flushes rather than growing |

## Timeouts

| Field | Default | Meaning |
|---|---|---|
| `handshake_timeout` | 10 s | One connection's negotiation: the TLS handshake, or the wait for the first octets on a plaintext port. Shorter than `read_timeout` on purpose: a peer that has not begun speaking has not earned the patience of one that has |
| `read_timeout` | 30 s | One read waiting for the peer to deliver more |
| `write_timeout` | 30 s | One write waiting for the peer to accept more |
| `receive_timeout` | 300 s | One whole message arriving, once begun |
| `send_timeout` | 1800 s | One whole message being sent |

`ClientConfig::request_timeout` (300 s) bounds the client's whole request; see
[Client](client.md).

## Flood protection

| Field | Default | Meaning |
|---|---|---|
| `max_pending_handshakes` | 256 | Connections a listener may negotiate at once (slow-handshake floods) |
| `max_concurrent_streams` | 100 | Streams a peer may have open at once (HTTP/2, HTTP/3) |
| `max_connection_buffer_size` | 64 MiB | Unread message data one connection may hold across all streams |
| `max_premature_resets` | 1000 | Streams a peer may reset before a response was sent (rapid reset) |
| `max_idle_frames` | 1000 | HTTP/2 frames a peer may send without advancing a stream (PING and SETTINGS floods) |
| `h2_progress_octets` | 1024 | HTTP/2 payload that buys back one frame of `max_idle_frames` |
| `h2_linger_timeout` | 1 s | HTTP/2: how long closing after a connection error keeps reading and discarding, so a reset cannot overtake the GOAWAY. 0 does not linger |
| `max_encoder_table_size` | 64 KiB | Largest HPACK/QPACK encoder table this end keeps, whatever the peer allows |

Per-address and total connection limits are `ServerLimits`; see [Server](server.md).

## HTTP/3 and QUIC

| Field | Default | Meaning |
|---|---|---|
| `max_requests_per_connection` | 10 000 | Requests before the connection is wound down with GOAWAY; 0 serves forever |
| `max_peer_uni_streams` | 32 | Unidirectional streams a peer may open at once |
| `max_outstanding_sections` | 512 | Unacknowledged QPACK field sections tracked before the encoder stops referencing the dynamic table |
| `max_blocked_streams` | 16 | Streams that may wait QPACK-blocked (`SETTINGS_QPACK_BLOCKED_STREAMS`) |
| `qpack_block_timeout` | 5 s | How long to wait for a blocking QPACK reference before failing the connection |
| `qpack_feedback_delay` | 2 ms | QPACK decoder feedback is batched this long so many requests share one packet. 0 sends at once |
| `qpack_feedback_timeout` | 100 ms | Longest feedback is held when no stream data arrives to carry it |
| `quic_ack_hold` | 1 ms | How long a QUIC connection that just handed a request to its handler may hold its acknowledgement so it leaves with the response (capped at 5 ms; 0 sends at once) |
| `tunnel_backlog` | 32 | Reads or writes a tunnel holds before applying back pressure |
| `command_backlog` | 256 | Commands/events queued between a connection handle and its worker |

## WebSocket and client state

| Field | Default |
|---|---|
| `websocket_linger_timeout` | 10 s |
| `websocket_max_fragments` | 4096 |
| `max_cookies` | 3000 |
| `max_cookies_per_domain` | 50 |
| `max_hsts_entries` | 4096 |

## Choosing values

- **Uploads:** raise `max_message_body_size` and `max_message_size` for the sizes
  you expect, and keep `max_decompressed_body_size` in proportion.
- **Slow clients:** raise `read_timeout` and `receive_timeout`, but remember each
  slow connection costs a slot of `ServerLimits::max_connections`.
- **Tight memory:** lower `max_connection_buffer_size`, `max_concurrent_streams`
  and `read_chunk_size`; an idle connection already shrinks buffers above
  `idle_capacity`.
- Lowering a ceiling is always safe for the server; raising a flood counter
  (`max_premature_resets`, `max_idle_frames`, `max_pending_handshakes`) makes it
  easier to exhaust.
