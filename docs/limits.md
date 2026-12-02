# Limits

`Limits` holds the ceilings and timeouts every connection holds itself to. A
server takes them from `ServerConfig::limits.message`, a client from
`ClientConfig::limits.message`. Each version narrows them to what it uses
(`H1Limits`, `H2Limits`, `H3Limits`), and `WebSocketLimits` is derived from
them too.

Sizes are in octets and timeouts in seconds. A timeout of zero waits forever.

The defaults are meant to be safe for a public server. Raise a ceiling when an
endpoint needs it (large uploads, long-lived streams) rather than turning it
off. Every field is listed in the [API reference](https://docs.rs/soyokaze/latest/soyokaze/types/struct.Limits.html).

## Messages

| Field | Default | Meaning |
|---|---|---|
| `max_message_size` | 64 MiB | A whole received message |
| `max_message_body_size` | 64 MiB | A received body, as it arrived; also the most an HTTP/1.0 request body of unknown length is read into memory to be measured before it is sent |
| `max_decompressed_body_size` | 256 MiB | A received body once its content coding is undone |
| `max_start_line_size` | 8 KiB | The request or status line (HTTP/1) |
| `max_headers_size` | 64 KiB | One header or trailer block |
| `max_header_count` | 100 | Fields in one block |
| `max_chunk_header_size` | 128 | One chunk-size line (HTTP/1) |

## Timeouts

| Field | Default | Meaning |
|---|---|---|
| `handshake_timeout` | 10 s | From accept to a negotiated connection (TLS handshake, or the first octets on a plaintext port) |
| `read_timeout` | 30 s | One read waiting for the peer |
| `write_timeout` | 30 s | One write waiting for the peer |
| `receive_timeout` | 300 s | One whole message, once it has begun |
| `send_timeout` | 1800 s | Sending one whole message |

## Connections

| Field | Default | Meaning |
|---|---|---|
| `max_pending_handshakes` | 256 | Connections one listener negotiates at once |
| `max_concurrent_streams` | 100 | Streams a peer may have open at once (HTTP/2, HTTP/3) |
| `max_connection_buffer_size` | 64 MiB | Unread data one connection holds across its streams (HTTP/2, HTTP/3) |
| `max_premature_resets` | 1000 | Streams a peer may reset before they were answered (rapid reset) |
| `max_idle_frames` | 1000 | Frames a peer may send without advancing a stream (HTTP/2 PING and SETTINGS floods) |
| `h2_progress_octets` | 1 KiB | Payload that buys back one frame of the `max_idle_frames` budget (HTTP/2) |
| `h2_linger_timeout` | 1 s | How long an HTTP/2 close after a connection error keeps reading, so the GOAWAY is not overtaken by a reset; 0 does not linger |
| `max_encoder_table_size` | 64 KiB | This end's HPACK/QPACK encoder table, whatever the peer allows |
| `max_requests_per_connection` | 10 000 | Requests over one HTTP/3 connection before it is wound down with GOAWAY; 0 is unlimited |

`max_requests_per_connection` exists because the QUIC stack keeps a record of
every stream a connection has closed, so a connection that never ends grows
without bound. A client reconnects after the GOAWAY; requests that crossed it
were never processed and are safe to retry.

## WebSocket

| Field | Default | Meaning |
|---|---|---|
| `websocket_max_fragments` | 4096 | Frames one message may arrive in |
| `websocket_linger_timeout` | 10 s | How long a close waits for the peer's answer |

See [WebSocket](websocket.md#limits).

## Client state

| Field | Default | Meaning |
|---|---|---|
| `max_cookies` | 3000 | Cookies in one jar |
| `max_cookies_per_domain` | 50 | Cookies for one domain |
| `max_hsts_entries` | 4096 | Hosts one HSTS store remembers |

## Tuning

| Field | Default | Meaning |
|---|---|---|
| `read_chunk_size` | 16 KiB | Room given to each read; reads start smaller and grow while they come back full |
| `idle_capacity` | 64 KiB | Buffer size above which an idle connection gives memory back |
| `stream_chunk_size` | 64 KiB | Largest piece a file or stream body is read and sent in, and so about the most of one a connection holds at once |
| `inline_body_size` | 64 KiB | Body size up to which an HTTP/1 head and body go out as one write |
| `output_high_water` | 64 KiB | Buffered HTTP/2 output at which a body write flushes |
| `quic_ack_hold` | 1 ms | How long an HTTP/3 server may hold the acknowledgement of a request for its response, so both leave in one packet; at most 5 ms, 0 sends at once |

The remaining fields (`qpack_*`, `max_peer_uni_streams`,
`max_outstanding_sections`, `max_blocked_streams`, `tunnel_backlog`,
`command_backlog`) tune HTTP/3 and QPACK; the defaults rarely need changing.
