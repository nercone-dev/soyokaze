# Security

What Soyokaze defends against, where the defense lives, and how it is checked. A
defense that has no test or conformance check is a claim, not a defense: each row
below names where to look.

| Page | Threat class |
|---|---|
| [messages.md](messages.md) | Header injection and response splitting; field and pseudo-header validity; request routing consistency |
| [http1.md](http1.md) | Request smuggling and desynchronization in HTTP/1.x |
| [websocket.md](websocket.md) | Cross-site WebSocket hijacking, frame abuse, memory exhaustion |
| [unsafe.md](unsafe.md) | Memory safety: where `unsafe` exists and why each use is sound |

## Resource exhaustion and floods

These share one design: **a cost the peer can impose cheaply is capped by a counter in
`Limits`, and exceeding it fails the connection with `Error::Limit`.** Counters are
refunded by *real progress* (data actually moved), not by traffic that merely looks
like progress.

| Attack | Defense | Where |
|---|---|---|
| Slow handshakes (slowloris at the TLS/preface stage) | `max_pending_handshakes` bounds concurrent negotiations; `handshake_timeout` (10 s) bounds each; the connection `Permit` is held from accept so the count includes connections still negotiating | `Negotiation`, `Listener::accept`, `Gate` |
| Too many connections, or too many from one address | `Gate`: total, per address (IPv6 grouped by `/64`, NAT64 and IPv4-mapped addresses folded to their IPv4), rate windows. A refused connection costs an accept and nothing more | `api::gate` |
| Out of descriptors | `AcceptBackoff` pauses accepting (10 ms doubling to 1 s) and recovers; it never ends the port | `api::server` |
| Rapid reset (CVE-2023-44487) | `max_premature_resets` per connection | `H2Session::spend_reset` |
| MadeYouReset (CVE-2025-8671) | Resets this end is **made** to send draw on the same `max_premature_resets` budget as ones the peer sends (`H2Session::reject`), so provoking resets is as expensive as sending them | `H2Session::reject` |
| PING / SETTINGS / empty-frame floods (CVE-2019-9512, CVE-2019-9515 family) | `max_idle_frames`: frames that advance no stream are counted. The budget is refunded by data actually moved, `h2_progress_octets` octets per frame, so a one-octet DATA frame between every thousand PINGs cannot keep the flood alive; time refunds it slowly (`IDLE_REFUNDS_PER_SECOND`, 10 a second) so a quiet, PING-kept connection never exhausts it | `H2Session::idle`, `progress` |
| CONTINUATION flood (CVE-2024-27316 and kin) | A field block may span at most `max_headers_size / 9` CONTINUATION frames (a block may not spend more on framing than it may spend on fields); the octet ceiling alone does not bound them, since a CONTINUATION frame may be empty | `H2Session::max_continuations` |
| Compression bombs | `max_decompressed_body_size`; `max_encoder_table_size` bounds HPACK/QPACK memory whatever the peer allows | `Message::decompress`, `codecs` |
| HPACK/QPACK abuse (endless integers, EOS in Huffman, blocked streams) | Prefixed integers have a bounded length; Huffman EOS and padding are validated; blocked QPACK streams are capped (`max_blocked_streams`) and time out (`qpack_block_timeout`) | `codecs::fields`, `huffman`, `qpack`; seeds in `fuzz/corpus/` |
| Unbounded unread buffers | `max_connection_buffer_size`; flow-control credit returns only as bodies are read | `H2Session`, `IncomingBody` |
| Unbounded streams | `max_concurrent_streams`, `max_peer_uni_streams`, `max_requests_per_connection` (HTTP/3) | `H2Limits`, `H3Limits` |
| Spoofed-source QUIC floods and reflection | Retry (address validation) on by default (`quic_retry`): costs one small packet and no state per datagram. The token is sealed with HMAC-SHA256 under a private key, binds the address *and port* and the Retry's source connection ID, expires after 10 s (`AddressTokens::LIFETIME`), and replaying it reaches the connection it already started instead of starting another | `quic/token.rs`, `quic/initial.rs` |
| Orphaned QUIC packets | Stateless Reset tokens computed from the connection ID under a static key, so a reset can be sent for an ID the endpoint has forgotten | `quic/reset.rs` |
| Unbounded client state | `max_cookies`, `max_cookies_per_domain`, `max_hsts_entries`, pool limits | `cookies`, `hsts`, `api::pool` |
| Slow readers/writers | `read_timeout`, `write_timeout`, `receive_timeout`, `send_timeout` | `Limits` |

## TLS

- Floor of TLS 1.2 that cannot be lowered (RFC 8996); TLS 1.0/1.1 are never negotiated.
- Default suites: AEAD and forward secrecy only. No CBC, no RSA key transport, no static
  or finite-field DH. ECDSA-only default signature algorithms. Post-quantum hybrid
  groups preferred. See [docs/tls.md](../../docs/tls.md).
- **0-RTT is off by default** and, when on, is marked on every message
  (`Security::early_data`) so replays can be handled.
- Session ticket keys rotate (48 h default), are shared across workers, and secret
  bytes are wiped with `OPENSSL_cleanse` rather than dropped.
- Server names are verified on every client dial; the platform trust store is the
  default and `roots` replaces it, never augments it silently.
- ECH keys on the server and config lists on the client are explicit configuration.

## Sockets

- A Unix socket is created in a private directory, given its mode, and *then* linked
  into place (`PrivateDirectory`), so nobody can connect before the mode is in place
  and no link swapped in anywhere can turn the mode change onto another file. Default
  mode `0o660`.
- A stale socket file is removed only when the path itself (not a link) is a socket
  and connecting to it is refused.
- A socket that is alone on its port never uses `SO_REUSEPORT`, since on Linux that
  would let any other process of the same user bind the same port and take a share of
  its connections.
- `IPV6_V6ONLY` is cleared explicitly for the dual-stack default rather than left to
  the system default.

## Process safety

- `#![deny(clippy::undocumented_unsafe_blocks)]`: every `unsafe` block has a `SAFETY:`
  justification ([unsafe.md](unsafe.md)).
- A handler that panics ends only its own stream; a response the connection cannot
  frame closes the connection rather than being sent.
- Peer input never panics: it returns `Error`.

## Reporting a vulnerability

The repository has no `SECURITY.md` yet. Until it does, report privately to the
maintainer (the owner of the GitHub repository) rather than in a public issue, with a
way to reproduce.
