# Security decisions

Each note covers one part of the crate: what was done to close a class of
attack, why it was done that way, and what was considered and not done. The
user-facing summary of the resulting behaviour is
[`docs/security.md`](../../docs/security.md); gaps still open are in
[`../open-issues.md`](../open-issues.md).

| Note | Covers |
|---|---|
| [http1.md](http1.md) | HTTP/1.x framing, `Host`, response matching, chunked bodies, trailers, `Expect` (`src/versions/h1.rs`) |
| [h2.md](h2.md) | HTTP/2 and HPACK: memory per connection, floods, resets, GOAWAY, stream errors, h2spec findings |
| [h3.md](h3.md) | HTTP/3 and QPACK: error codes, tunnels, framing, control streams, resource bounds |
| [messages.md](messages.md) | URLs, cookies, public suffixes, HSTS, content codings, header fields, never-indexed fields, trailers |
| [websocket.md](websocket.md) | Full duplex, failing the connection, the `Origin` check, handshake and framing checks |
| [api.md](api.md) | Accepting, shutting down, session tickets, ALPN, TLS versions and default lists, 0-RTT, QUIC timeouts, the QUIC client, admission, Unix sockets |
| [ffi.md](ffi.md) | Memory safety at the C ABI and in the Python bindings |
| [unsafe.md](unsafe.md) | Every `unsafe` left in the crate, why it has no safe form, and what was removed |

Most notes describe a change against what the code did before ("before, ...;
now, ..."). That history is kept on purpose: it is the reason the code looks
the way it does.

## Principles

These recur through every note:

- **Refuse what peers might read differently.** Where two implementations
  could disagree about a message (where it ends, which host it is for, which
  request a response answers), the input is refused rather than interpreted.
- **Bound everything a peer can make this end hold.** Every buffer, table,
  queue and counter a peer can grow has a ceiling in `Limits`, and every wait
  has a timeout.
- **Fail closed.** An unknown scheme, version or enum value is an error, never
  a guess.
- **Follow the RFC text, including SHOULD.** Tests are derived from the RFC,
  not from the implementation.
- **Leave application decisions to the application,** with a safe default:
  admission limits (bounded connection counts unless configured), WebSocket
  origins (same origin unless configured),
  decoding request bodies, public suffixes.
