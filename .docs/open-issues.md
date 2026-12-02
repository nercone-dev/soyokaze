# Open issues

Known gaps that were found while working on the crate and left for later. Each
entry says where the gap is and what fixing it would involve. Remove an entry
when it is fixed, and record the decision in the matching note under
`security/` or `performance/`.

## A WebSocket's write buffer is never given back

`FrameSink::pending` (`src/websocket.rs`) keeps whatever capacity the largest
frame needed. The read side gives memory back above
`WebSocketLimits::idle_capacity` (`Buffer::reclaim_octets` in
`src/versions/common.rs`); the write side could do the same once a frame is
fully written.

## The HTTP/2 flood threshold is fixed

`H2Session::PROGRESS_OCTETS` (`src/versions/h2.rs`, 1024) decides how much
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

## Content codings are undone whole

A client decodes a coded response by reading it in first
(`Message::collect_body`, then `Message::decompress`), so a coded body does
not stream. `codecs::compression` has a streaming `Encoder` but no streaming
decoder; one, held to `max_decompressed_body_size` as octets pass through,
would let `BodyReader` decode on the way the way it codes on the way out.

## The client neither pools connections nor follows redirects

`Client::send` dials, exchanges and closes, so every request pays a TCP and
TLS (or QUIC) handshake; `Client::open` plus `Client::request` (or
`AnyConnection::share` and `AnyConnection::request` from several tasks, on
HTTP/2 and HTTP/3) is the way to reuse one. A pool keyed by origin needs a rule for when a pooled HTTP/1.1
connection the server has closed may be retried, which is only safe for an
idempotent request whose body can be sent again — never for a streamed one.
Redirects are returned as they came; following them needs the RFC 9110 §15.4
method rewriting (303 to GET, 301/302 POST to GET) and dropping
`Authorization` and `Cookie` across origins.

## A streamed body to an HTTP/1.0 peer cannot report failure

A body of unknown length to HTTP/1.0 is delimited by closing the connection,
so a source that fails part way leaves a body that looks complete. HTTP/1.0
has no way to say otherwise. A server that must not risk it gives such
streams a length, which turns a failure into a short `Content-Length` body.

## A streamed HTTP/1.1 body that fails cannot be answered with a status

A request body that streams to its handler can only fail as it is read: the
handler sees the error, and the connection closes. Before streaming, a server
answered a body past `max_message_body_size` with 413 itself. A handler that
wants the same answers 413 when reading the body fails with `Error::Limit`;
the server could do it for every handler by watching the request body's
outcome, which needs the body to report its failure to the server loop as
well as to its reader.

## A QUIC listener sends no stateless resets

A datagram for a short-header connection ID the listener does not know is
dropped (`QUICListener::route`), so a peer whose connection this end lost —
after a restart, or a worker that went away — learns nothing until its own
idle timeout. RFC 9000 §10.3 lets the endpoint answer with a stateless reset
instead. Doing so needs reset tokens derived from the connection ID under a
key every worker shares (so a reset can be sent for an ID another worker
issued), and the same derivation fed to `quiche::Connection::new_scid` and
`Config::set_stateless_reset_token`. `tokio-quiche` sent none either. See
`quic.md`.

## QUIC on Linux sends without GSO and receives without GRO

`tokio-quiche` turned on `UDP_SEGMENT`, GRO and path MTU probing on Linux
and sent batches of packets in one system call. The crate's own
`QUICDriver` sends one packet per `send_to` and the listener receives one
datagram per `recv_from`, so a busy HTTP/3 connection on Linux costs more
system calls than it did under 0.7.0. Bringing them back needs `sendmsg` /
`recvmsg` with control messages through `libc`, behind a platform check.
See `quic.md`.

## A client whose port changes after a Retry has to dial again

Retry tokens are bound to the client's address and port (RFC 9000 §8.1.4),
and a token that does not validate is dropped rather than answered with
`INVALID_TOKEN` (§8.1.2 says SHOULD), because `quiche` can only send that
close after it has started the handshake. A client whose NAT rebinds between
the Retry and its next Initial therefore hears nothing until its handshake
deadline. Turning `ServerConfig::quic_retry` off avoids it at the cost of
address validation. See `quic.md`.

## A key the signature algorithms cannot use is accepted

`TLSConfig::server` and `quic_server` build a context from an identity whose
key no algorithm in `TLSConfig::signature_algorithms` can sign with — an RSA
key under the ECDSA-only default — and every handshake then fails with "no
common signature algorithm", seen only by peers. Checking the key type
against the configured algorithms when the context is built would surface
it at start-up. BoringSSL offers `SSL_get_signature_algorithm_key_type`, but
the configured list is only held as names, so the check needs the names
mapped to codes first.
