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
