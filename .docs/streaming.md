# Streamed bodies

How a body that is not in memory goes out — a file, or something produced
while it is sent — and how a body comes in while it is still arriving, and why
both are done this way. Users' view:
[`docs/server.md`](../docs/server.md#files-and-streamed-bodies).

## The problem

Up to 0.7 every connection called `Message::materialize` before sending, which
read a `Body::File` into memory whole. Serving a 4 GiB file took 4 GiB per
request, and a body produced over time (Server-Sent Events) could not be sent
at all: there was no body type for it.

Receiving had the same flaw the other way round: every version assembled a
received body in memory before `receive` returned, so a 4 GiB upload cost
4 GiB, and a handler could not start on a request until all of it had arrived.
On HTTP/2 the connection was driven by whoever called `receive`, so its
streams were answered one after another, and a slow handler or a long
streamed response held up every other stream on the connection.

## Shape

- `Body::Stream(BodyStream)` is the fourth body. A `BodyStream` reads from an
  `AsyncRead` or from a channel fed by a `BodySender`, may know its length,
  and may carry a content coding.
- `Body::File` stays a path. Every connection calls `Message::open_body`
  first, which turns it into a `Body::Stream` whose length is the file's at the
  moment it was opened (`BodyStream::file`).
- `Message::take_stream` hands the stream over as a `BodyReader`, which is what
  all three versions send from. It yields `Piece::Data`, `Piece::Pending` (the
  source has nothing ready) and `Piece::End`, holds the stream to its length
  exactly, and codes the octets with `codecs::compression::Encoder`.
- `Limits::stream_chunk_size` (64 KiB) is the largest piece, and so roughly
  what one streamed body costs in memory.

### Per version

- **HTTP/1.1** (`H1Connection::send_stream`): `Content-Length` when the length
  is known, `Transfer-Encoding: chunked` when it is not, and on a response
  to or from HTTP/1.0 the end of the connection ends the body (RFC 9112 §6.3).
  Small pieces are gathered with the head into one write; a large one goes to
  the transport on its own rather than being copied.
- **HTTP/2** (`H2Connection::send_stream`): each piece is handed to the
  driver as a `Command::Data`, answered once the driver has framed it under
  flow control, and the next piece is read only then — so the peer's window
  paces how fast the source is read, and about two pieces are held. Streams
  with something to send take turns a frame at a time (`H2Session::send_queued`),
  so one large body cannot hold back every other stream.
- **HTTP/3**: the worker runs in QUIC callbacks and cannot await a source, so
  the handle reads it. `H3Command::SendHead` frames the field section and hands
  the stream back once the worker has settled the coding and the length;
  `H3Command::Data` carries each piece and replies once the worker has taken
  it; `H3Command::Finish` ends the stream, with the trailer section if there
  is one. The handle does not pass piece *n*+1 on until the worker has taken
  piece *n*, and the worker takes nothing while `accepting_writes` is false, so
  the peer's flow control reaches the source and about two pieces are held.

### Flushing when the source pauses

A body produced over time is only useful if each piece reaches the peer when
it is produced. `BodyReader::next(false)` polls the source once; when it is not
ready the reader flushes whatever the encoder holds and returns
`Piece::Pending`, and the connection flushes its own buffer before waiting
with `next(true)`. A file is always ready, so a file is never flushed piece by
piece and loses nothing to it.

On HTTP/2 the driver writes whenever it has nothing else to do, so output
batches up while frames are still arriving and goes out as soon as the
connection would otherwise wait.

Rejected: flushing after every piece. It costs a write per piece on HTTP/1.1
and HTTP/2 and costs compression ratio on every coded body, for the sake of the
one case — a source that pauses — that can be detected instead.
Rejected: a timer that flushes after some delay. It adds latency to exactly
the bodies that care about it, and a value to tune.

### Failure

A source that fails or ends short of its length must not reach the peer as a
complete message: a truncated body that looks whole is worse than an error.

A source that delivers *more* than its length must not reach the peer cut to
fit either. A stream with a length — its own, or one `BodyReader::hold_to` set
from the message's `Content-Length` — is held to it as follows:

- **Every source ends as soon as the length has been read.** The source is
  never waited on again: a producer may keep its `BodySender` alive (stored in
  a struct, or in a loop that exits later), and a reader may be a socket left
  open. Waiting for them to end would hold an HTTP/1.1 response open — and
  every keep-alive response behind it — and keep HTTP/2 and HTTP/3 from
  sending `END_STREAM`.
- **Excess in the piece that reaches the length** fails the read with
  `std::io::ErrorKind::InvalidData`, whatever the source.
- **Channel:** the stream and its senders share a `SendBudget` (octets sent,
  octets allowed). `BodySender::send` and `blocking_send` spend from it before
  queuing a piece, and refuse a piece that would run past the length with
  `Error::Limit`. So the producer is told, nothing is queued, and what fits is
  still sent. The length reaches the budget wherever it is set:
  `BodyStream::channel(_, Some(n))`, `BodyStream::with_length`, and
  `BodyReader::hold_to`. Pieces queued *before* a length was set can exceed
  it. `SendBudget::overspent` tells the reader at the end, without waiting,
  and the read fails. Anything sent after the end is refused by the budget,
  and anything still queued is dropped with the stream (the sender then sees
  `Error::Closed`).
- **Reader:** at the end the reader is polled once more for one octet, with a
  waker that is never woken (`std::task::Waker::noop()`). An octet already
  ready fails the read. Nothing ready, an end, or an error means the body has
  ended, so this can never wait. A file is read through `take(length)`, which
  ends at once.
- **Incoming** (a body arriving from a peer): the peer's framing already
  bounds it (HTTP/1.1's `H1Input::feed` reads exactly `Content-Length`;
  HTTP/2 and HTTP/3 check `Content-Length` against the DATA they receive), so
  only the in-piece check applies.

Rejected: polling every source once more at the end and waiting for it to
finish. It caught every excess, but a source that delivered exactly its
length and stayed open never let the message finish — a liveness regression,
which ranks above the strictness gained. Also rejected: cutting a source off
at the length with no check (the original behaviour). A reader was never
asked whether it had more, and a channel's later pieces were dropped silently.

- HTTP/1.1 stops writing and marks the connection for closing. With
  `Content-Length` the peer sees the connection end short; with chunked it
  never sees the last chunk.
- HTTP/2 and HTTP/3 reset the stream with `INTERNAL_ERROR` and return
  `Error::Stream`; the connection and its other streams carry on, so the
  server loop (`Handler::on_connection`) does not end the connection on an
  `Error::Stream` from `send`.
- A close-delimited body to an HTTP/1.0 peer cannot express this. Nothing in
  HTTP/1.0 can; this is documented rather than worked around.

While testing this, an HTTP/2 client was found to forget a stream the peer
reset without telling the caller waiting on it, who then waited out its
receive timeout. `RST_STREAM` on a stream whose response has not completed
now queues `Error::Stream` for that caller, as `H2Connection::malformed`
already did for a stream this end reset.

### Content coding

`Message::compress` on a stream sets the coding on the stream itself
(`BodyStream::set_coding`) and takes `Content-Length` off the message, since
the coded length is not known until the body has gone. Keeping the coding on
the stream rather than reading it from `Message::compression` matters because
`compress` may run twice — once by a caller, once by the connection — and the
second run, seeing `Content-Encoding` already present, clears
`Message::compression`; a coding read from there would then be lost while the
field still named it.

`compress` refuses a `Body::File` that has not been opened, as it refused it
before: opening is asynchronous and `compress` is not. Connections open first.

## Receiving

A received message is handed over as soon as its field section has arrived.
A body still arriving is a `Body::Stream` whose source is an `IncomingBody`
(`src/body.rs`): the connection pushes each piece into the `BodyFeed` it
keeps, and the reader takes pieces out. `Message::collect_body`,
`Body::read_in` and `Request::bytes`/`Response::bytes` read it in whole when
that is what the caller wants, and put the trailer section it ended with in
`trailers`.

### Flow control follows the reader

What a reader has taken is what the connection may ask the peer for again. A
reader that takes a piece out of a queue that was holding some marks its
stream on the connection's `BodySignal`, which wakes the connection; the
connection then looks at the marked streams only.

- **HTTP/2** gives a stream's credit back (`WINDOW_UPDATE`) only for octets
  its reader has taken, so a reader that stops stops its own stream and no
  other. The connection window is raised to
  `min(max_connection_buffer_size, 2^31-1)` right after the opening SETTINGS,
  so that many streams together are paced by how fast each is read rather
  than by a 64 KiB connection window.
- **HTTP/3** stops reading a stream from QUIC while its reader has two
  `stream_chunk_size` pieces it has not taken (`H3Session::backed_up`), so
  QUIC's own flow control stops the peer; the worker is woken when the reader
  takes some.
- **HTTP/1.1** reads the body on a task of its own that holds the
  connection's read half (`H1Input`) and waits while the reader has a piece it
  has not taken, so TCP's flow control stops the peer. The write half stays
  with the connection, so a response — even one whose body is the request's
  body — can go out meanwhile. The read half comes back once the body has
  ended; the next `receive` waits for it.

### Small bodies are still handed over whole

A body that has already arrived in full by the time its field section has
been processed is handed over in memory, as `Body::Data`, with its trailers on
the message: on HTTP/2 and HTTP/3 everything read in one pass is processed
before anything is handed over, and HTTP/1.1 reads a fixed-length body up to
`inline_body_size`, and takes in a chunked body whose end has already arrived
(`H1Input::arrived_whole` reads what the transport already has without
waiting). Most requests are small and arrive in one read, so they cost no
channel and no task.

This also keeps HTTP/1.1's refusals where they were: a small chunked body
that breaks a rule is refused with 400 or 413 before anyone is handed it.
A body that streams can only fail as it is read: its reader gets the error,
and the connection is closed, since there is no telling where the next
message begins.

On HTTP/1.1 the server still answers such a request with the status it
would have refused it with before streaming — 413 past
`max_message_body_size`, 400 for bad framing (`Refused::status`).
The body task records the status in a `OnceLock` the connection shares
(`H1Connection::streamed`, with how many requests are answered before this
one) *before* it fails the feed, so a handler that answers once its read
fails always finds it recorded. `H1Connection::owed` then replaces the
handler's final response to that request with the bare status and closes
the connection. `H1Input::feed` returns the error instead of failing the
feed itself, so that the order is the caller's to set.

Decisions:

- A handler's own error answer (400–599) is kept: it may carry an
  explanation, and it already tells the client the request failed. Any other
  answer is replaced, since a 2xx or 3xx would tell the client that a request
  whose content the server never read had succeeded.
- A response sent before the body failed is not touched — it is already on
  the wire — and the connection closes after it as before.
- Only HTTP/1.1. HTTP/2 and HTTP/3 reset just the stream whose body failed
  (`CANCEL` / `H3_EXCESSIVE_LOAD`), which already tells the client the
  request was not taken, and leave the connection's other streams alone;
  the HTTP/1.1 case was the one where the client learnt nothing but a
  closed connection.

Rejected: answering at once from the body task, without waiting for the
handler. The handler still owns the exchange and would send a second
response on a connection that has already answered, which the client would
read as the answer to its next request.

### A reader that lets go

Dropping an `IncomingBody` before its end tells the connection nobody will
read the rest.

- An HTTP/2 client resets the stream with `CANCEL`. An HTTP/2 server discards
  what still arrives, giving the credit straight back, and once its own
  response is complete asks the peer to stop with `RST_STREAM(NO_ERROR)` —
  RFC 9113 §8.1. A client that receives that `NO_ERROR` reset stops sending
  its body and keeps the response: the RFC says it must not discard it.
- HTTP/3 and HTTP/1.1 discard what still arrives, so the connection can carry
  the next message.

### A body keeps its connection

A client that closes its connection after the field section has arrived —
`Client::send` does — must not cut off a body still being read. `close` on
HTTP/2 sends GOAWAY and the driver keeps running until its last stream is
done; an HTTP/3 body holds the QUIC connection's guard (`KeepAlive`) and the
worker closes once its streams have drained; HTTP/1.1 only shuts the write
half, and the body task keeps the read half.

### Content codings

A client undoes a response's content coding as the body is read. Before,
a coded body still arriving was read in first (held to
`max_message_body_size`) and then decoded whole, so a coded body did not
stream, and a large download was held twice over in memory.

- `codecs::compression::Decoder` is the counterpart of `Encoder`: it takes
  the coded body in any pieces, hands back at most the room the caller gives
  it per call, and holds the decoded total to a ceiling as the octets pass
  through. It drives each codec at its lowest level (`flate2::Decompress`,
  `zstd`'s raw decoder, `BrotliDecompressStream`) so that output is bounded
  per call; a `Write`-based decoder would produce everything one input piece
  decodes to at once, which for a small piece of a bomb is the whole bomb.
  gzip's member framing (RFC 1952 header, CRC-32 and ISIZE) is read by the
  decoder itself, since `flate2` does not expose its header parser.
- `Compression::decode` runs the whole body through the same `Decoder`, so
  a body decoded whole and one decoded as it arrives obey one set of rules.
  Two things changed for the whole-body path as a result: a `br` body using
  the large-window extension is now refused (the old `brotli::Decompressor`
  accepted windows up to 1 GiB, which RFC 7932 does not define), and the
  public `Compression::drain` and `Compression::ended`, which only served the
  old path, are gone.
- `IncomingBody::decode` attaches a decoder to a body still arriving; its
  pieces are then the decoded octets, at most `stream_chunk_size` each. The
  connection still holds the coded octets to `max_message_body_size` as they
  arrive, and flow control still follows the reader, since the decoder takes
  the next coded piece only when the reader asks for more.
- `Message::decompress_in_pieces` (and `decompress`, which uses
  `BodyReader::CHUNK_SIZE`) does this for a streamed body, removes
  `Content-Encoding` and `Content-Length`, and decodes a body in memory
  whole as before. A `Body::Stream` from anywhere but a peer is left alone.

A body that will not decode, or decodes past `max_decompressed_body_size`,
now fails as it is read rather than at `receive`; small bodies, which arrive
with their head, still fail at `receive`. Then:

- The reader's half lets go of the body (`IncomingBody::let_go`, what
  dropping it does), so the connection stops holding and asking for octets
  nobody will read: HTTP/2 resets the stream, HTTP/1.1 reads past a little
  and then gives the connection up.
- An HTTP/1.1 connection whose body was not read to its end is never read
  from again, at either end (`H1Connection::broken`). Before, only a server
  stopped; a client went on to parse the rest of the body as the next
  response, so a server could plant a response inside a body. Streaming
  decode made this reachable from any undecodable body, which is how it was
  found. A client connection that is closing also refuses another request
  (RFC 9112 §9.6).

`Decoder::decode` writes into a slice the caller passes and allocates
nothing. `IncomingBody` makes one `stream_chunk_size` buffer per decoded
body, the first time coded octets arrive, decodes each piece into it and
copies out only what was written, so a piece that decodes small is not held
at `stream_chunk_size`. An earlier version appended to a `Vec` and zeroed
`room` octets on every call; with one-octet chunks that was a 64 KiB memset
per octet received.

A coded body that ends without a single octet — its last chunk, or an
empty final DATA frame, arriving after the head — is an empty body, not a
coding error: a body held in memory is `None` when empty and never reaches
the decoder, and a streamed one must not answer differently because of when
its end arrived.

Rejected: decoding in `BodyReader`, the way it encodes. A received body is
also read through `IncomingBody` directly (`Body::read_in`,
`Message::next_body_piece`, the C and Python readers), which would have
bypassed it.

## Driving a connection

Concurrent streams and bodies read as they arrive both need a connection that
answers PING, SETTINGS and WINDOW_UPDATE while no caller is receiving. So
each multiplexed connection is driven by a task of its own, and what the rest
of the crate holds is a cheap handle:

- **HTTP/2** is split into `H2Session` (the protocol: every frame handler, the
  flow control, the hardening counters — synchronous, with no transport),
  `H2Driver` (a task that owns the transport's read and write halves and runs
  the session as octets and commands arrive) and `H2Connection` (a `Clone`
  handle that sends commands and receives deliveries). Nothing in the session
  waits, so nothing it does can be cut off half way — the `poisoned`,
  `sending`, `writing` and `gathering` flags the old connection needed to
  survive a cancelled future are gone, and so is the receive chain
  (`receive_message`, `next_message`, `pump`, `step`, `advance`).
  A field block spread over CONTINUATION frames is gathered as state in the
  session rather than by reading the transport from inside a frame handler.
- **HTTP/3** already ran in a worker; its handle is now `Clone` too, and its
  events channel is unbounded, so no failure is ever dropped for want of room
  (what it holds is bounded by the streams the connection allows).
- `AnyConnection::share` hands out another handle for either, and
  `AnyConnection::request` sends a request on a stream of its own and returns
  only that stream's final response, so several requests can be in flight on
  one connection from as many tasks.

The default `Handler::on_connection` receives in a loop and answers each
request on a task of its own when the connection multiplexes, which is why it
takes `self: Arc<Self>`. In-flight answers finish before the connection
closes. HTTP/1.1 carries one exchange at a time and is answered in turn.

A WebSocket over HTTP/2 or HTTP/3 now tunnels only its own stream
(`H2Connection::tunnel`, reading from the body of the message that opened it);
before, an HTTP/2 tunnel gave the whole connection to a relay task and every
other stream on it was lost.

### Decisions

- Stream identifiers on an HTTP/2 client are allocated when the HEADERS frame
  is written, not when a stream is opened, so identifiers reach the wire in
  order however many tasks open streams at once (RFC 9113 §5.1.1). This
  removed `H2Connection::open` and `AnyConnection::open`.
- A server cannot open a stream (push is never enabled): a send with no
  stream on a server is refused, where before it opened one the peer would
  take for a protocol error.
- A body over `max_message_body_size` or `max_message_size` now resets only
  its stream on HTTP/2 (`CANCEL`), where before it failed the connection;
  HTTP/3 already worked this way.
- A response that cannot be framed resets only its stream on HTTP/2.
- Interim (1xx) responses on HTTP/2 are charged to the idle-frame budget, so
  a server cannot send them forever to a client waiting on its own stream.
- The HPACK decoder's table ceiling changes when the peer acknowledges this
  end's SETTINGS, not before (RFC 9113 §6.5.3).
- On HTTP/3, a client's GOAWAY names a push identifier (RFC 9114 §5.2) and is
  only recorded at a server (`H3Session::goaway_received`); before, it was
  taken as "no more requests" and the server wound down mid-response. A
  client therefore sends none. A server's close sends GOAWAY and closes once
  its streams have drained, where before it closed at once and dropped
  whatever was still waiting for flow control.

### Rejected

- **A per-stream handle type for the server (`accept() -> (Request,
  Responder)`).** The existing `send(Message)` with the request's stream
  already routes the answer; a `Clone` connection handle gives concurrency
  without a second way of sending, and keeps the `Connection` trait the three
  versions share.
- **Lending the whole HTTP/1.1 transport to the body.** The write side would
  be gone too, so a response whose body is the request's body would wait for
  itself. The transport is split instead; tokio's split costs an uncontended
  lock per read and write.
- **An HTTP/1.1 driver task like HTTP/2's.** HTTP/1.1 is sequential, so a
  task per connection buys nothing and costs a channel hop per message on the
  hottest path the crate has; only a body that is actually still arriving
  gets a task.
- **Delivering every body as a stream.** Most bodies arrive with their head;
  streaming them would cost a channel and a wake-up each for nothing.

## Serving files

`FileResponse::serve` opens the file once and judges everything — length,
`ETag`, `Last-Modified`, the range — from that one open file, so the answer
describes a single version of it even if the path is replaced meanwhile
(`BodyStream::open_range`). The `ETag` is the length and the modification time
in nanoseconds, which is strong enough to combine ranges (RFC 9110 §8.8.1) in
the same way nginx's is.

Decisions:

- Several ranges are answered with the whole file rather than
  `multipart/byteranges`. RFC 9110 §14.2 allows ignoring `Range`, and a request
  for many small or overlapping ranges is a known way to make a server do more
  work than the file is worth.
- `If-Range` with a date is honoured only when `Last-Modified` is at least a
  second older than now, the strong-validator rule of §8.8.2.2: a file changed
  twice within one second keeps its date.
- `serve` does not map request paths to files; that is where traversal bugs
  live, and the right rule depends on the application.

`codecs::date::HTTPDate` reads the three `HTTP-date` forms §5.6.7 requires a
recipient to accept. The cookie-date parser was not reused: RFC 6265's
algorithm is deliberately looser and would accept dates HTTP must not. Both
share the calendar, `codecs::date::Civil`; see [Dates](dates.md).

## Bindings

- C: `soyokaze_message_next_body_piece` reads a body a piece at a time as it
  arrives, setting `*ended` at its end with the trailers on the message, and
  `soyokaze_message_materialize` reads it in whole.
- Python: a body still arriving is a `NativeBody`; `await body.read()`, or
  `async for piece in body`, reads it as it arrives, and `await
  request.bytes()` reads it in and keeps it.
- C: `soyokaze_message_set_body_channel` returns a `BodySender` handle fed with
  `soyokaze_body_sender_send` (blocking, refused with `SOYOKAZE_STATUS_RUNTIME`
  on a runtime thread, where `blocking_send` would panic across the boundary).
- Python: `BodyStream(source, length, capacity)` — `length` the declared
  length or `None`, `capacity` how many pieces may wait in the channel
  (`BodyStream.CAPACITY` is a sensible value) — takes an async iterable (fed on the event loop
  it was made on, each piece handed over on a worker thread), an iterable, or
  a file object (fed on a thread of its own). Python's `Response` is a plain
  object, so a stream the library already holds — the file
  `FileResponse.serve` opened — is carried as a `NativeBody`, a message of its
  own that `soyokaze_message_move_body` moves the body off and on without
  reading it.

Rejected: a C read callback the library calls for each piece. It would run
the caller's code on a runtime thread, where a slow or blocking callback stalls
every connection on that thread; a channel keeps the caller's code on the
caller's threads.
