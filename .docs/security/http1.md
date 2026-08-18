# HTTP/1

Why HTTP/1.x framing, `Host` handling and response matching work the way
they do, and what was considered and not done.

All in `src/protocol/h1.rs`. The theme is the same throughout: HTTP/1.x has no
length prefix on a message, so anything two implementations read differently —
where a message ends, which host it is for, which request a response answers —
lets one byte stream be read as two different conversations (request smuggling,
response splitting, cache poisoning).

## A failed receive closes the connection

`H1Connection::receive_message` marks the connection closing on every error,
and `Connection::receive` does the same when the receive deadline cuts a
message off. Before, a framing error (for example `Content-Length` beside
`Transfer-Encoding`) left `reusable()` true, and the next `receive()` parsed the
octets after the refused head as a new request — which is exactly the smuggled
request.

The body of `receive_message` is an `async` block whose result is inspected
once, so there is one place that sets `closing` rather than one per `?`.
Considered and rejected: a separate private method for the body (the crate's
rule is that every function is usable on its own, and "receive without
cleaning up" is not), and setting `closing` at each error site (easy to miss
one, which is how the original bug happened).

## A server answers what it refuses, but only when nobody else is waiting

A server refusing a request sends a bare status with `Connection: close`
(`H1Connection::reject`), as it already did for an unparsable request line:
400 for a malformed head, `Host` or target, 501 for an unknown transfer coding,
413 for content past the ceiling, 431 for a field section past it, 417 for an
unmeetable expectation. `H1Connection::refusal` maps an error to the status.

The status is sent only when no earlier pipelined request is still awaiting its
answer: anything sent then would be read by the client as the answer to that
earlier request. For the same reason a server now pushes the request's
`Exchange` onto the pipeline only once the whole request has been read, so a
request that fails part-way never sits in the queue.

## Responses are matched to requests per RFC 9112 §9.3

A client used to pop the oldest outstanding request for every response,
including a 1xx. After `103 Early Hints`, the final response to `HEAD` or
`CONNECT` was then framed with no method, read a body that was not there, and
desynchronised the connection. Now a 1xx other than 101 leaves the request
outstanding. A response that arrives with no request outstanding is refused
(RFC 9112 §9.3: it is not a valid response, and the connection is closed). A
server is refused a status line, and a client a request line.

A close-delimited response (`BodyLength::Close`) marks the connection closing:
by definition nothing can follow it.

## Host and the request target (RFC 9112 §3.2)

`Routing::settle` runs on every request a server receives:

- an HTTP/1.1 request without `Host`, any request with two, or one whose value
  is not empty and not an RFC 3986 authority is refused with 400;
- the target must be in a form its method allows — authority form only for
  `CONNECT`, asterisk form only for `OPTIONS`, and `CONNECT` only in authority
  form (`TargetForm::allows`);
- an absolute-form target's authority replaces `Host` (RFC 9112 §3.2.2), so a
  handler reads one host whichever it looks at.

`Authority` reads RFC 3986 strictly (`reg-name`, bracketed IPv6 with a port of
digits), rather than through `URL::is_host`, which admits octets such as `"`,
`<` and `\` that are not in the grammar. Userinfo in an absolute-form target is
refused (RFC 9110 §4.2.4 asks recipients to treat it as an error).
`Authority` arguably belongs beside `URL` in `models.rs`; it lives in `h1.rs`
only because this change was limited to that file.

Absolute form is told apart from authority form by `://`: `host:443` is a
syntactically valid scheme followed by a colon. An `absolute-URI` without `//`
(for example `urn:x`) is therefore refused; no HTTP server can route one.

## Transfer codings

- `BodyLength::of` refuses `Transfer-Encoding` in any HTTP/1.0 message, even
  beside `Content-Length` (RFC 9112 §6.1: the framing is faulty). Rejecting
  was chosen over "process, then close" because the content cannot be trusted
  either.
- `BodyLength::understood` asks the stricter question of whether every coding
  is one this end removes — exactly one `chunked`. `of` still answers only
  where the body ends, as RFC 9112 §6.3 defines it (the FFI exposes that).
  A request with `gzip, chunked` is refused with 501; a response with it is
  refused too, since otherwise its still-gzipped body was handed over as
  content with nothing saying so. A request whose last coding is not chunked
  stays a 400 (RFC 9112 §6.3 makes that a MUST, which outranks the SHOULD of
  501).
- Empty list members are skipped (`chunked,` is chunked), as RFC 9110 §5.6.1
  requires of every list recipient. This is not a smuggling risk in the
  dangerous direction: a stricter peer refuses such a message rather than
  framing it differently.

## Chunked bodies

- Chunk extensions are parsed to the RFC 9112 §7.1.1 grammar
  (`Chunk::is_extension`) instead of being skipped up to the CRLF. Skipping
  accepted a bare CR or any control octet inside an extension; a peer that
  splits lines on a bare CR then frames the stream differently. BWS before `;`
  and around `=` is accepted, since it is in the grammar.
- The whole size line is held to `max_chunk_header_size` however it arrived.
  Before, the check only ran while the line was incomplete, so a long line that
  arrived in one read was never checked.
- Every octet of a chunked body — size lines, extensions, the CRLF after each
  chunk — and the trailer section are spent from the message budget
  (`max_message_size`). Before, only the content was counted, so a body made of
  one-octet chunks with long extensions cost far more than it was charged
  (the same flaw as Node.js CVE-2024-22019). `read_body`'s `budget` became
  `&mut u64` to carry what is left to the trailer section.

## Trailers

A trailer that `Fields::forbidden_trailer` names (framing, routing and
connection fields, as for HTTP/2 and HTTP/3) is refused on receive, with 400 on
a server, and refused on send. Silently dropping it was rejected: a message
that tried to reframe itself after the fact is not one to keep reading.

## Content codings: only a client decodes

A server no longer decodes a request body. A few kilobytes of gzip decode to
gigabytes, and a server cannot choose who sends it content;
`max_decompressed_body_size` bounded the output but still spent that much
memory per request on the attacker's say-so. A client decodes responses, which arrive only because it
asked. A handler that wants a decoded request body calls `Message::decompress`
with a ceiling it chooses. Considered and rejected: a separate, smaller ceiling
for servers (still amplification, and one more knob to get wrong).

## Expect: 100-continue

`100 Continue` is sent only after every check that could refuse the content:
a `Content-Length` past the body ceiling is answered with 413 without inviting
the content first, and an expectation other than `100-continue` gets 417 (RFC
9110 §10.1.1 allows it). Inviting content that is then refused wastes the
client's bandwidth and the server's.

## Sending

`send_message` refuses messages a peer could read as something else:
`Transfer-Encoding` beside `Content-Length`; a transfer coding other than
`chunked` alone; `Transfer-Encoding` in or to HTTP/1.0; either framing field on
a 1xx, a 204 or a 2xx to `CONNECT` (RFC 9112 §6.1, RFC 9110 §8.6); a
`Content-Length` that is not the body's length; a forbidden trailer.
Refusing was preferred to silently correcting, because a correction hides a
handler bug that would otherwise surface as a desynchronised peer.

No `Content-Length` is invented for a 2xx to `CONNECT`, nor for a response to
`HEAD` that carries no body (it would claim the `GET` body is empty).

A message carrying `Connection: close` marks the connection closing on either
side (RFC 9112 §9.6). A response to an HTTP/1.0 request on a connection that
stays up carries `Connection: keep-alive`, without which the HTTP/1.0 client
closes it (RFC 9112 §9.3); `Exchange` now records the request's version for
this and for the HTTP/1.0 `Transfer-Encoding` refusal.

## Status codes

Only 100 to 599 (RFC 9110 §15) are parsed or written (`StartLine::STATUS_CODES`).
Three digits alone admitted 000–099 and 600–999, which no recipient can classify.

## Copies

A chunked body arriving as one chunk is split off the read buffer instead of
copied; a chunked body sent above `inline_body_size` goes to the transport as
size line, data and tail in three writes, instead of being copied into the
scratch buffer.
