# HTTP/1.x: request smuggling and desynchronization

HTTP/1.x has no framing layer other than the message itself, so two components that
read the same byte stream differently will disagree about where one message ends and
the next begins. That disagreement *is* request smuggling. Soyokaze is a strict
reader: **anything that lets two parsers read one stream as two different sequences of
messages is refused**, on receipt and when writing.

The code is `versions::h1`; the tests are `tests/h1.rs`.

## What is refused

| Ambiguity | Rule | Where |
|---|---|---|
| Bare LF as a line terminator | `Error::Protocol`. Lines end in CRLF only | `Line::end` |
| Obsolete line folding (obs-fold) | Refused | `Field` parsing |
| Field name that is not a token | Refused | `Field` |
| Field value with a control octet (other than tab) | Refused | `Field`, `HeaderField::is_value` |
| Leading or trailing whitespace in a value | Taken off on receipt, as RFC 9110 §5.5 asks; refused when writing, in every version | `H1Input::header_block`, `Field::write` |
| A `CONNECT` whose target has no port, or one outside 1 to 65535 | Refused (`400`, RFC 9110 §9.3.6) | `Routing::settle` |
| A 1xx to an HTTP/1.0 client | Refused when writing (`Error::Invalid`, RFC 9110 §15.2): it would be read as the answer | `H1Connection::send_message` |
| `Transfer-Encoding` **and** `Content-Length` both present | Refused | `BodyLength::of` |
| `Content-Length` values that disagree, an empty member, a non-number, a sign or whitespace, or a value over 64 bits | Refused. A repeated field or a list whose members are **all the same number** is accepted as that number (RFC 9110 §8.6), in every version alike, so that a message one version accepts is not refused by another after passing through a proxy | `Fields::content_length` |
| `Transfer-Encoding` in an HTTP/1.0 message | Refused | `BodyLength::of` |
| A request `Transfer-Encoding` whose last coding is not `chunked` | Refused | `BodyLength::of` |
| A transfer coding other than `chunked` alone (for example `gzip, chunked`) | Refused: body "inside" could not be read, and would be handed on still coded with nothing saying so. RFC 9112 §6.1 has a server answer a coding it does not understand with `501` | `BodyLength` |
| `Transfer-Encoding`/`Content-Length` on a 1xx, a 204, or a 2xx to `CONNECT` | Refused (RFC 9112 §6.1, RFC 9110 §8.6) | `BodyLength::of`, sending side |
| A `Content-Length` that is not the length of the body sent | Refused when writing | `BodyLength` |
| A malformed or non-grammatical chunk extension | Refused. Extensions are read **to the grammar** (`chunk-ext` of RFC 9112 §7.1.1) rather than skipped up to the CRLF, then discarded | `Chunk::is_extension` |
| Chunk-size line too long | `Error::Limit` (`max_chunk_header_size`) | `Chunk` |
| Request target that holds a space or CRLF | Refused when writing: it would write a second request line | `StartLine::write`, `URL::is_target` |
| Status code outside 100..=599, or not three digits | Refused | `StartLine` |
| `Host`: none on 1.1; more than one; a value that is not an authority | Refused (`400`) | `Routing::settle` |
| `Host` when sending: an HTTP/1.1 request with none and no authority to name, or with two | Refused (`Error::Invalid`); an absolute-form or `CONNECT` target's authority **replaces** any `Host` given (RFC 9112 §3.2: identical to the target's authority) | `Routing::address` |
| Target form not allowed for the method (RFC 9112 §3.2) | Refused, received (`400`) and sent | `Routing::settle`, `StartLine::write`, `TargetForm` |
| An origin-form target outside RFC 3986's path and query grammar: `#`, `"`, `<`, `>`, a space-like octet, `\` or `{`, `}`, `` ` `` in the path, a `%` in the path not followed by two hex digits. The same for what follows the authority of an absolute-form target | Answered with `400` (RFC 9112 §3). See [below](#why-the-origin-form-check-tolerates-what-browsers-send) for what is tolerated | `TargetForm::is_origin`, `TargetForm::is_path_query` |
| A version that is not `HTTP/<digit>.<digit>` | Refused. Any `HTTP/1.x` is read: `HTTP/1.0` as 1.0 and `HTTP/1.1` or any higher minor version as 1.1, as RFC 9110 §2.5 asks (refusing with 505 would lock out a future 1.2 for no benefit) | `StartLine` |
| A request whose version is well formed but whose major version is not 1 (`HTTP/2.0`, `HTTP/0.9`) | Answered with `505` (RFC 9110 §15.6.6: the server does not support the **major** version) | `StartLine::error_status_bytes`, `StartLine::is_version_syntax` |
| A request line that is not `method SP target SP HTTP/d.d` (a space in the target, a third space, a lowercase `http/`, `HTTP/1.10`) | Answered with `400` (RFC 9112 §3: an invalid request line). Not `505`: reading `GET /a b HTTP/1.1` as a request for version `b HTTP/1.1` and answering that the version is unsupported tells the client the wrong thing, and a proxy that splits differently may be lined up against it | `StartLine::error_status_bytes` |
| A request line longer than `max_start_line_size` | Answered with `414` (RFC 9112 §3: a server that receives a request-target longer than it wishes to parse responds 414) | `H1Connection::read_head` |

### Why chunk extensions are parsed, not skipped

A lax reader that skips "everything up to the CRLF" in a chunk-size line skips things a
stricter one splits on: a bare CR, a control octet. One stream is then read as two
messages. Reading to the grammar closes that, at the cost of refusing extensions
nobody sends.

### Why the origin-form check tolerates what browsers send

RFC 9112 §3.2.1 makes an origin-form target `absolute-path [ "?" query ]` of RFC
3986 characters. Held to that exactly, a server refuses requests every browser sends:
the WHATWG URL Standard, which browsers follow, leaves `[`, `]`, `|` and `^` unencoded
in a path and also `` ` ``, `{`, `}` and `\` in a query, and `?filter[name]=x` is the
everyday shape of a query. Compatibility ranks above the letter of a grammar here, so
those octets are admitted (`Octets::PATH`, `Octets::QUERY`). What is refused is what
no browser sends unencoded and what makes two readers disagree: a `#` (some cut the
target there, some do not), `"`, `<`, `>`, a `\` in the path (some backends read it
as `/`), and a malformed `%` escape in the path, which is what a server decodes to
route. A query's `%` is not checked: a browser sends a stray one as typed, and the
query is the application's to decode. Strict RFC 3986 everywhere was considered and
rejected for that reason; checking nothing beyond visible ASCII, as before, was
rejected because it let a fragment and path-confusion octets through.

The sending side does not apply this check, only the form-for-method one: a client
sends the target the caller's URL holds, as curl does, and leaves it to the server
to judge.

### Why a bare LF is refused instead of accepted

RFC 9112 §2.2 lets a *recipient* treat a bare LF as a line terminator, but one
intermediary doing so and another not is exactly the desynchronization to avoid.
Refusing is the choice that cannot disagree with anything.

## Keep-alive decisions

`connection` tokens are read as a list across every `Connection` field line;
`close` wins; HTTP/1.0 keeps alive only with an explicit `keep-alive`; HTTP/1.1 and above
default to keep-alive. After an error that left the stream in an unknown state the
connection is closed rather than reused: `reusable()` is false.

A response to `HEAD` carries no body however it is labelled, and a 2xx to `CONNECT`
opens a tunnel instead of carrying one; `H1Connection` tracks the pipelined requests'
methods so each response is framed by the request it answers.

A `101` or a `2xx` to `CONNECT`, sent or received, **switches** the connection
(RFC 9110 §7.8, §9.3.6): from then on it is never `reusable()`, nothing more is read
or written on it as HTTP/1.x, and only `H1Connection::upgrade` hands the transport,
with whatever was buffered past the head, to whoever takes it over. Before this, a
client pool could reuse the connection and a server loop could read tunnelled octets
as the next request — a desync a peer controls.

A server that read a request saying `close` reads no further request on the
connection, not even one pipelined before the answer went out (RFC 9112 §9.6 MUST NOT
process). A final message sent on a closing connection says `close`, added beside
any options the handler's own `Connection` lists; a 1xx is given no option, since the
final response is what decides, and a 101's `Connection` names the upgrade. With
requests received and not yet answered behind it, a response is not the final one:
`close` waits for the last, or the client would close with answers still to come.

Any other final answer to a `CONNECT` **closes** the connection (RFC 9931 §8: "proxy
servers MUST close the underlying connection when rejecting a CONNECT request without
processing any further requests on that connection"). A client that forwards untrusted
octets before the answer would have them read as its own next requests. The rule is held
in `H1Connection::send_message`, for every server and not only a proxy: the connection
cannot tell which it is, and an origin server that answers `501` has the same octets
behind the request. The RFC's exception for clients known to wait (by `User-Agent`) is
not offered.

A client that finds octets already read when it sends a request, with none outstanding,
refuses to send and closes (`H1Connection::unasked`, RFC 9112 §9.2): they would otherwise
be taken for the answer. Bare CRLFs are discarded. Octets still in the transport are
looked for by `H1Connection::quiet`, which a pool asks before it lends a connection.

## Messages cut off part way

Any `send` or `receive` can be dropped by its caller, not only by its own deadline.
`H1Connection::receiving` and `::sending` are set for as long as a message is partly
consumed or partly written, so they stay set when the future goes away. A connection with
either set is not `reusable()`; the first refuses every later receive, the second every
later send. Recording it only where the crate's own deadlines fire was the first design,
and left a `select!` around `receive()` to read the rest of a body as a request. A
receive dropped before the start line was consumed loses nothing and may be repeated,
which is what lets a server wait for a request and a shutdown at once.

The body of an upgrade request is finished with before the `101` goes out
(`AnyConnection::finish_request`), since the new protocol begins where the request ends
(RFC 9110 §7.8).

## Writing, too

Everything above applies to a message Soyokaze **sends**, not only one it receives. A
handler can copy request data into a response and cannot split it. See
[messages.md](messages.md#on-send).

## Limits that bound the parser

`max_start_line_size` (8 KiB), `max_headers_size` (64 KiB), `max_header_count` (100),
`max_chunk_header_size` (128 B), `max_message_size`, `max_message_body_size`,
`read_timeout`, `receive_timeout`.

## Checking

- `tests/h1.rs` holds the tests for these rules, written from the RFC text.
- Interop: curl and nginx, in `conformance.yml`.
- When changing a parser, add the case that the change makes newly accepted or newly
  refused, in both directions (read and write).
