# Security

What the library refuses or does on its own to keep a connection safe, and what
is left to code using it. The reasons behind each decision, and the
alternatives considered, are in [`.docs/security/`](../.docs/security/README.md).

## What your code still has to decide

The library cannot decide these for you:

- **Decoding request bodies.** A server never decodes a request body. Call
  `Message::decompress(limit)` in the handler when you want the decoded body,
  with a limit that suits the endpoint. A few kilobytes of gzip can decode to
  gigabytes.
- **Where a fetched URL may go.** If you fetch URLs supplied by others and must
  not reach internal hosts, check the address the host resolves to. Parsing a
  URL safely does not decide where it is allowed to go.
- **WebSocket origins.** Only pages from the host a handshake was sent to may
  open a WebSocket by default. If other sites' pages must connect, list them
  in `WebSocketLimits::origins` ([WebSocket](websocket.md#restricting-the-origin)).
- **Early data.** If you turn on `TLSConfig::early_data`, answer
  `425 Too Early` to requests with `Message::security.early_data` set that are
  not safe to replay.
- **Admission limits.** A server holds at most 4096 connections, 256 from one
  address, by default. Size them for your machine and your clients, and add
  `max_connection_rate` if you need rates limited; see
  [Server](server.md#admission-limits).
- **Public suffixes.** Give the client's cookie jar a Public Suffix List if it
  must refuse cookies for domains such as `co.uk`
  ([Client](client.md#public-suffixes)).

## What is refused

### URLs

`URL::parse` refuses anything two URL parsers are known to read differently,
since a difference over the host between the parser that checks a URL and the
one that fetches it is a server-side request forgery:

- a backslash, whitespace or a control character anywhere;
- userinfo outside RFC 3986;
- a numeric host that is not a plain dotted quad (`2130706433`, `0x7f.1`,
  `127.1`), and a bracketed host that is not IPv6;
- a host outside ASCII (give the `xn--` form);
- a port outside 1–65535;
- a scheme other than `http`, `https`, `ws` and `wss`.

The host is lowercased, and the fragment is never sent to the server.

### HTTP/1.1

The server answers with 400, 413, 417, 431, 501 or 505 and closes the
connection when a request:

- carries more than one `Host`, a `Host` that is not a valid authority, or (in
  HTTP/1.1) no `Host` at all;
- names an HTTP version it does not speak;
- has a request target whose form does not suit the method (authority-form is
  only for `CONNECT`, `*` only for `OPTIONS`);
- carries `Transfer-Encoding` in HTTP/1.0, or any transfer coding but
  `chunked`.

Any failed receive closes the connection, since what follows on the wire can no
longer be framed reliably.

### All versions

- A message whose `Content-Length` disagrees with its body.
- HTTP/2 and HTTP/3 pseudo-header fields that break RFC 9113 §8.3 or RFC 9114
  §4.3: `:path` must start with `/` (or be `*` for `OPTIONS`), `:authority`
  carries no userinfo, and `:protocol` appears only on `CONNECT`.
- Trailer fields that must be read before the content (RFC 9110 §6.5.1),
  received or sent: framing (`Content-Length`, `Transfer-Encoding`, `Trailer`),
  routing (`Host`), request modifiers (`Expect`, `TE`, `Max-Forwards`,
  `Range`, `If-*`), authentication (`Authorization`, `Proxy-Authorization`,
  `WWW-Authenticate`, `Proxy-Authenticate`, `Cookie`, `Set-Cookie`), response
  controls (`Age`, `Cache-Control`, `Expires`, `Location`, `Retry-After`,
  `Vary`) and content format (`Content-Encoding`, `Content-Type`,
  `Content-Range`). The message is refused rather than the field dropped.
  Fields meant for trailers (`Content-Digest`, `Server-Timing`, `grpc-status`,
  your own) are unaffected.

### Sending

A message that would frame differently than it says is refused before anything
is written: one carrying both `Transfer-Encoding` and `Content-Length`, a
`Content-Length` that does not match the body, a status outside 100–599, or a
forbidden trailer field.

### HTTP/2

- A malformed request or response (bad pseudo-headers, uppercase or
  connection-specific fields, a forbidden trailer, a body that does not add up
  to `Content-Length`, a stream depending on itself) resets only its own stream
  with `PROTOCOL_ERROR` (RFC 9113 §8.1.1). A server's handler never sees such a
  request; a client's receive returns `Error::Stream` for that stream. Each
  reset counts against `Limits::max_premature_resets`.
- A PRIORITY frame that makes an idle stream depend on itself closes the
  connection with GOAWAY, since RFC 9113 forbids RST_STREAM on an idle stream.
- A connection preface that is not HTTP/2's is refused at the first wrong
  octet.
- Floods of resets, PINGs, SETTINGS and empty frames, and memory held through
  flow control and HPACK, are bounded by [`Limits`](limits.md#connections).

### TLS

- Nothing older than TLS 1.2 or newer than TLS 1.3, on either side. TLS 1.3
  alone can be required with `TLSConfig::minimum_version`.
- By default, any cipher suite but AES-GCM with forward secrecy, any key
  exchange but the post-quantum groups and P-384/P-256, and any signature but
  ECDSA ([TLS](tls.md#tls-settings)). The server's suite order wins.
- A client that offers ALPN protocols, none of which the server speaks, gets a
  `no_application_protocol` alert instead of HTTP/1.1.
- 0-RTT over HTTP/3 unless `TLSConfig::early_data` is on ([TLS](tls.md#early-data-0-rtt)).
- A QUIC dial to a host with an ECH configuration, which would otherwise send
  the real server name in the clear.

### Cookies

The cookie jar refuses:

- a `Secure` cookie set by a plaintext response, and a plaintext response that
  would overwrite or delete a `Secure` cookie;
- `__Secure-` and `__Host-` cookies that do not meet their prefix rules;
- cookies over 4096 octets, and `Set-Cookie` attributes carrying `;`;
- cookies whose `Domain` is a public suffix (RFC 6265 §5.3 step 5). Without a
  list only a single label (`Domain=com`) counts; a host that is itself a
  public suffix may still set a host-only cookie.

Cookie lifetimes are capped at 400 days, and `Expires` is honoured.

### WebSocket

- A handshake answer that selects an extension, and an HTTP/1.1 upgrade
  request without `Host`.
- Frames RFC 6455 forbids, both received and sent; see
  [WebSocket](websocket.md#what-is-checked).

## What the library does by default

- **Unix sockets** are created with mode `0o660`, set before anyone can
  connect ([Server](server.md#unix-sockets)).
- **`SO_REUSEPORT`** is set only where several workers share a port.
- **A failed `accept`** (for example when file descriptors run out) pauses the
  port briefly instead of closing it.
- **Session tickets** are sealed with random in-memory keys that rotate every
  48 hours ([TLS](tls.md#session-tickets)).
- **A client** gives up after `ClientConfig::max_informational_responses` 1xx
  responses (8), and after `ClientConfig::request_timeout` (5 minutes) for one
  whole request.
- **HSTS** `max-age` values too large to represent are clamped rather than
  ignored, and when the store is full the host group with the most entries
  loses one first, so one domain cannot evict every other host's policy.
- **Content codings**: gzip decodes every member and refuses trailing garbage,
  zstd refuses a window over 8 MiB, and a response compressed with
  `Compression::Auto` gets `Accept-Encoding` added to its `Vary`.
- **Never-indexed fields.** A field that arrives never-indexed in HPACK or
  QPACK (`HeaderField::never_indexed`) is sent on the same way, so a proxy built
  on the library forwards it correctly. Mark a value yourself with
  `HeaderField::with_never_indexed` to keep it out of every compression table;
  `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` are always
  sent that way. In C, use the `*_encode_fields` calls and
  `soyokaze_fields_never_indexed`. In Python, `encode` and `decode` take and
  return `HeaderField` values, as in Rust; `hpack.Encoder.encode_field`
  refuses a field marked never-indexed, since its C call cannot carry the
  mark.
- **An HTTP/2 server** keeps answering after the client's GOAWAY (PINGs, streams
  still open) until the client closes. When it closes after an error, it reads
  and discards the peer's remaining input for up to `h2_linger_timeout`
  (1 s; zero turns it off), so the GOAWAY is not lost to a TCP reset.

## C and Python

The memory-safety rules of the C ABI, and how calls on one handle are ordered
and interrupted, are in [C](c.md#threads) and
[Python](python.md#concurrency-and-cancellation).
