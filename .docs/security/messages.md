# Messages: injection, validity and routing

A message that carries a control character, a stray delimiter, or two readings of the
same fact is how an attacker makes one component see something another does not. The
rule throughout: **refuse, on receipt and on send; never "fix up" and pass on.**

## Why refuse rather than strip

A field value that a lenient reader trims, drops or re-splits is a field value that a
strict reader reads differently. When HTTP/2 or HTTP/3 traffic is forwarded over
HTTP/1.1, anything the binary version let through becomes bytes in a text protocol, and
a CRLF in a name or value would write a **field of its own** (or, in a start line, a
second request). So the binary versions enforce the same octet rules the text one
does, at the point of decode, rather than leaving it to whatever reads the section
later.

## Field names and values

`HeaderField::is_value` (RFC 9110 §5.5): no control octet other than a tab, and **no
leading or trailing whitespace**, which a receiver would strip and so could read two
ways. `is_lowercase_name` (RFC 9113 §8.2.1, RFC 9114 §4.2): a name over HTTP/2 or
HTTP/3 is a lowercase token.

`Fields::check` is applied to every field of a section HTTP/2 or HTTP/3 delivers, and
HTTP/1.x applies the field-value rules on parse and on write. A violation is
`Error::Protocol` naming which of the two was broken; the connection (or stream)
fails.

### On send

A response the connection cannot frame (a header value carrying CR or LF, for example)
is **not sent at all**; the connection is closed instead. That is what makes it safe for
a handler to copy a request value into a response field: the worst outcome is a closed
connection, never a split response. See `Handler::on_request`.

## Pseudo-headers (HTTP/2 and HTTP/3)

Both versions carry the start line as pseudo-headers and must enforce the same
rules, so the checks live once in `versions::common::Fields`, "so doing it once keeps
the two from drifting apart". For a received section:

- Pseudo-headers precede regular fields (`pseudo-header ... follows a regular field`).
- Only defined ones are allowed, each at most once. `:method`, `:scheme`, `:path`,
  `:authority`, `:protocol` for requests; `:status` for responses.
- Their **values** are held to the same octet rules as a regular field's.
- `:scheme` must be a scheme at all (RFC 3986 §3.1); an arbitrary string would be
  rebuilt into a URI that means something the peer did not send.
- `:path` must begin with `/` for an `http`/`https` target, with the one exception of
  `*` for a server-wide `OPTIONS`. A path beginning with anything else, forwarded over
  HTTP/1.1, would become an absolute-form or authority-form target naming a different
  resource than the one the peer addressed.
- An `:authority` is validated by `URL::is_authority`: no whitespace, no control
  octet, none of the delimiters an authority cannot carry.
- Informational/trailer/pseudo placement follows RFC 9113 §8.1 and RFC 9114 §4.1; a
  trailer section carries no pseudo-header.

## Connection-specific fields

`connection`, `keep-alive`, `proxy-connection`, `transfer-encoding` and `upgrade` have
no meaning above HTTP/1.1 and **must not be framed there**: a peer that honoured them
could be talked into changing how the connection itself is read. They are refused on
receipt over HTTP/2 and HTTP/3 and not written. `te` is accepted only with the value
`trailers`.

## Trailers

A field that governs framing, routing, authentication, request modification, response
control or content format has no meaning after the body (RFC 9110 §6.5.1), so
`Fields::FORBIDDEN_TRAILERS` (for example `content-length`, `host`, `authorization`,
`cookie`, `set-cookie`, `location`, `content-encoding`, `content-type`) and the
connection-specific ones are **refused in a trailer section** on receipt and on send,
rather than dropped. Dropping would hide a peer's misbehavior and let two
implementations disagree about whether the field was there.

## Routing consistency

`Routing::settle` (HTTP/1.x server) holds a request's target and `Host` to each
other **once, before anything else reads the request**: an HTTP/1.1 request carries
exactly one `Host`, any request at most one, and its value is empty or an authority;
the target must be in a form its method allows (RFC 9112 §3.2); and in absolute form
the target's authority **replaces** whatever `Host` said (§3.2.2). Two readers that
settled on different hosts for one request are how a request reaches something it
was never routed to, so the rest of the server reads one host whichever it looks at.
An HTTP/1.1 request with no `Host` is refused.

## Targets and URLs

`URL::is_target`: non-empty, with no whitespace or control octet, since an HTTP/1.x
start line delimits the target with spaces and ends with CRLF. A target that carried a
space or a CRLF would write a second request line. The client checks it when
writing the start line. `URL::parse` refuses what it cannot dial, rejects whitespace
and control octets in references, and refuses hosts that read as a
number to a WHATWG parser without being a canonical dotted-quad
(`URL::is_ambiguous_number`: `2130706433`, `0x7f.1` and `0177.0.0.1` all reach
127.0.0.1 through a resolver while a check on the string sees something else), so the
string a caller sees is the address that gets dialled.

## Cookies

- `Cookie::parse`/`SetCookie::build` enforce token and value rules, and
  `SetCookie::build` refuses a name, value or attribute containing a forbidden octet.
- `SetCookie::admissible(secure_origin)` applies the `Secure` attribute and the
  prefixes (RFC 6265bis §4.1.3): a non-secure origin may not set a `Secure` cookie, a
  `__Secure-` cookie must be `Secure` and come from a secure origin, and a `__Host-`
  one must also be host-only and scoped to `/`.
- A response from a non-secure origin cannot set a cookie that would shadow,
  overwrite or delete a `Secure` one of the same name whose domain and path overlap
  (`shadows_secure`, RFC 6265bis §5.7 step 16): otherwise anyone on the path of one
  plaintext request could fix or destroy a session that only ever travels over TLS.
- `Domain` attributes are matched with `domain_matches`, refused when
  `too_broad`, and scoped through the jar's `PublicSuffixes`. **The default
  (`SingleLabel`) only refuses single-label domains.** A deployment that sets cookies
  across registrable domains must supply a `PublicSuffixList`, or a cookie may be
  scoped to a suffix like `co.uk`.
- Jar size is bounded (`max_cookies`, `max_cookies_per_domain`).

## HSTS

`HSTSStore::learn` **ignores** a `Strict-Transport-Security` field unless the response
arrived over a secure transport, since otherwise the field could have been injected.
A `max-age` of zero or less withdraws the host; a field that does not parse is
ignored; and an IP-address host is never stored, since HSTS applies to host names
only. The host is normalized first (`HSTSStore::normalize`: brackets and a trailing
root dot stripped, lowercased). Entries are bounded by `max_hsts_entries`.

## Redirects

The client follows redirects only to `http`/`https`, and strips `Authorization`,
`Proxy-Authorization`, `Cookie` and `Host` when the origin changes. A streamed body
cannot be replayed, so such a redirect is **not followed** rather than followed with a
truncated body.

## Checking

- `tests/types.rs`, `tests/h1.rs`, `tests/h2.rs`, `tests/h3.rs`, `tests/cookies.rs` and
  the fuzz harness in `tests/harness/fields.rs`.
- When adding a field-handling path, add the CRLF, NUL, lone CR, leading/trailing
  whitespace and uppercase-name cases for it.
