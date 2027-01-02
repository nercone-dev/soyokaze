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

## Field values are octets, not text

A field value is stored as an `Octets`, the exact octets received or given, and
written back as those octets on every version. Names stay `Text`.

**What was wrong before.** Values were `Text`, a UTF-8 string, and HTTP/1 turned
`obs-text` into U+FFFD on parse. That broke three things:

- **Identity.** `caf\xe9` and `caf\xe8` both became `caf\u{FFFD}`; two values that
  differ on the wire compared equal here, and a proxy forwarded neither as sent.
  RFC 9110 §5.5 asks a recipient to treat `obs-text` as opaque.
- **HPACK/QPACK table accounting.** An entry costs name length + value length + 32
  (RFC 7541 §4.1, RFC 9204 §3.2.1). One invalid octet replaced by U+FFFD's three
  changes the length, so a decoder that alters a value drifts from the encoder's
  view of the table, and the next eviction differs between the two ends. This is
  also why a literal **name** that is not UTF-8 is refused (`Error::InvalidName`)
  rather than altered: a name is a token, so such a block is malformed anyway.
- **Asymmetry.** HPACK and QPACK delivered arbitrary octets lossily too, but each
  version did it at a different point.

**Framing fields are read as octets.** Once a value may be non-UTF-8, any code that
reads it through `get` would see `None` and could take that as "absent". For the
fields the library acts on, that would be a smuggling hole (a `Transfer-Encoding`
that one hop ignores and another honours). So `Content-Length`,
`Transfer-Encoding`, `Connection`, `Expect`, `Host`, `:authority`, `:protocol`,
`Origin`, `Sec-WebSocket-Protocol`, `Content-Encoding` and `If-Range` are read
with the bytes accessors: a value that is not UTF-8 is refused or treated as not
matching, never skipped. A message whose `Content-Encoding` is not UTF-8 counts
as compressed, so it is never mistaken for an identity body.

**Rejected alternatives.**

- *Let `Text` hold any octets.* `Text::as_str` would then need to be fallible or
  lossy everywhere, including for names and the many internal uses that rely on
  UTF-8. A separate `Octets` keeps `Text`'s invariant and its zero-cost `&str`.
- *`get` returning `Result<Option<&str>, _>`.* Every caller would pay for a case
  that is rare and that the bytes accessors already answer. `None` plus a
  documented bytes accessor is simpler; code that must see every value uses it.
- *`get` falling through to the next UTF-8 value.* It would answer with a field
  that is not the first one, which is a different reading of the section from a
  peer that reads the first; `get` answers for the first field or nothing.
- *Decoding `obs-text` as ISO-8859-1 (also in Python).* It is what the octets
  historically meant, but it makes a `str` that re-encodes to different octets
  when sent as UTF-8, so a round trip through `get` and `set` would change the
  value. Strict UTF-8 plus explicit bytes accessors is never lossy.
- *Lossy or substituted names (U+FFFD or DEL).* Both change the entry size and
  desynchronise the dynamic tables; a non-token name is malformed and refused.
- *Storing names as `Octets` too.* Names are tokens (RFC 9110 §5.1), always
  ASCII; keeping them `Text` keeps lookups by `&str` and case folding simple.

**Cost.** `Octets` has the same layout as the old `Text` (30 octets inline,
`Arc<[u8]>` beyond), so a section allocates no more than before; see the
allocation bench.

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
An HTTP/1.1 request with no `Host` is refused, and so is an origin-form target
outside RFC 3986's grammar as `TargetForm::is_origin` reads it (see
[http1.md](http1.md#why-the-origin-form-check-tolerates-what-browsers-send)).

`Routing::address` is the sending counterpart: an HTTP/1.1 request goes out with
exactly one `Host`, the target's own authority when it is in absolute or authority
form, and is refused (`Error::Invalid`) when there is none to name. RFC 9112 §3.2
keeps an empty `Host` for a target URI without an authority; an `http` or `https`
URI always has one, so an empty `Host` would only ever be a guess, and refusing
was chosen over sending it.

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
- Only spaces and tabs are trimmed from a name or value (RFC 6265bis §5.6). Trimming
  Unicode whitespace, as `str::trim` does, let a cookie named U+2000 and then
  `__Host-session`, which a browser lets any origin of the site set, be read as the
  protected one. A pair that is not UTF-8 is skipped alone, and duplicates are found
  with a set, so the field costs time in proportion to its length.
- `SetCookie::admissible(secure_origin)` applies the `Secure` attribute and the
  prefixes (RFC 6265bis §4.1.3): a non-secure origin may not set a `Secure` cookie, a
  `__Secure-` cookie must be `Secure` and come from a secure origin, and a `__Host-`
  one must also be host-only and scoped to `/`. It also refuses a cookie whose name
  and value are both empty (§5.7 step 2) and a nameless cookie whose value begins
  with either prefix (§5.7 step 22): the jar sends a nameless cookie as its bare
  value (§5.8.3), which a server would read as a prefixed cookie that met none of
  the prefix's requirements.
- A new cookie replaces, or a lapsed one deletes, only the stored cookie with the
  same name, domain, **host-only flag** and path (§5.7 step 23). Ignoring the flag
  let a `Domain=` cookie (reaching every subdomain) overwrite or delete a host-only
  one of the same name, and the other way round.
- A response from a non-secure origin cannot set a cookie that would shadow,
  overwrite or delete a `Secure` one of the same name whose domain and path overlap
  (`shadows_secure`, RFC 6265bis §5.7 step 16): otherwise anyone on the path of one
  plaintext request could fix or destroy a session that only ever travels over TLS.
- `Domain` attributes are matched with `domain_matches`, refused when
  `too_broad`, and scoped through the jar's `PublicSuffixes`. The default
  is the Public Suffix List built in (`BundledSuffixes`, feature `psl`). **Without
  that feature it is `SingleLabel`, which only refuses single-label domains**: a
  deployment built that way must supply a `PublicSuffixList`, or a cookie may be
  scoped to a suffix like `co.uk`.
- Jar size is bounded (`max_cookies`, `max_cookies_per_domain`). The per-domain
  ceiling counts by **registrable domain** (`PublicSuffixes::registrable_domain`),
  and past `max_cookies` the oldest cookie of the registrable domain holding the
  most is evicted (`CookieJar::evict`). Counting by the exact `Domain` and evicting
  the oldest cookie overall was the first design: one party with wildcard DNS
  (`a1.evil.example` … `a60.evil.example`, 50 cookies each) filled the jar and
  pushed out every other site's cookies, session cookies included. Grouping by the
  last two labels, as `HSTSStore` does without a list, was not used because a jar
  always has a `PublicSuffixes` to ask. No new ceiling was added: 50 per
  registrable domain is still RFC 6265 §6.1's minimum "per domain", and browsers
  count their per-domain limit by registrable domain too.

## HSTS

`HSTSStore::learn` **ignores** a `Strict-Transport-Security` field unless the response
arrived over a secure transport, since otherwise the field could have been injected.
A `max-age` of zero or less withdraws the host; a field that does not parse is
ignored, and so is one outside RFC 6797 §6.1's grammar (a `;` inside a quoted string
ends no directive, `includeSubDomains` takes no value, no directive repeats); and an
IP-address host is never stored, since HSTS applies to host names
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
