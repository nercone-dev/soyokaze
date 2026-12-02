# URLs, cookies, HSTS, content codings and fields

Decisions in the version-independent parts of the crate: `URL::parse`, the
cookie jar and HSTS store (`src/cookies.rs`, `src/hsts.rs`), content codings
(`src/codecs/compression.rs`), and header fields
(`src/codecs/fields.rs`, `src/helpers/text.rs`, `src/versions/common.rs`).
The tests named in each section check the RFC text, not the implementation.

## URL parsing

All in `URL::parse` (`src/types.rs`). The goal is that the host this crate
dials is the host any other parser would read from the same string. When an
application checks a URL against an allowlist with one parser (the `url` crate,
a browser, a WAF) and then fetches it with another, any disagreement about the
host is an SSRF ("A New Era of SSRF", Orange Tsai, 2017).

The parser therefore refuses, rather than interprets, every input on which
common parsers are known to disagree:

- A backslash anywhere. WHATWG treats `\` as `/`, so `http://good\@evil/`
  is host `good` there and was host `evil` here.
- Whitespace and control octets anywhere. WHATWG strips tabs and newlines
  silently; RFC 3986 does not allow them.
- Userinfo outside RFC 3986 §3.2.1 (unreserved, pct-encoded, sub-delims, `:`).
  This is also what makes a second `@` an error instead of a choice between
  first and last.
- A numeric host that is not a canonical dotted quad: `2130706433`, `0x7f.1`,
  `0177.0.0.1`, `127.1`. WHATWG and `getaddrinfo` read these as IPv4 addresses,
  so a string comparison against a blocklist misses them. The rule follows
  WHATWG's "ends in a number": if the last label is numeric, the host must be
  an IPv4 address in the form `Ipv4Addr::from_str` accepts.
- A bracketed host that does not parse as an IPv6 address (`[cafe]`).
- A host with octets outside an RFC 3986 `reg-name`. Non-ASCII names must
  arrive in IDNA (`xn--`) form; handing raw UTF-8 to a resolver gives whatever
  that resolver makes of it.
- A port that is not 1–65535 written in digits (`+80`, `0`, `65536`). An empty
  port means the default, as RFC 3986 §3.2.3 allows.
- A scheme other than `http`, `https`, `ws` and `wss`. Before, an unknown
  scheme (including a typo such as `htps`) was dialled as plaintext HTTP, which
  fails open.

It also normalizes: the host is lowercased (RFC 3986 §3.2.2), the fragment is
dropped from the target (RFC 9110 §4.2.5 — it was being sent to the server,
which leaks OAuth implicit-flow tokens to it and to proxies), and a query with
no path gets a leading `/` so the target is origin-form.

Rejected: implementing the full WHATWG algorithm. It accepts and rewrites far
more than an HTTP client needs, and every rewrite is a place where a caller's
own checks can diverge from what is dialled. Refusing is the low-risk choice.

## Cookies

All in `src/cookies.rs`, following RFC 6265 and the RFC 6265bis draft where it
tightens security.

- **Secure origins.** `SetCookie::admissible` refuses a `Secure` cookie from a
  non-secure origin (6265bis §5.7 step 10), and `CookieJar::shadows_secure`
  refuses a non-secure response that would overwrite, delete or shadow a stored
  `Secure` cookie of the same name with overlapping domain and path (step 16,
  "Leave Secure Cookies Alone"). Before, one injected plaintext response could
  fix or destroy an HTTPS session.
- **Prefixes.** `__Secure-` needs `Secure` and a secure origin; `__Host-` also
  needs no `Domain` and `Path=/` (6265bis §4.1.3). Matched case-insensitively,
  as 6265bis now requires, so `__host-` cannot be used to slip past a server
  that checks case-insensitively.
- **Expires.** `SetCookie::date` implements the RFC 6265 §5.1.1 cookie-date
  algorithm. Before, `Expires` was parsed and ignored, so deleting a cookie with
  a past `Expires` — the most common logout idiom — did nothing. `Max-Age` still
  wins (§5.3 step 3). The date is compared with the wall clock, since `Expires`
  is absolute; the stored deadline is an `Instant` like before.
- **Lifetime cap.** Every lifetime is clamped to 400 days (6265bis §5.6.1/2).
  This also fixes a `Max-Age` too large for `Instant` silently becoming a
  never-expiring cookie.
- **Size and octets.** A field with a control character other than tab is
  ignored, as is a name and value over 4096 octets together; attributes over
  1024 octets are ignored individually (6265bis §5.6). Without the size bound a
  server, or a sibling subdomain, could store enough to make every later
  request exceed the peer's header limit (a "cookie bomb").
- **Serialization.** `SetCookie::build` now validates `Expires`, `Domain` and
  `Path`: a `;` in any of them would add attributes of the caller's choosing
  (as in CVE-2024-47764 for jshttp/cookie).
- **Path.** A `Path` that does not begin with `/` falls back to the default
  path (RFC 6265 §5.2.4).
- **Order.** Cookies are sent longest path first (RFC 6265 §5.4 step 2).
- **Efficiency.** Eviction drains in one pass instead of one `Vec::remove(0)`
  per entry, and `cookie()` writes into a single `String`.

A public suffix list was added later as a hook (`PublicSuffixes`), with a
loader for a caller-supplied list and no list bundled; see the next section.

## Public suffixes in the cookie jar (RFC 6265 §5.3 step 5)

**Problem.** `StoredCookie::too_broad` refused only single-label domains, so
`evil.example.co.uk` could set `Domain=co.uk` and `evil.github.io` could set
`Domain=github.io`; the cookie then reached every site under the suffix
(cookie tossing: session fixation, CSRF-token overwrite).

**Change.**

- `PublicSuffixes` is a trait with one question, `is_public_suffix(domain)`.
  `CookieJar::suffixes` holds an `Arc<dyn PublicSuffixes>`; the default is
  `SingleLabel`, which is the old rule and also the list's own default rule
  `*` applied alone.
- `PublicSuffixList` reads the list's text format: one rule per line up to the
  first whitespace; `//` lines and blank lines carry nothing; `*.` as the
  leftmost label is a wildcard; `!` is an exception. Rules are canonicalised
  to the form hosts reach the jar in (lowercase, non-ASCII labels as `xn--`
  Punycode), since `URL::parse` refuses non-ASCII hosts. `public_suffix`
  follows the list's algorithm: an exception rule prevails and loses its
  leftmost label; otherwise the rule with the most labels; otherwise `*`.
  Malformed lines are skipped rather than failing the load — the list is
  data from outside, and refusing all of it for one bad line would leave the
  jar with no protection at all.
- `StoredCookie::scope` now follows step 5 literally: a public-suffix
  `Domain` equal to the request host becomes host-only; any other is ignored.
  Before, `Domain=<host>` for a single-label host stored a domain cookie;
  now it is host-only, as the RFC says.
- The list is set with `with_suffixes` or `set_suffixes(&self)`. The latter
  is behind a `Mutex` so a jar already shared — the one `Client` builds
  internally — can be given a list without a new `ClientConfig` field.
  `learn` clones the `Arc` once per call, so the lock is held only for that.
- C: `soyokaze_cookiejar_set_public_suffixes` (list text) and
  `soyokaze_cookiejar_is_public_suffix`. Python: `CookieJar.set_public_suffixes`,
  `load_public_suffixes`, `is_public_suffix`.
- `Punycode` (RFC 3492 §6.3 encoder) is in `cookies.rs` because only the list
  loader needs it here; it is a complete encoder, tested against the RFC's
  §7.1 samples, and belongs in `helpers/` once that module list can change.

**Rejected.**

- Bundling the list, or downloading it: a bundled table goes stale with every
  new registry and a download is a network dependency and a trust decision.
  The caller chooses the copy and how often to refresh it.
- A trie of labels: faster for very many lookups, but `learn` asks one
  question per `Set-Cookie`, and three hash sets probed once per label are
  simpler and enough. The sets are public fields, so a caller can also build a
  list from another source.
- General wildcards (`*` in any label): the list's format restricts `*` to
  the leftmost label, so such lines are skipped.
- Re-examining stored cookies when the list changes: the list governs what
  may be stored; dropping existing cookies would be a surprising side effect.
- Unicode normalisation (NFC / UTS #46 mapping) of rules: the published list
  is already in that form; only lowercasing is applied.

Tests: `tests/cookies.rs` (`the_public_suffix_algorithm_follows_the_list_specification`
uses the list's own test cases; `punycode_encodes_the_specification_samples`;
the step 5 cases), `python/tests/test_public_suffixes_and_fields.py`.

## HSTS

All in `src/hsts.rs`.

- A `max-age` too large for `Instant` used to make `learn` return without
  storing anything, failing open. It is now clamped to `HSTSPolicy::MAX_AGE`
  (2^31 seconds, the delta-seconds ceiling of RFC 9111 §1.2.2).
- When the store is full it evicts the soonest-expiring entry of the group
  (last two labels) holding the most entries. Evicting the globally soonest
  entry let one party with a wildcard certificate push out every other host's
  policy by registering thousands of its own subdomains, then SSL-strip those
  hosts. Grouping by the last two labels approximates the registrable domain
  without a public suffix list; it only decides who is evicted first, so a
  coarse group costs only its own members.
- Directive parsing uses three flags instead of a `HashSet<String>`, and the
  expired-entry sweep runs only when the store is at capacity.

## Content codings

All in `src/codecs/compression.rs` and `Message::{compress, decompress}`.

- `gzip` decodes every member (RFC 1952 §2.2) and refuses trailing octets that
  do not begin another member. Before, a second member was dropped silently,
  which reads differently from browsers and curl.
- `zstd` refuses a window above 8 MiB (RFC 9659 §3). Without it one frame
  header could make the decoder reserve 128 MiB before producing output.
- `deflate` picks zlib or raw by the header (RFC 1950 §2.2) instead of retrying
  raw after a zlib failure, so a hostile body is decoded once, not twice.
- `decode` reserves a bounded initial capacity rather than growing from zero,
  and asks the decoder for room that doubles with what it has produced
  (at most `Compression::DECODE_STEP` a call), never more than one octet
  past the ceiling.
- `br` refuses the large-window extension: RFC 7932 §9.1 caps the window at
  2^24 − 16, and the extension let a small header ask for up to 1 GiB.
- `gzip` checks the optional header CRC (`FHCRC`) as well as each member's
  CRC-32 and ISIZE, and refuses a header with a reserved flag set
  (RFC 1952 §2.3.1.2).
- A body decoded as it arrives (`IncomingBody::decode`) is held to the same
  ceiling as the octets pass through, so a bomb fails at the read that
  crosses it, having held no more than one piece.
- `decompress` leaves a `206` or a message with `Content-Range` alone: a range
  of a coded representation cannot be decoded on its own, and failing the
  whole receive on it broke range requests against pre-compressed resources.
- `compress` adds `Accept-Encoding` to an existing `Vary` that does not
  already cover it (RFC 9110 §12.5.5); before, `Vary: Cookie` was left alone
  and a shared cache could serve the gzip body to clients that never asked.
- Automatic decoding on receive happens only on the client side (see the
  HTTP/1, HTTP/2 and HTTP/3 sections). A server handler that wants a decoded
  request body calls `Message::decompress` itself, with a limit of its choice.

## Headers

`Headers::append_lowercase` used to check its precondition with
`debug_assert!` only. In a release build an uppercase name was stored as-is and
was invisible to lookups, so a caller's `Content-Length` could sit unseen next
to the one the serializer adds — two lengths in one message. It now lowercases
when needed, in every build. The cost is one scan of the name, which the
debug build already paid.

## Fields forbidden in trailers (RFC 9110 §6.5.1, §6.5.2)

**Decision.** `Fields::FORBIDDEN_TRAILERS` now covers each category §6.5.1
names — framing (`content-length`, `trailer`; `transfer-encoding` via
`CONNECTION_SPECIFIC`), routing (`host`), request modifiers (`expect`, `te`,
`max-forwards`, `range`, the `if-*` conditionals), authentication
(`authorization`, `proxy-authorization`, `www-authenticate`,
`proxy-authenticate`, `cookie`, `set-cookie`), response controls (`age`,
`cache-control`, `expires`, `location`, `retry-after`, `vary`) and content
format (`content-encoding`, `content-type`, `content-range`). A message
carrying one is refused (HTTP/1 400; HTTP/2 stream PROTOCOL_ERROR), and
sending one is refused before anything is written (`Fields::check_trailer`,
now also called by `H2Connection::transmit`).

**Why refuse, not drop.** §6.5.2 only requires that a recipient not merge
such a trailer into the header section, and this crate never merges: trailers
stay in `Message::trailers`. Dropping would satisfy the letter too. Refusing
was kept because (1) the earlier HTTP/1 decision (`http1.md`,
Trailers) refused and the versions should agree; (2) an intermediary that
drops changes the message it forwards and hides the attempt, while one that
forwards it hands the next hop — which may merge, as several frameworks do — a
field that bypassed this hop's checks (an `authorization` or `host` trailer
smuggled past an authenticating proxy); (3) these fields have no legitimate
use in trailers, since a sender "MUST NOT generate" them (§6.5.1), so refusing
costs nothing real. Fields defined for trailers — `content-digest` and
`repr-digest` (RFC 9530), `server-timing`, gRPC's `grpc-status` — are not
listed (`trailers_may_not_carry_fields_needed_before_the_content`).

**Rejected.** Listing `date`, `server`, `etag` or `content-location`: they
describe rather than control processing, appear in trailers in the wild
(`etag` computed after streaming), and refusing them would break real
traffic. Keeping a hand-written `(length, first octet)` match beside the
list: `forbidden_trailer` now searches the list itself, since it runs only on
trailer fields and one list cannot drift from a copy of itself.

## Never-indexed fields (RFC 7541 §6.2.3, RFC 9204 §4.5.4, §7.1.3)

**Problem.** The decoders dropped the never-indexed bit, so a proxy built on
this crate re-encoded such a field with indexing, against "Intermediaries MUST
use the same representation". The encoders also sent a never-indexed field as
a bare index when a table held it whole (an empty `cookie` is HPACK static
entry 32), and a bare index cannot carry the bit.

**Change.**

- `HeaderField` gains `never_indexed: bool`. It derives `Default`, so code
  outside the crate can write `HeaderField { name, value, ..Default::default() }`
  and keep compiling if the model grows again; `HeaderField::new` sets it
  false and `with_never_indexed` sets it.
- Decoders set it exactly when the representation said so: HPACK `0001`
  literals; QPACK literals with the `N` bit (`01N…`, `001N…`, `0000N…`).
- `HeaderField::indexable()` is false for a marked field and for a
  `SENSITIVE` name (authorization, proxy-authorization, cookie, set-cookie —
  unchanged: these are always sent never-indexed). Encoders use only that:
  a non-indexable field is never inserted, never sent as a full index, and
  goes out as a never-indexed literal, its name referenced by index where a
  table has it. QPACK uses only static name references for it, which keeps
  the section's insert-count bookkeeping untouched.
- The mark rides through `Headers` (`Fields::into_message` adopts the decoded
  list as it is) and `Fields::write` clones fields, so a message received and
  sent on is re-encoded with the same representation without the caller
  doing anything. HTTP/3 needs no change for this.
- C: `soyokaze_fields_never_indexed`, `soyokaze_fields_set_never_indexed`,
  `soyokaze_hpack_encode_fields`, `soyokaze_qpack_encode_fields` (the
  existing `soyokaze_field_t` array calls are unchanged, so the C ABI of the
  struct did not change). Python: `HeaderField.never_indexed`,
  `Encoder.encode_fields`, `Decoder.decode_fields`.

**Equality.** `PartialEq` is derived and includes the mark, so a sensitive
field round-tripped through an encoder comes back unequal to an unmarked one
(`cookie: a` arrives marked). This was chosen over (a) a hand-written
equality ignoring the mark, which would make two fields that must be encoded
differently compare equal, and (b) not marking sensitive names on decode,
which makes the flag mean "never-indexed, unless the name already implies
it" — harder to explain and wrong for a peer whose sensitive list differs.
The cost was two harness assertions (`tests/harness/{hpack,qpack}.rs`) now
expecting `with_never_indexed(!field.indexable())`.

**Rejected.** A separate list of never-indexed positions returned beside the
fields: it would not survive the trip through `Headers`, which is the path an
intermediary actually uses. `#[non_exhaustive]` on `HeaderField`: it would
forbid struct literals outside the crate altogether, including the
`..Default::default()` form.

Tests: `tests/hpack.rs` (RFC 7541 C.2.2, C.2.3, forwarding, full-index
avoidance), `tests/qpack.rs` (each `N` bit position, forwarding),
`tests/h2.rs` (`a_never_indexed_field_keeps_its_mark_through_a_message`),
`tests/fields.rs` (C interface), Python tests.

## `Text::from_utf8_lossy`

**Superseded.** This was later simplified back: `from_utf8_lossy` validates
once and, only for invalid input, goes through `String::from_utf8_lossy`, and
`from_utf8_lossy_after` is gone. Invalid input is rare and usually hostile, and
the hand-written single pass was more code to get wrong than the second pass
over a field value costs. The note below is kept for the history.

**Problem.** Invalid input was validated twice from the start (`from_utf8`,
then `String::from_utf8_lossy`), built into a growing `String`, then copied
into an `Arc<str>` — and for a result that fits inline, the `String` was
allocated only to be thrown away.

**Change.** The prefix `from_utf8` already validated (`valid_up_to`) is taken
as is; only the rest is walked, once, with `<[u8]>::utf8_chunks`, writing into
the inline buffer while the result fits and spilling to one `String` sized
for the input plus one replacement otherwise. Short invalid values allocate
nothing. Substitution is unchanged (one U+FFFD per maximal subpart, Unicode
§3.9), checked against Table 3-8 and against the standard library over
generated inputs. `from_utf8_lossy_after` is the second half on its own and
re-checks the prefix it is given, so a wrong `valid` cannot produce non-UTF-8.

**Rejected.** Building the `Arc<str>` in place (one allocation instead of the
`String` plus the `Arc`): it needs `Arc::<[u8]>::new_uninit_slice` and a raw
pointer cast from `Arc<[u8]>` to `Arc<str>` — sound, but `unsafe` for a path
that only invalid, usually hostile, input takes. A counting pass for an exact
capacity: it would walk the invalid tail twice, which is what this removes.
