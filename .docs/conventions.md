# Conventions

The rules the code follows, and the reason for each. A change that breaks one should
change the rule here first, with the reason.

## Priorities

When rules conflict, in order: **safety, stability and reliability**; then
**efficiency** (memory, CPU, allocations); then **speed**. When unsure, take the
low-risk, low-reward option. Concretely, the code prefers a bounded, boring
implementation to a faster one that is harder to reason about, and it must run well
on old hardware.

## Every part stands alone

No class, function or module exists "only for internal use". Each is a complete,
directly usable component. `codecs::huffman` serves HPACK and QPACK but is a general
Huffman library; `codecs::hpack` knows nothing of frames; `versions::h2::frames` knows
nothing of connections. This is why the layer rules in
[architecture.md](architecture.md) hold: a higher layer drives a lower one exactly as
an outside caller would.

When you need something internal, ask what the general component is and build that.

## Symmetry

Pairs have the same shape: client/server, request/response, encoder/decoder,
HTTP/1/2/3, install/uninstall. Specifically:

- Versions share one interface (`Connection`, `Stream`, `Transport`) and are drop-in
  replacements for one another except where the protocol forces a difference. Write
  against `Connection`/`AnyConnection`, not a concrete version, wherever there is a
  choice.
- Rust and Python (and C) expose the same names with the same shape. A difference is a
  documented exception ([ffi.md](ffi.md#keeping-python-equal-to-rust)).
- `H1Limits`/`H2Limits`/`H3Limits` are views of one `Limits`.

If you add something to one side of a pair, the other side gets its counterpart.

## Do not guess the version

Never write "this condition implies that version". A future HTTP/4 over QUIC must not
be mistaken for HTTP/3. Route by what is actually known:

- A port carries a version iff the **transport kinds agree** (`Port::carries`,
  `Version::transport`). Nothing keys on a version number where the transport is the
  question.
- Accept a connection as HTTP/3 only when **ALPN says `h3`**; QUIC's ALPN is verified
  in `QUICApplication` after the handshake. Anything else is refused or an error.
- `Version::from_alpn` returns `None` for what it does not know, and callers treat
  `None` as a refusal.

## Everything that behaves is configurable

Timeouts, backlogs, ceilings, table sizes, retry delays, rotation periods: anything
that changes behavior is a field a user can set, with a documented default. Do not
bury a magic number. Defaults carry a doc comment saying where the number comes from
(an RFC, what other servers do, a measurement).

New configuration fields:

- are added to the config struct and to `Limits` where per-connection;
- are exposed through the C struct (appended at the end, zero meaning default) and
  Python;
- have a documented default in [docs/limits.md](../docs/limits.md) or the relevant
  page.
- follow the C number rule in [ffi.md](ffi.md#why-the-conventions-are-what-they-are):
  a `double` reads zero as the default and a negative value as the Rust zero
  (through `ffi::Double`), a boolean is named for its non-default state, and a
  count means what Rust means unless its comment says "0 takes N". A number whose
  Rust zero is meaningful is a `double` in C for this reason (`min_body_rate`).

A default may differ between a client and a server when the two face different
peers, and the difference is set in `ClientLimits::default()` or
`ServerLimits::default()` with its reason, not in the code that uses the value.
`min_body_rate` is one: a server holds request bodies to a floor, a client does not
(see [security/README.md](security/README.md#slow-bodies-and-message-deadlines)).

## No reliance on undocumented behavior

Do not depend on something that merely happens to work in one environment ("black
magic"): it breaks later and hurts readability. Use language and platform features
freely, but only where they are specified and work on every supported platform
(Linux and macOS; x86_64 and AArch64).

Where behavior depends on the platform, check at run time and say so: UDP segmentation
offload is probed with `getsockopt` and turned off for good if unsupported; reuseport
balancing differs between Linux and macOS and is a configuration field, not an
assumption.

## Resource use

- Allocate less. Prefer a generic over widening to a fixed type; prefer inline storage
  for short strings (`Text`); box the large variant, not every one.
- Bodies that can be big are streamed, never held (`Body::File`, `Body::Stream`).
- Every cache, history and table has a bound (`max_cookies`, `max_hsts_entries`,
  `max_connection_history`, pool limits, HPACK/QPACK table ceilings) because anything
  a peer can make grow is a way to exhaust memory.
- A lookup must not grow with what a peer sends (`Headers` carries a presence bitmask
  to rule out absent names without a walk; benchmarks check lookups as curves over
  size).

## Naming

- One naming scheme across the project. Names are short, say what a thing is and does,
  and do not mislead.
- Acronyms are capitalized in `CamelCase`: `HTTPDate`, `ECHKeys`, `TLSConfig`,
  `H2Limits`, `QUICDriver`, `HSTSStore`, `URL`.
- Modules put a *type* at the top level and functions on that type. A function about a
  type is a method (`Version::from_alpn`, `Message::compress`) unless it is extremely
  long. The exception is what the file is *for*.
- Python: type annotations on everything that can have one (`typing.Optional[...]`,
  not `X | None`), because the annotations are how a reader or a tool learns the
  meaning. `Any` only where a type cannot be expressed, and with the reason beside it.

## Comments and documentation

- Readability comes from the code. A comment explains **why**, cites an RFC section, or
  warns about a trap. It does not restate the code.
- Public items carry doc comments with what, returns and errors. Examples in doc
  comments are real doctests and run in CI (`cargo test`, and `cargo doc` with
  `-D warnings`).
- Cite the specification for behavior that a spec decides, in the form
  `RFC 9112 §6.1`.

## Errors

- Return `Error`, never panic on peer input. A panic is a bug, and on a server a
  handler panic must cost one stream at most.
- Use the right variant: `Invalid` for the caller's mistakes, `Protocol` for the peer's,
  `Limit` for ceilings, `Stream` for one stream's failure, `Closed` when the other side
  is gone. See [docs/getting-started.md](../docs/getting-started.md#errors).
- Fix a problem at its root. If the cause is a specification or design issue, revisit
  the design; a patch that special-cases the symptom makes the structure harder to
  manage and the next patch harder still.

## Dependencies

- TLS and cryptography are BoringSSL through `boring`/`boring-sys` (pinned to one exact
  version: they only build together, and Dependabot moves them in a single PR) or the
  crate's own code. Not OpenSSL and not rustls. BoringSSL moves faster on new
  technology such as ECH and post-quantum groups.
- Prefer LLVM (clang) to GCC.
- Do not depend on software that harms privacy, security or stability (for example
  closed platform services).
- `quiche` is built against the same BoringSSL (`boringssl-boring-crate`).
- `Cargo.toml` pins versions that need pinning with `=` and says why in a comment where
  that is not obvious.
