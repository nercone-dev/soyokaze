# Testing

Automated tests are a minimum safety net, not a substitute for trying the thing. Run
the suites, then also exercise the change by hand: start the server, use curl, a
browser, another implementation.

## The suites

| Suite | Run with | Covers |
|---|---|---|
| Rust integration tests | `cargo test --all-features` | One file per area under `tests/` (`h1`, `h2`, `h3`, `quic`, `hpack`, `qpack`, `huffman`, `fields`, `compression`, `websocket`, `tls`, `server`, `client`, `client_features`, `serving`, `streaming`, `cookies`, `types`, `responses`, `dates`, `percent`, `helpers`, `auth`, `digests`, `proxy`, `altsvc`, `sse`, `priority`, `connectudp`, `blocking`). `priority` checks RFC 9651 and RFC 9218's field rules; RFC 9218's frames and scheduling are in `h2` and `h3`. `connectudp` covers capsules, `Capsule-Protocol` and the messages that may not start it, templates (RFC 9298 §2 and RFC 6570 expansion), the special-purpose ranges, `Proxy-Status` refusals, the 65 527-octet ceiling, Don't Fragment on the forwarder's socket, which socket errors end a relay, and a UDP relay end to end over HTTP/1.1, HTTP/2 and HTTP/3 to an echo socket on loopback. `h3` covers which streams take QUIC datagrams (RFC 9297 §2, §2.1, §2.1.1) and that a tunnel stays incremental after a reprioritization; `h2` covers frames of a size their type forbids (`FRAME_SIZE_ERROR`). `blocking` covers the blocking client and server, including the refusal on a runtime's task and its absence outside one. `client_features` runs the client against servers on loopback: mutual TLS, Unix sockets, HTTP and SOCKS5 proxies written in the test, resolver, session resumption, `Alt-Svc` racing, retries, Basic and Digest, 1xx and `Expect`, HTTP/2 sharing, redirect policy, WebSocket options. `serving` covers interim responses and 100-continue, forms, `Forwarded`, PROXY protocol, byte ranges, keepalive, the observer, and server names with reload and OCSP; the Python counterpart is `test_server_features.py` |
| Feature builds | `cargo test --no-default-features --features F` for each feature; CI's `features` job | `tests/features.rs` runs in every build and checks that a feature left out is refused as `Error::Invalid` and never silently downgraded. The other files carry `required-features` in `Cargo.toml` (`full`, or `ffi` for those that reach into `soyokaze::ffi`) and are skipped in a build without them. A new test file that needs a feature declares it there |
| FFI (Rust side) | part of `cargo test` (`tests/ffi.rs`) | The ABI declared as C sees it: raw pointers throughout |
| FFI (C side) | `tests/ffi.c`, built and run by CI against the shared **and** static library | That `include/soyokaze.h` and the library agree. A declaration that drifted from the Rust side shows up here and nowhere else. It includes a UDP proxy relay over HTTP/1.1 and HTTP/2 to a loopback socket, driven from C callbacks, and an accept with a NULL `out` that must still answer the client |
| Deterministic fuzz pass | part of `cargo test` (`tests/fuzz.rs`) | The fuzz harnesses over a fixed seed list and a seeded generator; `SOYOKAZE_FUZZ_CASES` sets the count (2000 by default) |
| Doctests | part of `cargo test` | Every example in doc comments |
| Python | `cd ports/python && uv run pytest` | The binding, the ABI through it, parity with the crate (root exports included), handle safety, streaming, WebSocket duplex, priorities and UDP proxying (`test_priority_and_udp.py`) |
| Python types | `cd ports/python/src && mypy -p soyokaze` (mypy from any environment) | The annotations the package ships `py.typed` for. Not in CI: it would add mypy to the locked dev dependencies |
| Doc build | `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features` | Broken intra-doc links and doc warnings fail |
| Conformance | CI only; see [ci.md](ci.md) and [docs/performance.md](../docs/performance.md) | h2spec, Autobahn, curl, nginx |
| cargo-fuzz | `cd fuzz && cargo +nightly fuzz run <target>` | `huffman`, `hpack`, `qpack`, `frames`, `http1`, `websocket`, `decompression`, `url`, `cookies`, `dates`, `text`, `session`, `capsules`, `everything`. A short run of each is scheduled in CI; see [ci.md](ci.md) |

## What a test must check

**A test checks the specification, not the current behavior.**

- Where a standard decides the behavior (RFC 9112, 9113, 9114, 9000, 7541, 9204, 6455,
  8878, ...), the test asserts what the RFC says, whatever the code does today. Write
  the expected value from the RFC text, not from running the code and copying the
  output. This holds even when you are sure your own code conforms.
- Test every requirement, not only MUST violations: SHOULD and MAY too where they have
  observable behavior.
- Do not depend on the current structure, names of internals, or incidental behavior
  more than you must. A test written as "whatever it returns now" passes when the
  implementation is wrong, and fails on a correct fix. Both defeat its purpose.
- Name tests as sentences saying the property (`a_frame_header_round_trips`,
  `an_unsplit_close_is_echoed`), so a failure reads as a statement that stopped being
  true.
- Cite the clause in a comment or the assertion message when the expectation is not
  obvious.
- Read the clause from the RFC text itself. The capsule and connect-udp
  tests were first written from memory of RFC 9297 and RFC 9298, and a
  review against the text found that several of them asserted what the
  code did rather than what the RFCs say: a template naming a variable of
  its own was refused although §2 allows it, and a forbidden target was
  answered `403` although RFC 9209 recommends `502`. They have since been
  checked against the text, along with RFC 9209 for `Proxy-Status`, RFC
  6570 for template expansion and the IANA special-purpose registries for
  the internal ranges.

Python tests follow the same rule: `test_rust_parity.py` takes the crate's signatures
and docs as the specification, and `test_safety.py` asserts the guarantees the bindings
make about native handles (cancel, drop, close from another task, let go: each ends in an
exception or a result, never in freed memory).

## Harness for the codecs

`tests/harness/` holds the checks shared by the integration tests and the fuzz
targets. Each `check(data)` takes arbitrary bytes and asserts the invariants that
must hold for *any* input: it never panics, round trips where it should, and rejects
what the RFC says to reject.

| Module | What it reads | Fuzz target |
|---|---|---|
| `fields` | Field names and values, field lines (the parsed value must be the line's octets, trimmed), header blocks (written and parsed back unchanged) | (in `everything`) |
| `huffman`, `hpack`, `qpack` | The field compression codecs | `huffman`, `hpack`, `qpack` |
| `frames` | HTTP/2 and HTTP/3 frames, QUIC varints, WebSocket frames | `frames`, `websocket` |
| `http1` | HTTP/1 start lines and field blocks, and whole requests and responses read through an `H1Connection` over a scripted transport, bodies included (smuggling shapes: both framings, bad chunks) | `http1` |
| `codecs` | Decompression (whole and in pieces must agree, and the ceiling holds) including the gzip header parser; compression round trips; URLs (an origin plus target parses back to the same URL); `Set-Cookie`; HTTP dates; percent encoding; punycode | `decompression`, `url`, `cookies`, `dates`, `text` |
| `session` | The stateful `H2Session`, fed a preface and SETTINGS and then the input in pieces, delivering what it can (PRIORITY_UPDATE included) | `session` |
| `capsules` | Capsules read whole and in pieces (they must agree, and `max_capsule_size` holds), encode round trips; Structured Field lists, dictionaries and items (a parsed value written back parses to the same value); `Priority` parsing never fails and stays in range | `capsules` |

`harness::all(data)` runs every check (the `everything` target); `input.rs` turns
fuzz bytes into structured values (field values as raw octets, so the HPACK and
QPACK round trips must keep `obs-text` and every other octet exactly); `rng.rs` is the seeded generator. The HTTP/1 and
session checks drive a current-thread runtime of their own, so they run the same
under `cargo test` and libFuzzer.

When you find a crashing input, add it to `fuzz/corpus/` (every target directory
shares the same seed names, so a seed found by one target is tried by all) *and* as
a named test in the area's file with the RFC reasoning.

## Network in tests

Tests that need a server bind to port 0 and use loopback only. HTTP versions are
tested over an in-memory `Transport` where the transport is not the point (fast and
deterministic), and over real sockets where it is. Timeouts in tests are short and
explicit (`read_timeout: 5.0`, ...) so a hung test fails rather than waiting for the
default 30 s.

TLS tests generate certificates with `rcgen` at run time; there are no certificate
fixtures to expire.

## Reviewing and testing your own change

Testing and review are three separate steps, deliberately kept separate:

1. **Find candidates.** Read all the code, go through each part, run the server, try
   another environment (Docker, another OS). Collect as many potential problems as
   possible without judging them yet.
2. **List them**, numbered, each with how it was found and why it looks like a problem.
3. **Verify each one**: read the related code, trace the actual flow line by line,
   reproduce it, check the real behavior of related libraries or specifications.
   Report only those that hold.

A reviewer who is also the author is biased; where a separate reviewer is available
(another person or an independent agent), prefer one. A reviewer should look at the
change from several directions (correctness, security, resource use, symmetry with the
other versions and with Python and C, documentation) and report the verification
result clearly.

## Fixing a bug

1. Confirm that it is a bug (even if testing already did): reproduce it.
2. Gather what the fix needs: read the code, read the RFC.
3. Fix the root cause, keeping the existing structure and style.
4. Add a spec-based test that fails without the fix.
5. Run the whole suite and re-run by hand.
