# Testing

Automated tests are a minimum safety net, not a substitute for trying the thing. Run
the suites, then also exercise the change by hand: start the server, use curl, a
browser, another implementation.

## The suites

| Suite | Run with | Covers |
|---|---|---|
| Rust integration tests | `cargo test --all-features` | One file per area under `tests/` (`h1`, `h2`, `h3`, `quic`, `hpack`, `qpack`, `huffman`, `fields`, `compression`, `websocket`, `tls`, `server`, `client`, `streaming`, `cookies`, `types`, `responses`, `dates`, `percent`, `helpers`) |
| FFI (Rust side) | part of `cargo test` (`tests/ffi.rs`) | The ABI declared as C sees it: raw pointers throughout |
| FFI (C side) | `tests/ffi.c`, built and run by CI against the shared **and** static library | That `include/soyokaze.h` and the library agree. A declaration that drifted from the Rust side shows up here and nowhere else |
| Deterministic fuzz pass | part of `cargo test` (`tests/fuzz.rs`) | The fuzz harnesses over a fixed seed list and a seeded generator; `SOYOKAZE_FUZZ_CASES` sets the count (2000 by default) |
| Doctests | part of `cargo test` | Every example in doc comments |
| Python | `cd python && uv run pytest` | The binding, the ABI through it, parity with the crate, handle safety, streaming, WebSocket duplex |
| Doc build | `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features` | Broken intra-doc links and doc warnings fail |
| Conformance | CI only; see [ci.md](ci.md) and [docs/performance.md](../docs/performance.md) | h2spec, Autobahn, curl, nginx |
| cargo-fuzz | `cd fuzz && cargo +nightly fuzz run <target>` | `huffman`, `hpack`, `qpack`, `frames`, `everything`. Not run in CI |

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

Python tests follow the same rule: `test_rust_parity.py` takes the crate's signatures
and docs as the specification, and `test_safety.py` asserts the guarantees the bindings
make about native handles (cancel, drop, close from another task, let go: each ends in an
exception or a result, never in freed memory).

## Harness for the codecs

`tests/harness/` holds the checks shared by the integration tests and the fuzz
targets: `fields`, `huffman`, `hpack`, `qpack`, `frames`. Each `check(data)` takes
arbitrary bytes and asserts the invariants that must hold for *any* input: it never
panics, round trips where it should, and rejects what the RFC says to reject.
`harness::all(data)` runs every check; `input.rs` turns fuzz bytes into structured
values; `rng.rs` is the seeded generator.

When you find a crashing input, add it to `fuzz/corpus/` (all five target directories
share the same seed names) *and* as a named test in the area's file with the RFC
reasoning.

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
