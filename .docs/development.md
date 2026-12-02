# Development

How to build, test, benchmark and release the crate. The toolchain needed is in
[`docs/getting-started.md`](../docs/getting-started.md#requirements).

## Tests

All three surfaces have their own tests, and CI (`test.yml`) runs every one of
them on Linux and macOS, x86_64 and AArch64.

Rust:

```bash
cargo test --all-features
```

```bash
cargo clippy --all-features
```

C, against the shared library and against the static library (`release.yml`
runs `test.yml` with the `release` profile, so these run again optimised):

```bash
cargo build --lib
cc -std=c11 -Wall -Wextra -Iinclude tests/ffi.c -Ltarget/debug -lsoyokaze -o ffi-test
LD_LIBRARY_PATH=target/debug ./ffi-test  # DYLD_LIBRARY_PATH=target/debug on macOS
```

```bash
cc -std=c11 -Wall -Wextra -Iinclude tests/ffi.c target/debug/libsoyokaze.a \
    $(cargo rustc --lib --crate-type staticlib -- --print native-static-libs 2>&1 | sed -n 's/^note: native-static-libs: //p' | tail -n1) -o ffi-test
./ffi-test
```

Python, after `cargo build --lib` (the bindings find the library under
`target/` when run from the repository):

```bash
cd python
uv run pytest
```

API documentation, which CI builds to catch broken links:

```bash
cargo doc --no-deps --all-features
```

Tests are written from the specification, not from the current behaviour; see
[architecture](architecture.md#tests-benchmarks-and-fuzzing).

## Benchmarks

```bash
cargo bench
```

Each bench target can be run alone, and filtered by group name:

| Target | Measures |
|---|---|
| `codecs` | Codecs: Huffman, HPACK, QPACK, content codings |
| `types` | `Message`, `Headers`, `URL` and friends |
| `versions` | One connection per version, over an in-memory transport |
| `websocket` | WebSocket framing and messages |
| `security` | The cost of the hardening checks |
| `api` | `Client`, `Server` and the admission gate |
| `allocations` | Allocations per request cycle |
| `concurrency` | Contention between threads (`SOYOKAZE_BENCH_THREADS`) |
| `load` | A real server over loopback (`SOYOKAZE_LOAD_TIME`, `SOYOKAZE_LOAD_SCALE`) |

```bash
cargo bench --bench codecs -- hpack qpack
```

Load and conformance runs against a separate server process, and the comparison
with nginx, are described in [`docs/performance.md`](../docs/performance.md):

```bash
cargo run --release --example bench_server -- 8080 4 13 /tmp/bench
```

```bash
cargo run --release --example bench_client -- https://localhost:8081/ 3 16 8 /tmp/bench/cert.pem
```

```bash
cargo run --release --example ws_echo_server -- 9001
```

## Fuzzing

Needs nightly Rust and [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz).
Targets: `everything`, `frames`, `hpack`, `huffman`, `qpack`.

```bash
cargo +nightly fuzz run everything
```

`tests/fuzz.rs` is a stable-Rust counterpart that runs seeded random inputs
through the same decoders on every `cargo test`; `SOYOKAZE_FUZZ_CASES` sets how
many (2000 by default).

## CI

The workflows and the reasons behind them are in [ci.md](ci.md).

## Releasing

A release is made by publishing a GitHub release whose tag is the version
(`vX.Y.Z` or `X.Y.Z`). `release.yml` then:

1. runs `test.yml` (the full test suite and `conformance.yml`) with the
   `release` profile, and `bench.yml`;
2. writes the version into `Cargo.toml` and `python/pyproject.toml`, refreshes
   both lock files, and pushes a `Release X.Y.Z` commit to `main`;
3. builds the library and the Python wheels for each platform, and attaches the
   library archives to the GitHub release;
4. publishes the crate to crates.io and the package to PyPI.

So the version in `Cargo.toml` is not bumped by hand.

## Documentation

- `docs/` is for people using the library: how to use it, and what it does on
  its own. Write it as the current behaviour, not as a list of changes.
- `.docs/` is for people working on it: the architecture, why each decision was
  made, what was considered and rejected, and [open issues](open-issues.md).
- The API reference is the doc comments in the source, published on docs.rs.

When a change affects users, update `docs/` as well as the note in `.docs/`.
