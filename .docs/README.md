# Developer documentation

For people (and tools) who change Soyokaze. If you only want to use it, read
[docs/](../docs/README.md).

These pages record how the code is arranged and *why* it is arranged that way, so a
change can keep the reasons and not just the shape. Where a decision looked wrong
at first sight and a rejected alternative is worth knowing, it is written down.

| Page | About |
|---|---|
| [architecture.md](architecture.md) | Layers, modules, how a request travels, concurrency model |
| [conventions.md](conventions.md) | Rules the code follows: symmetry across versions, naming, configurability, the `ffi` and Python parity |
| [ffi.md](ffi.md) | The C ABI and the Python binding: how they are built and what they must keep true |
| [testing.md](testing.md) | How the test suites are organized, what a test must check, fuzzing |
| [ci.md](ci.md) | Workflows, runner queueing, Dependabot, release process |
| [security/](security/README.md) | Threats considered and what defends against each |
| [soyocurl.md](soyocurl.md) | The curl-compatible client in `crates/soyocurl`: its design and the reasons for it |
| [soyox.md](soyox.md) | The server, reverse proxy and gateway in `crates/soyox`: its design, what was rejected, and the library changes it wants |

## Getting a working tree

Requirements: Rust 1.88+ (edition 2024), CMake, a C/C++ toolchain, `clang` and
`libclang` (bindgen), Go and Perl (BoringSSL's build). On macOS, `brew install cmake go`;
on Debian/Ubuntu, `apt-get install cmake clang libclang-dev golang-go perl`.
Python work needs [uv](https://docs.astral.sh/uv/).

The first build compiles BoringSSL and takes a while; later builds do not.

```bash
cargo build                               # library (rlib, cdylib, staticlib)
cargo test --all-features                 # Rust tests, including FFI and the deterministic fuzz pass
cargo clippy --all-features               # CI runs this
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features   # CI fails on doc warnings

cargo build --lib --all-features          # the shared library the Python tests load
(cd ports/python && uv run pytest)

cc -std=c11 -Wall -Wextra -Iinclude tests/ffi.c -Ltarget/debug -lsoyokaze -o ffi-shared
LD_LIBRARY_PATH=target/debug ./ffi-shared  # DYLD_LIBRARY_PATH on macOS
```

Everything CI runs (`.github/workflows/test.yml`) can be run locally; see [ci.md](ci.md).

## Repository layout

```
src/            the crate (see architecture.md)
  ffi/          the C ABI over the crate (see ffi.md)
include/        soyokaze.h, the C declarations
ports/python/   the Python package (src/soyokaze), its tests, examples
tests/          Rust integration tests; ffi.c is the C test
benches/        the benchmark harness (benches/support) and its benchmarks
examples/       loopback servers, the conformance/bench server and client
fuzz/           cargo-fuzz targets and seed corpus (its own workspace)
.github/        workflows (callers of nercone-dev/workflows) and their scripts
docs/           documentation for users
.docs/          this directory
```

## Writing documentation

- User-facing behavior goes in `docs/`, and the reasoning behind it in `.docs/`;
  a decision that changes what a user experiences is written in both places.
- Public Rust items carry doc comments that say what the item does, what it
  returns and which errors it returns, and cite the RFC section where one
  decides the behavior. Those comments are the API reference
  (docs.rs); `docs/` links to concepts instead of repeating them.
- Do not document implementation phases or temporary work states here. Describe the
  code as it is.
- A note of the form "X is easy to get wrong" is welcome; it is the most useful kind.
