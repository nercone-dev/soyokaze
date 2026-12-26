# CI and releases

The workflows in `.github/workflows/` are thin callers of the shared workflows of
[nercone-dev/workflows](https://github.com/nercone-dev/workflows) (`build.yml`, `test.yml`,
`release.yml`, `bench.yml`, `fuzz.yml`, always the latest `main`), plus `conformance.yml`, which is
particular to this crate. The helper scripts are in `.github/scripts/`. What each shared
job does, and every input, is in that repository's `docs/`; this file records how this
crate uses them.

| Workflow | Runs on | Purpose |
|---|---|---|
| `test.yml` | push to `main`, pull requests, manual, and called from `release.yml` | Shared `build.yml` and `test.yml` (Rust, feature sets, rustdoc, FFI, Python, OSV-Scanner, cargo-deny), and `conformance.yml` |
| `fuzz.yml` | weekly (Monday 03:17 UTC), manual | Shared `fuzz.yml`: a short cargo-fuzz run of every target |
| `conformance.yml` | called from `test.yml`; manual | h2spec, Autobahn, curl and nginx interoperability |
| `bench.yml` | manual, and called from `release.yml` | Shared `build.yml` and `bench.yml`: `cargo bench`, then `.github/scripts/bench.sh` |
| `release.yml` | a pushed `vX.Y.Z` tag, or a published GitHub release | Shared `build.yml`, `test.yml` in the release profile, the shared `release.yml`, then `bench.yml` |

Each of `test.yml`, `release.yml`, `bench.yml` and `conformance.yml` starts with a job `build` that calls the shared
`build.yml`, the only one that builds, and the jobs after it work on what it built (and fail without
it). The inputs that say what is built must agree with those of the jobs that use it. When
`release.yml` calls `test.yml` and `bench.yml`, or `test.yml` calls `conformance.yml`, the called
workflow's own `build` is skipped (`prebuilt`, `true` by default under `workflow_call`): the
caller's Build serves it. `release.yml` calls `test.yml`
with `profile: release`, so **the release gate runs exactly the same checks, in the profile that is
shipped**.

## `test.yml`

All jobs run on linux x86_64/aarch64 and macOS x86_64/aarch64 unless noted.

| Shared job | What it does here |
|---|---|
| `test-rust` | `cargo clippy --workspace --all-targets --locked --all-features -- -D warnings` and `cargo test --workspace --locked --all-features`. `cargo fmt --check` is off (`rust-fmt: false`): the sources are not formatted with `cargo fmt` yet. |
| `build-rust-docs` (of the Build) | `cargo doc --workspace --no-deps --all-features` with `RUSTDOCFLAGS=-D warnings` (Linux x86_64) |
| `test-ffi` | Builds the library, compiles `tests/ffi.c` with `-std=c11 -Wall -Wextra` and runs it against the **shared** library, then against the **static** library (native libs found with `cargo rustc --crate-type staticlib -- --print native-static-libs`; the job fails if rustc reports none, since the link would fail obscurely) |
| `test-python` | Builds the library (`python-native: true`), then in `ports/python/`: `uv lock --check`, `uv run pytest` (Python 3.10 to 3.15). The wheel is built by the Build of a release only |
| `test-osv` | OSV-Scanner over the repository |

| `test-rust-features` | For each of no feature, `tls`, `http3`, `gzip`, `deflate`, `brotli`, `zstd` and `full` alone (`rust-feature-sets`, Linux x86_64, one after another): `cargo check --lib --no-default-features --features F`, then `cargo clippy --all-targets ... -- -D warnings` and `cargo test` with the same features |
| `test-codeql` | CodeQL for `actions`, `c-cpp`, `python` and `rust` (build mode `none`), with `tests` and `ports/python/tests` left out. It replaces GitHub's default setup, which has to stay off while this runs, because the default setup cannot exclude paths and the public test vectors and dummy credentials in `tests/` raised alerts that came back with every new test |
| `test-rust-deny` | `cargo deny --all-features --locked check` through `EmbarkStudios/cargo-deny-action@v2`, configured by `deny.toml`: RustSec advisories (vulnerable, unsound and unmaintained crates), licenses (an allow-list of those the graph uses today, all compatible with MIT), bans (wildcard requirements denied; duplicate versions only warned), and sources (crates.io only) |
| `test-rust-miri` | `cargo miri test -p soyokaze --test fields` on the nightly toolchain: the C interface of the fields under Miri. Most other tests call into BoringSSL or the operating system, which Miri cannot run |

The feature sets are checked because the other jobs build with `--all-features`, where a
`#[cfg]` that is wrong for a smaller build never shows. `cargo check --lib` comes
first and alone because a dev-dependency (tokio with `rt-multi-thread`) is unified
into every test build, which would hide a library that forgot to ask for it. Targets
that need more than the build has carry `required-features` in `Cargo.toml`, so they
are skipped rather than failing; `tests/features.rs` has no requirement and checks,
in every build, that what is left out is refused as `Error::Invalid`. It runs on one
platform only: the features select code, not platform behavior, and the other jobs
already cover every platform with everything built.

Both began here as jobs of this repository and moved into the shared workflows, with
`fuzz.yml`, once other repositories needed them; the reasons that apply to every
repository are in nercone-dev/workflows' `.docs/design.md`.

cargo-deny rather than cargo-audit: OSV-Scanner already reports known
vulnerabilities from the lock file, so a second advisory-only scanner would add
little; cargo-deny also reads RustSec's unsound and unmaintained notices, and
checks licenses and sources, which nothing else does. An advisory that does not
apply is ignored in `deny.toml` by its ID with the reason, never by switching a
whole kind off. A dependency under a license not on the list fails the job until
someone has read the license and added it.

System dependencies on Linux: `cmake clang libclang-dev golang-go perl`. On macOS:
`cmake go` (Homebrew). BoringSSL needs CMake, Go and Perl; bindgen needs libclang.

The macOS runner queue (every job on `macos-latest` runs one at a time, queued rather
than cancelled) is part of the shared workflows; see nercone-dev/workflows,
`.docs/design.md`. `test.yml` itself cancels an older run for the same pull request or
ref (`cancel-in-progress: true`); its group name is suffixed with `-test-` so that it
does not share a group with `release.yml`, which calls it (`github.workflow` is the
caller's name under `workflow_call`).

### Linux RISC-V 64

`riscv64-linux` is in the Build and `test-rust` of `test.yml`, and in the Build of
`release.yml`. The shared workflows cross-compile it on an x86_64
runner and run the tests under QEMU user-mode emulation (nercone-dev/workflows,
`docs/platforms.md`), so a timing failure that appears only there may come from the
emulator. They offer no Python, C ABI tests, Docker or benchmarks for a cross-built
platform: there is no riscv64 wheel, and its release archive has no `wheel/` (the
`?python/*.whl` line of `package-layout`). BoringSSL is C++, so the cross build needs
`g++-riscv64-linux-gnu`, and the tests that start a built binary themselves need
`QEMU_LD_PREFIX` and the binfmt_misc registration; the shared `actions/cross` provides
all three.

## `conformance.yml`

It builds nothing itself: each job unpacks the `build-rust-PLATFORM` artifact of the Build and
runs the example binaries in it, so it checks what the other test jobs check, in the same profile:
`dev` on pushes, pull requests and manual runs, `release` under `release.yml`. A manual run makes
its own Build, on the two platforms used here. Considered and rejected: building the examples in
`release` in each job regardless, as before, which compiled BoringSSL again in every job and
checked a build other than the one under test.

- **h2spec** (pinned to the commit tagged v2.6.0, installed with `go install` because its
  `go.mod` declares no `/v2` suffix) against `examples/bench_server` over TLS (port
  18081) and plaintext h2c (port 18080). A JUnit report is checked by
  `ci.py h2spec`: any failure or error fails the job unless allowed by name
  (`--allow PACKAGE::CASE`). One exception exists, `http2/3.5::Sends invalid connection
  preface`, over h2c only; the reason is in [docs/performance.md](../docs/performance.md#accepted-exceptions).
- **Autobahn** (the `crossbario/autobahn-testsuite` image) against
  `examples/ws_echo_server`, with `.github/scripts/autobahn.json`. Every case except
  `13.3.*` and `13.5.*`, whose permessage-deflate offers carry only
  `server_max_window_bits=9`: a window `flate2`'s codec cannot keep to, so the server
  declines them (`src/websocket/deflate.rs`) and the cases, which expect compression,
  cannot pass. The `12.*` cases send up to 1000 messages of up to 128 KiB each, and
  they are what found that miniz_oxide (`flate2`'s backend at the time) can return from
  a sync flush before finishing it, after a call that filled the output buffer
  (`MessageDeflater::compress` explains the rule it follows). `ci.py autobahn` fails unless
  every case for the agent ended `OK` or `INFORMATIONAL`, both in behavior and in how it
  closed. The client runs with `PYPY_GC_NURSERY=4MB`: `wstest` is PyPy, which sizes its GC
  nursery from the runner's CPU cache, and on a cache-heavy CPU the nursery grows past
  200 MB, the collector hardly runs, and the `12.*`/`13.*` compression cases push a whole
  run over 8 GiB until the runner kills it (exit 137); capping the nursery at 4 MB keeps
  the collector running on every runner
  ([crossbario/autobahn-testsuite#171](https://github.com/crossbario/autobahn-testsuite/issues/171)).
- **Interop** on Linux x86_64 and macOS aarch64: curl against Soyokaze (HTTP/1.1, h2c,
  HTTP/2, and HTTP/3 where curl supports it; Homebrew's curl does, the system one does
  not), then Soyokaze's own client (`examples/bench_client`) against nginx over
  HTTP/1.1, HTTP/2 and HTTP/3. nginx is `nginx:mainline` in Docker on Linux and Homebrew's
  on macOS, configured by `.github/scripts/nginx.conf` with the same certificate the
  example server generated.

`ci.py` is standard-library only and Python 3.8 compatible, since it runs on whatever
interpreter a runner has. Subcommands: `wait URL`, `h2spec REPORT [--allow ...]`,
`autobahn INDEX AGENT`, `bench JSONL TITLE`, `load JSONL TITLE`. Run python with `-I`
(isolated), as the workflows do.

## `fuzz.yml`

The shared `fuzz.yml` runs each cargo-fuzz target in `fuzz/` (see
[testing.md](testing.md); every binary target of the crate, so a new one needs no change
here) on its own Linux x86_64 job with the nightly toolchain for 120 s (the `seconds` input of a manual run
changes that), starting from its directory in `fuzz/corpus/`. A crash fails that
target's job and uploads `fuzz/artifacts/<target>` as the artifact `fuzz-rust-<target>`;
add the input to the corpus and as a named test, as testing.md says.

It is scheduled rather than run on pull requests: a fuzz run explores new inputs, so
it would fail a pull request over a bug the pull request did not bring, and it needs
minutes per target to be worth anything. The fixed seeds and a seeded generator run
on every push as part of `cargo test` (`tests/fuzz.rs`), which is the deterministic
half of the same harnesses.

## `bench.yml`

Linux and macOS, on x86_64 and AArch64 (not RISC-V 64, which has no native runner). The
shared `bench-rust` job installs BoringSSL's build tools, runs `cargo bench --locked --all-features` with `SOYOKAZE_BENCH_FORMAT=json`, and
then runs `.github/scripts/bench.sh`, which:

1. summarizes the benchmarks with `ci.py bench` into the job summary;
2. installs the load tools (`nghttp2`/`h2load`, `oha`; nginx on macOS);
3. builds `bench_server` and `bench_client`, starts Soyokaze and drives it with
   `.github/scripts/load.sh`;
4. starts nginx and drives it the same way on the same runner;
5. summarizes with `ci.py load`; the JSONL files and the server log are uploaded.

Nothing gates a merge: shared runners are too noisy for a fixed threshold. A benchmark
that **panics** (a regression in what it exercises) does fail the job. It takes four
runners, so it is not run on every push; it runs by hand and at the end of a release.

## Dependabot

`.github/dependabot.yml` lists every manifest so none is left without update notices:
the root Cargo workspace, `fuzz/`, `ports/python/` (uv), and GitHub Actions, daily.
`boring`, `boring-sys` and `tokio-boring` are grouped in one pull request because they
are pinned to one exact version and only build together; other updates group by minor
and patch.

The `fuzz/` entry ignores those three packages. `fuzz/` depends on the root crate by
path, so Dependabot follows the path and edits the root `Cargo.toml` from that entry too,
but without the group: it opened one pull request per package (`boring` alone to 5.7.2),
and the exact pins then could not resolve (`boring 5.7.2` needs `boring-sys ^5.7.2`).
Every one of those pull requests failed in all jobs. The failure was in the pull
request, not in the workflows. Considered and rejected: copying the `boring` group
into the `fuzz/` entry, which would open a second pull request for the same change.

## Release

A release starts when a `vX.Y.Z` tag is pushed or a GitHub release with such a tag is
published. Publishing a release with a new tag sends both events; the Build of the run for the push
sees that the release is already published and builds nothing, and the tests and the release are
skipped with it. The same happens for a prerelease. `release.yml`:

1. **build**: writes the version of the tag into `Cargo.toml`, the `Cargo.toml` of `soyocurl` and
   `soyox` (and their `version` of the path dependency on `soyokaze`) and
   `ports/python/pyproject.toml`, and refreshes `Cargo.lock` and `uv.lock`, without committing
   anything; then builds, from these sources:
   - the workspace and its tests in the `release` profile, on every platform;
   - the libraries (`cargo build --release --all-features --lib`) per platform; each of the shared
     (`.so`/`.dylib`), static (`.a`) and `rlib` libraries must exist;
   - a wheel per native platform with the shared library in it. Linux libraries are compiled in
     `manylinux_2_28` containers; macOS targets deployment 10.12 (x86_64) and 11.0 (arm64). The wheel
     is retagged with `wheel tags --platform-tag` for the platform;
   - the documentation, and the crates from their packages (`cargo publish --dry-run --workspace`).
2. **test**: the full `test.yml` in the `release` profile, on that Build (a failure stops everything).
3. **version**: commits "Release vX.Y.Z" to `main` when anything changed and moves the tag onto that
   commit. The tag must be at the tip of `main`. The version in the repository is therefore
   *whatever the last release said*, not a number maintained by hand.
4. **publish-rust** and **publish-python**: `cargo publish --workspace` to crates.io (`soyokaze`,
   then `soyocurl` and `soyox`, which depend on it, each with a `version` next to its `path`) and the
   wheels to PyPI with API tokens. A version that is already published is skipped, so a
   second run for the same release does no harm.
5. **package**: assembles `soyokaze-<version>-<arch>-<os>/` with `lib/`, `include/`,
   `wheel/`, the README and the licence, and attaches `.tar.gz`, `.tar.xz`, `.zip`
   and `.7z`, the documentation as `soyokaze-<version>-rustdoc` archives, and `SHA256SUMS` to the
   release (created when the run is for a pushed tag).
6. **bench**: `bench.yml`, for the record.

Secrets: `CRATES_IO_API_TOKEN` (crates.io) and `PYPI_API_TOKEN` (PyPI). PyPI's trusted
publishing does not support publishing from a reusable workflow, so both registries are
published to with API tokens.

## Things that bite

- The first build compiles BoringSSL; the Build does it once per platform, and
  `Swatinem/rust-cache` keeps it warm for the next run's Build. `fuzz.yml` is not part of the
  Build.
- rustdoc runs on Linux, so an intra-doc link to an item that exists on macOS only
  (`PlatformRoots::keychain`) is broken there even when a macOS `cargo doc` passes.
- `cargo doc` and `cargo clippy` run with warnings denied, so a broken intra-doc link
  or a new lint fails CI.
- A job added to `conformance.yml` that touches macOS: add the shared concurrency group
  (`runner-macos-latest`, `queue: max`).
- Adding an accepted h2spec exception requires writing its reason in
  `docs/performance.md`.
- The release workflow pushes a commit to `main`; do not merge to `main` while a
  release is being cut.
- `ports/python/src/soyokaze/ffi.py` looks for the library in `ports/python/target`
  and the root `target` only when it recognises the checkout around it
  (`Library.checkout`: `Cargo.toml`, `include/soyokaze.h` and
  `ports/python/pyproject.toml` at the places the layout puts them); moving the
  package again means changing that check.
