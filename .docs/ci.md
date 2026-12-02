# CI and releases

Everything lives in `.github/workflows/`; the helper scripts are in
`.github/scripts/`.

| Workflow | Runs on | Purpose |
|---|---|---|
| `test.yml` | push to `main`, pull requests, manual, and called from `release.yml` | Tests, FFI, Python, docs build, conformance, OSV-Scanner |
| `conformance.yml` | called from `test.yml`; manual | h2spec, Autobahn, curl and nginx interoperability |
| `bench.yml` | manual; called from `release.yml` | Benchmarks and load comparison against nginx |
| `release.yml` | a published GitHub release | Gate, version bump, build, package, publish |

`test.yml` takes a `profile` input (`dev` or `release`). `release.yml` calls it with
`release`, so **the release gate runs exactly the same checks, in the profile that is
shipped**. `PROFILE_DIR` maps `dev` to `debug` (Cargo writes the dev profile to
`target/debug` and others to their own name).

## `test.yml` jobs

| Job | Matrix | What it does |
|---|---|---|
| `test` | linux x86_64/aarch64, macOS x86_64/aarch64 | `cargo check`, `cargo test`, `cargo clippy` (all with `--all-features`) |
| `test-ffi` | same | Builds the library, compiles `tests/ffi.c` with `-std=c11 -Wall -Wextra` and runs it against the **shared** library, then against the **static** library (native libs found with `cargo rustc --crate-type staticlib -- --print native-static-libs`; the job fails if rustc reports none, since the link would fail obscurely) |
| `test-python` | same | Builds the library, then `uv run pytest` in `python/` |
| `test-doc` | Linux | `cargo doc --no-deps --all-features` with `RUSTDOCFLAGS=-D warnings` |
| `conformance` | | Calls `conformance.yml` |
| `osv-scanner` / `osv-scanner-pr` | | Google's OSV-Scanner (reusable workflows); the PR flavor on pull requests |

System dependencies on Linux: `cmake clang libclang-dev golang-go perl`. On macOS:
`cmake go` (Homebrew). BoringSSL needs CMake, Go and Perl; bindgen needs libclang.

## macOS runner queue

Every job that runs on the `macos-latest` runner shares one `concurrency` group,
`runner-macos-latest`, with `queue: max`. Jobs in that group therefore **run one at a
time and none is cancelled for a newer one**: later jobs wait in the queue (up to the
platform's maximum) instead of replacing each other. Other runners get a group
unique to the run and the job (`<run_id>-<job>-<index>`), so they run in parallel as
normal.

Keep this pattern in any new job that can land on `macos-latest`; a job that omits it
competes with the queued ones. The `macos-15-intel` runner is not in the group.

Workflow-level concurrency is separate: `test.yml` cancels an older run for the same
pull request/ref (`cancel-in-progress: true`), and the group names are suffixed
(`-test-`, `-bench-`) so that workflows called from `release.yml` do not share a group
with their caller (`github.workflow` is the caller's name under `workflow_call`).

## `conformance.yml`

- **h2spec** (pinned to the commit tagged v2.6.0, installed with `go install` because its
  `go.mod` declares no `/v2` suffix) against `examples/bench_server` over TLS (port
  18081) and plaintext h2c (port 18080). A JUnit report is checked by
  `ci.py h2spec`: any failure or error fails the job unless allowed by name
  (`--allow PACKAGE::CASE`). One exception exists, `http2/3.5::Sends invalid connection
  preface`, over h2c only; the reason is in [docs/performance.md](../docs/performance.md#accepted-exceptions).
- **Autobahn** (the `crossbario/autobahn-testsuite` image) against
  `examples/ws_echo_server`, with `.github/scripts/autobahn.json`. Every case except
  `12.*` and `13.*` (permessage-deflate, not implemented). `ci.py autobahn` fails unless
  every case for the agent ended `OK` or `INFORMATIONAL`, both in behavior and in how it
  closed.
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

## `bench.yml`

Linux and macOS (the supported platforms) plus Windows (x86_64 and ARM64), which is
supported only in part: its jobs have `continue-on-error`, so a Windows failure does
not fail the workflow, and results are still collected when it gets that far. Each job:

1. installs build and load tools (`nghttp2`/`h2load`, `oha`; on Windows, whatever BoringSSL's
   build needs: CMake, Perl, LLVM, and NASM on x86_64);
2. `cargo bench --all-features` with `SOYOKAZE_BENCH_FORMAT=json`;
3. builds `bench_server` and `bench_client`, starts Soyokaze and drives it with
   `.github/scripts/load.sh`;
4. on Linux and macOS, starts nginx and drives it the same way on the same runner;
5. summarizes with `ci.py bench`/`ci.py load` into the job summary and uploads the JSONL.

Nothing gates a merge: shared runners are too noisy for a fixed threshold. A benchmark
that **panics** (a regression in what it exercises) does fail the job. It takes six
runners, so it is not run on every push.

## Dependabot

`.github/dependabot.yml` lists every manifest so none is left without update notices:
the root Cargo workspace, `fuzz/`, `python/` (uv), and GitHub Actions, daily.
`boring`, `boring-sys` and `tokio-boring` are grouped in one pull request because they
are pinned to one exact version and only build together; other updates group by minor
and patch.

## Release

A release is created by publishing a GitHub release with a tag `vX.Y.Z`. `release.yml`:

1. **test**: the full `test.yml` in the `release` profile (a failure stops everything);
   **bench** runs in parallel for the record.
2. **update** (after test): sets the version from the tag in `Cargo.toml`
   and `python/pyproject.toml`, refreshes `Cargo.lock` and `uv.lock`, and commits
   "Release X.Y.Z" to `main` when anything changed. The version in the repository is
   therefore *whatever the last release said*, not a number maintained by hand.
3. **build**: `cargo build --release --lib --all-features` per platform; verifies that the
   shared (`.so`/`.dylib`), static (`.a`) and `rlib` libraries and the header exist.
4. **build-python**: builds the shared library into the package and a wheel per
   platform. Linux builds run in `manylinux_2_28` containers; macOS targets
   deployment 10.12 (x86_64) and 11.0 (arm64). The wheel is retagged with
   `wheel tags --platform-tag` for the platform.
5. **package**: assembles `soyokaze-<version>-<arch>-<os>/` with `lib/`, `include/`,
   `wheel/`, the README and the licence, and attaches `.tar.gz`, `.tar.xz`, `.zip`
   and `.7z` to the release.
6. **publish**: `cargo publish` to crates.io, and the wheels to PyPI through trusted
   publishing (`environment: pypi`, `id-token: write`; no stored PyPI token).

Secrets: `CARGO_REGISTRY_TOKEN` for crates.io. Nothing else is stored.

## Things that bite

- The first build compiles BoringSSL; CI uses `Swatinem/rust-cache` keyed per job.
- `cargo doc` runs with warnings denied, so a broken intra-doc link fails CI.
- Adding a workflow job that touches macOS: add the shared concurrency group.
- Adding an accepted h2spec exception requires writing its reason in
  `docs/performance.md`.
- The release workflow pushes a commit to `main`; do not merge to `main` while a
  release is being cut.
