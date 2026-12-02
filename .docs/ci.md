# CI: conformance and benchmarks

What the workflows under `.github/workflows/` run beyond `cargo test`, and why
they are built the way they are.

## Workflows

| Workflow | When | What |
|---|---|---|
| `test.yml` | push to `main`, pull requests, by hand; called by `release.yml` | tests, FFI, Python, docs, `conformance.yml` and OSV-Scanner |
| `release.yml` | a published release | `test.yml` and `bench.yml`, before anything is built or published |
| `conformance.yml` | called by `test.yml`; by hand | h2spec, Autobahn, interoperability |
| `bench.yml` | by hand; called by `release.yml` | `cargo bench` and load runs on six platforms |

## Reusable workflows

`test.yml`, `conformance.yml` and `bench.yml` are reusable (`workflow_call`),
and `release.yml` calls `test.yml` and `bench.yml` rather than carrying its
own copies of their jobs. Until 2026-12 `release.yml` repeated every job of
`test.yml`, which let the two drift apart.

- `test.yml` takes a `profile` input (`dev` by default). `release.yml` passes
  `release`, so the release gate tests the optimised build that is shipped,
  as it did before. Steps use `--profile "$PROFILE"` and read build output
  from `target/$PROFILE_DIR` (Cargo writes the `dev` profile to
  `target/debug` and any other profile to its own name).
- `cargo doc` runs with `RUSTDOCFLAGS=-D warnings` on every run, not only on
  releases as before: a warning that would block a release is better found on
  the pull request that adds it.
- In a called workflow `github.workflow` is the *caller's* name, so
  `test.yml` and `bench.yml` called from the same release run would have
  shared their workflow-level concurrency group and cancelled each other.
  Their groups carry `-test-` and `-bench-` to keep them apart.
- `release.yml`'s `update` job needs both `test` and `bench`. Benchmarks have
  no threshold, but one that panics is a regression and blocks the release;
  the Windows jobs keep `continue-on-error` and do not.

## Conformance (`conformance.yml`)

A reusable workflow (`workflow_call`), so the pull request checks and the
release gate run exactly the same thing.

- **h2spec** (HTTP/2, HPACK) against `examples/bench_server.rs`, over TLS and
  over h2c. Results are read from h2spec's JUnit report by
  `.github/scripts/ci.py h2spec`, which fails on any failure *or error* (h2spec
  records a connection that ends early as `<error>`, not `<failure>`) not
  allowed by name. One case is allowed, and only on h2c: the plaintext port
  also serves HTTP/1.1, so h2spec's invalid preface, which does not begin like
  HTTP/2's, is a malformed HTTP/1.1 request there (nginx answers the same way).
  `bench_server`'s handler reads the whole request before it answers. Without
  that, a stream the library hands over at HEADERS is answered at once, and
  any h2spec case that sends a bad frame behind an unfinished request (a
  second HEADERS, DATA after RST_STREAM, bad trailers, a wrong
  `content-length`, a WINDOW_UPDATE overflow) races its own response: the
  server is right to answer, but h2spec reads the response as the missing
  error. Which cases lost the race changed from run to run (up to five a
  run), and a loaded runner made it worse. Waiting for the request removes the
  race instead of allowing the cases by name, which would also hide a server
  that really stopped rejecting them.
- **Autobahn testsuite** (WebSocket, `fuzzingclient`) against
  `examples/ws_echo_server.rs`, in Docker with host networking, every case but
  12.* and 13.* (permessage-deflate, which the crate does not implement).
  `ci.py autobahn` fails unless every case ends OK or INFORMATIONAL, in
  behaviour and in how it closed — NON-STRICT included, since the crate passes
  strictly today and a regression to non-strict is worth knowing about.
- **Interoperability**, on Linux x86_64 and macOS AArch64: curl against
  soyokaze over HTTP/1.1, h2c, HTTP/2 and, where curl has it (Homebrew's on
  macOS), HTTP/3, each checked against the certificate rather than with `-k`;
  and soyokaze's client (`examples/bench_client.rs`) against nginx over
  HTTP/1.1, HTTP/2 and HTTP/3. The second direction is the one that found the
  QUIC dial stalling on an unanswered address (fixed with Happy Eyeballs), so
  it stays.

## Benchmarks (`bench.yml`)

Six jobs: Linux, macOS and Windows, each on x86_64 and AArch64 (GitHub's
`ubuntu-latest`, `ubuntu-24.04-arm`, `macos-15-intel`, `macos-latest`,
`windows-latest`, `windows-11-arm`). Each runs:

1. `cargo bench` with `SOYOKAZE_BENCH_FORMAT=json`, written to the job
   summary (`ci.py bench`) and kept as an artifact.
2. `examples/bench_server.rs` under load from `.github/scripts/load.sh`:
   h2load and oha where installed (Linux, macOS), and this crate's own client
   everywhere, including HTTP/3.
3. On Linux and macOS, the same load against nginx on the same runner
   (`.github/scripts/nginx.conf`), for a comparison measured the same way.

Linux and macOS are the supported platforms. Windows is supported only in
part, so its two jobs run with `continue-on-error` (the matrix's
`experimental` flag) and are labelled "[partial support]": a Windows failure
is reported on its job but does not fail the workflow, and the summary and
artifact steps still run (`if: always()`) so whatever it measured is kept.

Nothing here gates a merge. Shared runners vary run to run by more than the
differences worth catching, so a fixed threshold would either never fire or
fire at random; the numbers are for reading and for comparing over time. What
does fail the job is a benchmark that panics: benchmarks exercise real code
paths, and one breaking is a regression (it is how the QPACK benchmarks that
still assumed a 4096-octet starting table were found).

Measurement times are short by default (`SOYOKAZE_BENCH_TIME=0.2`,
`LOAD_TIME=5`) to keep six jobs affordable; `workflow_dispatch` and
`workflow_call` take longer ones (`bench_time`, `load_time`).

`bench.yml` runs only by hand and from `release.yml`. Until 2026-12 it also
ran on every push to `main` and weekly; that spent six runners (and the one
`macos-latest`) per push on numbers that gate nothing, so it was cut back to
the points where the numbers are read: before a release and on request.

## Platform notes

- **Windows** is a partial port, not a supported platform: it is built and
  benchmarked so that it does not rot, but nothing guarantees it works, and a
  failure there does not fail CI. It has no Unix domain sockets and no
  `SO_REUSEPORT`. The crate builds there with `Port::UDS` refusing to open (`ErrorKind::Unsupported`),
  `libc` only a Unix dependency, and every worker of `Server::run` sharing one
  TCP socket. A QUIC port runs on one worker there, since QUIC connection
  state lives on the worker that owns the socket.
  `soyokaze_raw_socket_descriptor` returns -1, a Windows socket being a 64-bit
  handle rather than a descriptor. BoringSSL needs CMake, Perl, LLVM (for
  bindgen) and, on x86_64, NASM; the job installs whichever the image lacks.
- **nginx with HTTP/3** comes from the `nginx:mainline` Docker image on Linux
  (Ubuntu's package predates QUIC support) and from Homebrew on macOS.
- **Tools are built from source where practical**: h2spec through
  `go install` at a pinned tag, oha through `cargo install --locked` on Linux
  and Homebrew on macOS, rather than downloading release binaries.

## macOS runner queue

GitHub runs at most one `macos-latest` job at a time for this account, and a
job that waits for that runner for more than about 30 minutes is canceled. Up
to ten jobs asked for `macos-latest` after a release: three in `test.yml`,
one in `conformance.yml` and one in `bench.yml` from the push of the
`Release X.Y.Z` commit, plus five in `release.yml`. (Since 2026-12 `bench.yml`
no longer runs on pushes, and `release.yml`'s test jobs are `test.yml`'s, but
a release still asks for the runner from two runs at once.) So whenever the job that got the runner
took longer than 30 minutes, the ones behind it were canceled and the run
failed. Re-running the failed jobs by hand after the others had finished got
it through.

Every job that may run on `macos-latest` therefore carries a job-level
`concurrency` block:

```yaml
concurrency:
  group: ${{ matrix.runner == 'macos-latest' && 'runner-macos-latest' || format('{0}-<job>-{1}', github.run_id, strategy.job-index) }}
  queue: max
```

- On `macos-latest`, every such job in the repository shares the group
  `runner-macos-latest`. With `queue: max`, up to 100 jobs wait there in
  order (FIFO) instead of only one, the default `queue: single`. A job waiting
  on a concurrency group has not asked for a runner yet, so it cannot hit the
  runner queue's time limit. Only one asks at a time, and it gets the runner
  once the previous job is done.
- Other matrix entries get a group of their own (run ID, job ID and matrix
  index), which never waits. The job ID is written out because
  `conformance.yml` runs inside the same run as its caller.
- `queue: max` cannot be combined with `cancel-in-progress: true`, and is not
  meant to be. The workflow-level groups in `test.yml` and `bench.yml` still
  cancel a superseded run, and that cancels its waiting jobs along with it.
- `matrix` is available in `jobs.<job_id>.concurrency` but not in
  `jobs.<job_id>.if` or in workflow-level `concurrency`. That is why the
  condition lives in the group name.

When adding a job that runs on `macos-latest`, give it the same block, or its
wait for the runner can time out again.

Limits:

- Concurrency groups belong to one repository. Another repository of the
  same account using `macos-latest` can still hold the runner for more than
  30 minutes and cancel a job here.
- `macos-15-intel` is not grouped, since its limit has not been a problem.
  If it becomes one, add `matrix.runner == 'macos-15-intel'` the same way.

Considered and not used:

- **Re-running failed jobs automatically** (a `workflow_run` workflow calling
  `gh run rerun --failed`). It treats the symptom, needs `actions: write`,
  and has to tell a queue timeout apart from a real failure.
- **Moving all macOS work into one job.** The workflows start independently
  (push, pull request, release, by hand), so they would still compete for the runner, and
  the jobs would lose their separate results.

## Dependabot (`dependabot.yml`)

Version updates cover every manifest: the crate (`/`), the fuzz crate
(`/fuzz`), the Python package (`/python`, uv) and the workflows
(`github-actions`). Before 2026-12 only `/` was listed, so the Python lock and
the actions went without notices.

Minor and patch updates are grouped into one pull request per ecosystem, and
major updates come one per dependency, since those are the ones that need a
look. The reason is Dependabot's open pull request limit (5 by default): once
five of its pull requests are open, every later job fails with "Dependabot
cannot open any more pull requests". That error shows only under Insights →
Dependency graph → Dependabot → Recent update jobs, not as an Actions run. It
also means that pull requests already superseded on `main` are neither closed
nor rebased. From 2026-10 to 2026-12 five stale pull requests (#8–#12) blocked
every update this way.

`boring`, `boring-sys` and `tokio-boring` have their own group. They are pinned
to one exact version (`=x.y.z`) and only build together, so a pull request for
one alone cannot resolve ("Requirements to unlock update_not_possible" in the
job log). Do not answer their pull requests with `@dependabot ignore this major
version`: on an `=` requirement it was recorded as ignoring the *current*
major version (`< 5, > 4.22.0`), not the proposed one. To skip a version, add
an `ignore` entry to `dependabot.yml` instead, where it can be read and
reviewed.

Advisories in transitive dependencies are reported by OSV-Scanner (`test.yml`,
and so `release.yml`) to Code Scanning, not by Dependabot alerts.

## Considered and not done

- **One workflow for conformance and benchmarks.** Conformance has a pass or
  fail answer and belongs in every pull request; benchmarks are expensive and
  have none. Kept apart.
- **Benchmarks on pushes and pull requests.** Six runners per push, and
  numbers that do not gate anything; the release run and a manual trigger
  cover it.
- **Autobahn on macOS.** GitHub's macOS runners have no Docker.
- **Windows as a supported platform.** The crate's own Unix-only parts
  (Unix sockets, the race-free socket placement in `PrivateDirectory`) have no
  Windows counterpart yet, the FFI's descriptor accessor cannot carry a
  Windows socket, and neither the tests nor the FFI and Python suites run
  there. Until they do, Windows stays partial.
- **nginx on Windows.** Its Windows build has no QUIC, and the Windows port is
  documented by nginx as not performance-tuned, so the comparison would not
  mean the same thing; Windows runs soyokaze's own load only.
