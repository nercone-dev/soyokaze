# Architecture

How the crate is laid out, and the rules that keep it that way. The crate-level
documentation in `src/lib.rs` gives the same picture with links into the API.

## Layers

Each layer uses only the ones below it, and drives them exactly the way an
outside caller would. Each module is a library for its own concern and nothing
else.

| Layer | Modules | Holds |
|---|---|---|
| Entry points | `api::client`, `api::server`, `api::gate`, `api::cluster`, `api::common` | `Client`, `Server`, admission control, multi-worker servers |
| Connections | `protocol::h1`, `protocol::h2`, `protocol::h3`, `protocol::base`, `protocol::common`, `protocol::quic`, `protocol::handler` | One connection type per version, the traits they implement, QUIC, and turning an accepted transport into a connection |
| Wire formats | `protocol::h2::frames`, `protocol::h3::frames` | Encoding and decoding frames, knowing nothing of connections |
| Vocabulary | `models`, `tls`, `cookies`, `hsts`, `responses`, `finalizer`, `websocket`, `errors` | `Message`, `Headers`, `Version`, `Port`, `Limits`; TLS contexts; one message-level concern each |
| Codecs | `helpers::*` | Huffman, HPACK, QPACK, content codings, Base64, SHA-1, Punycode, text and scanning utilities |

`helpers` knows nothing about connections or transports. `protocol::*::frames`
knows nothing about connections, the same way `helpers::hpack` and
`helpers::qpack` know nothing about the frames that carry them.

## Symmetry

Pieces that come in pairs share one shape, so either can stand in for the
other wherever the protocol allows:

- **Versions.** `H1Connection`, `H2Connection` and `H3Connection` all implement
  `protocol::base::Connection`; code written against the trait, or against
  `AnyConnection`, works over every version. A handler receives an
  `AnyConnection`.
- **Transports.** `protocol::quic` is QUIC's counterpart of
  `protocol::base::Transport`, and `protocol::handler` bridges each transport
  into a connection the same way.
- **Client and server, request and response, encoder and decoder** mirror each
  other in naming and structure.

Nothing keys on a version where the transport is the real question: a `Port`
carries whichever versions run over its transport (`Port::carries`), so a new
version that runs over QUIC or over a stream slots in without touching
routing. Where a version must be named, it is checked explicitly and anything
else is refused: QUIC is never assumed to mean HTTP/3.

## Adding a version

A version that runs over QUIC is added in `Negotiation::assemble_quic` (server)
and `Client::dial_quic` (client), the only two places a version becomes a
QUIC worker. One over a stream transport is added in `Client::assemble` and
its server counterparts `Negotiation::assemble` and
`Negotiation::assemble_plain`. The connection type implements
`protocol::base::Connection`, and its limits type converts from `Limits`.

## The C ABI and the Python bindings

`src/ffi/` wraps the crate in `extern "C"` functions prefixed `soyokaze_`,
declared in `include/soyokaze.h`. Its modules mirror the crate's
(`ffi::models`, `ffi::api::server`, `ffi::helpers::hpack`, ...). An
`ffi::Runtime` turns the async surface into blocking calls.

`python/src/soyokaze/` calls that ABI through `ctypes`, exactly as a C caller
would, and mirrors the crate's modules again. `soyokaze.ffi` declares every
symbol; `soyokaze.runtime` runs blocking calls on worker threads so the
bindings can be async.

So one feature usually touches three places: the crate, `src/ffi/` together
with `include/soyokaze.h`, and `python/src/soyokaze/`. Keep them in step.

The memory-safety rules of the ABI, and why they are what they are, are in
`security/ffi.md`.

## Tests, benchmarks and fuzzing

| Directory | Contents |
|---|---|
| `tests/` | Integration tests, one file per module (`h1.rs`, `hpack.rs`, `cookies.rs`, ...); `tests/harness/` holds shared generators and the input model used by `tests/fuzz.rs` |
| `tests/ffi.c`, `tests/ffi.rs` | The C ABI, exercised from C and from Rust |
| `python/tests/` | The Python bindings, with pytest |
| `benches/` | Benchmarks, with `harness = false`; `benches/support/` holds the measuring, allocation-counting and reporting code |
| `fuzz/` | cargo-fuzz targets (`everything`, `frames`, `hpack`, `huffman`, `qpack`) and their corpora |
| `examples/` | Loopback examples in Rust, C and Python, and the programs used for benchmark and conformance runs |

Tests check the RFC text, not the current behaviour: a test is derived from
the specification even when the implementation is believed to follow it.
