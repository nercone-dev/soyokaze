# Architecture

How the crate is laid out, and the rules that keep it that way. The crate-level
documentation in `src/lib.rs` gives the same picture with links into the API.

## Layers

Each layer uses only the ones below it, and drives them exactly the way an
outside caller would. Each module is a library for its own concern and nothing
else.

| Layer | Modules | Holds |
|---|---|---|
| Entry points | `api::client`, `api::server`, `api::gate`, `api::cluster`, `api::common` | `Client`, `Server`, `Handler`, admission control, multi-worker servers |
| Application vocabulary | `types` (`Request`, `Response`), `responses` | What a handler and a client work with, converted to and from `Message` at the boundary; see [api.md](api.md) |
| Connections | `versions::h1`, `versions::h2`, `versions::h3`, `versions::connection`, `versions::common`, `versions::quic`, `versions::negotiation` | One connection type per version, the traits they implement, QUIC, and turning an accepted transport into a connection |
| Wire formats | `versions::h2::frames`, `versions::h3::frames` | Encoding and decoding frames, knowing nothing of connections |
| Vocabulary | `types`, `body`, `tls`, `cookies`, `hsts`, `responses`, `finalizer`, `websocket`, `errors` | `Message`, `Headers`, `Version`, `Port`, `Limits`; bodies arriving from a peer; TLS contexts; one message-level concern each |
| Codecs | `codecs::*` | Huffman, HPACK, QPACK, content codings, Base64, percent-encoding, Punycode, HTTP dates |
| Helpers | `helpers::*` | Text, scanning, synchronisation utilities, SHA-1 |

`codecs` and `helpers` know nothing about connections or transports. `versions::*::frames`
knows nothing about connections, the same way `codecs::hpack` and
`codecs::qpack` know nothing about the frames that carry them.

The module names say what each layer holds: `types` is the vocabulary every
other layer is written in (it was `models`, a name that said nothing about
what it held), `versions` holds one module per HTTP version (it was
`protocol`, which collided with the WebSocket and `:protocol` senses of the
word everywhere), and the old `helpers` was split into `codecs` — formats with
an encoder and a decoder — and `helpers`, the small pieces that are not.

## Connections and their tasks

A multiplexed connection is driven by a task of its own, and what the rest of
the crate holds is a cheap `Clone` handle (see [streaming.md](streaming.md)):

- `H2Session` is the HTTP/2 protocol with no transport and nothing that
  waits; `H2Driver` owns the transport and runs it; `H2Connection` is the
  handle.
- `H3Session` and `H3Worker` run inside the callbacks of the connection's
  `QUICDriver` (see [quic.md](quic.md)); `H3Connection` is the handle.
- `H1Connection` is driven by its caller, since HTTP/1.1 carries one exchange
  at a time; only a body still arriving gets a task, which holds the read
  half (`H1Input`) until the body ends.

`AnyConnection::share` hands out another handle on HTTP/2 and HTTP/3, which is
how the server answers a connection's streams concurrently and how a client
sends several requests at once (`AnyConnection::request`).

## Symmetry

Pieces that come in pairs share one shape, so either can stand in for the
other wherever the protocol allows:

- **Versions.** `H1Connection`, `H2Connection` and `H3Connection` all implement
  `versions::connection::Connection`; code written against the trait, or against
  `AnyConnection`, works over every version. A handler receives an
  `AnyConnection`.
- **Transports.** `versions::quic` is QUIC's counterpart of
  `versions::connection::Transport`, and `versions::negotiation` bridges each transport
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
`versions::connection::Connection`, and its limits type converts from `Limits`.

### Why each version has its own limits type

`Limits` is the one struct a caller configures; `H1Limits`, `H2Limits`,
`H3Limits` and `WebSocketLimits` are each module's share of it, taken in one
place, the module's `From<Limits>`. A new limit is added to `Limits` and to
the `From` of each module that uses it, and no other. A limit every module
uses (`read_timeout`, say) is copied into each, and that is deliberate: each
module decides for itself which ceilings apply to it, and a module read on its
own (`h1` as an HTTP/1.1 library) shows only the numbers it acts on.

Considered and not adopted:

- **Nesting the version limits inside `Limits`** (`limits.h2.max_idle_frames`).
  The shares overlap — `max_message_size` is in four of them — so either the
  shared ceilings move to a common sub-struct and every version takes two
  structs, or a caller sets the same ceiling four times. Both are more to get
  wrong than one `From` per module, and both change the Python `Limits`,
  which mirrors the flat C `soyokaze_limits_t`.
- **Connections taking `Limits` itself.** No mapping at all, but each
  connection would hold the whole crate's ceilings (about twice the size of
  the largest share), the modules would stop reading as libraries of their
  own, and `soyokaze_h1_limits_t` and its siblings would still be needed for
  the C ABI. `WebSocketLimits` also carries what `Limits` does not
  (`origins`, `subprotocols`).
- **Generating the `From` impls with a macro.** Each mapping is a list of
  field names; a macro would save little and hide which ceilings a version
  takes (`H2Limits::linger_timeout` comes from `Limits::h2_linger_timeout`).

## The C ABI and the Python bindings

`src/ffi/` wraps the crate in `extern "C"` functions prefixed `soyokaze_`,
declared in `include/soyokaze.h`. Its modules mirror the crate's
(`ffi::types`, `ffi::api::server`, `ffi::codecs::hpack`, ...). An
`ffi::Runtime` turns the async surface into blocking calls.

`python/src/soyokaze/` calls that ABI through `ctypes`, exactly as a C caller
would, and mirrors the crate's modules again. `soyokaze.ffi` declares every
symbol; `soyokaze.runtime` runs blocking calls on worker threads so the
bindings can be async.

The application types — `Headers`, `Request`, `Response` and the
ready-made responses — are plain Python objects with the crate's names,
fields and methods, not handles: a handler builds and reads them without a
call into the library, and they become a native `Message` (or field section)
only where they cross the ABI (`Message.from_request`, `Message.from_response`,
`Headers.build`) and come back the same way (`Request.from_message`,
`Response.from_message`, `Headers.read`). The protocol-level `Message` stays a
handle. AI agents in particular tend to add a method to one language only:
any change to these types is made in both, with the same name.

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
