# `unsafe` in the crate

Where the crate still uses `unsafe`, and why each use is there. The crate
forbids an `unsafe` block without a `// SAFETY:` comment
(`#![deny(clippy::undocumented_unsafe_blocks)]` in `src/lib.rs`), so every block
says why it is sound where it stands. This note gives the overview: what is
left, why it could not go, and what was removed.

## Policy

- No `unsafe` for speed. Every place that used it only to skip a check
  (`str::from_utf8_unchecked`, `Vec::set_len` on spare capacity, raw writes
  into a reserved buffer) was rewritten with the safe operation. The checks
  cost little next to the I/O around them, and an `unsafe` fast path is
  exactly where a later change turns a logic slip into memory corruption.
- `unsafe` stays only where the operation has no safe form: a C function that
  `boring`, `libc` or the standard library does not wrap, or the C ABI itself.
- No public `unsafe fn` in the core. `Text::from_verified_ascii*` were the
  last ones; a caller's mistake there was undefined behaviour, and the
  Python bindings had to re-check every input to stay sound.

## What remains in the core (outside `src/ffi`)

| Where | What | Why it has no safe form |
|---|---|---|
| `src/tls.rs` `Security::of` | `SSL_early_data_accepted` | `boring` has no wrapper. |
| `src/tls.rs` `TLSConfig::install_ciphers` | `SSL_CTX_set1_tls13_ciphers` | `boring` has no wrapper for choosing TLS 1.3 suites. |
| `src/tls.rs` `TLSConfig::set_early_data` | `SSL_CTX_set_early_data_enabled` | `boring` has no wrapper. |
| `src/tls.rs` `TicketKeys::install` | `SslContextBuilder::set_ticket_key_callback` | `boring` marks it `unsafe` because the callback must fill in the key name and IV and set up both contexts when it reports success; `TicketKeys::answer` does. The callback itself takes only safe references. |
| `src/tls.rs` `Secret::cleanse` | `OPENSSL_cleanse` | A zeroing write the compiler may not remove has no safe form in `std`. |
| `src/versions/quic.rs` `QUICClientTLS::context` | `SSL_CTX_get0_param` | `boring` reaches a connection's or a store's verify parameters safely, not a context's; the store's are shared with other contexts, which would all inherit the expected address. |
| `src/versions/quic/udp.rs` (Linux only) | `setsockopt`, `getsockopt`, `sendmsg` with `UDP_SEGMENT`, `recvmsg` with `UDP_GRO` | GSO and GRO need control messages, which neither `std` nor `socket2` builds. Kept by decision: dropping GSO/GRO would cost Linux throughput. |
| `src/api/server.rs` `PrivateDirectory` | `geteuid`, `fchmodat`, `linkat`, `unlinkat` | `std` has no calls relative to a directory descriptor, and those are what keep the socket path from being redirected through a swapped name. `geteuid` has no `std` form. |

## What remains in the C ABI (`src/ffi`)

What crosses the C ABI is raw by nature: octets as a pointer and a length,
arrays as a pointer and a count, handles freed or consumed (`Box::from_raw`),
and a few handles kept as raw pointers on purpose. The rules, and why each
exception exists, are in [`ffi.md`](ffi.md). In short:

- Handle and out parameters are `Option<&T>`, `Option<&mut T>` and
  `Option<&mut MaybeUninit<T>>`, which carry the same ABI as a nullable
  pointer, so most functions are safe `extern "C" fn`s.
- `ConnectionHandle` and `WebSocket` stay raw, because an `_interrupt` call
  runs alongside another call on the same handle.
- Functions with several out parameters of one type stay raw, because C may
  pass the same pointer twice, and two `&mut` to one place are undefined
  behaviour.

## Removed

- `Text`: `from_verified_ascii`, `from_verified_ascii_lowercase` and the
  unchecked reads behind `as_str`. Every constructor now checks UTF-8, and
  `as_str` checks inline octets (which are always valid).
- Huffman decoding: raw writes into reserved capacity and `set_len`. The
  decoder now pushes into the `Vec`, one code word at a time, through
  `Codebook`.
- base64 encoding: `String::from_utf8_unchecked`.
- `BodyReader`: `set_len` after a `ReadBuf` over spare capacity.
- `tls.rs`: the raw ticket key callback, `PKCS12_parse`, `X25519_keypair`,
  `RAND_bytes`, `SSL_version` and `SSL_get_curve_id`, all replaced with the
  `boring` wrappers that exist for them.
- `PrivateDirectory::open`: `open` and `fstat` through `libc`, replaced with
  `std::fs::OpenOptions` and `metadata`.
