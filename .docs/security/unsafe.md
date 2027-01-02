# `unsafe`

`src/lib.rs` carries `#![deny(clippy::undocumented_unsafe_blocks)]`, and CI runs
`cargo clippy --all-features`, so **every `unsafe` block must have a `// SAFETY:` comment
saying why it is sound**. This page says where `unsafe` is allowed to appear, what it must
look like, and what to do before adding any.

The goal is the least `unsafe` that the job needs: the protocol code (`versions`, `codecs`,
`websocket`, `types`, `api` apart from socket modes) contains none, and the C ABI
(`src/ffi`) is where most of what remains lives, because crossing a C boundary cannot be
done safely by construction.

## Before adding `unsafe`

1. Is there a safe API? (`boring` has safe wrappers for most of BoringSSL; `socket2`,
   `libc`'s safe neighbours, `std` for the rest.) Use it.
2. Can the signature carry the guarantee instead? In `ffi`, `Option<&T>`,
   `Option<&mut T>` and `Option<&mut MaybeUninit<T>>` make the compiler check what it
   can; see [ffi.md](../ffi.md).
3. If `unsafe` remains, keep the block as **small as possible** (one call, not a
   function), put the reasoning in `SAFETY:`, and say why no safe route exists ("`boring`
   has no safe way to ask this").
4. A `SAFETY:` comment names the conditions that make the call sound and where they are
   established: *which* argument, *who* promised it, *for how long* it holds. "This is
   safe" is not a justification.
5. Add a test that exercises the path, including the null/empty/zero case where one
   exists.

## Outside `ffi`

All of these but `helpers/text.rs` are single calls into BoringSSL or the OS where the
Rust wrapper does not offer the operation.

| Where | What | Why it is sound |
|---|---|---|
| `tls.rs` | `SSL_early_data_accepted` | Reads a live connection for the call; `boring` has no safe way to ask |
| `tls.rs` | `SSL_get_shutdown` | Reads a live connection for the call; `boring` offers it only on its own stream, which `tokio_boring` keeps to itself |
| `tls.rs` | `SSL_CTX_set1_tls13_ciphers` | The two buffers are the same length and outlive the call, which copies them; the builder is a live context |
| `tls.rs` | `SSL_CTX_set_early_data_enabled` | Sets a flag on a live context; `boring` has no safe call |
| `tls.rs` | `SslContextBuilder::set_ticket_key_callback` | `unsafe` in `boring` because the callback must fill in the key name and IV and set up both cipher contexts whenever it reports success, which `TicketKeys::answer` does |
| `tls.rs` | `SecTrustSettingsCopyTrustSettings` (macOS, `PlatformRoots::keychain`) | The certificate is a live `SecCertificateRef` held for the call and the out-pointer is a local; the returned array is taken under the create rule by `CFArray`, which releases it. `security-framework` cannot tell empty trust settings (always trust) from settings for other policies |
| `tls.rs` | `OPENSSL_cleanse` | Writable for its whole length, which is what is passed; used so secrets are wiped in a way the compiler may not optimize out |
| `tls.rs` | `write_volatile` in `Secret::cleanse`, without the `tls` feature | Each write goes through a unique reference into the slice, so it is valid, aligned and writable for one `u8`; volatile so the wipe is not optimized out where `OPENSSL_cleanse` is not built |
| `helpers/random.rs` | `getentropy`, without the `tls` feature | The pointer and length are those of a live, writable slice of at most 256 octets, the most `getentropy` accepts per call; on platforms without it, `/dev/urandom` is read through `std` instead |
| `helpers/text.rs` | `str::from_utf8_unchecked` in `Text::as_str` | Every constructor of a `Text` takes a `&str`, checks its octets, or produces UTF-8, and the one change made afterwards (`make_ascii_lowercase`) keeps them UTF-8; the field is private. A debug build still checks. Checking on every read cost about 5% of an h2c request, since every field name is read through here |
| `versions/quic.rs` | `X509VerifyParamRef::from_ptr_mut(SSL_CTX_get0_param(...))` | `SSL_CTX_get0_param` returns the context's own parameters, never null, owned by the builder and borrowed only while it is. Used to set the expected IP on the *context* (every connection made from it inherits the verify parameters); setting it on the certificate store would affect every other context sharing it |
| `versions/quic/udp.rs` | `setsockopt`, `getsockopt`, `sendmsg`, `recvmsg` with control messages | Values live for the call and their size is what is passed; zeroed `msghdr` is a valid empty one; control buffers are aligned for `cmsghdr`, and an assert keeps every message written inside them; what is read from one is a plain C struct any octets are valid for; address storage is handed over zeroed and its length checked. This is UDP segmentation offload (Linux), Don't Fragment and the address a datagram was sent to and is sent from (Linux and Apple's systems), which `std`/`socket2` do not offer |
| `connectudp.rs` | `setsockopt` in `UDPForwarder::unfragmented` | The descriptor is the socket's own and stays open for the call (it is borrowed from a live `UdpSocket`); the value is an `i32` on the stack and its size is what is passed. It sets Don't Fragment (RFC 9298 §3.1), which socket2 0.6 has no setter for |
| `api/client.rs` | `SslRef::set_session` in `connect_stream_tls_offering` | `SSL_set_session` needs a session made by the same context. Every session in `Client::sessions` was handed over by the new-session callback that `Client::connector` installs on the one context the client dials TCP with, and `config` comes from that context; the proxy connector installs no callback, so its sessions never enter the cache |
| `api/server.rs` | `geteuid`, `fchmodat`, `linkat`, `unlinkat` | `geteuid` takes nothing. The rest take NUL-terminated strings that outlive the call and a descriptor held by `PrivateDirectory`. They exist so a Unix socket's mode can be set and the socket linked into place **through a descriptor, not a path**, which a swapped symlink cannot redirect |

There is no `unsafe` in `h1`, `h2`, `h3`, the codecs, the WebSocket code or the client.

## `src/ffi`

Hundreds of blocks, in three kinds. Each has a fixed shape so a reviewer can check by
pattern.

### 1. Borrowing C memory

`Slice::borrow(data, len)` and `Slice::array(data, count)` turn a pointer and a length into
a Rust slice. `SAFETY:` is "the caller promises `data` is null or points to `len` readable
octets that outlive this call". The *function* is `unsafe` and documents `# Safety`;
call sites cite the contract of the `extern "C"` function they are in. `array::<T>` is for
types every bit pattern is valid for (numbers, pointers, `#[repr(C)]` structs of them),
**never a Rust `enum`**, which arrives as its number and is converted with `from_code`
(an out-of-range value is then refused).

### 2. Handle ownership

Every handle is a `Box` turned into a raw pointer with `Owned::new`/`Box::into_raw`, and
every `_free` turns it back with `Owned::free`. `SAFETY:` is "the caller promises the
pointer is null or a live handle from `Box::into_raw` that nobody else owns". A call that
is documented as *consuming* a handle frees it itself and the caller must not. `Owned<T>`
(`unsafe impl Send for Owned<T> where T: Send`) carries a handle across a point where it
may be dropped instead of delivered (a closure on a runtime that is shutting down), so that
dropping it frees the handle instead of leaking it. `Buffer` is a `Vec<u8>` taken apart with
`ManuallyDrop` and reassembled with `Vec::from_raw_parts` from the same pointer, length and
capacity, which is why `capacity` must be returned untouched.

### 3. Shared context pointers

`SendPtr<T>`, `unsafe impl Send/Sync for CallbackHandler` and for `api::client::Context`:
the only non-`Send` field is the C callback's `context`, which the C caller handed to a
server or client **knowing** it is reached from many threads, and which the library never
dereferences, only passes back. The header documents this obligation on
`soyokaze_handler_t`, `soyokaze_resolve_t` and `soyokaze_redirect_policy_t`.

### Everything else in `ffi`

- A function whose arguments are all `Option<&T>`, `Option<&mut T>`,
  `Option<&mut MaybeUninit<T>>` or plain values is a **safe** `extern "C" fn`. The `unsafe`
  that remains in such a function is internal and cites why.
- A call that consumes a handle and then blocks keeps the box in an `Owned` until it
  returns when another thread may still reach into it. `ConnectionHandle::take` moves the
  connection out and leaves the flag an interrupt reads.
- An array written to C (`soyokaze_message_fields`, `soyokaze_port_offers`) stays a raw
  pointer: `SAFETY:` is that the index stays below the capacity the caller promised.
- Two out parameters of one C type stay raw pointers (the C caller may legitimately pass the
  same address), and the function is `unsafe`.
- A call that would panic across the boundary is refused instead (for example
  `soyokaze_body_sender_send` returns `_RUNTIME` on a thread driving asynchronous work,
  where waiting would panic). **Never let a panic cross an `extern "C"` boundary.**

## Auditing

- `cargo clippy --all-features` is the gate: it fails on an undocumented block.
- `grep -rn "unsafe" src | grep -v "^src/ffi"` is the list in the table above. It should
  not grow without a reason written here.
- `tests/ffi.rs` and `tests/ffi.c` drive the ABI the way C does. Run the FFI tests under a
  sanitizer or `valgrind` when you touch ownership: a double free or a use after free in a
  `_free` path is silent otherwise.
- Fuzzing (`fuzz/`) runs the codecs and frame parsers, which are entirely safe Rust, so a
  finding there is a logic bug or a panic, never memory corruption.

## History

An earlier revision had much more `unsafe` in the protocol and FFI layers. It was reduced
by making signatures carry the guarantee (`Option<&T>` and friends), by taking inputs in
before changing a handle, and by using the safe wrapper wherever one exists. Keep going in
that direction: a new `unsafe` needs a stronger reason than a convenient one.
