# The QUIC endpoint

`src/versions/quic.rs` and `src/versions/quic/` drive `quiche` directly. This
note records why the crate stopped using `tokio-quiche`, how the replacement
is put together, which of `tokio-quiche`'s behaviours were kept and which were
changed, and what was considered and rejected.

## Why `tokio-quiche` went

`tokio-quiche` 0.23 always depends on Cloudflare's `foundations` and on
`quiche`'s `qlog` feature. Those brought about 190 of the roughly 260 crates
in the build, and every advisory OSV-Scanner reported as of 2026-12:
`chrono` and `humantime` unmaintained (RUSTSEC-2026-0543, -0542), `yaml-rust`
unmaintained (RUSTSEC-2024-0320), and `opentelemetry_sdk` 0.31's unbounded W3C
Baggage allocation (GHSA-w9wp-h8wv-79jx). Both `tokio-quiche` and `foundations`
were already at their latest versions, so no update could fix it.

`quiche` is now a direct dependency with `default-features = false` and only
`boringssl-boring-crate` (the default feature set is that one feature today;
turning defaults off keeps a future default, `qlog` say, from coming back
unasked). `cargo tree -e normal,build` lists about 70 crates, and none of
`foundations`, `qlog`, `opentelemetry_sdk`, `chrono`, `humantime` or
`yaml-rust`.

## Shape

```text
             server                                   client
  UDP socket ── QUICListener (task)          connected UDP socket
                  │ routes by DCID                     │
                  ▼ mpsc, one per connection           ▼
               QUICDriver (task) ◀── QUICIncoming   QUICDriver (task) ◀── QUICDialer
                  │                                    │
                  ▼ QUICApplication callbacks          ▼
               ALPNCheckedApplication<H3Worker>     ALPNCheckedApplication<H3Worker>
```

- **`QUICListener`** (`quic/endpoint.rs`) owns a server's socket and runs in a
  task of its own. Per datagram it drops anything over
  `QUICListener::MAX_DATAGRAM` (4096 octets, so a queued datagram cannot cost
  64 KiB), looks up the destination connection ID in `QUICRoutes`, and
  forwards the datagram over that connection's channel. A
  short header is looked up without parsing (our IDs are always
  `QUICRoutes::ID_LEN` = 16 octets, so the ID's place is known); a long
  header is parsed with `quiche::Header::from_slice`. What matches nothing is
  handled in `QUICListener::arrive`: anything but an Initial is dropped, an
  Initial in a datagram under 1200 octets is dropped before anything is sent
  (RFC 9000 §14.1), and with address validation on, a tokenless Initial gets
  a Retry (§8.1.2). An unknown version gets Version Negotiation (§6.1) for
  any long-header datagram of at least 1200 octets, read from the invariant
  fields only (`QUICListener::negotiate`, RFC 8999 §5.1), since the type bits
  mean something else in every version (QUIC v2's Initial has type bits 01).
  Version Negotiation and Retry are sent with `try_send_to` straight from the
  listener task: a full socket buffer drops them, which the client recovers
  from by retransmitting its Initial.
- **`QUICIncoming`** is an accepted but unstarted connection: the `quiche`
  connection, its datagram queue and its routes. It is what the server's
  accept queue holds (`QUICConfig::backlog`, from `ServerLimits::backlog`).
  `start` spawns its driver. Dropping it unstarted unroutes it.
- **`QUICDriver`** runs one connection. Each pass: take in queued datagrams
  (at most `QUICDriver::BATCH` = 64), fire `quiche`'s timer if due, enforce
  the handshake deadline, call `on_conn_established` once the handshake
  completes, then `process_reads` (if datagrams came) and `process_writes`,
  issue fresh connection IDs, and send everything `quiche` will send. Then it
  sleeps on the first of: the timer (or handshake deadline), a datagram, or
  the application's `wait_for_data`.
- **`QUICDialer::connect`** builds a client connection over a connected UDP
  socket, spawns its driver, and waits for the driver to report through a
  oneshot. The report comes after `on_conn_established` has returned, so a
  dial whose application refuses what was negotiated (`ALPNCheckedApplication`
  on a mismatched ALPN) fails with that error instead of succeeding into a
  connection that is already closing. The driver reads the socket itself;
  there is nothing to route.
- **`QUICApplication`** (`quic.rs`) is the crate's own trait, with the five
  methods `tokio-quiche`'s `ApplicationOverQuic` had and the same calling
  order, so `H3Worker` and `ALPNCheckedApplication` needed no change of
  behaviour.
- **`AddressTokens`** (`quic/token.rs`) issues and checks Retry tokens:
  `HMAC-SHA256 tag | issued | family | address | port | Retry SCID | original
  DCID`, under a random per-listener key. See "Retry tokens" below.

## Behaviour kept from `tokio-quiche`

Every transport parameter is set explicitly in `QUICConfig::quiche`, to the
value `tokio-quiche`'s `QuicSettings::default()` gave it (initial max data
10 MB, per-stream 1 MB, 100 streams of each kind unless bounded,
1350-octet UDP payloads, connection/stream windows 24/16 MiB, active
connection ID limit 2, migration disabled, pacing off). The rest are
`quiche`'s own defaults, which `tokio-quiche` passed through unchanged
(cubic, HyStart, GREASE, amplification factor 3, ACK delay exponent 3,
max ACK delay 25 ms). The values are associated constants on `QUICConfig`
rather than fields, so a change in a future `quiche` default cannot change
them silently.

Also kept: address validation with a Retry before any state (it was
`tokio-quiche`'s default), a per-listener accept queue of 1024, a per-
connection datagram queue of 2048, the order the application is called in, the
handshake deadline from `Limits::handshake_timeout`, `APPLICATION_ERROR`
(0x0c) as the code a handshake that times out is closed with, and sending as
soon as a packet is ready rather than at `quiche`'s suggested time.

## Behaviour changed

- **Closing.** When the connection is closed — by the application, or by
  the driver after the application fails (`INTERNAL_ERROR`) — the driver now
  keeps running until `quiche` reports the connection closed, i.e. through
  the closing period (RFC 9000 §10.2.1). `tokio-quiche` flushed once and
  unrouted at once, so a lost CONNECTION_CLOSE was never repeated. The cost is
  that a closed connection holds its routes and a task for three PTOs.
- **Failed application without a close.** `tokio-quiche` ended the worker
  without closing the connection when the application returned an error
  before closing it itself, so the peer saw silence until its idle timeout.
  The driver now closes with `INTERNAL_ERROR`. `H3Worker::abort` already
  closed with the HTTP/3 code before failing, so HTTP/3 is unaffected.
- **Retry tokens are bound and short-lived.** `tokio-quiche`'s tokens named
  the address only and never expired, so one token could be replayed from any
  port, to any destination ID, for ever — each replay a new connection, and
  each one with the 3× anti-amplification limit lifted, since
  `quiche::accept_with_retry` treats the address as validated. RFC 9000
  §8.1.4 asks that a Retry token bind the address *and port*, be honoured
  only briefly, and that replay be prevented or limited. Tokens now bind the
  address family, address and port, and the Retry's source connection ID —
  which the Initial carrying the token must be sent to, so replaying it
  reaches the connection it already started instead of making another — and
  expire after `QUICConfig::handshake_timeout`, capped at
  `AddressTokens::LIFETIME` (10 s, also when the timeout is zero). The cost:
  a client whose NAT changes its port between the Retry and its next Initial
  is dropped and has to dial again (see `open-issues.md`).
- **Version Negotiation for every packet type**, as above. `tokio-quiche`
  answered only what parsed as a v1 Initial.
- **A failed dial is reported at once.** The dialler is told as soon as the
  connection is closing — after the CONNECTION_CLOSE has been flushed — not
  once the closing period ends; with no RTT sample that period is about 3 s.
  The dial then aborts the task, as `tokio-quiche` returned after one flush.
- **A send error that `quiche` does not close for** (some of
  `send_on_path`'s are passed up as they are) closes the connection with
  `INTERNAL_ERROR`, as `tokio-quiche` did, instead of leaving it sending
  nothing until a timeout that may never come.
- **GSO and GRO are not used.** On Linux `tokio_quiche::listen` turned on
  `UDP_SEGMENT`, GRO and path MTU probing on the socket, and sent with GSO.
  The driver sends one `send_to` per packet and receives one datagram per
  `recv_from`, so on Linux a busy connection now costs more system calls.
  macOS had none of these before either. See `open-issues.md`.
- **A dial that loses a Happy Eyeballs race stops.** `QUICDialer::connect`
  holds its driver task in `AbortOnDrop` until the handshake completes, so a
  dropped attempt stops at once. Under `tokio-quiche` it ran on until its own
  handshake deadline (`security/api.md`, Happy Eyeballs).
- **Handshake failure errors.** A dial whose handshake runs past its
  deadline now fails with `Error::Timeout` rather than `Error::TLS`; a refused
  or failed handshake is still `Error::TLS`, now naming the QUIC error code.
  A connection that was already closing when the deadline passed reports the
  reason it was closing for, not the timeout. Once the deadline has fired it
  is cleared, so it does not wake the driver again through the closing
  period.

## Public API changes

All in `versions::quic`, `versions::h3`, `api::server` and the C/Python
server config. They are breaking; `docs/upgrading.md` lists them for users.

- `QUICApplication`, `QUICConnection`, `QUICHandshake`, `QUICError` and
  `QUICOutcome` are this crate's own (a trait, a type alias for
  `quiche::Connection`, a struct, and two aliases) instead of re-exports.
  `QUICHandshake` has public `started` and `elapsed` fields.
- `QUICGuard` is gone, with `H3Connection::guard`, `H3Connection::with_guard`,
  `H3Stream::guard` and the `guard` parameter of `H3Stream::new`. The type it
  re-exported (`tokio_quiche::QuicConnection`) had no `Drop` and kept nothing
  alive; what keeps an HTTP/3 connection running while a body is read is
  `H3Worker::wind_down`. Keeping the name for an address holder would have
  left a name that says the opposite of what it does.
- `QUICIncoming` is a struct (it was a `tokio-quiche` type alias), with
  `peer_addr`, `local_addr` and `start`, which returns nothing.
  `QUICIncomingStream` yields `QUICIncoming` instead of
  `io::Result<QUICIncoming>`.
- `QUICListener::bind` takes `&QUICServerTLS` instead of an
  `Arc<dyn ConnectionHook>`; `QUICListener::new` and `run` split it for a
  caller that wants to spawn the task itself. `QUICDialer::connect` takes
  `&QUICClientTLS` and returns `()`.
- `QUICServerTLS` and `QUICClientTLS` no longer implement a hook; they have
  `context()`, which reports a failure instead of turning it into `None`.
- `QUICConfig::settings` and `QUICConfig::placeholder_certificate` are gone;
  `QUICConfig::quiche` builds the `quiche::Config`, and
  `QUICConfig::handshake_deadline` computes the deadline. `QUICConfig` gained
  `backlog`, `datagram_backlog` and `address_validation`, and a `Default`.
- `ServerConfig::quic_retry` (default `true`) turns address validation off.
  C: `soyokaze_server_config_t.disable_quic_retry`, appended to the struct
  (zero keeps it on, as every field added after a release does); Python:
  `ServerConfig(quic_retry=...)`.
- `ServerLimits::backlog` now also bounds a QUIC port's accept queue.

## Retry tokens

The format and its reasons are in `quic/token.rs`. Kept apart from the other
choices because each part answers a sentence of RFC 9000 §8.1.4: the address
and port, so a token is good only where its Retry was sent; the issue time,
so it is good only briefly; the Retry SCID, so it is good only for the
connection that Retry was for. The original DCID rides along because the
server keeps no state between the Retry and the next Initial and has to put
it in its transport parameters (§7.3).

## Rejected alternatives

- **One task per listener running every connection** (the `quiche` examples'
  shape, and nginx's). It saves the channel hop per datagram that
  `performance/h3.md` counts, but every connection's `wait_for_data` would
  have to be polled from one task — a `FuturesUnordered` over borrowed
  applications, or applications rewritten to be polled by hand — and one busy
  connection would delay every other on the same listener. A task per
  connection is what `tokio-quiche` did, keeps `H3Worker` unchanged, and
  spreads connections over a multi-threaded runtime.
- **Routing table owned by the listener task, updated over a channel** (what
  `tokio-quiche` did). It avoids a lock per datagram, but a connection that
  retires an ID and a datagram for it race on the channel, and the listener
  needs a second wake-up source. `QUICRoutes` is a `Mutex<HashMap>` held for
  one lookup; with a listener per worker thread there is no contention to
  speak of.
- **A client socket routed through a listener**, to make both sides one code
  path. It would add the channel hop for nothing: a connected client socket
  only ever carries one connection. `QUICInbound` has a variant for each.
- **Not issuing extra connection IDs.** `quiche` works with the first one
  alone, and migration is disabled. RFC 9000 §5.1.1 says an endpoint SHOULD
  keep its peer supplied, and `tokio-quiche` did, so the driver tops the peer
  up to `scids_left()` first and only then unroutes what it retired.
- **Stateless resets.** `tokio-quiche` sent none either (its reset token
  setting defaulted to none); a datagram for an unknown short-header ID is
  dropped. Sending them needs a key shared by every worker so a reset can be
  derived for an ID another worker issued, which is left for later.
- **A refused connection dropped unstarted.** It is cheap — dropping a
  `QUICIncoming` unroutes it — but the client hears nothing until its own
  handshake deadline. `Negotiation::refuse` still starts and closes it so the
  client hears at once.
- **GSO, GRO, `SO_TXTIME` pacing, `recvmmsg` in this change.** All
  Linux-only, and each needs `cmsg` handling through `libc`. GSO and GRO were
  on under `tokio-quiche` (see above); bringing them back is left for a
  change of its own so this one stays a like-for-like replacement of the
  dependency, and is recorded in `open-issues.md`.
- **Answering an invalid token.** RFC 9000 §8.1.2 says a server SHOULD close
  with `INVALID_TOKEN` when a Retry token does not validate. `quiche` can
  only send that close in an Initial after it has processed the client's
  Initial, which runs the TLS handshake's first step — the work a Retry is
  there to save. The datagram is dropped instead, as `tokio-quiche` did.
- **Retry token key shared by every worker.** With `SO_REUSEPORT` the kernel
  hashes the 4-tuple, and a token is now bound to the port as well, so a
  client's second Initial that validates reaches the worker that sent the
  Retry anyway. `tokio-quiche` used a key per listener too.
- **`QUICError` narrowed to `Error`.** The driver does nothing with the error
  but close the connection, and keeping the boxed type left `H3Worker`
  unchanged.

## Not tested end to end

- That 0-RTT stays off: `quiche::Config` has no getter, and no client here
  keeps sessions. `TLSConfig::quic_server`/`quic_client` turn early data off
  on the context, and `QUICConfig::quiche` never calls `enable_early_data`.
- The closing period: tests see the CONNECTION_CLOSE, not its repetition.
- The listener noticing a driver whose queue never closes: a routed driver
  holds its own `Sender` through its `QUICRoute`, so it cannot learn that
  the listener task has stopped, which only a panic in it would do. It then
  runs on its timers until the idle timeout.
