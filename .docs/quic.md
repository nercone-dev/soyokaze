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
  `QUICRoutes::ID_LEN` = 16 octets, so the ID's place is known), and one
  that matches nothing is answered with a Stateless Reset
  (`QUICListener::reset`; see "Stateless resets" below); a long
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
  issue fresh connection IDs, and send everything `quiche` will send — unless
  the pass handed the application a request, when the send is held for up
  to `QUICConfig::ack_hold` so the acknowledgement leaves with the response
  (`performance/h3.md`). Then it sleeps on the first of: the timer (or
  handshake deadline, or the end of a hold), a datagram, or the
  application's `wait_for_data`.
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
  `AddressTokens::LIFETIME` (10 s, also when the timeout is zero). A client
  whose NAT changes its port between the Retry and its next Initial is
  refused with `INVALID_TOKEN` (see "Invalid tokens" below) and dials again
  at once.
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
- **GSO and GRO.** On Linux `tokio_quiche::listen` turned on
  `UDP_SEGMENT`, GRO and path MTU probing on the socket, and sent with GSO.
  The driver at first sent one `send_to` per packet and received one
  datagram per `recv_from`; both are back (see "Sending and receiving in
  batches" below). macOS had none of these before either.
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

## Sending and receiving in batches

`versions::quic::udp::UDPBatching` holds what one socket can do beyond one
datagram per system call. `UDPBatching::enable` turns on, on Linux:

- **GSO** (`UDP_SEGMENT`, kernel 4.18 on): `QUICDriver::flush` gathers
  packets into runs to one address, of equal length but the last, up to
  `UDPBatching::MAX_SEGMENTS` (10, about 13 KiB of send buffer per
  connection), and sends each run with one `sendmsg` carrying the segment
  size. A packet that cannot join — another address, longer than the run's
  — goes out after the run as the start of the next. If the kernel or the
  device refuses a segmented send (`EIO`, `EINVAL`, `EOPNOTSUPP`), the socket
  stops segmenting for good and the run goes out a datagram at a time, so a
  device without checksum offload costs one failed call, not a stall. Any
  other failed run — a connected socket reporting an ICMP error for an
  earlier datagram, which the kernel reports once — is sent again a datagram
  at a time, so it costs one datagram, not the run.

  The rule for what may join a run lives in one place, `udp::UDPRun`
  (`try_push`, `full`); `flush` only writes each packet after the run and
  sends a run that refuses a packet or is full. The run counts its packets.
  Before `UDPRun`, `flush` held the run in three hand-kept variables and
  bounded it only by buffer room (`MAX_SEGMENTS` × `MAX_UDP_PAYLOAD`), so a
  run of small equal packets — ACK-only packets, say — could hold far more
  than `MAX_SEGMENTS`, past the kernel's `UDP_MAX_SEGMENTS` (64); `EINVAL`
  for that is one of the "refused" errors above, so it would have turned
  segmentation off for the socket for good. A full run is now one that holds
  `MAX_SEGMENTS` packets or ends in a shorter one, which also keeps the
  invariant that the next packet always fits behind it.
- **GRO** (`UDP_GRO`): the listener and a client's connected socket receive
  with `recvmsg`, read the segment size from the control message, and hand
  each datagram on alone — `QUICListener::route` still sees one datagram at
  a time, so `MAX_DATAGRAM` and every check after it apply per datagram. A
  receive the kernel truncated (`MSG_TRUNC`, `MSG_CTRUNC`) is dropped whole,
  since it cannot be split right.
- **No fragmentation** (`IP_MTU_DISCOVER`/`IPV6_MTU_DISCOVER` set to
  `PMTUDISC_PROBE`): RFC 9000 §14 forbids fragmenting QUIC packets, and
  Linux otherwise fragments datagrams above the path MTU it has cached.
  `PROBE` sets DF without honouring that cache, as `tokio-quiche` and quinn
  do; the packets are at most `MAX_UDP_PAYLOAD` (1350) anyway.

Everywhere else `UDPBatching::none()` behaves exactly as the driver did
before. The `libc` calls are in one private module, with each `unsafe`
block's reasoning beside it; the source address of a received datagram is
read through `socket2::SockAddr::try_init`. Tested on Linux in Docker: a run
of six sent in one call arrives as six datagrams, with and without GRO on
the receiver and over a connected socket, and the QUIC tests run over it.

Rejected:

- **`sendmmsg`/`recvmmsg`.** One call for several *different* datagrams;
  GSO and GRO cover the common case — many full packets to one peer — with
  less code, and are what `tokio-quiche` used.
- **More than 10 segments.** Linux takes 64, but the send buffer is per
  connection; at 10 it is about 13 KiB, against 1350 octets without GSO.

## Invalid tokens

RFC 9000 §8.1.2: a server that receives an otherwise valid Initial with an
invalid Retry token SHOULD close at once with `INVALID_TOKEN`, since the
client will not accept a second Retry and would otherwise wait out its
handshake deadline. Before, the datagram was dropped, as `tokio-quiche`
did, because `quiche` can only send a close from a connection — and making
one runs the first step of the TLS handshake, the work a Retry is there to
save.

The close is built without `quiche`: `versions::quic::initial` derives the
Initial keys (RFC 9001 §5.2, HKDF over `boring`'s HMAC-SHA256), protects
and opens Initial packets (§5.3, §5.4), and `InitialKeys::close` writes an
Initial carrying CONNECTION_CLOSE `0x1c` with the error code, packet number
0, to the client's own connection ID. Every key and both sample packets of
RFC 9001 Appendix A are tests, and a `quiche` client is shown to read the
close as `INVALID_TOKEN`.

- **Only for an Initial that authenticates.** `QUICListener::refuse` opens
  the client's Initial with the client keys first, which is what "otherwise
  valid" can be checked as without a handshake; anything else is dropped.
- **Only for one of this crate's Retry tokens.** Tokens now begin with
  `AddressTokens::FORMAT` (`R1`). A token that has it and does not validate
  — wrong address or port, expired, sent to another ID, or sealed by
  another listener's key — is an invalid Retry token. A token without it
  was never issued here (a NEW_TOKEN token from another server once at this
  address, say), and §8.1.3 has it treated as no token: the client gets a
  Retry. RFC 9000 §8.1.1 asks a server to tell its kinds of token apart; this
  crate issues no NEW_TOKEN tokens, so the format marks the one kind.
- **No amplification, no state.** The close is about 50 octets answering a
  datagram of at least 1200, and nothing is kept (§8.1.2: there is no
  closing period). Sent with `try_send_to`, like a Retry.

Rejected: answering the invalid token with a fresh Retry. A client "MUST
discard" a second Retry (§17.2.5.2), so it would wait out its deadline just
the same.

### The hard-coded Initial salt

`InitialKeys::SALT` is `initial_salt` from RFC 9001 §5.2, written into the
source. Code scanning (CodeQL `rust/hard-coded-cryptographic-value`) reports
it as a hard-coded salt. That report is a false positive and was dismissed as
one: Initial protection is not meant to keep anything secret. Every QUIC v1
implementation uses this same salt, so that a server can read a client's
first Initial before any handshake state exists. A random or configured salt
would only make the packets unreadable to every peer.

The scanner matched on the name of a parameter (`salt`), not on how the value
is used. When it reported the salt, the derivation went through a general
`InitialKeys::extract(salt, ikm)`. That wrapper was replaced by
`InitialKeys::secret(dcid)`, which is the RFC's `initial_secret` itself and
can only be computed with the RFC's salt; no caller can pass a different
salt in by mistake. `expand_label` now returns `[u8; N]` with `N` checked at
compile time, where it used to check a length at run time and return a
`Vec`. If the alert comes back, dismiss it again with the same reason rather
than making the value configurable.

## Stateless resets

RFC 9000 §10.3. Without them a peer whose connection this end has forgotten
— closed by the server's idle timeout while the client still uses it, say —
learns nothing until its own idle timeout (30 s by default). `tokio-quiche`
sent none, and neither did this crate at first.

- **Tokens are derived, not stored.** `StatelessResets::token` is the first
  16 octets of HMAC-SHA256 over a label and the connection ID, the
  construction §10.3.2 suggests. The token for the first ID is set with
  `quiche::Config::set_stateless_reset_token` just before `quiche::accept`
  (it goes out in the transport parameters); the token for every later ID
  is passed to `new_scid` (`QUICDriver::refresh_ids`). Before, later IDs got
  random tokens nobody could reproduce.
- **One key per listener, and only its own IDs are answered.** The first
  version gave every worker of a `Server` one key, so that a worker could
  reset what another had issued. Review found that this breaks a MUST of RFC
  9000 §21.11: endpoints sharing a key must be arranged so that packets for
  an ID always reach the one holding its connection, and `SO_REUSEPORT`
  spreads packets by address and port. Anyone who saw a connection's ID — it
  travels in the clear — could send a packet for it from another port, have
  it reach another worker, and get back a valid reset for a connection
  alive elsewhere; so could a client's own NAT rebinding. Now each listener
  has a key of its own (`QUICConfig::stateless_resets` is `None` by default
  and `Server` passes none), issues IDs that end in a 4-octet MAC of their
  random part under that key (`StatelessResets::issue`), and answers only an
  ID whose MAC it recognises (`StatelessResets::issued`). The MAC is over the
  random part, so IDs share no octets that would link them (§9.5).
  `StatelessResets::with_key` lets a caller share a key where routing does
  guarantee §21.11 — a load balancer that routes by connection ID — and the
  documentation says so.
- **Retired IDs are left alone for a while.** A packet the peer sent to an
  ID before it learnt the ID was retired arrives late; `QUICRoutes::retire`
  remembers retired IDs for `QUICRoutes::RETIRED_FOR` (30 s, at most
  `MAX_RETIRED`) and the listener drops packets for them. A reset for one
  would close a live connection at a peer that checks a retired ID's token
  — `quiche` checks the token of the first ID whatever it has moved to
  (`Connection::is_stateless_reset`, a `TODO`). An ID removed because its
  connection ended is not remembered: that is what resets are for.
- **Shape and size.** `01` and random bits, random octets, then the token,
  so it looks like any short-header packet. At most 43 octets, and always
  smaller than the packet that provoked it (§10.3.3): that rules out
  amplification and two endpoints resetting each other forever, and a
  packet of 21 octets or less goes unanswered. Sent with `try_send_to`, as
  Retry and Version Negotiation are.
- **Only short headers.** A long-header packet for an unknown ID may be an
  Initial; those go to `QUICListener::arrive` as before.

What this does not cover: a restart (the new listener has a new key, so its
resets carry tokens the peer ignores) and a packet that reaches another
worker. Both need a key shared under routing that §21.11 allows, which
`SO_REUSEPORT` is not.

Rejected: a rate limit on resets. Each is smaller than its trigger, so a
spoofed source gains nothing it could not do by sending directly, and only
IDs the listener issued are answered.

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
- **A refused connection dropped unstarted.** It is cheap — dropping a
  `QUICIncoming` unroutes it — but the client hears nothing until its own
  handshake deadline. `Negotiation::refuse` still starts and closes it so the
  client hears at once.
- **`SO_TXTIME` pacing and `recvmmsg`.** Pacing is off (see above), and
  with GRO a receive already brings in a run of datagrams per call.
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
