# Security and stability decisions in the API, TLS and QUIC layers

This note records what the server, client, gate, TLS and QUIC code does about
a set of audited defects, why it does it that way, and what was considered and
rejected. It covers `src/api/server.rs`, `src/api/client.rs`,
`src/api/gate.rs`, `src/tls.rs`, `src/versions/quic.rs` and
`src/versions/negotiation.rs`.

## Accept failures never end a port (server.rs)

**Before:** any error from `accept()` broke the accept loop, which dropped the
listener for good. `EMFILE` (out of descriptors) is the classic trigger: a
burst of connections that exhausts the descriptor table killed the port
permanently, even though the condition clears as soon as connections close.

**Now:** `Listener::accept` classifies each failure with `AcceptFailure::of`:

- `Retry` — failures that belong to one connection (`ConnectionAborted`,
  `ConnectionReset`, `ConnectionRefused`, `Interrupted`, `WouldBlock`,
  `TimedOut`). The next accept runs at once.
- `Pause` — everything else, most importantly `EMFILE`, `ENFILE`, `ENOBUFS`
  and `ENOMEM`. Accepting pauses for `ServerConfig::accept_backoff`
  (10 ms, doubling, capped at 1 s by default), and a successful accept resets
  the pause. While paused, handshakes already under way are still handed out.
- `Closed` — only `Error::Closed`, i.e. the QUIC endpoint has shut down. This
  is the only failure `Listener::accept` returns.

Rejected alternatives:

- Matching raw errno values (`EMFILE` = 24, ...). The crate has no direct
  `libc` dependency and the values differ between platforms (`ENOBUFS` is 105
  on Linux, 55 on macOS). Classifying the few *known transient* kinds and
  pausing on everything else needs no errno table and errs on the safe side:
  an unknown error costs at most a short pause, never the port.
- Treating unknown errors as fatal. A listener whose descriptor is genuinely
  broken would then still end, but so would one hitting any errno we did not
  anticipate; the audit's requirement was that only a closed endpoint ends the
  loop.

## Dropping a handle keeps the server running (server.rs, cluster.rs)

`ServerHandle` and `Cluster` were documented as "dropping this leaves the
server running", but the accept loops waited on `watch::Receiver::changed()`,
which returns an error as soon as the sender is dropped — so dropping the
handle shut the server down. The behaviour was changed to match the
documentation rather than the other way round: an accept loop now stops
watching once the sender is gone and keeps serving, and a `Server::run` worker
whose cluster was dropped parks forever. Only an explicit `close` (a `true`
sent to the accept loops, or a timeout sent to the workers) winds them down.

Changing the documentation instead was considered. It was rejected because
"serve in the background, never close" is a legitimate use (a process that
runs until killed), and because silently shutting down when a value goes out
of scope is surprising behaviour that a caller has to work around ("don't let
the handle drop"), which the project rules ask us not to impose.

## Handshake tasks belong to the listener (server.rs)

Negotiation tasks used to be detached `tokio::spawn`s. They are now kept in a
`JoinSet` inside the `Listener`, so dropping the listener — which `close` does
— aborts every handshake still in flight instead of leaving it running until
its own deadline. Finished tasks are reaped on each accept, so the set does
not grow.

## Graceful shutdown (server.rs)

`ServerHandle::close(None)` used to wait for handlers indefinitely, since
handlers were never told the server was closing: one idle keep-alive
connection held the close forever.

**Now:** `launch` runs every connection task inside `Shutdown::scope`, a tokio
task-local holding a clone of the accept loops' `watch::Receiver<bool>`.
`close` already sends `true` on that channel, so every connection can see it
through `Shutdown::current()`. The default `Handler::on_connection` (and the
FFI `CallbackHandler`) receive through `Shutdown::receive`, which races the
receive against the signal: a connection waiting for its next request is
closed at once (HTTP/2 sends `GOAWAY` in `close`), and one in the middle of an
exchange answers it — HTTP/1.x with `Connection: close` added by
`Shutdown::conclude` (RFC 9112 §9.6) — and then closes.

Rejected alternatives:

- A new argument to `Handler::on_connection`, or a second trait method taking
  the signal. Either breaks every existing handler, or needs a default method
  that cannot reach the default loop without the signal. A task-local is
  documented tokio behaviour and costs handlers nothing; the price is that a
  task the handler spawns itself does not inherit it, which is documented on
  `Shutdown::current` (take a clone before spawning).
- Signalling through the connection (a flag in `AnyConnection`). That needs
  the protocol files, and the connection is the wrong owner: the server is
  what closes.

Cancelling `receive` mid-message (a request half read when the signal comes)
may leave the connection unusable; it is closed straight after, so nothing
reads it again. A handler that ignores the signal still keeps `close(None)`
waiting, as before; pass a timeout unless every handler looks at it.

## Session tickets shared across workers (server.rs, tls.rs, quic.rs)

Each BoringSSL context seals session tickets with keys of its own. A server
that builds one context per worker — which every QUIC port does, because
`QUICListener::new` builds one `quiche::Config` (and with it one context) per
listener, i.e. per worker endpoint — therefore cannot resume a client that
`SO_REUSEPORT` sends to another worker. (This was `tokio-quiche`'s
`ConnectionHook` until the crate stopped using it; see `../quic.md`.)

`Server::run` already builds the TCP acceptor once per port and shares it
(`Server::acceptor`, `Server::attach_with`). For everything else there is now
`tls::TicketKeys`: a key set held by `Server::tickets` (an `Arc` that every
clone of the `Server`, hence every worker, shares) and installed on every
context the server builds — the TCP acceptor and every QUIC context — through
`SSL_CTX_set_tlsext_ticket_key_cb` (`TicketKeys::install`, by `boring`'s
`set_ticket_key_callback`). The callback is a closure holding its own `Arc` of
the keys, which `TicketKeys::answer` uses to seal tickets as BoringSSL
seals its own (16-octet name, 16-octet IV, AES-CBC, HMAC-SHA256), with 256-bit
keys. Keys rotate every `ServerConfig::ticket_rotation` (48 h by default,
BoringSSL's `SSL_DEFAULT_TICKET_KEY_ROTATION_INTERVAL`): a key seals for one
period and opens for one more, and a ticket under the previous key is renewed
(callback returns 2). Keys are made with `RAND_bytes` on first use, never
written anywhere, and wiped with `OPENSSL_cleanse` on drop. `tests/tls.rs`
checks that two separately built contexts sharing keys resume each other's
TLS 1.3 and TLS 1.2 sessions, and that contexts with their own keys do not.

Rejected alternatives:

- One `SSL_CTX` shared by every worker's QUIC endpoint (up-ref it and hand
  each hook a builder over it). `quiche::Config::with_boring_ssl_ctx_builder`
  goes on mutating the context it is given (`set_session_callback`,
  `set_alpn`, ...) while other workers may be handshaking on it, which is a
  data race on BoringSSL state that is not documented as thread-safe to
  change.
- A fixed shared key through `SSL_CTX_set_tlsext_ticket_keys`. Simple, but it
  disables rotation (BoringSSL documents that manually set keys are never
  rotated), so one leaked key opens every ticket the server ever issued and,
  before TLS 1.3, decrypts every resumed session.
- `SSL_CTX_set_ticket_aead_method`. Equivalent, more code, and no gain over
  the callback BoringSSL itself tests with.
- Keeping TCP on BoringSSL's built-in keys and using `TicketKeys` for QUIC
  only. TCP already resumed across workers through the shared acceptor, but a
  QUIC resumption cannot be tested here (the QUIC client keeps no sessions),
  so installing the same mechanism on TCP is what gives it end-to-end
  coverage, and it makes `ticket_rotation` mean the same for every port.

The callback uses `SSL_get_SSL_CTX`, whereas BoringSSL calls the callback of
`session_ctx`; the two differ only after `SSL_set_SSL_CTX`, which nothing here
calls. Not tested end to end: QUIC resumption across workers (no QUIC client
here stores sessions).

## ALPN mismatch is fatal (tls.rs)

The server's ALPN callback returned `NOACK` when nothing overlapped, which
completes the handshake without a protocol, after which the connection was
served as HTTP/1.1. That is the ALPACA cross-protocol pattern
(CVE-2021-3618): a client that asked only for, say, `ftp` would be answered by
the HTTP server holding the same certificate. RFC 7301 §3.2 requires a fatal
`no_application_protocol` alert. The callback now returns `ALERT_FATAL`, which
BoringSSL maps to exactly that alert.

A client that sends **no** ALPN extension never reaches the callback, so it is
still served HTTP/1.x through `ALPN::negotiated`'s fallback (RFC 7301 §3.1
makes ALPN optional).

## TLS 1.2 floor (tls.rs)

`TLSConfig::install` sets the minimum protocol version to
`TLSConfig::MINIMUM_VERSION` (TLS 1.2) on every context — client, server and
both QUIC contexts. RFC 8996 says TLS 1.0 and 1.1 MUST NOT be negotiated.
The server profile (`mozilla_intermediate_v5`) already had this floor; the
client did not set one explicitly and relied on BoringSSL's default.

The floor is now `TLSConfig::minimum_version` (default
`TLSConfig::MINIMUM_VERSION`, TLS 1.2), so a caller can raise it to TLS 1.3.
`TLSConfig::minimum` refuses, when a context is built, anything older than
TLS 1.2 and any code that is not TLS 1.2 or 1.3: an unknown code is not
guessed at (a future `0x0305` silently becoming "no floor" or "1.2" would be
wrong either way). Exposed over FFI as `soyokaze_tls_config_t.minimum_version`
(zero takes the default) and in Python as `TLSConfig(minimum_version=...)`.

## Safe TLS lists by default (tls.rs)

Before, a `None` in `TLSConfig::ciphers`, `groups` or `signature_algorithms`
left the list to whatever the context had: the `mozilla_intermediate_v5`
profile on a server (ECDHE-RSA, ChaCha20 and DHE-RSA suites included), the
`boring` connector's `DEFAULT:!aNULL:...` on a client, BoringSSL's own groups
(X25519 first) and every signature algorithm BoringSSL implements, RSA
PKCS#1 v1.5 among them. TLS 1.3 suites could not be restricted at all, and
`prefer_server_ciphers` was off. The crate's defaults were therefore whatever
its dependencies' defaults happened to be, and could change under it.

Now `None` means a list the crate fixes, on both sides and on every context
(TCP and QUIC alike), never the dependency's:

| Field | Default |
|---|---|
| versions | TLS 1.2 and 1.3 (`set_min_proto_version` and `set_max_proto_version`) |
| `ciphers` (`TLSConfig::CIPHERS`) | `TLS_AES_256_GCM_SHA384` > `TLS_AES_128_GCM_SHA256` > `ECDHE-ECDSA-AES256-GCM-SHA384` |
| `groups` (`TLSConfig::GROUPS`) | `X25519MLKEM768` > `SecP384r1MLKEM1024` > `SecP256r1MLKEM768` > `MLKEM1024` > `MLKEM768` > `secp384r1` > `secp256r1` |
| `signature_algorithms` (`TLSConfig::SIGNATURE_ALGORITHMS`) | `ecdsa_secp521r1_sha512` > `ecdsa_secp384r1_sha384` > `ecdsa_secp256r1_sha256` |
| `prefer_server_ciphers` | true |

How each part is done:

- **TLS 1.3 suites.** `SSL_CTX_set_cipher_list` ignores TLS 1.3 names, so
  `TLSConfig::install_ciphers` splits the one `ciphers` list: entries named as
  in RFC 8446 (`TLSCipher::TLS13`) go to `SSL_CTX_set1_tls13_ciphers`, the
  rest to `SSL_CTX_set_strict_cipher_list`. One list was kept, rather than a
  second field like OpenSSL's `ciphersuites`, so existing strings keep
  working and the order of preference is written once. A list with no TLS 1.3
  entry keeps BoringSSL's built-in TLS 1.3 suites, as before; a list with no
  TLS 1.2 entry is refused unless `minimum_version` is TLS 1.3, since TLS 1.2
  would otherwise be left with whatever the profile had. QUIC contexts go
  through `TLSConfig::install_above` with TLS 1.3 as the floor, so the check
  does not apply to them. An empty list is refused: with a TLS 1.3 minimum
  it would otherwise have installed nothing and left BoringSSL's suites.
- **TLS 1.3 names in rules.** BoringSSL's rule syntax (`!`, `-`, `+`,
  `[a|b]`) works on its TLS 1.2 list, where TLS 1.3 suites do not appear, so
  `!TLS_CHACHA20_POLY1305_SHA256` matched nothing and silently left ChaCha20
  on. An entry that contains an RFC 8446 name but is not exactly one is now
  refused.
- **Strict cipher list.** The lenient `SSL_CTX_set_cipher_list` skipped names
  it did not know, so a typo silently narrowed (or emptied a part of) the
  list. The strict one refuses the whole list, which surfaces when the
  context is built.
- **Server preference in TLS 1.3.** BoringSSL's TLS 1.3 server always walks
  its own list (`prioritize_client_pref=false`) and ignores
  `SSL_OP_CIPHER_SERVER_PREFERENCE`. With `prefer_server_ciphers` off, every
  TLS 1.3 suite but the last is installed with
  `SSL_CIPHER_FLAG_EQUAL_PREFERENCE_WITH_NEXT`, which makes them one group in
  which the client's order decides; TLS 1.2 keeps using the option. The
  setting therefore means the same thing in both versions. BoringSSL also
  uses `SSL_OP_CIPHER_SERVER_PREFERENCE` to pick the key exchange group in
  the server's order, which can cost a client a HelloRetryRequest when its
  key share is for a group the server ranks lower; accepted, since the
  stronger group is the point of the order.
- **Groups BoringSSL lacks.** The BoringSSL that `boring` 5.6.1 builds
  implements `X25519MLKEM768` and `MLKEM1024` but not `SecP384r1MLKEM1024`,
  `SecP256r1MLKEM768` or `MLKEM768`, and `SSL_CTX_set1_groups_list` refuses
  the whole list over one unknown name. `TLSConfig::default_groups` keeps the
  names in `TLSConfig::GROUPS` that a scratch context accepts on their own
  (`TLSConfig::implements_group`), so the
  list in effect today is `X25519MLKEM768:MLKEM1024:P-384:P-256`, and a
  BoringSSL that gains a missing group under its IANA name picks it up with
  no change here. The result is computed once per process (`OnceLock`),
  since a client builds a context per HTTP/3 dial. Only the default is
  filtered: a list the caller writes is
  passed as written, so a typo fails instead of vanishing. BoringSSL calls the
  NIST curves `P-256`/`P-384` and knows `secp256r1` by no name, so
  `TLSConfig::group_name` maps the IANA names onto its own. The groups were
  first read from `SSL_get_all_group_names`, which hands back C string
  pointers that had to be read with `CStr::from_ptr`; CodeQL flagged that
  read (`rust/access-invalid-pointer`), and asking `set_curves_list` about
  each name needs no `unsafe` and tests exactly what a list will be checked
  against. It costs one scratch context per name, once per process.
- **Maximum version.** TLS 1.3 is set as the maximum explicitly, so a later
  BoringSSL that enables some newer version by default does not have it
  negotiated before this crate has been checked against it.

Consequences, accepted on purpose:

- **ECDSA certificates only.** Both TLS 1.2 (the one ECDHE-ECDSA suite) and
  TLS 1.3 (the signature algorithms) need an ECDSA key. A server with an RSA
  certificate fails every handshake, and a default client cannot reach an
  RSA-only server. Either side widens `ciphers` and `signature_algorithms`
  to deal with RSA; `docs/tls.md` shows how. Building a server context
  with an RSA identity under the ECDSA-only default fails at start-up
  (`TLSConfig::check_key`) rather than at every handshake.
- **No X25519 alone, no ChaCha20.** A peer that offers only X25519 (no hybrid,
  no NIST curve) or only ChaCha20-Poly1305 is refused. Hardware without AES
  instructions pays for AES-GCM in software.

Considered and not done:

- **Filtering unknown names out of caller-supplied lists.** Rejected: it turns
  a typo into a silently weaker list. Only the crate's own default is
  filtered, and only against what BoringSSL reports.
- **A compliance policy (`SSL_CTX_set_compliance_policy`).** The CNSA and FIPS
  policies fix lists close to these, but not these, and change with
  BoringSSL; explicit lists say exactly what is allowed.
- **Leaving `None` as "the dependency's default" and writing the safe lists
  into `TLSConfig::default()` as `Some`.** The C and Python bindings express
  "default" as an absent string, which would then have meant the unsafe list
  again; `None` meaning the safe list keeps all three in step.

## 0-RTT over QUIC (tls.rs, quic.rs, quic/endpoint.rs, h3.rs)

0-RTT was first refused over QUIC whatever `TLSConfig::early_data` said:
`Security::quic` could not report `early_data`, so accepted 0-RTT requests
would have looked like ordinary ones to a handler, and every replay would
have looked legitimate (RFC 8470, RFC 9114 §10.9). Honouring the setting
"only when the caller asked" was rejected for that reason.

The HTTP/3 layer did already stamp each stream that took octets while
`quiche::Connection::is_in_early_data` held (`H3Session::early_data`, read
at every pass). What was missing was the batch: the driver takes in up to
`QUICDriver::BATCH` datagrams before the application reads, so 0-RTT packets
and the packet completing the handshake taken in together left the
connection out of early data by the time HTTP/3 looked, and the 0-RTT
request read as ordinary.

(`H3Session::early_data` has since been removed: the per-stream record of
streams that held 0-RTT octets, `H3Session::arrived_early`, is what the worker
uses, and the session-wide flag was only ever set by tests.)

Now:

- `QUICDriver::take_in` hands a datagram holding a 0-RTT packet to
  `quiche` a packet at a time (`InitialHeader::packets` splits it at the
  Length fields), and notes the streams readable after each 0-RTT packet
  that were not before. The driver passes them to
  `QUICApplication::early_data_arrived` (a new method with an empty
  default) before `process_reads` — on a later pass if the application was
  not acting.
- `H3Worker` records the bidirectional ones (`H3Session::arrived_early`,
  `early_streams`); a message on one of them reports
  `Security::early_data` whenever its octets are read. Nothing else is
  marked: HTTP/3 no longer reads `is_in_early_data` itself, and the
  connection-wide `Security::early_data` stays false.
- A stream already readable before a 0-RTT packet is not marked by it. Its
  first octets, which a request needs, came first, in 1-RTT — or in an
  earlier 0-RTT packet that marked it — so 0-RTT packets replayed on their
  own cannot form its request.

The first version read `is_in_early_data` before and after every datagram
instead. Review found that it marked a request sent in 1-RTT in the same
datagram as the client's Finished — while the server is still in early
data until it reads that Finished — which a handler answering `425` would
refuse, and the client would send again the same way. It also found that
the driver stopped routing the client's first connection ID when the
application started in early data rather than when the handshake completed;
a client whose Initial is lost sends it again to that ID, with its 0-RTT,
and that started a second connection. The ID is now routed until the
handshake completes. Both are tests.
- `TLSConfig::quic_server` no longer turns early data off; the context gets
  `TLSConfig::early_data` as a TCP context does. Off by default, as over
  TCP. `quic_client` still never offers it: the client keeps no sessions.

Why this is enough for replay: a replay is a copy of the client's 0-RTT
packets sent by someone without its keys, so every octet of a replayed
request arrives in a 0-RTT packet, and the stream it opens becomes readable
through one.

Compatibility of 0-RTT with changed settings (RFC 9000 §7.4.1, RFC 9114
§7.2.4.2) is not checked by `quiche`, which sets the early data context to a
constant (`b"quiche"`, with a `TODO` to include transport parameters and
SETTINGS). Tickets here are sealed by `Server::tickets`, made per `Server`,
whose limits do not change while it runs, so a ticket can only come back to
a server with the settings it was issued under — unless the caller shares
ticket keys between servers, which `Server::tickets` now documents as
requiring the same limits.

A Retry (`ServerConfig::quic_retry`, on by default) drops the client's first
flight, 0-RTT included. Clients that resend 0-RTT after the Retry get it
accepted; `quiche` clients resend the request in 1-RTT, which is reported as
ordinary — correctly, since it arrived after the handshake. Both are tests
(`tests/quic.rs`, `early_data`), driven by a bare `quiche` client that
resumes a session.

Rejected: marking every request on a resumed connection that accepted 0-RTT
as early, a connection-wide flag. A request
sent after the handshake would be answered `425 Too Early`, and RFC 8470
§5.2 has the client retry it the same way, after the handshake, for ever.

## Connection ceilings and a request deadline by default (server.rs, client.rs)

Before, `ServerLimits::max_connections` and `max_connections_per_ip` were 0
(unbounded) and `ClientConfig::request_timeout` was 0 (forever), on the
principle that a server limits nothing it was not asked to. That left a
default server open to having every file descriptor and its memory taken by
one peer's connections, silent ones included, and left the only bound on a
default client request the sum of the per-step timeouts (up to `send_timeout`
30 min plus several `receive_timeout`s).

Now:

- **`ServerLimits::MAX_CONNECTIONS` = 4096.** Reference points: HAProxy 1.x
  defaulted to 2000; later versions default to what `ulimit -n` permits,
  commonly 1024; Apache's prefork MPM 256 and event MPM 400 workers. Those
  count threads or processes; a connection here costs buffers, so the ceiling
  sits higher, yet still well within a small machine's memory at the default
  `Limits`. It is not a file descriptor guard: the soft `ulimit -n` is
  commonly 1024 on Linux and 256 on macOS, below it, and when that runs out
  accepts fail and `AcceptBackoff` pauses the port, as before. The docs say to
  keep `max_connections` below `ulimit -n`.
- **`ServerLimits::MAX_CONNECTIONS_PER_IP` = 256.** One browser opens at most
  6 connections per host over HTTP/1.1 and has a 256-socket pool (Chromium
  defaults), and one connection over HTTP/2 or HTTP/3, so a single user is
  never refused; dozens behind one NAT fit; one address can hold at most a
  sixteenth of the total. The price is paid behind a reverse proxy or load
  balancer, where every connection comes from the proxy: the proxy is held to
  256 upstream connections until the ceiling is lifted. Accepted and
  documented in `docs/server.md` and `docs/upgrading.md`, since a server
  exposed directly is the case a default has to protect, and one behind a
  proxy is configured by someone who knows of the proxy.
- **NAT64.** With per-address limits on by default, `Gate::key` also treats
  RFC 6052's well-known prefix `64:ff9b::/96` like an IPv4-mapped address:
  clients a translator in front of the server maps there are counted by the
  IPv4 address they carry, instead of all of them sharing one `/64`.
  Network-specific NAT64 prefixes cannot be recognised and still group by
  `/64`. IPv6 counts by `/64` as before. Setting it turns on
  the gate's per-address bookkeeping: a lock per accept and one map entry per
  address with an open connection, bounded by `max_connections`.
- **`ClientConfig::REQUEST_TIMEOUT` = 300 s,** the same as
  `Limits::receive_timeout`. Go's `http.Client`, Python `requests` and
  `reqwest` have no total deadline by default, which is a known foot-gun;
  `httpx` defaults to 5 s per phase. Five minutes bounds a stuck exchange
  without cutting ordinary slow responses. It is below `send_timeout`
  (30 min), so an upload that takes longer than five minutes to send needs it
  raised; accepted, since such uploads are rare and the caller knows of them.

Considered and not done:

- **Deriving `max_connections` from `RLIMIT_NOFILE`,** as HAProxy 2.x does.
  Platform-specific code and a default that changes with the environment; a
  fixed number is easier to reason about, and the fd limit still applies
  underneath.
- **A default connection rate limit.** A sensible rate depends on the
  application (an API, a page with many assets), and the counts above already
  bound what a flood can hold.
- **Changing the zero-initialised C struct's meaning.** Zero has always meant
  unbounded / forever for these fields; the `_default()` calls carry the new
  values, as for every other field.
- **The standalone `Gate::new` / `soyokaze_gate_new`** keep taking every
  limit explicitly; they are building blocks, not a server's default.

## QUIC timeouts by default (quic.rs)

`QUICConfig::default()` had `idle_timeout` and `handshake_timeout` at zero,
which waits forever. `Server` and `Client` always overwrite both from
`Limits`, but code that builds a `QUICListener` or `QUICDialer` directly from
the default got endpoints a silent peer could hold indefinitely. The defaults
are now `Limits::default().read_timeout` (30 s) and
`Limits::default().handshake_timeout` (10 s), the same values `Server` and
`Client` pass in. Zero still means "forever" for a caller who sets it.

## QUIC client: ECH, IP literals, fallback, deadlines (client.rs, quic.rs)

- **ECH.** BoringSSL takes an ECH config list per `SSL`, and `quiche` creates
  the `SSL` inside `quiche::connect` from the `SSL_CTX` it is given, with no
  way to reach it before the ClientHello is written. (Under `tokio-quiche` the
  hook likewise built only the `SSL_CTX`.) With no way to pass ECH in, a QUIC dial to
  a host with an ECH configuration now fails with `Error::TLS` instead of
  silently sending the real name in the clear. Falling back to TCP+TLS (which
  can carry ECH) was considered, but silently changing the transport is its
  own surprise; the caller can configure versions to reach TCP.
- **IP literals.** RFC 6066 §3 forbids an address in SNI. When the host parses
  as an IP address the dialer passes no server name, and `QUICClientTLS::ip`
  sets the expected address on the context's verify parameters
  (`SSL_CTX_get0_param` → `X509_VERIFY_PARAM_set1_ip`), which every connection
  made from it inherits. A certificate without that IP SAN is refused.
- **Address fallback.** `connect_quic` tries every resolved address in turn
  (`Client::dial_quic`), returning the last failure if none works.
- **Handshake deadline.** `QUICConfig::handshake_timeout` is enforced by the
  `QUICDriver`, on both sides, from `Limits::handshake_timeout`, measured from
  the connection's first packet (`QUICConfig::handshake_deadline`). Without it
  a peer that sent an Initial and went quiet held its connection until the
  idle timeout. `Negotiation::accept` for QUIC is synchronous (the handshake
  runs inside the driver), so this is the deadline that bounds it. A server
  connection that times out is closed with `APPLICATION_ERROR`; a dial fails
  with `Error::Timeout`.
- **Bidirectional streams.** The client now advertises
  `initial_max_streams_bidi = 0`: RFC 9114 §6.1 forbids a server from opening
  bidirectional streams, so there is nothing to allow.
- **Context caching.** The TCP connector is built once per client. The QUIC
  context must still be built per dial — the hook returns a fresh
  `SslContextBuilder`, and quiche mutates the context after taking it, so one
  context cannot serve concurrent dials — but its expensive part, the trust
  store, is now built once (`Client::trust_store`, `TLSConfig::trust_store`)
  and shared through `SslContextBuilder::set_cert_store_ref`, which up-refs an
  immutable `X509Store`. (The earlier note that a store cannot be shared
  through the safe API was wrong for boring 4.22.) An `X509_STORE` is
  internally locked in BoringSSL and documented as shareable between contexts.
- **Happy Eyeballs.** Addresses used to be tried one after another, each for
  the whole handshake timeout, so `https://localhost/` against an IPv4-only
  QUIC listener stalled 10 s on `::1` (no ICMP comes back for UDP the way a
  TCP RST does). `Client::race` now follows RFC 8305: addresses are
  interleaved by family starting with the resolver's first (§4,
  `Client::interleave`), one attempt starts, and the next starts once
  `ClientConfig::connection_attempt_delay` (250 ms, §8) passes or the previous
  attempt fails, whichever is first; the first success wins and the other
  attempt futures are dropped. TCP dials (`Client::dial_tcp`) use the same
  race, since a blackholed address stalls TCP too; the TLS handshake then runs
  on the winner only. The race polls boxed futures in a `poll_fn` rather than
  spawning, because the attempts borrow the client; no `futures` dependency
  was added for `FuturesUnordered`. A dropped QUIC attempt stops at once:
  `QUICDialer::connect` holds its driver task in `AbortOnDrop` until the
  handshake completes (under `tokio-quiche` it ran on until its own handshake
  timeout). Not done: RFC 8305 §3's
  wait-for-AAAA resolution delay (tokio's `lookup_host` resolves both families
  in one call) and §4's history-based ordering.

## Bounded informational responses (client.rs)

`Client::request` looped over 1xx responses with no bound, and each one reset
the receive timeout, so a server that streamed `100 Continue` held the request
forever (compare golang/go#65035). `ClientConfig::max_informational_responses`
(default 8) bounds them, failing with `Error::Limit`, and
`ClientConfig::request_timeout` bounds the whole exchange (default 300 s; it
was 0, off, until "Connection ceilings and a request deadline by default").

When the request carries `Message::stream_id`, responses and stream errors for
other streams are skipped (and counted against the same ceiling). A request
that leaves the stream to the connection is first given one by
`AnyConnection::open` (base.rs): HTTP/3 already had `H3Connection::open`, which
allocates a bidirectional stream ahead of sending, so the request goes out on a
known stream and its answer can be matched. HTTP/1.x has no streams. HTTP/2
still cannot be matched: `H2Connection` allocates the stream inside
`transmit` and keeps `next_stream_id` private, so `AnyConnection::open`
answers `None` for it. The fix belongs in `h2.rs`: factor the `None` arm of
`transmit` (GOAWAY check, `local_stream_ceiling` check, allocate
`next_stream_id`, insert `H2Stream`) into a public
`H2Connection::open(&mut self) -> Result<StreamID, Error>` mirroring
`H3Connection::open`, call it from that arm, and make `AnyConnection::open`'s
H2 arm `Ok(Some(connection.open()?))`. Changing the `Connection` trait so that
`send` returns the stream was rejected: it changes every implementation and
every caller for the sake of one.

The two settings live on `ClientConfig`, not `ClientLimits`, only because
`src/ffi/api/client.rs` builds `ClientLimits` with an exhaustive struct literal
while it builds `ClientConfig` from its default. They are now exposed over FFI
on `soyokaze_client_config_t` (and in Python on `ClientConfig`); moving them
into `ClientLimits` would now be an ABI change on top, so they stay.

The default `request_timeout` was first left off, because long polls and slow
uploads are legitimate and the per-read timeouts plus the informational
ceiling already bound a hostile server. It was later turned on (300 s): those
bounds still let one request run to the sum of every step's timeout, over half
an hour, and a caller expecting an answer is better served by a deadline it can
lift than by one it has to know to add. Long polls and uploads beyond five
minutes now opt out; see "Connection ceilings and a request deadline by
default".

## Gate: IPv6 grouping and eviction (gate.rs)

- **Grouping.** Per-address limits were keyed by the full /128, giving a peer
  with a /64 2^64 allowances. `Gate::key` now groups IPv6 by
  `Gate::ipv6_prefix` (default 64, configurable through
  `ServerConfig::ipv6_prefix` / `Gate::with_prefix`; 128 restores per-address
  counting), and counts an IPv4-mapped address as the IPv4 address it carries,
  so a dual-stack socket does not give an IPv4 peer a second identity.
- **Eviction.** `bound_history` evicted the address with the oldest *first*
  attempt, which is the heaviest, longest-running abuser. It now evicts the
  least recently *seen* address (`record.back()`).
- **Cost.** Eviction clears an eighth of the bound in one pass (via
  `select_nth_unstable`) instead of scanning the whole map for every new
  address once full. A gate with no per-address limit no longer takes the lock
  or records history at all; its permits carry `ip: None`.

The prefix is on `ServerConfig` rather than `ServerLimits` for the same FFI
reason as above (`ServerLimits` is built exhaustively in
`src/ffi/api/server.rs`). `ServerLimits::gate` still exists and groups by the
default prefix; the server itself uses `ServerConfig::gate`.

## Binding (server.rs)

- **Bind address.** `ServerConfig::address` (default `::`) chooses the address
  TCP and QUIC ports bind to; previously every port bound all interfaces.
  `Port` lives in `types.rs`, so the address was added to the configuration
  rather than to `Port::TCP`/`Port::QUIC`.
- **Dual stack.** For the unspecified IPv6 address `IPV6_V6ONLY` is now cleared
  explicitly, instead of depending on the system default (which is `1` on some
  BSDs and configurable on Linux).
- **SO_REUSEPORT.** It was set on every socket. A lone socket gains nothing from
  it, and on Linux it lets another process of the same user bind the same port
  and receive a share of its connections. `Server::bind`/`serve` and
  `run` with one worker now never set it; `run` with several workers and
  `Server::open` (whose purpose is opening the same port repeatedly) still
  honour `ServerConfig::reuseport`, which keeps its default of `true`.

## Unix sockets (server.rs)

- **Default mode** is now `0o660` (`ServerConfig::UDS_MODE`) instead of
  `0o666`: owner and group may connect, other local users may not. A proxy
  running as another user is admitted by putting it in the group. The FFI
  default (`ServerConfig::DEFAULT.uds_mode`) now reads the same constant.
- **Stale sockets.** On `EADDRINUSE` the path is replaced only when `lstat`
  says it is a socket (not a link) and connecting to it is refused. A live
  socket, a regular file, or a link is never removed.
- **Mode setting.** `chmod` by path follows symlinks, and the earlier
  `lstat`-then-`chmod` only narrowed the window: a link swapped in between
  turned the `chmod` onto any file the server could change (as root, any
  file). Now (`Server::unix_socket`, `PrivateDirectory`):
  1. `mkdir` a fresh directory `.uds-<12 hex>` beside the target, mode
     `0o700` (`mkdir` never follows a link at the name it creates and fails
     if anything is there);
  2. open it with `O_DIRECTORY | O_NOFOLLOW` and `fstat` the descriptor:
     it must be a directory owned by the effective user with mode `0o700`.
     From here only this user (and root) can add, rename or remove entries
     in it, and everything goes through the descriptor;
  3. `bind` the socket at `<dir>/s` (by path — if the directory's *name* was
     swapped meanwhile, the socket lands elsewhere and step 4 finds nothing
     and fails);
  4. `fchmodat(dirfd, "s", mode, 0)` — no `AT_SYMLINK_NOFOLLOW`, which Linux
     refused before 6.6; nothing in the directory can be a link anyway;
  5. `linkat(dirfd, "s", AT_FDCWD, target, 0)`: a hard link never replaces
     an existing target (`EEXIST`) and never follows a link at the target,
     so a live socket, a regular file or a link at the path is left alone;
     a provably stale socket is removed and the link retried once;
  6. on drop, `unlinkat(dirfd, "s")` and `rmdir` the directory.
  Nobody can connect before the mode is set (the directory is private), and
  the mode change cannot be redirected. Tested on macOS (hard links to
  sockets work there as on Linux). Cost: the temporary path is
  `PrivateDirectory::OVERHEAD` (20) octets longer than the target, which must
  still fit `sun_path` (104 on macOS, 108 on Linux). `uds_mode == 0` binds at
  the path directly as before.
  This adds a direct `libc` dependency (already in the lock file through
  tokio and socket2). Rejected:
  - `fchmod` on the socket before `bind`: works on Linux (the node takes the
    socket inode's mode masked by the umask) but is ignored on macOS/BSD.
  - A temporary `umask`: process-wide, races with file creation on every
    other thread, and can widen their permissions.
  - `rename(2)` from the private directory into place: atomic, but it
    replaces whatever is at the target, including a live server's socket.
    `renameat2(RENAME_NOREPLACE)` / `renamex_np(RENAME_EXCL)` exist but differ
    per platform; `linkat` is POSIX.
  - Binding via `/proc/self/fd/N/s`: Linux only.

## Default handler and stream errors (server.rs)

The default `Handler::on_connection` broke out of its loop on any receive
error, so one peer `RST_STREAM`/`STOP_SENDING` (`Error::Stream`) tore down the
whole HTTP/2 or HTTP/3 connection. It now continues on `Error::Stream` and
stops on everything else.

### A message that is not a request (Exchange::answer)

`Exchange::answer` turns the received `Message` into a `Request`, which fails
when it has no method or no target. It used to stop the connection without a
word; the client is owed a status (RFC 9110 §15.5.1), so it is now answered
with `400 Bad Request` and then the connection stops — what came with such a
message cannot be trusted to be framed as it seems. The version parsers do
not produce such a message today; the path exists for a connection that one
day does, and for callers of `Exchange::answer` with a message of their own.

After a WebSocket handshake the message is turned back into a `Request` for
`on_websocket`. The handshake takes only the body, so that cannot fail; if it
ever did, the handler used to be skipped silently and the socket closed with
1000 as though it had finished. It is now closed with 1011 (RFC 6455 §7.4.1,
an unexpected condition) so the failure shows. Rejected: an `expect` there
(a panic in a connection task for an invariant the server can survive);
handing the handshake a clone of the request (the headers would be copied for
every WebSocket only to cover a case that does not happen).

## ECH config length (tls.rs)

`ECHKeys::encode` wrote `contents.len() as u16`, silently truncating a config
near 64 KiB. It now refuses any config whose contents plus the four-octet
header would not fit the two-octet length of the `ECHConfigList` it is
published in.
