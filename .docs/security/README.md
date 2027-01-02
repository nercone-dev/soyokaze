# Security

What Soyokaze defends against, where the defense lives, and how it is checked. A
defense that has no test or conformance check is a claim, not a defense: each row
below names where to look.

| Page | Threat class |
|---|---|
| [messages.md](messages.md) | Header injection and response splitting; field and pseudo-header validity; request routing consistency |
| [http1.md](http1.md) | Request smuggling and desynchronization in HTTP/1.x |
| [websocket.md](websocket.md) | Cross-site WebSocket hijacking, frame abuse, memory exhaustion |
| [unsafe.md](unsafe.md) | Memory safety: where `unsafe` exists and why each use is sound |

## Resource exhaustion and floods

These share one design: **a cost the peer can impose cheaply is capped by a counter in
`Limits`, and exceeding it fails the connection with `Error::Limit`.** Counters are
refunded by *real progress* (data actually moved), not by traffic that merely looks
like progress.

| Attack | Defense | Where |
|---|---|---|
| Slow handshakes (slowloris at the TLS/preface stage) | `max_pending_handshakes` bounds concurrent negotiations; `handshake_timeout` (10 s) bounds each; one address holds at most `max_pending_handshakes_per_ip` of the slots (a quarter by default) and its other connections wait, so 256 silent connections from one address, which its connection ceiling allows, do not stop the port; the connection `Permit` is held from accept so the count includes connections still negotiating | `Negotiation`, `Listener::accept`, `Gate` |
| Too many connections, or too many from one address | `Gate`: total, per address (IPv6 grouped by `/64`, NAT64 and IPv4-mapped addresses folded to their IPv4), rate windows. A refused connection costs an accept and nothing more; over QUIC, one packet that says so (CONNECTION_REFUSED) and no handshake. Each window's count is a binary search of the address's time-ordered history (`partition_point`), not a walk, since it runs under the one lock every accept takes | `api::gate` |
| Out of descriptors | `AcceptBackoff` pauses accepting (10 ms doubling to 1 s) and recovers; it never ends the port | `api::server` |
| Rapid reset (CVE-2023-44487) | `max_premature_resets` per connection. It is a balance, not a lifetime total: each stream that finishes normally gives one back, so a peer can have at most as many streams reset as it has had served in full, plus the budget, and `max_requests_per_connection` bounds those. That bounds the resets, not the work: a handler runs on after its stream is reset, so the connection takes no further request while `max_concurrent_streams` handlers run (`Exchange::run`). Handlers are not cancelled instead, since one dropped at any `.await` could leave its own state half changed. A lifetime total cut off long-lived connections (a browser tab, a gRPC channel) after a thousand ordinary cancels; a pure time-based refund was rejected because a flood paced just under it would never be cut off | `H2Session::spend_reset`, `H2Session::retire`, `H3Session::spend_reset`, `H3Session::retire` |
| MadeYouReset (CVE-2025-8671) | Resets this end is **made** to send draw on the same `max_premature_resets` budget as ones the peer sends, so provoking resets is as expensive as sending them. HTTP/3 counts the same way: every reset the worker sends over something the peer sent (a malformed message, a content-length mismatch, a field section the session refuses) goes through `H3Worker::reject_stream`, which spends the session's budget, so the two versions cannot drift apart again. A peer `RESET_STREAM` or `STOP_SENDING` before the response also spends it, a `STOP_SENDING` that comes with or ahead of its request included (`H3Worker::refuse_stopped`) | `H2Session::reject`, `H3Session::spend_reset`, `H3Worker::reject_stream` |
| PING / SETTINGS / empty-frame floods (CVE-2019-9512, CVE-2019-9515 family) | `max_idle_frames`: frames that advance no stream are counted. The budget is refunded by data actually moved, `h2_progress_octets` octets per frame, so a one-octet DATA frame between every thousand PINGs cannot keep the flood alive; time refunds it slowly (`IDLE_REFUNDS_PER_SECOND`, 10 a second) so a quiet, PING-kept connection never exhausts it. HTTP/3 has none of these frames, and counts interim (1xx) responses, as HTTP/2 also does | `H2Session::idle`, `progress`, `H3Session::idle`, `progress` |
| CONTINUATION flood (CVE-2024-27316 and kin) | A field block may span at most `max_headers_size / 9` CONTINUATION frames (a block may not spend more on framing than it may spend on fields); the octet ceiling alone does not bound them, since a CONTINUATION frame may be empty | `H2Session::max_continuations` |
| Compression bombs | A coded body is decoded as it is read, a piece of at most `stream_chunk_size` at a time, so a reader that streams it never holds more than one piece. `max_decompressed_body_size` (64 MiB, the same as `max_message_body_size`) bounds what a gathering reader can be made to hold, so a coded body never costs more memory than a plain one could. It was 256 MiB; at deflate's 1032:1 ceiling that let some 256 KiB force a quarter of a gibibyte per request, for no use a plain body was not already denied. `max_encoder_table_size` bounds HPACK/QPACK memory whatever the peer allows | `IncomingBody::decode`, `Message::decompress`, `codecs` |
| HPACK/QPACK abuse (endless integers, EOS in Huffman, blocked streams) | Prefixed integers have a bounded length; Huffman EOS and padding are validated; blocked QPACK streams are capped (`max_blocked_streams`) and time out (`qpack_block_timeout`) | `codecs::fields`, `huffman`, `qpack`; seeds in `fuzz/corpus/` |
| Unbounded unread buffers | `max_connection_buffer_size`; flow-control credit returns only as bodies are read, and a body whose stream was reset counts until it is read or dropped, so sending and resetting over and over buys no memory. Over HTTP/3 what waits for a tunnel's reader counts too | `H2Session`, `IncomingBody`, `TunnelQueue` |
| Unbounded streams | `max_concurrent_streams`, `max_peer_uni_streams`, `max_requests_per_connection` (HTTP/2 and HTTP/3; over HTTP/2 every stream the peer opens counts, refused or not) | `H2Limits`, `H3Limits`, `H2Session::wind_down` |
| Field sections past `SETTINGS_MAX_HEADER_LIST_SIZE` | The setting is advisory (RFC 9113 §6.5.2), so a section that decodes past it costs its stream: it is decoded to its end with its fields dropped, keeping the HPACK tables in step, and a server answers 431 (§10.5.1). The hard ceiling is on the compressed block (`max_headers_size` octets, and `max_headers_size / 9` CONTINUATION frames), which has to be held whole; past it the connection fails. A section that decodes large from few octets costs no memory past the ceiling, and its references to the table are checked but not copied | `hpack::Decoder::decode`, `H2Session::too_large` |
| Spoofed-source QUIC floods and reflection | Retry (address validation) on by default (`quic_retry`): costs one small packet and no state per datagram. The token is sealed with HMAC-SHA256 under a private key, binds the address *and port* and the Retry's source connection ID, expires after 10 s (`AddressTokens::LIFETIME`), and replaying it reaches the connection it already started instead of starting another | `quic/token.rs`, `quic/initial.rs` |
| QUIC floods that keep a socket readable | The listener yields to the connections on its thread every `QUICListener::BATCH` (64) datagrams | `QUICListener::run` |
| A QUIC peer that keeps changing its address | What `quiche` reports of paths is taken on every pass, since it queues it without bound | `QUICDriver::watch_paths` |
| Orphaned QUIC packets | Stateless Reset tokens computed from the connection ID under a static key, so a reset can be sent for an ID the endpoint has forgotten | `quic/reset.rs` |
| Unbounded client state | `max_cookies`, `max_cookies_per_domain`, `max_hsts_entries`, pool limits | `cookies`, `hsts`, `api::pool` |
| Slow readers/writers | `read_timeout`, `write_timeout`, `receive_timeout`, `send_timeout` | `Limits` |
| PRIORITY_UPDATE floods (RFC 9218) | HTTP/2: updates held for streams not yet open count with the open streams against `SETTINGS_MAX_CONCURRENT_STREAMS`, one entry per stream, and past it is `PROTOCOL_ERROR` (§7.1 MUST). HTTP/3: held only for request streams inside the QUIC stream limit, one per stream, and dropped beyond. A PRIORITY_UPDATE advances no stream, so on HTTP/2 it also counts toward `max_idle_frames` | `H2Session::priority_update`, `H3Session` early priorities |
| Starvation by priority | `h2_fair_share`: one HTTP/2 frame in eight goes to the stream that has waited longest whatever its urgency, so a client sending only `u=0` cannot hold others back (RFC 9218 §10); tunnels always share (§11) | `H2Session::next_sender` |
| Datagram and capsule memory | `max_capsule_size` bounds what one Capsule Protocol stream holds (a capsule is read whole, and a longer one is dropped as it arrives); `max_datagram_size` drops larger datagrams; `max_queued_datagrams` drops the newest datagram once a stream holds that many unread, so a peer flooding QUIC datagrams costs bounded memory and stalls no other stream | `CapsuleReader`, `HTTPDatagrams`, `H3Worker` |
| Slow bodies (slowloris / slow POST in the body) | `min_body_rate` after `body_rate_grace` (see below), the same for HTTP/1.x, HTTP/2 and HTTP/3. Over HTTP/1.x a body cut off closes the connection, and the read under way is abandoned at once (`H1Input::cut_off`) rather than when it times out | `Pace`, `IncomingBody::pace`, `H1Input::feed` |

### Slow bodies and message deadlines

`read_timeout` is per read, so a peer that sends one octet just before each
read would give up holds a connection for ever. The head is bounded by
`receive_timeout`; the body by a rate floor, `min_body_rate` (500 octets a
second) after `body_rate_grace` (20 s), each octet earning `1 / rate` seconds
more. The floor lives in the one body channel every version shares
(`IncomingBody`), so HTTP/1.x, HTTP/2 and HTTP/3, client and server, hold to it
the same way, and a version cannot be added without it.

- **Only waiting counts.** The clock runs while the reader is waiting for a
  piece and stops while it holds one, so a handler that reads slowly (or
  writes the body to a slow disk) is never blamed on the peer. The timer runs
  on the runtime's clock, the same one the accounting reads.
- **The numbers** are Apache `mod_reqtimeout`'s defaults
  (`header=20-40,MinRate=500 body=20,MinRate=500`), the longest-standing
  rate-based defence of this kind. `receive_timeout` went from 300 s to 60 s,
  nginx's `client_header_timeout`; over HTTP/2 and HTTP/3 it is also the wait
  for the next message, where nginx's `keepalive_timeout` is 75 s.
- **A client has no floor by default** (`ClientLimits` sets `min_body_rate:
  0`). A client chose its server, and responses that trickle on purpose
  (server-sent events, streamed generation) are common; cutting those off by
  default would make callers turn the floor off to get correct behavior, which
  is the wrong way round.
- **A body nobody reads has no reader to hold it to a rate.** Over HTTP/1.x what is left
  of it is read past so the connection can carry the next message, up to
  `inline_body_size` octets and for `read_timeout` **in all**, then the connection is
  given up (`H1Input::feed`). It ran on `read_timeout` per read at first: one octet at a
  time held the transport for days, on a task of its own that outlived the connection
  and so its place under `max_connections`.
- **`write_timeout` counts from the last progress**, on HTTP/1.x as on HTTP/2, and
  bounds closing too: TLS's `close_notify` waits for room in the socket, which a peer
  that reads nothing never makes.
- **Tunnels are exempt.** `CONNECT` and WebSocket streams carry traffic whose
  pace is the application's, not the peer's attack surface.
- **HTTP/1.x closes the connection** on a cut-off body, since the rest would
  arrive just as slowly and must be read past before the next message. HTTP/2
  and HTTP/3 discard the rest and ask the peer to stop once the response is
  sent, as for any body the reader drops.

Considered and not taken:

- *A whole-body deadline* (`body_timeout`): it either cuts off large uploads on
  slow but honest links or is so long it does not bound a trickle. A rate
  scales with the body.
- *Counting wall-clock time since the body began* rather than waiting time:
  it blames the peer for a slow handler, and a handler that pauses between
  pieces would see its own uploads fail.
- *Enforcing the rate in each version's read loop*: three copies that would
  drift, as the reset budget did between HTTP/2 and HTTP/3.

## Client addresses behind proxies

`Forwarded` (RFC 7239) and `X-Forwarded-*` are written by whoever sent the request,
so they are believed only as far as `TrustedProxies` allows. They are read at all only
when the peer itself is trusted; the list is then walked from the nearest hop, and the
first hop whose address is not trusted is the client. Only the nearest `max_hops`
entries are read. When the walk runs past them, or reaches an entry that does not
parse, the client is not known (`None`), and never passed off as the proxy. Each entry
is judged on its own and the list is split from its end (`Forwarded::split_last`):
refusing a field for one bad octet anywhere in it let a client hide the address its
proxy had added, by sending that octet. An empty trust list believes nothing. This is the
"rightmost untrusted" rule; taking the leftmost entry, which many frameworks do, lets
any client name its own address.

With `proxy_protocol` set, every stream connection must begin with a PROXY header
(v1 or v2), read before anything else under its own `timeout` and `max_size`; one
without a valid header is closed. With `sources` set, a connection from any other
address is closed before anything is read, since its real peer would otherwise be
answered as the address it claimed. Without `sources`, any peer is believed, which is
safe only on a port nothing but the load balancer can reach. At accept the `Gate`
counts such a connection in total only; the per-address limits are checked once the
header has named the client (`Permit::claim`), before anything is negotiated.

## Forms and interim responses

- `multipart/form-data` is parsed incrementally under `MultipartLimits`:
  `max_parts`, `max_header_size` (each part's header section), `max_part_size` and
  `max_size`. A boundary
  is checked against RFC 2046 (1 to 70 characters of the allowed set) when the parser
  is built. `Request::form` gathers the body under `max_size` first, so a form can
  never cost more than a body could.
- A `Range` with several ranges is sorted and merged where ranges overlap or lie
  within `ByteRange::COALESCE_GAP` (80 octets) of each other, so asking for the same
  octets many times never costs more than the file. A set of more ranges than allowed,
  or with one that does not parse, is ignored and the whole representation sent
  (RFC 9110 §14.2).
- `100 Continue` is sent only when the handler first reads the body, or when it sends
  one itself. A handler that answers without reading never invites the content, so a
  refused upload is not transferred. At most one `100` is sent per request.
- A `101` cannot be sent through `send_interim`: switching protocols is the upgrade
  path's alone, so a handler cannot switch a connection without the checks of that
  path.

## TLS

- Floor of TLS 1.2 that cannot be lowered (RFC 8996); TLS 1.0/1.1 are never negotiated.
- Default suites: AEAD and forward secrecy only. No CBC, no RSA key transport, no static
  or finite-field DH. Signatures: ECDSA preferred, then RSA-PSS and RSA PKCS#1 v1.5,
  each over SHA-256 or longer; never SHA-1 or MD5 (RFC 9155). Post-quantum hybrid
  groups preferred, then X25519, then the NIST curves. See
  [docs/tls.md](../../docs/tls.md).
- The default signature algorithms and TLS 1.2 suites were ECDSA-only. That was
  reverted: it made a default client fail the handshake with every server holding an
  RSA certificate, a large share of the web, and so pushed callers to widen the lists
  themselves, while RSA-PSS and PKCS#1 v1.5 over SHA-256+ with ECDHE and AES-GCM are
  forward-secret AEAD and recommended by RFC 9325 §4.2 and Mozilla's "intermediate"
  profile. Kept out: CBC, RSA key transport, SHA-1, TLS below 1.2. ChaCha20-Poly1305
  stays out as before: a server that offers it offers AES-GCM too in practice
  (Mozilla's profiles list both), so leaving it out costs no reach. `check_key` still refuses at
  start-up a key no configured algorithm can sign with (an Ed25519 key under the
  defaults, an RSA key under an ECDSA-only list).
- X25519 joined the default groups (RFC 9325 §4.2.1 SHOULD; Mozilla lists it first).
  Not for reachability, since every TLS 1.3 server must implement secp256r1 (RFC 8446
  §9.1), but because BoringSSL sends a second key share for the first classical group
  beside `X25519MLKEM768`; with X25519 first, that share is the one most servers
  without ML-KEM prefer, as with browsers, instead of P-384 and a possible
  HelloRetryRequest.
- **0-RTT is off by default** and, when on, is marked on every message
  (`Security::early_data`) so replays can be handled. Over QUIC the mark does not
  depend on the order the packets arrive in, which whoever replays them chooses
  (`QUICDriver::take_in`).
- Session ticket keys rotate (48 h default), are shared across workers, and secret
  bytes are wiped with `OPENSSL_cleanse` rather than dropped.
- Server names are verified on every client dial; the platform trust store is the
  default and `roots` replaces it, never augments it silently. An empty `roots`
  is refused: read as "none given", a configuration that failed to load its CA
  would trust every public one.
- The platform trust store is `PlatformRoots` (`tls.rs`), not BoringSSL's
  `set_default_verify_paths`. That reads only its build's `OPENSSLDIR` file, which on
  macOS lacks roots the keychains trust (example.com failed with "unable to get local
  issuer certificate" while curl succeeded) and on Debian and Ubuntu often does not
  exist, leaving a store that trusts nothing. Order: `SSL_CERT_FILE`/`SSL_CERT_DIR`
  (only those; a missing named path is an error), then on macOS the user, admin and
  system trust settings (Security framework), then the first existing bundle of
  `PlatformRoots::FILES` plus `/etc/ssl/certs` and `/etc/pki/tls/certs`. The lists
  are `openssl-probe`'s (used by `rustls-native-certs`), which cover Go's
  `root_linux.go`; the environment rule and the trust-settings walk follow
  `rustls-native-certs`. An empty store is an error. Loaded once per process, and
  by a dial on Tokio's blocking pool, since the keychains take about 0.1 s.
- Reading macOS trust settings: user over admin over system; empty settings mean
  "always trust"; `Deny` excludes; settings only for other policies (S/MIME, code
  signing) leave the decision to the next domain. `rustls-native-certs` treats that
  last case as trusted; here it is not, so a root a user trusted only for mail is not
  trusted for TLS. This needs one call `security-framework` does not wrap
  (`SecTrustSettingsCopyTrustSettings`, to tell empty settings apart). Constraints on
  application, host name or key usage are not applied.
- Directories are read eagerly (every regular file, not recursive, links followed, a
  file reached through several hash links once), as Go and `rustls-native-certs` do,
  rather than OpenSSL's lazy hash lookup, so a directory without `c_rehash` links
  works. Only `CERTIFICATE` PEM blocks (and DER) are read; OpenSSL's `TRUSTED
  CERTIFICATE` form, which carries per-purpose trust (RHEL's `ca-bundle.trust.crt`),
  is skipped rather than trusted for every purpose.
- ECH keys on the server and config lists on the client are explicit configuration.
  `ECHConfigList::parse` consumes the list exactly (RFC 9849 §4): octets left after
  the last config are an error, not padding to skip, so two parsers can never
  disagree about what a published list holds.
- **A client never sends 0-RTT**, whatever `TLSConfig::early_data` says
  (`TLSConfig::client_builder` turns it off). Resumed sessions are taken once each
  and kept per origin, at most two, and `Client::network_changed` drops them all.
- **An end of the transport is not an end of the data.** `TLSStream`, which client
  and server connections run over, fails a read with `UnexpectedEof` when the
  transport ends without the peer's closure alert; BoringSSL's stream reports it
  as an ordinary end, and an attacker on the path who closed the transport could
  cut a response short unnoticed (RFC 9112 §9.8). `Buffer::fill` turns it into
  `Error::Closed`, which is what every place that owes more octets already
  reports, so only a body framed by the close changes: messages with a length or
  chunks, idle closes and HTTP/2 behave as before. No opt-out: the octets are
  handed over before the error, so a caller can accept them knowingly, where a
  switch would accept every truncation unseen.
- **Mutual TLS** checks a client certificate against `ClientAuth::roots` only,
  never the platform store; requiring one without roots is refused at build time.
- An `Alt-Svc` alternative is checked against the **origin's** host name, never the
  alternative's (RFC 7838 §2.1), and is learnt only from a secure response.

## Proxying UDP

A UDP proxy relays to addresses a client names, so it is a server-side
request forgery and reflection tool unless it is limited. Defaults are set
so that a server that has not decided never relays:

- `Handler::accept_udp_proxy` is false and `on_udp_proxy` refuses with 501
  by default. In C and Python both callbacks must be set before any request
  is taken on.
- `UDPForwarder` exists only if the handler builds one, and its
  `UDPProxyPolicy::default()` permits nothing. `UDPProxyPolicy::internet()`
  permits public addresses only.
- Internal addresses need `allow_internal` even when an `allow` network
  covers them, so `allow: ["0.0.0.0/0"]` does not quietly include
  127.0.0.1 or 169.254.169.254 (cloud metadata). `UDPProxyPolicy::internal`
  follows the IANA IPv4 and IPv6 Special-Purpose Address Registries (RFC
  6890 and its updates): every block not marked globally reachable is
  internal. IPv4: "this network" (0/8), private, loopback, CGNAT
  (100.64/10), link-local, IETF protocol assignments (192.0.0/24),
  documentation, the deprecated 6to4 relay anycast (192.88.99/24, RFC
  7526), benchmarking (198.18/15), multicast, reserved (240/4) and
  broadcast. IPv6: discard-only (100::/64) and the dummy prefix
  (100:0:0:1::/64, RFC 9780), IETF protocol assignments (2001::/23, whose
  few globally reachable entries such as AS112 are left out too: a UDP
  proxy has no reason to reach them), documentation (2001:db8::/32 and
  3fff::/20), segment routing SIDs (5f00::/16), ULA, link-local, site-local
  (fec0::/10, deprecated but still routable on old networks), multicast,
  and NAT64 (64:ff9b::/32, both the well-known /96 and the local-use
  64:ff9b:1::/48). The registry marks 64:ff9b::/96 globally reachable, but
  what it reaches depends on the translator, which may be on the proxy's
  own network, so it stays internal. IPv6 forms that carry an IPv4 address
  are judged as the IPv4 address: IPv4-compatible (::/96, which holds ::
  and ::1), IPv4-mapped (::ffff:0:0/96), IPv4-translated (::ffff:0:0:0/96)
  and 6to4 (2002::/16). So `::ffff:127.0.0.1` and `2002:7f00:1::` cannot get
  around the check, while 6to4 for a public address is not refused. `deny`
  networks win over everything. The list is in
  `UDPProxyPolicy::internal`; check it against the registries when they
  change.
- The forwarder resolves the name once, takes the first permitted address a
  socket opens to and `connect`s the socket to it. A name that resolves to both a public and
  an internal address reaches only the public one. DNS rebinding cannot
  move a tunnel already open, and the kernel drops datagrams from any other
  source. At most 64 names resolve at once, for 10 s each, so names whose
  servers do not answer cannot take the runtime's blocking threads.
- A tunnel idle for `idle_timeout` (120 s by default) is closed, so
  abandoned tunnels do not hold sockets. A socket error that leaves the
  socket unusable closes the stream too. ICMP unreachable errors, which
  anyone on the path can forge, do not: they drop one datagram.
- Datagrams go out with Don't Fragment set, so the proxy does not fragment
  for the client (RFC 9298 §3.1), and a payload is at most 65 527 octets.
- A refusal says why in `Proxy-Status`, but only with the RFC 9209 error
  token, not the resolver's or the system's message, so it shows no more of
  the proxy's network than the status already does.
- Datagram and capsule sizes and queue depths are bounded (see the flood
  table above).

Rejected: relaying by default with a built-in deny list. A deny list has to
be complete to be safe, and every environment has its own internal ranges
(VPNs, Kubernetes service CIDRs). An allow list fails closed.

## Client credentials and proxies

- Credentials are kept per origin and sent to no other, a redirect's included;
  `Authorization`, `Proxy-Authorization` and `Cookie` are stripped on a
  cross-origin redirect whatever `redirect_policy` says.
- Basic sends the password as it is, so it is refused over plaintext unless
  `basic_over_plaintext` is set. `Credentials` and `ProxyCredentials` print the
  username only, and the Digest `cnonce` comes from the system's CSPRNG.
- A proxy is used only when configured or when `proxy_from_environment` is on;
  only the lowercase `http_proxy` is read, since CGI turns a request's `Proxy:`
  header into `HTTP_PROXY` (httpoxy, CVE-2016-5385). Every request is tunnelled, so
  the proxy sees the host and port, not the request.

## Sockets

- A Unix socket is created in a private directory, given its mode, and *then* linked
  into place (`PrivateDirectory`), so nobody can connect before the mode is in place
  and no link swapped in anywhere can turn the mode change onto another file. Default
  mode `0o660`.
- A stale socket file is removed only when the path itself (not a link) is a socket
  and connecting to it is refused. The probe is a datagram socket, which a live stream
  socket answers with `EPROTOTYPE` whatever its state: a stream one is refused on macOS,
  and waits on Linux, while a live server's backlog is full. What is found stale is
  moved aside and compared before it is removed, since another server starting at the
  same moment may have replaced it. Rejected: a lock file beside the socket (left behind
  like the socket is, and a server of an earlier version would not hold it).
- A socket that is alone on its port never uses `SO_REUSEPORT`, since on Linux that
  would let any other process of the same user bind the same port and take a share of
  its connections.
- A server binds `127.0.0.1` unless told otherwise, so one started without a
  thought about exposure is not reachable from the network. It used to bind `::`
  (every interface); that made `Server::default()` in a quick test a public
  listener on any host with a routable address. `::1` was not chosen: with
  `IPV6_V6ONLY` cleared it still refuses IPv4, so `http://127.0.0.1:port/`, the
  form every example and most tools use, would fail.
- `IPV6_V6ONLY` is cleared explicitly when `::` is named, rather than left to the
  system default, so `::` reliably means both families.

## Process safety

- `#![deny(clippy::undocumented_unsafe_blocks)]`: every `unsafe` block has a `SAFETY:`
  justification ([unsafe.md](unsafe.md)).
- A handler that panics ends only its own stream; a response the connection cannot
  frame closes the connection rather than being sent.
- Peer input never panics: it returns `Error`.
- A panic never unwinds across the C ABI, which is undefined behavior (or an abort,
  since Rust 1.81). Every `extern "C"` function runs its body under `Guard::run`
  (`catch_unwind`), and answers a panic as for an absent argument, or with
  `SOYOKAZE_PANIC` when it returns a status. A blocking call made on the library's
  own runtime, which tokio refuses with a panic, is answered with
  `SOYOKAZE_RUNTIME`; see [../ffi.md](../ffi.md).

## Reporting a vulnerability

See [SECURITY.md](../../SECURITY.md): report privately through a GitHub Security
Advisory, not in a public issue.
