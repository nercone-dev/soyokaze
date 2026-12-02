# TLS

TLS is provided by BoringSSL through the [`boring`](https://github.com/cloudflare/boring)
crate, and QUIC by [`quiche`](https://github.com/cloudflare/quiche), which uses
the same BoringSSL.

## Server identity

A server serves TLS on its TCP ports, and can serve QUIC at all, only when
`ServerConfig::identity` is set. Without one, TCP ports are plaintext and QUIC
ports cannot be served.

```rust
use soyokaze::Identity;

// A PEM bundle (or one DER certificate per entry) and a PKCS#8, PKCS#1 or SEC1 key.
let identity = Identity::new(vec![std::fs::read("fullchain.pem")?], std::fs::read("key.pem")?);

// Or a PKCS#12 archive.
let identity = Identity::from_pkcs12(&std::fs::read("server.p12")?, "passphrase")?;
```

In Python, `ServerConfig(certificate=..., key=...)` is a shorthand for an
identity of one chain entry.

## TLS settings

`TLSConfig` (in `ServerConfig::tls` and `ClientConfig::tls`) holds what an
nginx `ssl_*` directive would. The defaults are safe without any change, on
the server and the client, over TCP and QUIC:

| Field | Default | Meaning |
|---|---|---|
| `minimum_version` | TLS 1.2 | Oldest version negotiated; set TLS 1.3 to refuse 1.2. Nothing newer than TLS 1.3 is negotiated |
| `ciphers` | `TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:ECDHE-ECDSA-AES256-GCM-SHA384` | Suites allowed, most preferred first. Entries with an RFC 8446 name restrict TLS 1.3; the rest restrict TLS 1.2 |
| `groups` | `X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:MLKEM1024:MLKEM768:secp384r1:secp256r1`, less what BoringSSL lacks | Key exchange groups, most preferred first |
| `signature_algorithms` | `ecdsa_secp521r1_sha512:ecdsa_secp384r1_sha384:ecdsa_secp256r1_sha256` | Signature algorithms accepted and used |
| `prefer_server_ciphers` | true | Server's suite and group order win, in TLS 1.2 and 1.3 (server only). A client whose key share is for a group the server ranks lower pays one HelloRetryRequest round trip |
| `session_tickets` | true | Resumption through tickets |
| `early_data` | false | 0-RTT on resumed sessions, TCP and QUIC, as a server |
| `certificate_compression` | false | RFC 8879 zlib certificate compression |

`None` in a list field means the default above, never BoringSSL's own (wider)
list. The defaults are available as `TLSConfig::CIPHERS`,
`TLSConfig::GROUPS` and `TLSConfig::SIGNATURE_ALGORITHMS`.

TLS 1.0 and 1.1 are never negotiated (RFC 8996), whatever `minimum_version`
says. QUIC always speaks TLS 1.3 (RFC 9001).

### What the defaults rule out

- **RSA certificates.** Only ECDSA signatures and the ECDSA suite are allowed,
  so a server needs an ECDSA certificate (P-256, P-384 or P-521), and a client
  cannot reach a server that has only an RSA one. To deal with RSA, widen both
  lists, for example:

  ```rust
  let tls = TLSConfig {
      ciphers: Some("TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384".into()),
      signature_algorithms: Some("ecdsa_secp521r1_sha512:ecdsa_secp384r1_sha384:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha512:rsa_pss_rsae_sha384:rsa_pss_rsae_sha256".into()),
      ..TLSConfig::default()
  };
  ```

- **ChaCha20-Poly1305 and X25519 on its own.** A peer that offers nothing
  else is refused.
- **Groups the linked BoringSSL does not implement.** It implements
  `X25519MLKEM768` and `MLKEM1024` but not yet `SecP384r1MLKEM1024`,
  `SecP256r1MLKEM768` or `MLKEM768`, so the groups in effect are
  `X25519MLKEM768:MLKEM1024:P-384:P-256` (`TLSConfig::default_groups()`).
  A missing group joins the list as soon as BoringSSL implements it.

### Writing your own lists

- A name BoringSSL does not know makes building the context fail, so a typo
  is reported instead of silently narrowing the list.
- A `ciphers` list without any TLS 1.3 name leaves TLS 1.3 to BoringSSL's
  built-in suites (which include ChaCha20-Poly1305). A list without any TLS
  1.2 suite is refused for TCP unless `minimum_version` is TLS 1.3; QUIC,
  which is TLS 1.3 only, takes it either way. An empty list is refused.
- TLS 1.3 suites are listed by their plain names only. Rules such as
  `!TLS_CHACHA20_POLY1305_SHA256` would have no effect in BoringSSL, so they
  are refused; leave a suite out to exclude it.
- BoringSSL names the NIST curves `P-256`, `P-384` and `P-521`. It also
  accepts `prime256v1`, `secp384r1` and `secp521r1`, but not `secp256r1`.

A server refuses a client whose ALPN list contains no version it serves, with a
`no_application_protocol` alert, rather than falling back to HTTP/1.1. A client
that sends no ALPN extension at all is served HTTP/1.x.

`Message::security` tells a handler how a request arrived: whether it was
secure, the TLS version, group and cipher, whether it came over QUIC, and
whether it rode in on early data.

## Session tickets

Every port and every worker of one server seals session tickets with the same
keys (`Server::tickets`), so a client resumes whichever worker it reaches, over
TCP and QUIC alike. The keys are random, live only in memory, and rotate every
`ServerConfig::ticket_rotation` (48 hours, BoringSSL's own default). A restart
starts with fresh keys. Set `TLSConfig::session_tickets` to false to give up
resumption so that no ticket key ever protects a past session.

## Early data (0-RTT)

Early data can be replayed by an attacker, so it is off by default.

- **Over TCP**, `TLSConfig::early_data` allows it on resumed sessions. A
  request that arrived as early data has `Message::security.early_data` set;
  answer `425 Too Early` (RFC 8470) to any such request that is not safe to
  replay.
- **Over QUIC** a server accepts it the same way, when `TLSConfig::early_data`
  is on: a request any of whose octets arrived in 0-RTT has
  `Message::security.early_data` set, even when it is read after the
  handshake completed, and a request sent after the handshake does not.
  With `ServerConfig::quic_retry` on (the default), the Retry drops the
  client's first flight, so 0-RTT takes effect only with clients that send
  it again after the Retry; clients built on `quiche` send the request after
  the handshake instead, and it is reported as ordinary. Servers that share
  ticket keys (`Server::tickets`) must share their limits too, since 0-RTT is
  accepted under the ticket alone.
- **As a client** the library never sends early data: it keeps no sessions to
  resume.

## Encrypted Client Hello

ECH hides the server name a client asks for.

- Server: generate keys with `ECHKeys::generate(public_name, config_id)` and
  put them in `ServerConfig::ech`. `public_name` is what an observer sees
  instead of the real name, and must be a name the server holds a certificate
  for, since a client that fails ECH falls back to it. Publish
  `ECHKeys::config_list()` to clients, usually in the HTTPS DNS record.
- Client: put the config list in `ClientConfig::ech`, keyed by host; a host of
  `*` applies wherever no exact entry matches.

The QUIC client fails with `Error::TLS` when dialling a host that has an ECH
configuration, rather than send the real server name in the clear: the QUIC
library offers no way to pass an ECH configuration in. Offer HTTP/2 or HTTP/1.1
to reach such a host over TCP, which carries ECH.
