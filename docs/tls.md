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
nginx `ssl_*` directive would:

| Field | Default | Meaning |
|---|---|---|
| `minimum_version` | TLS 1.2 | Oldest version negotiated; set TLS 1.3 to refuse 1.2 |
| `ciphers` | Mozilla "intermediate" (server), the `boring` connector's list (client) | Restricts and orders TLS 1.2 suites (BoringSSL fixes the TLS 1.3 order) |
| `groups` | BoringSSL's list | Key exchange groups, most preferred first |
| `signature_algorithms` | all BoringSSL accepts | Signature algorithms to accept |
| `prefer_server_ciphers` | false | Server's suite order wins (server only) |
| `session_tickets` | true | Resumption through tickets |
| `early_data` | false | 0-RTT on resumed TLS-over-TCP sessions |
| `certificate_compression` | false | RFC 8879 zlib certificate compression |

TLS 1.0 and 1.1 are never negotiated (RFC 8996), whatever `minimum_version`
says. QUIC always speaks TLS 1.3 (RFC 9001).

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
- **Over QUIC** it is never accepted, whatever the setting, because the QUIC
  stack does not report which requests arrived as early data, so a handler
  could not tell them apart.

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
