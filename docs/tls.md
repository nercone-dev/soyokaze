# TLS and QUIC

TLS is BoringSSL, through the `boring` crate. QUIC is `quiche`, over the same
BoringSSL. The HTTP version of a TLS connection is settled by ALPN during the
handshake, so this is also where negotiation happens.

## Serving over TLS

```rust
use soyokaze::{Identity, Port, Server, ServerConfig};

let chain = std::fs::read("fullchain.pem")?;   // DER or PEM; a bundle may be one entry
let key = std::fs::read("privkey.pem")?;       // PKCS#8, PKCS#1 or SEC1

let config = ServerConfig {
    identity: Some(Identity::new(vec![chain], key)),
    ..ServerConfig::default()
};
let handle = Server::new(config).serve(handler, &[Port::TCP(443), Port::QUIC(443)]).await?;
```

- `Identity::new(certificates, key)` takes blobs; DER or PEM is told apart by
  contents (`Format`), so nothing has to be declared. The chain may be one PEM
  bundle or one certificate per entry. A malformed chain or key surfaces when
  the server builds its contexts.
- `Identity::from_pkcs12(raw, passphrase)` unwraps a `.p12` or `.pfx`. It is
  parsed immediately and kept as DER, so the passphrase is not retained. Pass
  `""` for an archive with no passphrase.
- **With an identity, a TCP port speaks TLS. Without one it is plaintext.** A QUIC
  port without an identity cannot be served (QUIC requires TLS 1.3).
- The same `ServerConfig::identity` serves TCP and QUIC ports.

### Defaults are strict

When a `TLSConfig` field is `None`, Soyokaze uses its own list, not BoringSSL's
wider default:

| Field | Default |
|---|---|
| `ciphers` | `TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256` |
| `groups` | `X25519MLKEM768`, `SecP384r1MLKEM1024`, `SecP256r1MLKEM768`, `MLKEM1024`, `MLKEM768`, `X25519`, `secp384r1`, `secp256r1` (those this BoringSSL implements) |
| `signature_algorithms` | `ecdsa_secp521r1_sha512:ecdsa_secp384r1_sha384:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha512:rsa_pss_rsae_sha384:rsa_pss_rsae_sha256:rsa_pkcs1_sha512:rsa_pkcs1_sha384:rsa_pkcs1_sha256` |
| `minimum_version` | TLS 1.2 (never lower: RFC 8996) |
| `prefer_server_ciphers` | `true` |
| `session_tickets` | `true` |
| `early_data` | `false` |
| `certificate_compression` | `false` (RFC 8879 zlib compression of certificates; either side falls back to plain certificates against a peer that does not join in) |

The consequences to know about:

- **ECDSA and RSA certificates both work with the defaults**, on either side.
  ECDSA is preferred; RSA is signed with RSA-PSS or PKCS#1 v1.5 over SHA-256,
  SHA-384 or SHA-512 (PKCS#1 v1.5 only in TLS 1.2 and in certificates, as RFC
  8446 §4.2.3 allows). SHA-1 and MD5 signatures are refused (RFC 9155). An
  Ed25519 key needs `ed25519` named in `signature_algorithms`.
- The TLS 1.2 suites are ECDHE with AES-GCM, signed with ECDSA or RSA: the four
  RFC 9325 §4.2 recommends, which Mozilla's "intermediate" profile also
  carries. ChaCha20-Poly1305, CBC suites, RSA key transport and static or
  finite-field Diffie-Hellman are left out: forward secrecy and an AEAD
  always, the larger key first.
- Post-quantum groups come before the classical ones they fall back to:
  X25519 first (RFC 9325 §4.2.1; Mozilla lists it first too), then the NIST
  curves. A client sends a key share for `X25519MLKEM768` and one for the
  first classical group, X25519, as browsers do.
- The defaults used to be ECDSA-only. That made a default client fail the
  handshake with every server holding an RSA certificate (a large share of the
  web; `https://self-signed.badssl.com/` failed at the ClientHello), for no
  security gain, so RSA was admitted. Set `signature_algorithms` and `ciphers`
  to ECDSA names to go back to it.
- A few servers reset a connection whose ClientHello carries a post-quantum
  key share, since it no longer fits one packet (badssl.com does at the time
  of writing; so does curl against it with `--curves X25519MLKEM768:X25519`).
  Browsers send the same share, so this is the server's bug; set `groups` to
  `X25519:P-256` for a client that must reach such a server.
- An unknown cipher or group name fails building the context; it is not skipped.
- Raise `minimum_version` to `TLSVersion::V1_3` to refuse TLS 1.2 as well.
  A QUIC context speaks TLS 1.3 whatever this says.
- A list with no TLS 1.2 entry is only accepted with `minimum_version` at 1.3.

### Session tickets and early data

Tickets are on by default, with keys rotated every 48 hours
(`ServerConfig::ticket_rotation`) and shared by every worker of the server. Turn
`session_tickets` off to trade resumption away so no ticket key ever protects a
past session.

**Early data (0-RTT) is off by default** because a request carried in early data
may be a replay. If you enable it, `request.security.early_data` says whether a
request rode in on it, and non-idempotent requests must not be acted on without
checking it.

## What the handshake settled

Every message carries `security` (`Security`): `secure`, `tls`, `tls_version`,
`tls_group`, `tls_cipher`, `quic`, `quic_version`, and `early_data`. A QUIC
connection leaves the group and cipher absent: the QUIC stack does not hand its
TLS session out to be read.

## Clients

By default a client verifies against the platform's roots and offers every
supported version. See [Client](client.md) for `roots`, `versions` and `secure`.

The platform's roots are `PlatformRoots::load()` (in `soyokaze::tls`), taken
once per process (`PlatformRoots::shared()`), the first of:

1. **`SSL_CERT_FILE` and `SSL_CERT_DIR`**, when either is set: only the bundle
   and directories (separated by `:`) they name. A location that does not exist
   is an error, not a smaller store.
2. **macOS:** the certificates the user, admin and system trust settings trust
   as roots for TLS servers (the Security framework), so a root added in
   Keychain Access is trusted and one marked "Never Trust" is not.
3. **The usual files:** the first of `PlatformRoots::FILES` that exists
   (`/etc/ssl/certs/ca-certificates.crt` on Debian and Ubuntu,
   `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem` on Fedora and RHEL,
   `/etc/ssl/ca-bundle.pem` on openSUSE, `/etc/ssl/cert.pem` on Alpine, …) and
   every certificate in `/etc/ssl/certs` and `/etc/pki/tls/certs`. On macOS
   this is the fallback when the keychains yield nothing.

Finding no root at all is an error (`Error::TLS`) when the first secure dial
builds its configuration, rather than a client that trusts nothing. BoringSSL's
own default (`/etc/ssl/cert.pem` under its build's `OPENSSLDIR`) is not used:
on macOS that file lacks roots the keychains trust, and on Debian and Ubuntu it
often does not exist.

```rust
let config = ClientConfig {
    roots: Some(vec![std::fs::read("my-ca.pem")?]),
    ..ClientConfig::default()
};
```

`roots` **replaces** the platform store, and an empty list is refused. Server names are verified against the
certificate for every dial.

## Encrypted Client Hello

ECH encrypts the server name in the handshake so a watcher sees only the public
name.

Server:

```rust
use soyokaze::ECHKeys;

let keys = ECHKeys::generate("public.example.com", 1)?;   // public name, config id
let list = keys.config_list()?;                            // publish this in DNS (HTTPS record)
let config = ServerConfig { identity: Some(identity), ech: Some(keys), ..ServerConfig::default() };
```

`public_name` is what a watcher sees instead of the real name, and must be a name
the server can present a certificate for, since a client that fails ECH falls
back to it. `config_id` lets a server tell its own configs apart while rotating
them.

Client: give the config list per host in `ClientConfig::ech`, where the host `*`
applies wherever no exact entry matches. The configs are supplied by you through this field; nothing
in the crate fetches them.

```rust
let mut config = ClientConfig::default();
config.ech.insert("example.com".into(), list);
```

`ECHStatus::of(ssl)` and `.succeeded()` tell whether ECH was actually used.

## QUIC

- A `Port::QUIC(n)` port runs HTTP/3 over UDP and needs an identity.
- **Address validation (Retry) is on by default** (`quic_retry`): every new QUIC
  connection costs one more round trip, and in exchange a flood from spoofed
  addresses, or a reflection aimed at someone else, costs the server one small
  packet per datagram and no state. Turn it off only where clients come from
  addresses that cannot be spoofed.
- A QUIC port offers only the single most preferred version it carries, since
  QUIC settles ALPN when the endpoint is stood up.
- Several workers on one QUIC port need `reuseport`.
- `Limits::max_requests_per_connection` (10 000) winds an HTTP/3 (and an HTTP/2) connection down
  with GOAWAY after that many requests, so a well-behaved peer reconnects. The QUIC
  stack keeps a trace of every stream a connection ever closed, so without this a
  connection that never ends grows without bound under continuous load.
- Where the kernel supports UDP segmentation offload (`UDP_SEGMENT`, Linux 4.18 and later), it is used.

## Advertising HTTP/3

A browser learns of a QUIC port from an `Alt-Svc` header or an HTTPS DNS record;
Soyokaze does not add either. Set `Alt-Svc` yourself on responses from the TCP
port if you want clients to move to HTTP/3.
