# Client

A `Client` dials origins and makes requests. It holds the configuration, a
cookie jar and an HSTS store; it does not pool connections.

## One-off requests

`Client::get`, `head`, `post`, `put`, `delete` and the general
`fetch(method, url, headers, body)` each dial, make one request, and close the
connection:

```rust
let client = soyokaze::Client::default();
let response = client.get("https://example.com/").await?;
let body = response.body.expect("a body").into_bytes().await?;
```

Before dialling, `fetch` upgrades the URL to `https`/`wss` if the HSTS store
says the host requires it, and fills in `Cookie` from the jar unless the caller
set it. After the response arrives, `Set-Cookie` and `Strict-Transport-Security`
are taken into the client's state. Redirects are not followed: the response is
returned as it came.

The response body is decoded from its `Content-Encoding` (zstd, Brotli, gzip,
deflate) automatically, up to `Limits::max_decompressed_body_size` (256 MiB by
default).

## Holding a connection open

To send several requests over one connection, open it yourself and use
`Client::request`:

```rust
use soyokaze::{Message, Method, URL};
use soyokaze::protocol::base::Connection;

let url = URL::parse("https://example.com/")?;
let mut connection = client.open(&url).await?;

for target in ["/a", "/b"] {
    let request = Message::request(Method::GET, target, connection.version());
    let response = client.request(&mut connection, request).await?;
}

connection.close().await;
```

`request` reads past informational (1xx) responses, up to
`ClientConfig::max_informational_responses` (8), and returns the final one.
After `request` returns an error the exchange is left unfinished: close the
connection rather than send another request over it.

`Client::connect(host, port)` dials a `Port` directly instead of a URL, and
`connect_stream` builds a connection over a transport you already have.

## Which version is used

| Dial | Version |
|---|---|
| `http://` URL, or a plaintext `connect` | HTTP/1.1, or the one version pinned in `ClientConfig::versions` (for example HTTP/2 alone for h2c) |
| `https://` URL over TCP | HTTP/2 or HTTP/1.1, negotiated by ALPN |
| `https://` URL with `versions` set to HTTP/3 only | HTTP/3 over QUIC |
| `connect` with `Port::QUIC` | HTTP/3 |

The default `versions` list includes HTTP/3, but an `https://` URL is dialled
over TCP unless HTTP/3 is the only version offered: the client does not
discover HTTP/3 through `Alt-Svc`. A version the caller pinned is never
silently exchanged for another; if it cannot be spoken over the chosen
transport, the dial fails with `Error::Version`.

## Timeouts

| Setting | Default | Bounds |
|---|---|---|
| `ClientLimits::connection_timeout` | 10 s | Establishing one connection, TLS handshake included |
| `ClientConfig::request_timeout` | 0 (none) | One whole `request`, from sending to the final response's head |
| `ClientConfig::connection_attempt_delay` | 250 ms | How long one address is tried before the next is also tried |
| `Limits::read_timeout`, `write_timeout`, `receive_timeout`, `send_timeout` | see [Limits](limits.md) | Each read, write and message |

When a host resolves to several addresses, the client races them as RFC 8305
("Happy Eyeballs") describes: the addresses are interleaved by family, and each
further attempt starts once `connection_attempt_delay` passes or the previous
attempt fails. The first to succeed wins. This matters most over QUIC, where an
address nobody listens on never refuses the packet. Zero starts every attempt
at once.

## TLS

By default the client trusts the certificates in BoringSSL's default locations
(the system CA file and directory, as OpenSSL would find them); on macOS this is
not the Keychain. Set
`ClientConfig::roots` to trust specific certificates instead (each entry is DER
or PEM; one PEM bundle may hold several). `ClientConfig::tls` sets cipher
suites, groups and the minimum version, and `ClientConfig::ech` gives the ECH
configuration to use per host. See [TLS](tls.md).

## Cookies and HSTS

`ClientConfig::cookies` and `ClientConfig::hsts` (both on by default) keep a
`CookieJar` in `Client::jar` and an `HSTSStore` in `Client::store`. Both live in
memory only.

The jar follows RFC 6265 and its current revision: `Secure` cookies are only set
and overwritten over secure connections, `__Secure-` and `__Host-` prefixes are
enforced, cookies are capped at 4096 octets and a lifetime of 400 days.

### Public suffixes

A cookie whose `Domain` is a public suffix (such as `co.uk` or `github.io`) must
be refused. The library carries no Public Suffix List and downloads none: a
bundled list goes stale, and which copy to trust is for you to decide. Without
one, only a single-label domain (`Domain=com`) counts as a public suffix. Load
a copy of the list ([public_suffix_list.dat](https://publicsuffix.org/list/public_suffix_list.dat))
and refresh it as you see fit:

- Rust: `jar.set_suffixes(Arc::new(PublicSuffixList::load(path)?))`, or
  `CookieJar::with_suffixes`. Implement `PublicSuffixes` to use a source of
  your own.
- C: `soyokaze_cookiejar_set_public_suffixes(jar, text, len)`; the client's jar
  is `soyokaze_client_jar(client)`.
- Python: `jar.load_public_suffixes(path)` or `jar.set_public_suffixes(text)`.

Cookies stored before the list was set are kept.

## URLs

`URL::parse` refuses anything two URL parsers might read differently; the list
is in [Security](security.md#urls). A host outside ASCII must be given in its
`xn--` form. Only `http`, `https`, `ws` and `wss` are accepted. The fragment is
never sent to the server.
