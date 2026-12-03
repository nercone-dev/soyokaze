# Security policy

## Supported versions

Security fixes are released for the **latest minor version** only (today 0.8.x).
Soyokaze is before 1.0, so a fix is not backported to earlier minor versions;
upgrade to the latest release to receive it.

| Version | Supported |
|---|---|
| Latest minor (0.8.x) | Yes |
| Anything older | No |

## Reporting a vulnerability

**Do not open a public issue or pull request for a vulnerability.** Report it
privately through GitHub Security Advisories:

<https://github.com/nercone-dev/soyokaze/security/advisories/new>

Please include:

- the version (or commit) affected, and the platform;
- which part is affected (for example the HTTP/2 server, the C ABI, the Python
  binding);
- how to reproduce it: a request, a byte sequence or a short program, and what
  happens compared with what should happen;
- the impact as you understand it.

You will get an answer in the advisory. Once a fix is released the advisory is
published, and you can be credited in it if you wish.

## Scope

In scope is everything in this repository:

- the `soyokaze` crate: HTTP/1.x, HTTP/2 and HTTP/3 (QUIC) clients and servers,
  WebSocket, TLS configuration, the codecs (HPACK, QPACK, Huffman, compression,
  percent encoding, punycode), URLs, cookies, HSTS, and the limits that defend
  against resource exhaustion;
- the C ABI (`src/ffi`, `include/soyokaze.h`);
- the Python binding (`ports/python`);
- release artifacts built from this repository.

Examples of what counts: memory unsafety, a panic or abort reachable from peer
input, request smuggling or desynchronization, header injection, a way around a
limit in `Limits` that lets a peer exhaust memory, CPU or connections cheaply, a
TLS default weaker than documented, or loading a native library the user did not
choose.

Out of scope:

- vulnerabilities in dependencies (BoringSSL, quiche, tokio, ...) that Soyokaze
  does not make worse; report those upstream. If Soyokaze uses a dependency in a
  way that makes it exploitable, that is in scope;
- denial of service that needs more traffic than the documented limits allow,
  or that comes from a configuration that raises or disables a limit;
- the example programs in `examples/`, which are not hardened for production;
- issues that need an attacker to already control the process, its
  configuration or its files.

What Soyokaze defends against, and where, is described in
[.docs/security/README.md](.docs/security/README.md).
