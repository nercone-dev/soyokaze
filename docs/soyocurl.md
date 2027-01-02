# soyocurl

`soyocurl` is a command line HTTP client built on Soyokaze that takes curl's
command line. Any command line curl 8.24 accepts is accepted, read the same
way, and does roughly what it does in curl for the protocols soyocurl speaks.

```bash
soyocurl -sSL https://example.com/
soyocurl -X POST --json '{"name":"soyokaze"}' https://api.example.com/items
soyocurl -o page.html -w '%{http_code} %{time_total}\n' https://example.com/
```

Build it with `cargo build --release -p soyocurl`; the binary is
`target/release/soyocurl`.

## What is the same as curl

- **Every option.** The option table is curl's own: the same long names, the
  same single letters, the same argument kinds. `--no-NAME`, `--expand-NAME`,
  `--name=value`, runs of single letters (`-sSL`), attached arguments
  (`-ofile`), `--`, `-K` config files, `~/.curlrc` (skipped when `-q` comes
  first), `--next`, and `--variable` with `{{name:function}}` expansion all
  work as in curl. Names are matched exactly; curl does not abbreviate them
  and neither does soyocurl.
- **Refusals.** A command line curl refuses is refused with curl's message
  and exit status (`2` for bad usage).
- **Exit statuses** are curl's `CURLcode` numbers: `6` for a name that does
  not resolve, `7` for a refused connection, `22` for `--fail`, `28` for a
  timeout, `35`/`60` for TLS failures, `47` for too many redirects, and so
  on.
- **URL globbing** (`{a,b}`, `[1-100:10]`, `[a-z]`, `{<name>...}` with `#1`
  and `#<name>` in `-o`), `-g` to turn it off.
- **Requests**: methods, `-d` and its relatives (joined with `&`),
  `--data-urlencode`, `--json`, `-F`/`--form-string` (multipart, RFC 7578),
  `-T` uploads (a trailing `/` in the URL takes the file name), `-G`,
  `--url-query`, `-H` (with `Name:` removing a built-in field and `Name;`
  sending an empty one), `-A`, `-e` with `;auto`, `-r`, `-C`, `-z`,
  `--etag-save`/`--etag-compare`, `--compressed`, `--raw`, `--crlf`.
- **Authentication**: Basic, Digest (RFC 7616), `--anyauth`, Bearer, AWS
  Signature Version 4 (`--aws-sigv4`), credentials from the URL and from
  `.netrc`.
- **Redirects** (`-L`, `--follow`, `--max-redirs`, `--post301/302/303`,
  `--location-trusted`, `--proto-redir`), with curl's method rules: unlike a
  browser, curl keeps a `-X` method on a redirect.
- **Cookies** (`-b` strings and files, `-c`, `-j`) in the Netscape file
  format; **HSTS** and **Alt-Svc** caches in curl's file formats.
- **Connections**: `--resolve`, `--connect-to`, `-4`/`-6`, `--interface`,
  `--local-port`, `--unix-socket`, `--abstract-unix-socket` (Linux),
  `--doh-url`, `--haproxy-protocol`, `--happy-eyeballs-timeout-ms`, socket
  options, proxies (`-x` HTTP/HTTPS, `--socks4`, `--socks4a`, `--socks5`,
  `--socks5-hostname`, `-p`, `--proxy-header`, `--noproxy` and the
  `*_proxy` environment variables).
- **TLS**: `-k`, `--cacert`, `--capath`, `-E`/`--key`/`--pass` (PEM, DER,
  P12), `--ciphers`, `--curves`, `--sigalgs`, `--tlsv1.2`/`--tlsv1.3`,
  `--tls-max`, `--pinnedpubkey`, `--crlfile`, `--ech ecl:`, and the
  `--proxy-` counterparts.
- **HTTP versions**: `-0`, `--http1.1`, `--http2`,
  `--http2-prior-knowledge`, `--http3`, `--http3-only`.
- **Output**: `-o`, `-O`, `-J`, `--remote-name-all`, `--output-dir`,
  `--create-dirs`, `--no-clobber`, `--skip-existing`, `--remove-on-error`,
  `-R`, `--xattr`, `-i`, `-D`, `--out-null`, `-w` with every variable,
  `-v`, `--trace`, `--trace-ascii`, `--trace-time`, `--trace-ids`, the
  progress meter and `-#`, `--stderr`.
- **Transfers**: `--retry` and its options, `-m`, `--connect-timeout`,
  `--limit-rate`, `-Y`/`-y`, `--max-filesize`, `--rate`, `-Z` with
  `--parallel-max`, `--fail-early`.

## What is different

- **Protocols.** soyocurl transfers `http`, `https`, `file`, and `ipfs`/
  `ipns` through a gateway. Any other scheme curl knows (FTP, SMTP, IMAP,
  SCP, ...) fails with exit status 1, `Protocol "ftp" not supported`, as a
  curl built without that protocol does. The options that only concern
  those protocols (`--ftp-*`, `--mail-*`, `--ssh` keys, `--telnet-option`,
  ...) are accepted and have no effect on an HTTP transfer, as in curl.
- **Features this build does not have** are refused the way a curl built
  without them refuses them, with exit status 4 (`CURLE_NOT_BUILT_IN`):
  NTLM, Negotiate/Kerberos and SOCKS5 GSS-API (`--ntlm`, `--negotiate`,
  `--proxy-ntlm`, `--proxy-negotiate`, `--socks5-gssapi`), the c-ares
  options (`--dns-servers`, `--dns-interface`, `--dns-ipv4-addr`,
  `--dns-ipv6-addr`), HTTP message signatures (`--httpsig-*`),
  `--ssl-sessions`, OpenSSL engines (`--engine`), HTTPS proxies over HTTP/3
  (`--proxy-http3`), a SOCKS proxy in front of the proxy (`--preproxy`),
  Digest to a proxy (`--proxy-digest`, `--proxy-anyauth`: a proxy is only
  answered with Basic), `--cert-status` and `--doh-cert-status`. `--libcurl` is answered as a curl
  built without it answers it.
- **TLS 1.0 and 1.1** are never offered (BoringSSL as Soyokaze configures it
  starts at TLS 1.2); `--tlsv1.0` and `--tlsv1.1` warn and use TLS 1.2.
- **`-k` and HTTP/3**: certificate checks can be turned off for TCP only;
  `--http3` with `-k` still checks the server's certificate over QUIC.
  `--pinnedpubkey` and `--crlfile` hold over QUIC as over TCP, and
  `--tls-max` below 1.3 leaves QUIC out.
- **Without effect**, since doing without them changes how a transfer goes
  but not what it is: `--tcp-fastopen`, `--tls-earlydata`, `--proxy-http2`
  (the proxy is spoken to in HTTP/1.1), `--vlan-priority`,
  `--parallel-immediate`, `--trace-config` and `--styled-output`.
  `--http0.9` does not make an HTTP/0.9 answer acceptable, and `--ca-native`
  and `--proxy-ca-native` add nothing to a `--cacert` (without one, the
  platform's store is what is used).
- **ECH** is offered only with a configuration given by `--ech ecl:BASE64`.
  `--ech true`, `hard`, `grease` and `pn:NAME` are refused with exit status 4:
  this build does not look a server's configuration up in DNS, and going on
  without it would send the name in the clear.
- **Arguments must be UTF-8.** One that is not is refused with exit status 2,
  and so is a line of a config file (or a file of `-H @file`) with exit status
  26. Data of any kind can be sent from a file, with `--data-binary @FILE` or
  `-T`.
- **`--aws-sigv4`** signs `-d` data and `-T` files. For a form or a body read
  as it is sent (`-T -`, a FIFO), whose hash cannot be known beforehand, it
  works with S3 alone, which takes `UNSIGNED-PAYLOAD`; with another service it
  is refused with exit status 4. An upload to another service is signed with
  the file's own hash, where curl signs an empty body.
- **`-c`** writes no `#HttpOnly_` before a cookie only HTTP may read, and
  forgets the mark when it reads one: the cookie itself is kept and sent as
  before, but a program that reads the file is not told.
- **`-F name=@FIFO`** reads the FIFO (or the shell's `<(command)`) whole into
  memory first and announces the length; curl sends it chunked. `-T` streams it.
- **`-X POST` or `-X PUT` without a body** (and the request a redirect makes of
  one with a body) says `Content-Length: 0`, as RFC 9110 §8.6 asks; curl says
  nothing.
- **`%{redirect_url}`** is empty for a `Location` that cannot be followed
  (`mailto:x`, `http:x`), and has no fragment; curl prints both as they came.
- **`-i` does not print trailer fields**, which curl puts after the body.
- **`--json` and a redirect that turns the request into a `GET`**: the
  `Content-Type` goes with the body; curl goes on sending it.
- **A file that `-C` finds whole already** is left as it is under `-i` too; curl
  puts the response's head after it.
- **A 404 whose page is as long as the file** `-C` resumes fails like any other
  (exit status 33); curl takes the file for whole.
- **A `br` body that does not decode** is exit status 61; curl's is 23.
- **A `POST` on a reused connection that the server closes without answering** fails
  with exit code 52, where curl sends it again on a new connection: the server may
  have acted on it. Requests whose method is idempotent are sent again.
- **`file://`** takes one `-r` range. Copying a file onto itself is refused (exit code 23).
- **Messages** start with `soyocurl:` rather than `curl:`, and
  `--version`, `--help` and `--manual` describe soyocurl. The help text is
  curl's own option summary.
- The default `User-Agent` is `soyocurl/VERSION`.
- **Header names** in `-i`, `-I`, `-D`, `-v` and `%header{}` are written in
  lower case, as Soyokaze holds every field name (HTTP/2 and HTTP/3 carry
  them that way, and HTTP/1.1 field names are case-insensitive, RFC 9110
  §5.1); curl repeats an HTTP/1.1 server's own spelling.

## Exit statuses

| Status | Meaning |
|---|---|
| 0 | Success |
| 1 | Unsupported protocol |
| 2 | Bad command line |
| 3 | Malformed URL |
| 4 | A feature this build does not have |
| 5 / 6 | Proxy / host name did not resolve |
| 7 | Could not connect |
| 18 | Partial transfer |
| 22 | `--fail` and an HTTP error |
| 23 | Could not write the output |
| 26 | Could not read a file |
| 28 | Timeout |
| 33 | `-C` and an answer that is not the rest of the file (22 for an HTTP error under `--fail` or `--fail-with-body`) |
| 35 | TLS handshake failed |
| 43 | `-C` with an upload |
| 47 | Too many redirects |
| 49 | A `--connect-to` port that is no number |
| 52 | Empty reply |
| 56 | Receive failure (also a refused `CONNECT`) |
| 60 | Certificate verification failed |
| 61 | `--compressed` and a body that does not decode, or whose coding is not known |
| 63 | `--max-filesize` exceeded |
| 65 | Standard input would have to be sent twice |
| 90 | `--pinnedpubkey` did not match |
| 97 | Proxy handshake failed |
