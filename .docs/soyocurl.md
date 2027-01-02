# soyocurl: how it is built

`crates/soyocurl` is a workspace member that uses the library as any outside
program would; nothing in `src/` exists for it alone. What it needed from
the library and did not find there was added as a general feature (see the
end of this page).

## Reading the command line

| Module | Role |
|---|---|
| `options` | curl 8.24's option table, copied from `src/tool_getparam.c` (`aliases[]`): names, letters, argument kinds and flags, sorted for binary search |
| `parameters` | The grammar of `getparameter`/`parse_args` and of config files (`tool_parsecfg.c`); hands each option to a `ParameterSink` |
| `operation` | `Invocation`, the sink: applies each option as `opt_bool`/`opt_string`/... do, into `Global` and one `Operation` per `--next` |
| `variables`, `numbers`, `dates`, `glob`, `protocols` | `--variable` expansion, curl's number formats, `curl_getdate`, URL globbing, scheme lists |

**Why the table is curl's own rather than a hand-written list.** "Every
command line curl accepts" is only checkable against curl's own table, and
a hand-written list drifts. The table was generated from
`tool_getparam.c` of the curl release named in `Help::CURL_COMPATIBLE`;
updating to a later curl means regenerating it (the script is short: parse
the `aliases[]` initialisers, drop the `DEBUGBUILD`/`USE_WATT32` entries).
`tests/command_line.rs` checks the table is sorted and complete.

**Why parsing and meaning are separate.** The grammar (where an argument
starts and ends, `--no-`, `--expand-`, config file quoting) is the part that
must match curl exactly, and it is the same for every option. Keeping it in
`parameters` behind `ParameterSink` lets it be tested on its own and lets
the meaning of each option live in one `match` in `operation`.

**Options that do nothing for HTTP** (FTP, mail, SSH, TELNET, TFTP) are
accepted and stored in `Operation::other_protocols`. curl accepts them for
an HTTP transfer and ignores them; refusing them would break scripts that
share option lists between protocols.

**Features this build lacks** are refused as curl refuses them when built
without the feature: `PARAM_LIBCURL_DOESNT_SUPPORT`, exit status 4. The
alternative, accepting and ignoring them, was rejected: a script that asks
for NTLM and silently gets no authentication fails later and more
confusingly. The list is in `docs/soyocurl.md`. An option is accepted and
passed over only when doing without it weakens nothing and hides nothing from
the user; `--preproxy` and `--proxy-digest` once were, which sent traffic
around the proxy and the password in the clear.

## Doing the transfer

| Module | Role |
|---|---|
| `transfer` | `Session` (per operation: client, cookie engine, caches, idle connections) and `Transfer` (one URL: request, authentication, redirects, output, retries, `-w`) |
| `dialer` | Name overrides, DoH, socket options, local binding, proxies (HTTP CONNECT, SOCKS4/4a here; SOCKS5 through the library's `ProxyTunnel`), PROXY protocol, TLS and HTTP/3 |
| `tls` | The TLS options: what `TLSConfig` holds is set there; the rest (`-k`, `--tls-max`, pinning, CRLs) on the BoringSSL context builder the client keeps (`Client::connector`) |
| `address` | curl's URL reading: scheme guessing, credentials, IDNA, dot segments |
| `output`, `writeout`, `trace`, `report` | Where the body goes, the meter, `-w`, `-v`/`--trace`, messages |
| `cookiefile`, `caches`, `netrc`, `doh`, `aws`, `form`, `xattr` | File formats and the smaller features |

**Why soyocurl drives connections itself instead of `Client::send`.**
`Client::send` makes the decisions a library user wants made for them:
redirects the way RFC 9110 and browsers follow them, credentials sent only
to their origin, retries only of idempotent requests. curl makes some of
these differently on purpose (it keeps a `-X` method on a redirect,
`--location-trusted` sends credentials on, `--retry-all-errors` retries
anything), and `-v`, `-w` and `--connect-to` need to see and steer each
step. So soyocurl uses the client's building blocks (`assemble`,
`connect_stream_tls`, `connect_quic_to`, `resolve`, `proxy_tls`) and
implements curl's policy above them.

**Connection reuse.** Connections are kept per scheme, host, port and Unix
socket for the run (at most 32 idle), and only when `reusable()` says the
connection can carry another exchange. A connection is looked at before it is
reused (`AnyConnection::quiet`), and a request that fails on a reused one
is sent again on a new one if its method is idempotent (RFC 9110 §9.2.2). curl
sends any request again when not one octet of a response had come
(`Curl_retry_request`); the library does not tell that apart from a response cut
short, after which a `POST` may have been acted on, so one fails here instead. With each connection goes the proxy it leads to
(`Route`), since requests to a proxy have a form of their own.

**When the output file is opened.** By the first write (`OutputFile`), since
opening truncates. Opened with the response's head, as it once was, `-z FILE
-o FILE` emptied the very file a 304 had just called good, and
`--max-filesize` emptied one it then wrote nothing to. A success with no
content makes the file empty at the end, except after a 304. With `-C`, only a
206 whose `Content-Range` begins where the file ends is written after it; a
404's page once was too.

**What a `--retry` response comes to.** `attempt` returns it with the failure
`--fail` makes of it (`Retryable`), and `run` takes that failure when no retry
is left. Returned as a plain success, `--fail --retry` exited 0 on a 503.

**Writing a file again.** `Opened` keeps the name a file was given and its
length when it was opened. Before a `--retry`, `restore` takes off what the
failed attempt wrote, or `-C 4` put the same octets after the file twice. With
`-C -` on a file that was there, what came is kept and the next request goes on
from it, as in curl. `--no-clobber` writes the name it chose the first time.

**Who is told the password.** `Authorization` is worked out anew for each
request of a redirect chain: what `-H` or a signature states goes to the first
origin alone and nothing takes its place elsewhere; otherwise `-u` (first origin
alone), the URL's, or `.netrc`'s for that host. Carried from one request to the
next, it was lost for good at the first other host.

**`--digest` and a body.** The body is held back (`probing`) until the challenge
was met or the server answered without one, as curl does. Standard input can be
read only once, and a request meant to be refused should not carry an upload.

**Cookies of a run.** `CookieEngine` is shared by the operations `--next`
separates, and remembers which cookies servers set or deleted: a `-b` file is
read again by each operation and would otherwise bring old ones back.

**Speed limits.** `SpeedWindow` times everything from the request on, the wait
for the head included, by the octets of both bodies. Connecting is left to
`--connect-timeout`, as in curl. Short bodies are not waited for whole
(`inline_body_size` is 0), or a slow one would count as silence and one cut
short would lose what had come.

**Text.** Options are held as `String`. What is not UTF-8 is refused rather
than replaced: U+FFFD in place of an octet sends other data than was asked for.
Holding them as octets would touch every option; files cover the need.

**QUIC and the TLS options.** `Client::connect_quic_to` builds its own context,
without the connector the TCP options are set on. What applies to both is
therefore set where QUIC looks: revocation lists in the store it verifies
against (`Client::trusted`), and the pinned key checked on the certificate once
the handshake is done and before anything is sent. A TLS option added later
needs the same thought.

## Wanted from the library

- `StoredCookie` does not keep `HttpOnly`, so a cookie file cannot either.
- A failed content coding is an `Error::Protocol` like any other; `Failure`
  tells it by its text to give curl's exit status 61.
- ECH GREASE, and looking a server's ECH configuration up, for `--ech`.

## What the library gained for it

Each is a general feature, documented in `docs/` and mirrored in C and
Python where the library's conventions ask for it:

- request methods beyond the nine registered ones (RFC 9110 §9.1, §16.1),
  for `-X PROPFIND` and the like;
- a switch that stops a client connection from asking for content codings
  and decoding them, which curl does only with `--compressed`.
