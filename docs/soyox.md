# soyox

`soyox` is an HTTP server, reverse proxy and gateway built on Soyokaze. It
serves static files, proxies to groups of upstream servers (with load
balancing, health checks and WebSocket tunnels), redirects, and answers fixed
responses, over HTTP/1.1, HTTP/2 and HTTP/3. It is configured by one TOML
file that is checked whole before anything runs.

It is in the spirit of nginx but not compatible with it: the file format,
the names and some behaviours differ on purpose. Why each differs is in
[.docs/soyox.md](../.docs/soyox.md).

## Running

```sh
soyox --check /etc/soyox/soyox.toml      # check the file and exit: 0 when valid
soyox --config /etc/soyox/soyox.toml     # serve
soyox --hash-password < password.txt     # print a hash for a password file
soyox --version
```

| Signal | Effect |
|---|---|
| `SIGHUP` | Reload the file (see [Reloading](#reloading)) |
| `SIGTERM`, `SIGINT` | Stop accepting, let connections finish for `shutdown_timeout`, then exit; a second one cuts them off and exits at once, with status 1 |

`--check` loads everything a start would (certificates, password files,
static roots, error pages, CA bundles) but binds nothing, sends nothing, and
does not create log files. Errors name the file, the line where it is known,
and the key:

```
soyox: /etc/soyox/soyox.toml:41: server[0].route[2].proxy.upstream: there is no upstream named "api"
```

## A first configuration

```toml
[[listener]]
name = "public"
protocol = "https"
address = "[::]:443"
http3 = true

[[listener.certificate]]
certificate = "/etc/soyox/example.com.pem"
key = "/etc/soyox/example.com.key"

[[listener]]
name = "plain"
protocol = "http"
address = "[::]:80"

[[upstream]]
name = "app"
balance = "least-requests"

[[upstream.server]]
url = "http://10.0.0.11:8080"

[[upstream.server]]
url = "http://10.0.0.12:8080"

[[server]]
names = ["example.com", "www.example.com"]
listeners = ["public"]

[server.options]
hsts = { max_age = "365d", include_subdomains = true }
compression = {}

[[server.route]]
prefix = "/"
[server.route.static]
root = "/srv/www"

[[server.route]]
prefix = "/api/"
proxy = { upstream = "app" }

# Everything on port 80 goes to HTTPS.
[[server]]
default = true
listeners = ["plain"]

[[server.route]]
prefix = "/"
redirect = { status = 308, to = "https://$host$request_uri" }
```

## Values

- **Durations** are a number of seconds (`30`, `0.5`) or a string with one
  unit: `ms`, `s`, `m`, `h`, `d` (`"250ms"`, `"30s"`, `"7d"`). Negative values
  are errors.
- **Sizes** are a number of octets or a string with one unit: `B`, `KB`,
  `MB`, `GB` (powers of 1000) or `KiB`, `MiB`, `GiB` (powers of 1024). Units
  are case-sensitive.
- **Unknown keys are errors.** A misspelt key never silently does nothing.

## `[global]`

| Key | Default | Meaning |
|---|---|---|
| `workers` | 0 (one per core) | Worker threads |
| `shutdown_timeout` | `30s` | How long a shutdown lets connections finish before aborting them; 0 waits as long as they take |
| `server_header` | `"soyox"` | The `Server` field added to responses that have none; `false` adds none. No version is sent |
| `trusted_proxies` | `[]` | Networks of the proxies in front of soyox whose forwarding fields are believed (addresses or CIDR) |
| `forwarded_fields` | `"x-forwarded"` | Which fields those proxies write: `"x-forwarded"` (`X-Forwarded-For`, `-Proto`, `-Host`) or `"forwarded"` (RFC 7239). Only these are believed, and only these are passed on as the proxies sent them |

### `[global.request_id]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Give every request an ID, passed upstream and logged |
| `header` | `"x-request-id"` | The field it travels in |
| `accept_incoming` | `true` | Keep an ID the request already carries, when it is 1 to 128 characters of letters, digits and `-._:`; anything else is replaced |
| `respond` | `true` | Send the ID back on the response |

A new ID is 128 random bits in hexadecimal.

### `[global.limits]`

Every field of Soyokaze's `Limits` ([limits.md](limits.md)), each optional:
`read_timeout`, `write_timeout`, `receive_timeout`, `send_timeout`,
`handshake_timeout`, `max_message_body_size`, `max_headers_size`,
`max_header_count`, `max_concurrent_streams`, `min_body_rate`, `keepalive_interval`,
and the rest, with the library's defaults. Durations and sizes are written
as above. A listener's `[listener.limits]` is laid over this, key by key.

`max_message_body_size` (64 MiB by default) is the largest request body any
route accepts; a route's `max_body_size` can only lower it.

### `[global.connections]`

| Key | Default | Meaning |
|---|---|---|
| `backlog` | 1024 | Listen backlog |
| `max_connections` | 4096 | Connections open at once per listener; 0 is unbounded |
| `max_connections_per_ip` | 256 | Connections open at once from one address; 0 is unbounded. Raise it behind a load balancer |
| `max_connection_rate` | none | List of `{ period = "1s", count = 50 }`: new connections per address within each window |
| `max_connection_history` | 1024 | Addresses remembered for the rate |
| `ipv6_prefix` | 64 | How many bits of an IPv6 address count as one client |

`[listener.connections]` is laid over this.

## `[log]`

| Key | Default | Meaning |
|---|---|---|
| `access` | `"stderr"` | Access log: `"stderr"`, `"stdout"`, a file path (appended to), or `false` |
| `error` | `"stderr"` | Error log, the same way |
| `level` | `"warn"` | Least severe error log line written: `"error"`, `"warn"`, `"info"` |
| `query` | `false` | Whether the access log records query strings |
| `buffer` | 8192 | Lines queued for each log's writer; past that, lines are dropped and counted rather than slowing requests |

The access log is one JSON object per line:

```json
{"time":"2026-12-21T10:57:58.025Z","listener":"web","client":"192.0.2.7","method":"GET","target":"/api/x","host":"example.com","version":"HTTP/2","status":200,"bytes":15,"duration":0.000463,"upstream":"http://10.0.0.11:8080","request_id":"5768831b7650fba5190515b54593219d"}
```

- `client` is the client's address through trusted proxies, `null` when it
  is not known. An IPv4 client of a `[::]` listener is shown by its IPv4
  address, here and in the fields sent upstream.
- `bytes` counts the body octets soyox handed to the connection, before any
  compression.
- `duration` runs from the request's arrival to the end of its response body.
- Nothing is logged that identifies a user beyond the address: no cookies, no
  `Authorization`, no `User-Agent` or `Referer`, and no query string unless
  `query = true`.

To rotate a log file, move it and send `SIGHUP`: the reload opens the file
again.

## `[metrics]`

Off unless present. Serves Prometheus text (version 0.0.4) on a listener of
its own, never on the public ones.

| Key | Default | Meaning |
|---|---|---|
| `address` | (required) | `ip:port`, such as `"127.0.0.1:9100"` |
| `path` | `"/metrics"` | The path served |

Series: `soyox_connections_open`, `soyox_connections_total`,
`soyox_responses_total{class}`, `soyox_request_duration_seconds` (histogram),
`soyox_upstream_up`, `soyox_upstream_requests_total`,
`soyox_upstream_errors_total`, `soyox_log_dropped_total`,
`soyox_reloads_total{result}`. Every label comes from the configuration, so
the number of series is bounded by it.

## `[[listener]]`

| Key | Default | Meaning |
|---|---|---|
| `name` | (required) | What servers refer to it by |
| `protocol` | (required) | `"http"` (HTTP/1.x, and HTTP/2 with prior knowledge) or `"https"` (TLS; the version by ALPN) |
| `address` | | `"ip:port"` to listen on; `[::]` listens on IPv4 and IPv6 |
| `unix` | | A Unix socket path instead of `address` |
| `unix_mode` | `0o660` | The socket's mode |
| `http3` | `false` | An `https` listener also serves HTTP/3 over QUIC on the same port (UDP) |
| `alt_svc` | `true` | With `http3`, responses over TCP carry `Alt-Svc: h3=":PORT"; ma=86400` |
| `versions` | every version | `"h3"`, `"h2"`, `"http/1.1"`, most preferred first |
| `trusted_proxies` | global | In place of `[global] trusted_proxies` for this listener |
| `limits`, `connections` | | Laid over the global tables |

Exactly one of `address` and `unix` is given. There is no implicit address:
a listener says where it listens.

### `[[listener.certificate]]`

| Key | Meaning |
|---|---|
| `certificate` | PEM certificate chain, leaf first |
| `key` | PEM private key |
| `names` | Server names (SNI) it is served for, exact or `*.` wildcards (one label). None makes it the default, for clients that name nothing listed; at most one certificate may be the default |

### `[listener.tls]`

| Key | Default | Meaning |
|---|---|---|
| `min_version` | `"1.2"` | `"1.2"` or `"1.3"`. Older versions are never offered (RFC 8996) |
| `ciphers` | the library's | OpenSSL list syntax |
| `groups` | the library's | Key exchange groups |
| `session_tickets` | `true` | Resumption with tickets |

### `[listener.proxy_protocol]`

When present, every connection must begin with a PROXY protocol header
(version 1 or 2), and the address it carries is the client's.

| Key | Default | Meaning |
|---|---|---|
| `trusted` | (required) | Networks of the load balancers allowed to send one; `["*"]` believes any peer and is only safe on a socket nothing else can reach |
| `timeout` | `5s` | How long a connection has to send it |

## `[[upstream]]`

| Key | Default | Meaning |
|---|---|---|
| `name` | (required) | What routes refer to it by |
| `balance` | `"round-robin"` | `"round-robin"` (smooth, by weight), `"least-requests"` (fewest in flight for its weight), `"random-two"` (the less loaded of two picked at random by weight) |
| `version` | `"http/1.1"` | `"http/1.1"`, `"h2"` (over TLS by ALPN, over plaintext with prior knowledge), `"h3"` (QUIC; `https` servers only), `"auto"` (ALPN offering h2 and http/1.1 over TLS; HTTP/1.1 otherwise) |
| `retries` | 1 | Further servers tried after a failure that allows it (see below) |
| `max_fails` | 3 | Consecutive failures that take a server out of rotation; 0 never does |
| `fail_timeout` | `10s` | How long it stays out |
| `max_response_body_size` | 0 (unbounded) | The largest response body taken; bodies are streamed, never held |

`[[upstream.server]]`:

| Key | Default | Meaning |
|---|---|---|
| `url` | (required) | `http://host:port` or `https://host:port`, nothing else |
| `unix` | | Reach it through this Unix socket instead; `url`'s host is then the name it is addressed by (and verified by, for `https`) |
| `weight` | 1 | Its share of requests |

`[upstream.tls]`:

| Key | Default | Meaning |
|---|---|---|
| `verify` | `true` | Verify the server's certificate. `false` is for testing only, and not available with `h3` |
| `ca` | platform store | A PEM bundle to verify against instead |
| `server_name` | the URL's host | The name sent as SNI and verified |

`[upstream.timeouts]` (each a route may override in `proxy.timeouts`):

| Key | Default | Meaning |
|---|---|---|
| `connect` | `5s` | Opening a connection, TLS included |
| `response` | `60s` | From sending the request (its body included) to the response's head |
| `idle` | `60s` | One read of the response body, or a WebSocket tunnel, waiting for more; 0 waits for ever |

`[upstream.health]` (active checks; none unless present):

| Key | Default | Meaning |
|---|---|---|
| `path` | `"/"` | Asked for with `GET` on each server |
| `interval` | `5s` | How often, for each server on its own |
| `timeout` | `2s` | How long one check may take |
| `expect` | 200 to 399 | Statuses that count as healthy |

A server is in rotation while its last check passed and it is not out for
failures. When every server is out, the one coming back soonest is tried
anyway, rather than refusing every request.

`[upstream.pool]`: `idle_per_server` (32) idle connections kept per server
for `idle_timeout` (`30s`).

### When a request is sent again

- When nothing was sent (the connection could not be opened), whatever the
  method.
- When the request is idempotent (`GET`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`)
  and its body can be sent again, after the connection failed.
- A failure or timeout before a client has sent the whole of a streamed
  body is not counted towards `max_fails`: it may be the client's.
- Never once the response timeout has passed: the server may still be acting
  on the request. That is a `504`.

A server that cannot be reached, or fails, gives `502` once no retry is left;
one that does not answer in time gives `504`.

## `[[server]]`

A virtual host.

| Key | Default | Meaning |
|---|---|---|
| `names` | `[]` | Host names it answers: exact (`example.com`) or wildcard (`*.example.com`, any depth). Compared without case, port or trailing dot |
| `listeners` | every listener | The listeners it is served on |
| `default` | `false` | It answers requests whose host no server on the listener names. At most one per listener |
| `options` | | Options its routes inherit (see [Options](#options)) |

An exact name wins over a wildcard, and a longer wildcard over a shorter one.
A request whose host no server names, on a listener without a default, is
answered **`421 Misdirected Request`** (RFC 9110 §15.5.20): soyox is not the
server for that host, and an HTTP/2 or HTTP/3 client that reused a
connection for it opens a new one rather than giving up.

## `[[server.route]]`

Each route has one path pattern, optional conditions, one action, and
options.

| Key | Meaning |
|---|---|
| `exact` | The path, exactly, written as in [Which route answers](#which-route-answers): decoded and normalized |
| `prefix` | Paths beginning with this (`/api/`; note `/static` also covers `/staticfoo`) |
| `glob` | Paths fitting this: `*` any run of characters but `/`, `**` any run, `?` one character but `/` |
| `methods` | The methods it takes; every method when absent. `HEAD` is added wherever `GET` is listed |
| `header_present` | Fields the request must carry |
| `header_equals` | Fields the request must carry with exactly this value |

### Which route answers

Routes are matched against the request's path **decoded and normalized**:
percent-escapes decoded, `.` and `..` resolved, and runs of `/` merged. A
path with an invalid escape, a NUL, octets that are not UTF-8, or a `..`
above the root is answered `400`. So `/%61dmin` and `//admin` are `/admin`
to routing, as they would be to most origin servers.

A route is written the same way: decoded and normalized. These are errors when
the file is loaded, rather than routes whose `auth` protects nothing:

- `//` and dot segments, which no normalized path has;
- a percent-encoded character (`/adm%69n`), which would match only a name that
  holds those very characters. Write the character itself (`/admin`).

`%25` is the one escape a route may hold, and stands for a `%`. A name that
itself holds what looks like an escape is written with it: `/a%2520b` is the
name `a%20b`, which a client asks for as `/a%2520b` too. A `%` that begins no
escape may also be written as it is (`/100%`).

Routes are tried in this order, whatever order they are written in:

1. every `exact` route;
2. every `glob` route, in the order written;
3. every `prefix` route, longest first.

The first whose path matches and whose method and field conditions hold
answers. When routes match the path but none takes the method, the answer is
`405` with `Allow` listing the methods they take; when none matches, `404`.

There are no conditions beyond these: no `if`, no regular expressions, no
rewriting loops. What answers a request can always be read from the file.

### Actions

Exactly one of these per route.

**`static`** serves files:

| Key | Default | Meaning |
|---|---|---|
| `root` | (required) | Directory files are served from |
| `strip_prefix` | `false` | Take the route's prefix off the path before looking it up (so `/assets/` + `a.css` is `root/a.css`) |
| `index` | `["index.html"]` | Files served for a directory |
| `listing` | `false` | List a directory that has no index (names are HTML-escaped) |
| `try_files` | `[]` | Paths tried in order **in place of** the request's own, which is tried only where `"$path"` is listed; templates (`"$path"`, `"$path.html"`, `"/index.html"`); the last may be `"=404"` (or another status). An entry that is a directory counts only when written with a trailing `/`, or when it is the path the client asked for, which is then redirected to its slashed form |
| `precompressed` | `[]` | Codings whose sibling file (`.br`, `.zst`, `.gz`) is served when the client accepts it, e.g. `["br", "zstd", "gzip"]`; the client's quality decides, then this order. The response carries `Vary: Accept-Encoding` |
| `dotfiles` | `false` | Serve names beginning with `.` |
| `follow_symlinks_outside` | `false` | Follow links that lead outside `root` |
| `max_ranges` | 16 | The most ranges answered in one response |
| `cache_control` | none | A `Cache-Control` value for files served |

Only `GET` and `HEAD` are served. `Range`, `If-Range`, `If-Match`,
`If-None-Match`, `If-Modified-Since` and `If-Unmodified-Since` are honoured as
RFC 9110 §13 and §14 say; files carry `ETag`, `Last-Modified` and a
`Content-Type` from their extension. A directory requested without its
trailing slash is redirected (`301`) to it. A hidden file, a path that
resolves outside `root`, and a missing file are all `404`, so nothing tells
which it was.

A path names a file only the way the file is named. A trailing `/` names a
directory, so `/a.txt/` is `404` where `/a.txt` is a file. On a file system
that ignores case or Unicode spelling in names (macOS, a case-folding
directory on Linux), `/A.TXT` is `404` too: a route for `/a.txt` would not
cover it. soyox looks at the root when the configuration is loaded to find
out how names are compared; a directory below it that folds case when the
root does not (another file system mounted there) is not noticed.

**`proxy`** forwards to an upstream:

| Key | Default | Meaning |
|---|---|---|
| `upstream` | (required) | The upstream's name |
| `strip_prefix` | `false` | Take the route's prefix off the path sent, in whole segments: with `/static`, `/static/a` is sent as `/a`, and `/staticfoo` as it is |
| `preserve_host` | `true` | Send the client's `Host`; otherwise the upstream server's own authority |
| `host` | | Send this `Host` instead of either |
| `forwarded` | `"x-forwarded"` | Fields added: `"x-forwarded"`, `"forwarded"` (RFC 7239), `"both"`, `"none"` |
| `via` | `true` | Add `Via` to requests sent upstream (RFC 9110 §7.6.3 requires it of a gateway) |
| `via_response` | `false` | Add `Via` to responses |
| `websocket` | `true` | Tunnel WebSocket upgrades. Needs an upstream that speaks HTTP/1.1; with `version = "h2"` or `"h3"` an upgrade is proxied as the plain request it also is |
| `intercept_errors` | `false` | Let `error_pages` replace the bodies of the upstream's error responses |
| `timeouts` | the upstream's | `{ connect, response, idle }` |
| `retries` | the upstream's | |

What a proxied request looks like upstream:

- The target is the client's as received when that means the same as the
  path routing matched; otherwise (dot segments, doubled slashes, a stripped
  prefix) it is the normalized path, encoded again, so the upstream cannot
  read the path differently from the way the route was chosen.
- Connection-specific fields are removed both ways (RFC 9110 §7.6.1):
  `Connection` and every field it names, `Keep-Alive`, `Proxy-Connection`,
  `TE`, `Transfer-Encoding`, `Upgrade`, `Proxy-Authorization` and
  `Proxy-Authenticate`. A client whose `TE` lists `trailers` has
  `TE: trailers` sent upstream on its behalf (RFC 9110 §10.1.4), which gRPC
  servers require.
- Forwarding fields from a client that is not a trusted proxy are dropped
  (`Forwarded`, every `X-Forwarded-*`, and `X-Real-IP`), and soyox writes its
  own; a trusted proxy's are kept and soyox appends its hop. What
  `request_headers` sets is the operator's and goes on, but for the fields
  soyox writes itself. Of a trusted proxy's, only the kind `forwarded_fields` names is
  kept; when `forwarded` asks for the other, it is written from what the
  proxies said of the client. Fields of the kind not configured are always
  dropped, and so are spellings with `_` (`X_Forwarded_For`), which CGI and
  WSGI servers take for the real ones. `X-Real-IP` and the other
  `X-Forwarded-*` go with the `"x-forwarded"` kind.
- `Authorization` is removed on routes that authenticate with `auth`, from
  WebSocket upgrades too: those credentials were for soyox.
- Fields the client's `Connection` names are removed before
  `request_headers` and the request ID are applied, so a client cannot have
  them taken off again.
- `Max-Forwards` is decremented; an `OPTIONS` with `Max-Forwards: 0` is
  answered by soyox (RFC 9110 §7.6.2).
- Bodies are streamed both ways and never held whole. An upstream may answer
  while it still reads the upload (an echo), or answer early and close without
  reading the rest (a `413`, say): the client gets that answer as soon as it
  comes, over HTTP/1.1 upstreams as over the others.
- A client that goes away before its response does not stop the exchange:
  soyox does not watch for it while the upstream works, so the request runs,
  and counts against the upstream server and `max_connections`, until the
  upstream answers or the `response` timeout passes. An idempotent one may
  even be retried meanwhile.
- The upstream's `Alt-Svc` is removed.
- The upstream's interim responses (such as `103 Early Hints`) are passed on
  as they arrive (RFC 9110 §15.2), so a client can act on a hint while the
  upstream is still preparing the final response; except `100` (soyox's own
  connection answers the client's `Expect`), `101` (only a WebSocket tunnel
  switches protocols), and anything to an HTTP/1.0 client.
- Trailer sections are forwarded both ways, with `Trailer`, at the end of a
  body that is streamed (RFC 9110 §6.5), so gRPC can be proxied. They go
  where the framing on the other side has room for them: always over HTTP/2
  and HTTP/3, and over HTTP/1.1 when the body is chunked, which soyox
  chooses whenever the length is not known or the message's trailer section
  already is. A trailer section that follows a body with a known length,
  passed to an HTTP/1.1 peer, or anything to an HTTP/1.0 peer, is dropped,
  since that framing has no place for one (RFC 9112 §7.1.2).
- Requests and responses are passed on as they are: soyox neither adds
  `Accept-Encoding` upstream nor decodes or re-encodes what comes back (it
  may compress an uncompressed response if `compression` says so).

WebSocket: an HTTP/1.1 upgrade, or an HTTP/2 or HTTP/3 extended `CONNECT`
(RFC 8441, RFC 9220), is tunnelled to the upstream over HTTP/1.1, and octets
are relayed both ways until either side closes or nothing passes for the
`idle` timeout. Other upgrades (`h2c`), and one that comes with a body, are
ignored and the request proxied as a plain one. A tunnel that cannot be
opened is written to the error log. A plain `CONNECT` is answered `501`: soyox is a gateway, not
a forward proxy. `TRACE` is answered `405` on every route.

**`redirect`**:

| Key | Meaning |
|---|---|
| `status` | 301, 302, 303, 307 or 308 |
| `to` | A template: `"https://$host$request_uri"`. A control character in it is an error when the file is loaded |

**`respond`**:

| Key | Default | Meaning |
|---|---|---|
| `status` | (required) | 200 to 599 |
| `body` | `""` | |
| `content_type` | `text/plain; charset=utf-8` with a body | |
| `headers` | `{}` | Further fields |

### Templates

`$name` or `${name}`; `$$` is a dollar sign. An unknown name is an error when
the file is loaded. There is nothing else: no conditions, no functions.

| Variable | Value |
|---|---|
| `$scheme` | `https` or `http`, as the client used (a trusted proxy's `X-Forwarded-Proto`/`proto` counts) |
| `$host` | The request's host, lowercased, without port |
| `$port` | The host's port, or the scheme's default |
| `$request_uri` | The path and query as received (without the `http://host` of an absolute-form target) |
| `$path` | The path as received |
| `$query` | The query, without `?` |
| `$is_args` | `?` when there is a query, otherwise nothing |
| `$remote_addr` | The client's address |
| `$request_id` | The request's ID |
| `$rest` | The path after the route's prefix, taken off in whole segments (re-encoded in a redirect) |

In `try_files`, `$path` and `$rest` are the path as it is looked up:
decoded, normalized, and with the prefix taken off when the route strips it.
A `?` in them is a character of the name, and there is no query.

## Options

`[server.options]` and `[server.route.options]` take the same keys. **A key
a route sets replaces the server's value for that key whole; a key it leaves
out is the server's.** Nothing is merged: a route's `response_headers`
replaces the server's `response_headers`, it does not add to them. Writing
`false` turns an option the server sets off for that route
(`auth = false`). A route that inherits `rate_limit` or `auth` shares the
server's table and cache with every other route that inherits it.

The server's own options also apply to the `404` and `405` that no route
makes, `access`, `rate_limit` and `auth` included: a client the server denies
gets `403` for a path no route takes, not `404`.

| Key | Meaning |
|---|---|
| `request_headers` | `{ add = {...}, set = {...}, remove = [...] }`, applied to the request: removed, then set, then added |
| `response_headers` | The same, for the response |
| `access` | `{ allow = [...], deny = [...] }` networks. A denied network always loses; when anything is allowed, everything else is denied. A client whose address is not known is denied whenever either list is set. `403` |
| `rate_limit` | `{ rate = 10.0, burst = 20, max_clients = 65536 }`: a token bucket per client address (an IPv6 client by its /64), `rate` per second, `burst` at once. `429` with `Retry-After`. At most `max_clients` clients are remembered (in 16 shards); the least recently seen is forgotten first, so a forgotten client starts again with a full bucket |
| `auth` | `{ realm = "soyox", users = "/etc/soyox/users" }`: HTTP Basic authentication. `401` with `WWW-Authenticate` |
| `max_body_size` | The largest request body; a larger one is `413` at once when its length is declared or it is already there, and cut off when it passes otherwise |
| `compression` | `{ codings = ["zstd", "br", "gzip"], min_size = "1KiB", types = [...] }`; `{}` takes the defaults |
| `cors` | `{ origins = [...], methods = ["GET", "HEAD", "POST"], headers = [], expose = [], credentials = false, max_age = "10m" }` |
| `hsts` | `{ max_age = "365d", include_subdomains = false, preload = false }`; sent on responses over TLS only (RFC 6797 §7.2) |
| `error_pages` | `{ "404" = "/srv/errors/404.html", "502" = "..." }`: the file's content replaces the body of a 4xx or 5xx response soyox made (and an upstream's, with `intercept_errors`). A `respond` route keeps its own body |

They run in a fixed order, whatever order they are written in:

1. `access`
2. `rate_limit`
3. `cors`: a preflight is answered here (before authentication: browsers
   send preflights without credentials). A preflight is routed as the
   request it asks about, so the route with the `cors` option answers it
   even when its `methods` do not list `OPTIONS`.
4. `auth`
5. `max_body_size`
6. `request_headers`
7. the action
8. `error_pages`
9. `response_headers`
10. `cors` fields for an allowed origin (and `Vary: Origin`)
11. `hsts`
12. `compression`

Steps 8 to 12 apply to every response the route sends, the refusals of
steps 1 to 5 included.

### Compression

A response is compressed when it has content that is not already coded,
partial, or marked `Cache-Control: no-transform`, its `Content-Type` is in
`types` (`text/*` covers a whole type; the default list is `text/*`,
`application/json`, `application/javascript`, `application/xml`,
`application/wasm`, `image/svg+xml`), it is not known to be shorter than
`min_size`, and the client's `Accept-Encoding` accepts one of `codings`. The
coding with the highest quality wins, and `codings`' order settles ties. A
request with no `Accept-Encoding` gets the content uncoded. Every response
eligible by type and size carries `Vary: Accept-Encoding`, coded or not, and
a coded one's strong `ETag` is made weak. Bodies are coded as they are sent,
never held whole.

### Password files

One user per line, `name:hash`; lines starting with `#` are comments:

```sh
# soyox --hash-password reads one line from standard input and prints its hash.
echo "alice:$(soyox --hash-password)" >> /etc/soyox/users
```

Hashes are PBKDF2-HMAC-SHA256 (`pbkdf2-sha256$ITERATIONS$SALT$HASH`), 600 000
iterations by default (`--iterations N` takes 10 000 to 10 000 000). Checking
a hash is deliberately slow, so at most four run at once, a request waits at
most 5 s for its turn, and a password that checked out is remembered for five
minutes (under a keyed digest, never as itself); requests that come with one
password at once wait for one check of it. Put a `rate_limit` on routes
with `auth` to keep guessing slow.

## Reloading

`SIGHUP` reads the file again and checks it whole. If anything is wrong, the
running configuration keeps serving and the error goes to the error log
(`reload refused, keeping the running configuration: ...`) and to
`soyox_reloads_total{result="failure"}`. Otherwise it is swapped in at once:
requests that arrive afterwards use it, and requests already being answered
finish under the old one. Logs are opened again, so a rotated file is
reopened.

A reload can change servers, routes, upstreams, options, logs and
certificates (the new certificates apply to new TLS handshakes; every
listener switches, or, if one cannot, none does). It cannot
change listeners (add, remove, move, or change their protocol, limits or
PROXY settings), `[global.limits]`, `[global.connections]`, `workers` or
`[metrics]`: a file that does is refused, and those need a restart. State
held by the old configuration (rate limit buckets, passive health, idle
upstream connections) starts afresh with the new one.

## Shutting down

`SIGTERM` or `SIGINT`: every listener stops accepting at once; HTTP/1.x
connections finish the request in progress and close, HTTP/2 and HTTP/3
connections send `GOAWAY`; WebSocket tunnels are closed; after
`shutdown_timeout` whatever remains is aborted. The logs are written out
before the process exits.

## Security defaults

- No implicit listen address; a listener says where it listens.
- `Server: soyox` without a version, or nothing with `server_header = false`.
- No directory listings, no dotfiles, no links out of a static root, unless
  turned on.
- TLS 1.2 or later; upstream certificates verified.
- Request IDs taken from clients only when well-formed.
- Every table a client can grow is bounded: rate limit tables, the
  authentication cache, log queues, connection history, idle connection
  pools, and the library's own limits.
