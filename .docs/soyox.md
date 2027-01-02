# soyox: design

`crates/soyox` is an HTTP server, reverse proxy and gateway on top of the
library. The user's reference is [docs/soyox.md](../docs/soyox.md); this
page records why it is built the way it is, what was considered and not
done, and what is easy to get wrong.

## Shape

```
config.rs      the file as written (serde types, deny_unknown_fields)
units.rs       Seconds, Size, Switch<T> (an option a route can turn off)
errors.rs      ConfigError (file:line: key.path: message) and Place
generation.rs  checks and compiles a ConfigFile into a Generation
listener.rs    ListenerPlan: a [[listener]] as a soyokaze ServerConfig + ports
vhost.rs       HostPattern, VirtualHosts<T>
matching.rs    PathPattern, Glob, and the order routes are tried in
path.rs        RequestPath: the decoded, normalized path routes match
options.rs     RouteOptions and the fixed order they run in
files.rs       StaticFiles
proxy.rs       ProxyRoute (forwarding, WebSocket tunnels), Relay
upstream.rs    UpstreamGroup: peers, balancing, health, dialling, pooling
headers.rs     HopByHop, HeaderRules, Forwarding, Via
compression.rs AcceptEncoding, CompressionPolicy, Vary
access.rs, ratelimit.rs, auth.rs, cors.rs, template.rs, log.rs, metrics.rs
router.rs      State, Context, ListenerHandler (the soyokaze Handler)
runtime.rs     Runtime: start, reload, shutdown; MetricsHandler
main.rs        the command line and signals
```

Every part is usable alone (a `Glob`, a `RateLimiter`, a `PasswordHash`, a
`Relay`), as the project's conventions ask; functions live on types.

## Configuration: TOML through serde

Chosen over a format of soyox's own:

- **No parser to get wrong.** A configuration language of our own is a
  parser, an error reporter and a specification to maintain, and every
  parser is an attack surface and a source of "what does this line mean"
  questions. TOML has a specification, and the `toml` crate (MIT/Apache)
  reports syntax and type errors with spans, which become `file:line`.
- **Typed and closed.** Every table is a struct with
  `deny_unknown_fields`, so a misspelt key is an error, never a setting that
  silently does nothing — the most common nginx misconfiguration.
- **Declarative.** TOML has no conditions or includes, so a configuration
  cannot grow into a program.

Rejected: YAML (implicit typing: `no` is false, `010` octal in some
versions; indentation errors change meaning silently), JSON (no comments),
nginx's syntax (not wanted, and its block inheritance is what we set out to
avoid). The `toml` crate is used without its `unbounded` feature, so nesting
depth is bounded.

Semantic errors carry the line of the nearest `[[listener]]`, `[[upstream]]`,
`[[server]]` or `[[server.route]]` (kept with `toml::Spanned`) and the key
path. Spans for every key would need `Spanned` on every field, which makes
the types unreadable; the table's line plus the key path finds it.

## Routing: three tiers, no surprises

nginx's location matching (exact, then `^~` prefixes, then regexes in order
overriding the longest prefix, then the longest prefix) is a frequent source
of mistakes, and its `if` is documented as "evil". soyox has:

1. exact paths;
2. globs, in the order written;
3. prefixes, longest first.

Globs rank above prefixes because nearly every configuration has a catch-all
prefix `/`, which would otherwise make every glob unreachable; and a glob is
written to pick out a few paths (`/assets/*.css`) where a prefix covers a
subtree. The brief proposed "exact > longest prefix > declaration order for
patterns"; read literally that makes globs reachable only where no prefix
matches, so this order was chosen instead (the deviation is deliberate).
Ranking a glob by its literal prefix length together with prefixes was
considered and rejected: one more rule to learn for little gain.

A route whose method or field conditions fail does not match, and the next
route in order is tried. Only when routes matched the path and none took the
method is the answer `405` (with `Allow`), so `methods` narrows a route
rather than fencing a path.

Glob matching is a set-of-positions simulation, linear in the path per
token. A backtracking matcher would be exponential on a hostile path, and
paths come from clients.

### The path routes see

Routes match the path decoded and normalized once (`RequestPath`):
percent-decoded, dot segments removed, runs of `/` merged; invalid escapes,
NUL, non-UTF-8 and `..` above the root are `400`. Matching the raw path
would let `/%61dmin`, `/x/../admin` or `//admin` miss a route for `/admin`
that an origin server would still serve as `/admin`.

The proxy sends the client's raw target only when it decodes to exactly the
normalized path; otherwise it sends the normalized path re-encoded. This
closes the same gap on the way out: an audit found `//admin/x` passing an
`/admin/` route and reaching an upstream that merges slashes. The cost is
that `%2F` and `/` are the same to routing, as they are in nginx.

Static files hold a path to the name on disk as well, or the file system
would undo the above. An audit found three ways a protected file was reached
by a path its route did not cover: `/private.html/` (empty segments were
dropped when joining), `/private.html%3Fx` under `try_files` (the decoded path
was put back into a target and split at its `?`; `Values` now carries path and
query apart), and `/PRIVATE.html` on macOS. For the last, matching without
case as nginx does on macOS was rejected: which spellings a file system folds
is its own business (case tables, normalization), so a matcher could only
approximate it, and rules would mean different things on different machines.
`NameComparison` instead refuses a path that is not the stored name. It
probes the root once, when loaded, so a file system that tells names apart
pays nothing per request; where names fold but resolving a path gives the
stored ones (probed too), a path without links costs nothing extra either,
and only a link's own name takes reading its directory.

A route's own path is held to the same form when the file is loaded
(`PathPattern::read`). `/a//b` can equal no normalized path, so the route, and
any `auth` on it, would silently never apply. `/adm%69n` equals only that of a
request for `/adm%2569n`, which is hardly ever what was meant, so it is refused
too, and `%25` is read as `%` to write one that is. Taking every escape as the
characters it is made of was rejected, for the same silence; decoding every one,
or normalizing the path, since the file would then not say what it does; and a
warning, since `--check` has none and a start would pass over it.

`strip_prefix` takes off whole segments for the same reason: with a prefix
`/public`, stripping octets made `/publicadmin` into `/admin` and
`/public../x` into `/../x`.

## Virtual hosts: 421 for an unknown host

A host no server names, on a listener without an explicit default, is
answered `421 Misdirected Request` (RFC 9110 §15.5.20) rather than nginx's
"first server is the default". An implicit default is how requests for one
site end up served by another (and how certificates for one name serve
another). `421` is also what HTTP/2 and HTTP/3 clients that coalesced a
connection across hosts understand as "open a new connection", whereas `404`
would be cached as the resource being absent. A default is one explicit key.

Wildcards cover any depth (`*.example.com` matches `a.b.example.com`),
unlike certificate wildcards, because a virtual host for a domain usually
means the whole domain; the longest matching wildcard wins.

## Inheritance: per key, never merged

nginx's `add_header` in a location silently drops every `add_header` of the
server; some directives merge and others replace. soyox has one rule: a key a
route sets replaces the server's value for that key whole; a key it leaves
out is the server's; `false` turns it off. What a route does is always
readable from two tables. A route inheriting `rate_limit` or `auth` shares
the server's compiled limiter or authenticator (an `Arc`), so the bucket of a
client is the same across the routes that share the setting.

## Options in a fixed order

The order is part of the design, not of the file: access, rate limit, CORS
preflight, authentication, body size, request fields, action, error pages,
response fields, CORS fields, HSTS, compression. CORS preflights come before
authentication because browsers send them without credentials; a preflight
is routed as the request it announces (by `Access-Control-Request-Method`)
so a route with `methods = ["PUT"]` still answers its preflight. Compression
comes last so it sees the final content type and fields.

## Listeners and the runtime

Each listener is one Soyokaze `Server` (the library binds one address per
server, and limits, TLS and PROXY protocol are per server). All run on one
multi-threaded Tokio runtime with `workers` threads, rather than through the
library's `Cluster` (one current-thread runtime per worker). Upstream
connection pools, health state, rate limit tables and the authentication
cache must be shared by every worker; with a runtime per worker, a pooled
connection would be registered with one runtime's reactor and used from
another's, which Tokio does not support. Worker threads get the library's
8 MiB stack (`ServerLimits::worker_stack_size`): proxied exchanges nest deep
futures, and 2 MiB overflowed in a debug build. The route future is boxed
for the same reason.

The library's `server_header` is turned off and soyox adds its own
`Server` (default `soyox`, no version), so the name is soyox's to choose.

## Proxying as a proxy, not as a user agent

A user agent adds `Accept-Encoding` and decodes compressed responses. A
gateway must do neither: it would transform content (RFC 9110 §7.7,
`no-transform`) and change validators. Each upstream group dials through a
library `Client` configured with `ClientConfig::role = Role::Proxy`, which
opens connections that do neither; cookies, HSTS, `Alt-Svc`, redirects and
the environment's proxy are off in that configuration. soyox adds only its
own TLS choices over TCP (`tls.verify = false`, `tls.server_name`, and
HTTP/1.1 alone in ALPN for an upgrade) and hands the stream to
`Client::assemble`; HTTP/3 goes through `Client::connect_quic_to`, which
races the addresses Happy Eyeballs fashion. The library's `Pool` keeps idle
connections.

Until the library had `ClientConfig::role`, its `Client` always dialled as a
user agent, and soyox assembled `H1Connection`/`H2Connection` and repeated
`Client::dial_quic` itself; that copy is gone.

A connection keeps the limits it was opened with, and a `Client` opens
every connection with its configuration's, so a group holds one `Client`
per set of route timeouts, made when first asked for. Routes come from the
configuration, so there are as many as it names. Pooled connections are
keyed by server *and* timeouts for the same reason: one opened for a route
with a 1 s idle timeout must not serve a route with 60 s.

### Retries

A request is sent again only when that cannot make it happen twice: when no
connection could be opened (nothing was sent), or when it is idempotent
(RFC 9110 §9.2.2) and its body is replayable, after a connection failure. A
response timeout is never retried (the server may be working on it) and is
`504`. A pooled connection the server closed while idle is retried once on a
fresh one without being held against the server. Fresh means dialled: taken
from the pool again, it was often another the server had closed too, and a
healthy server gave a `502`. A failure while a client's
streamed body was being sent is not counted against the server either: the
client may have gone away, exceeded `max_body_size` or be sending so slowly
that the response timeout passed, and counting it would let clients push
servers out of rotation. What tells is whether the client had sent the whole
body; one of unknown length never counts. For the same reason an upgrade that
cannot become a tunnel, because the group speaks no HTTP/1.1 or because it
came with a body, never reaches `open_tunnel`: both failed there before
anything was sent, and were counted.

When every server is out of rotation, the one coming back soonest is tried:
nginx's "no live upstreams" turns a brief blip into a full outage for
`fail_timeout`.

### Fields

Hop-by-hop removal follows RFC 9110 §7.6.1, including every field named in
`Connection`. `Proxy-Authorization`/`-Authenticate` are consumed (they are
addressed to the proxy). `Trailer` is end to end (§6.6.2) and goes on with
the trailer section it announces. `TE` is removed with the rest, but a
client whose `TE` lists `trailers` has `TE: trailers` sent upstream (with
`Connection: TE` over HTTP/1.1, §10.1.4): soyox passes trailer sections on,
so it can say so for its client, and gRPC servers refuse requests without
it. Forwarding fields: a client that is not a trusted proxy cannot
pass any through (`Forwarding::screen` drops them, then soyox writes its
own): not only the four soyox writes but every `X-Forwarded-*` and `X-Real-IP`,
since frameworks build URLs from `-Port` and `-Prefix` and an audit found those
passing. The screening comes before `request_headers`, or an operator could not
set `X-Forwarded-Port` either. And the kind
not configured is always dropped, so an upstream never reads a field nobody
vouched for. A trusted proxy vouches only for the kind it writes
(`forwarded_fields`); it passes the other through as its client sent it, so
that kind is made anew from the resolved client (RFC 7239 §7.4) rather than
kept. Fields named by the client's `Connection` go before `request_headers`
and the request ID are applied (`RouteOptions::prepare`, for requests and
tunnels alike); done after, a client could name an operator's field and have
it removed. `Via` is on by default for requests because RFC 9110 §7.6.3
makes it a MUST for gateways (nginx omits it); its pseudonym is the server
name when that is a token, `soyox` otherwise. `Authorization` is dropped on
routes that authenticate: those credentials were for soyox.

`TRACE` is refused everywhere (it echoes credentials back; RFC 9110 makes it
optional) and a plain `CONNECT` is `501` (soyox is not a forward proxy).
`Max-Forwards` is decremented, and an `OPTIONS` with `Max-Forwards: 0` is
answered locally (§7.6.2).

### WebSocket tunnels

`ListenerHandler` overrides `Handler::on_connection` with a copy of the
library's default loop (`Exchange::run`) that offers WebSocket requests to
the proxy before `Exchange::answer`. The library's own WebSocket support
terminates the protocol (it would re-frame every message, and its
subprotocol list is `&'static`); a gateway should tunnel octets instead, so
the key, subprotocols and extensions are negotiated end to end. Upstream is
always HTTP/1.1. An HTTP/2 or HTTP/3 extended `CONNECT` (RFC 8441, 9220) is
translated: soyox makes a key, checks the upstream's
`Sec-WebSocket-Accept`, and relays octets, which works because WebSocket
frames are identical across the three. A non-101 2xx from the upstream to a
translated `CONNECT` becomes `502`: a 2xx would tell the client the tunnel
is open.

`Relay` runs the two directions independently (one stalled reader must not
stop the other direction) with one shared idle timer, and ends at shutdown.
Copying the library loop is a maintenance cost; a library hook ("take this
request before the default handling") would remove it.

Only WebSocket is tunnelled. Other upgrades (curl's `Upgrade: h2c`) are
proxied as the plain requests they also are, with `Upgrade` removed.

## Static files

Paths are joined a segment at a time under the root (dot-segments and, by
default, dotfiles refused), canonicalized, and checked to remain under the
canonical root; what is opened is the canonical path. A link swapped in
between the check and the open could still escape; only someone who can
already write in the root can do that, and closing it would need
`openat2(RESOLVE_BENEATH)`, which macOS lacks. Missing, hidden and escaping
paths are all `404`, so the answer does not reveal which.

Only the path the client asked for is redirected to its slashed form. A
`try_files` fallback that was a directory was too, which sent the client from
`/x` to `/x/` to `/x//` without end.

`FileResponse::serve_ranges` (the library) does ranges and conditionals.
The lookup (links, metadata, index) is one trip to the blocking pool, and so
is the search for siblings: each call of `tokio::fs` is a trip of its own.
Precompressed siblings are chosen by the client's quality, then the
configured order, and carry the original's content type and
`Vary: Accept-Encoding`; their `ETag` is the sibling's own, so validators
stay per representation.

## Compression

The library codes a streamed body as it is sent when `Response::compression`
is set, so soyox only decides: eligible type and size, no existing coding,
no `no-transform`, not partial. It picks by `Accept-Encoding` qualities
itself (the library's `Auto` ignores qualities beyond zero) and adds `Vary`
to every eligible response, coded or not (RFC 9110 §12.5.5); a coded
response's strong `ETag` is weakened (§8.8.3). A `HEAD` gets the same fields
the `GET` would (§9.3.2).

## Authentication

PBKDF2-HMAC-SHA256 through BoringSSL, which soyox already links. Plain
salted SHA-256 (the brief's minimum) falls to a GPU; bcrypt or argon2 would
each add a dependency. A slow hash per request is a CPU lever for anyone
with a wrong password, so: checks run on the blocking pool, four at a time,
a request waits at most 5 s for a turn (then `401`), and a password that
checked out is cached five minutes (and looked up again once a request's turn
comes, since the requests of one page arrive together and the last of them
would otherwise wait out the 5 s) under SHA-256 keyed with a per-process
random key (the cache holds nothing checkable without that key). An unknown
user is checked against a decoy hash so it takes as long as a wrong
password.

## Bounded memory

Everything a client can grow has a ceiling: rate limit tables (sharded,
`max_clients`, least recently used forgotten first), the authentication cache, log queues (lines dropped and counted, never
blocking), upstream pools, glob work, the library's own limits, and the
number of `Accept-Encoding` entries read. The access log and the per-route
chunked body limit each run a small task with a two- or four-slot channel per
streamed body; that is a task per response, which the library could avoid
with a completion callback on `BodyStream` (wanted).

## Reloads

A reload builds a whole new `Generation` and swaps an `Arc` under a lock;
requests hold the generation they started with. Listener changes are refused
rather than half-applied: rebinding a port means a window where it is closed
or a failure after the old socket is gone. Certificates are the exception:
they are checked in a dry-run `IdentityStore` while loading and then
replaced with `Server::reload` listener by listener; should one fail anyway,
those already replaced are put back, so listeners never serve a mix of two
files. The reload runs under `block_in_place`,
since it reads files and builds TLS contexts.

Log writers are threads fed by bounded channels. Dropping a writer does not
join its thread (it is often dropped on a runtime thread by the last
request of a replaced generation); shutdown closes and joins them from the
blocking pool so the last lines are written.

## Interim responses

RFC 9110 §15.2 makes forwarding 1xx a MUST for a proxy. A request a client
sends delivers the interim responses to its `Message::interim` as they
arrive (`Interim::post`, which never waits, so the connection reading the
upstream goes on reading). `ProxyRoute::relay_interim` gives the upstream
request an `Interim::hook` that takes off connection-specific fields and
posts each response into the client's own request's `Interim`; the
library's server loop sends what is posted as it comes, and anything still
queued when the final response is ready goes out before it. So a
`103 Early Hints` reaches the client while the upstream is still working on
the final response.

`100` is not passed on: soyox's connection sends the client its own
`100 Continue` when the body is first read, and the upstream's would be a
second one. `101` belongs to the tunnel path (an `Interim` refuses it).
HTTP/1.0 clients get none: the library gives their requests no `Interim`.

Before the library delivered them as they arrived, soyox could only pass
interim responses on with the final head (from `Message::informational`),
which made `103` useless unless the upstream sent its final response much
later than its hints.

## Trailers

Forwarded both ways without holding bodies. A body arriving from a peer is
read to the end its framing gives it, and its trailer section is then the
stream's own (`BodyReader::trailers`); every version sends a streamed
body's trailer section after its last piece (`BodyReader::end_trailers`:
the message's own, then the stream's). So a request or response whose body
soyox streams through takes its trailers with it. A body that arrived whole
(small, or already complete) carries them in `Message::trailers` instead,
and `ProxyRoute::forward` copies those onto the upstream request;
`ProxyRoute::inbound` keeps a response's.

The two places soyox re-streams a body through a channel of its own (the
per-route limit on a chunked request body, and the access log's count of a
response's octets) pass the trailer section on with
`BodySender::set_trailers` when the source ends. A channel with a length
ends the moment its last octet is read, so the access log's relay holds the
last piece of a body with a length until the source has ended and its
trailers are set, rather than racing the reader.

Where the outgoing framing has no room for a trailer section (HTTP/1.1 with
`Content-Length`, HTTP/1.0), it is dropped. The library chunks an HTTP/1.1
message whose trailer section is already known even when its length is
known, so only a section that follows a body of known length passed to
HTTP/1.1 is lost; holding such a body to learn whether trailers follow would
mean holding it whole, which soyox never does.

Before the library carried trailers at the end of a stream, a message's
trailer section had to be known before it was sent, so soyox could not
forward any and removed `Trailer`; gRPC could not be proxied.

## Rate limiter

Sharded token buckets. Each shard keeps its buckets in a map and their keys
in a `BTreeMap` ordered by last use, so finding the least recently used to
forget is O(log n) whatever the table holds. An earlier version swept the
table for refilled buckets and then searched for the oldest when a shard was
full, which a flood of new addresses (rotating IPv6 /64s) turned into a
linear scan per request under the lock.

## Known limits and wanted library changes

- The response timeout covers the upload as well, over every version: it runs
  from when the request begins to go out.
- Nothing watches a client while its request is answered (the library's
  `Exchange::answer` awaits the handler alone), so a client that disconnects
  or resets its stream leaves the upstream exchange running until it ends or
  times out. Fixing it needs the library to read the connection, and to drop
  the handler's future, while the handler runs.
- A trailer section after a body with a known length is not passed to an
  HTTP/1.1 client (above).
- Wanted: a `BodyStream` completion hook; an `Exchange` hook to take a
  request before default handling.
