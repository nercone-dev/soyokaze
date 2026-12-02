# Connection reuse and redirects

How `Client::send` reuses connections and follows redirects, why it does it
this way, and what was considered and rejected. Users' view:
[`docs/client.md`](../docs/client.md#connection-reuse).

## The problem

Up to 0.7 `Client::send` dialled, exchanged and closed, so every request paid
a TCP and TLS (or QUIC) handshake, and redirects came back as they arrived,
leaving every caller to rewrite the request itself.

## Pool

`api::pool::Pool` holds idle `AnyConnection`s by origin (`URL::origin`:
scheme, host and port, RFC 6454 §4). It knows nothing about dialling or HTTP
beyond `Connection::reusable`, so it is usable on its own: `take` hands out
the most recently returned connection for an origin, `put` takes one back,
`prune` closes what timed out. `PoolLimits` bounds it per origin, in total,
and in time; all three are configurable (`ClientConfig::pool`), and
`per_origin = 0` turns reuse off.

- **Newest first.** `take` pops the most recently returned connection: it is
  the least likely to have been closed by the server meanwhile, and it lets
  older ones age out.
- **Checked before it is lent.** `AnyConnection::quiet`: an HTTP/1.1
  connection is polled once without waiting (`H1Connection::quiet`), and
  anything at all — the end of the stream, octets, an error — rules it out.
  A server that closed an idle connection (Node.js and Apache close after
  5 s by default) would otherwise fail the next request, and a `POST` cannot
  be retried; a server that wrote something first (a `408` before closing)
  would have it read as the answer to the next request. The same check
  rules out a connection whose runtime has gone (its read fails at once).
  HTTP/2 and HTTP/3 drivers read all along, so `Connection::reusable` is
  enough for them; HTTP/3's now turns false as soon as the server's GOAWAY
  arrives (`H3Session::going_away`), as HTTP/2's already did.
- **Closed, not dropped.** What the pool lets go of — evicted, timed out,
  cleared, refused by `put`, or held when the pool is dropped — is closed on
  a task of its own (`Pool::discard`), so a TLS connection sends
  `close_notify` (RFC 8446 §6.1). Outside a runtime it is dropped.
  `Pool::clear` leaves a running sweeper alone rather than starting a second.
- **One request per connection at a time, HTTP/2 and HTTP/3 too.** This
  goes against RFC 9113 §9.1 and RFC 9114 §3.3, which ask a client not to
  open several connections to one origin, but only when requests run at once,
  and it is what the client did before it pooled at all. A
  multiplexed connection could be handed to several requests at once, but
  then the pool would have to know each peer's
  `SETTINGS_MAX_CONCURRENT_STREAMS` (or QUIC's stream limit) and what to do
  past it. Lending it to one request at a time keeps the pool ignorant of
  versions; concurrent requests to one origin each get a connection, and a
  caller who wants them multiplexed shares one (`AnyConnection::share`).
  Over HTTP/2 and HTTP/3 a connection goes back as soon as the response head
  has arrived, since its body is on a stream of its own.
- **HTTP/1.1 goes back after its body.** A body still arriving holds the
  read half of the connection, so `Client::release` hands the connection to
  a task that waits for it (`AnyConnection::settle`, which awaits
  `H1Connection::reclaim`) and then puts it back if `reusable` still holds.
  A body the reader drops is read past up to `inline_body_size` and then
  the connection is given up, as before. The task holds the pool weakly, so
  a dropped client's connections close.
- **Timeouts are swept.** Without a sweeper an idle connection nobody asks
  for would hold its socket until the pool is next used. `Pool::sweep`
  starts one task per pool while it holds connections (every
  `idle_timeout / 2`), holding the pool weakly, and lets it end once the
  pool is empty. Outside a Tokio runtime nothing is started, and the pool
  prunes on use instead.
- **Default 30 s idle.** Under nginx's 75 s keep-alive, so the client
  usually closes first; servers with shorter timeouts (Apache's 5 s) are
  covered by the retry below.

### When a pooled connection is found closed

The check above cannot close the race: a server may close the connection
between the check and the request reaching it. RFC 9112 §9.3.1: a user agent
"MUST NOT automatically retry a request with a non-idempotent method" unless
it knows better. So `Client::exchange` retries once, on a fresh connection,
when all of these hold:

- the connection came from the pool (a fresh one failing is not staleness);
- the failure is `Error::Closed` or `Error::IO` (`Client::stale`): a
  timeout may mean the server is still working, and a protocol error that
  it answered wrongly — sending again on either could act twice;
- the method is idempotent (RFC 9110 §9.2.2: `Method::is_idempotent`);
- the body can be sent again (`Message::try_clone`, which refuses a
  `Body::Stream`).

The failure comes from `Client::request`, so no final response was handed
over; an HTTP/1.1 response small enough to arrive with its head is read
there too, so a connection that breaks part way through one is retried as
well, which an idempotent method allows. An error while reading a streamed
body, after `send` has returned, is never retried. A `Body::File` is looked
up before a connection is taken, so a file that cannot be opened fails the
request without being taken for a stale connection.

The check before lending was first rejected as narrowing the race without
closing it, at a system call per request. Review showed what that left: a
`POST` after a 5–30 s pause failed outright against servers with short
keep-alive timeouts, and an unsolicited `408` was returned as the answer to
the next request. The poll is cheap next to the request it protects.

Rejected: a runtime check by `tokio::runtime::Handle::id`, to refuse a
connection made on another runtime. It is unstable in Tokio, and a
connection whose runtime has gone fails the poll anyway.

## Redirects

`ClientConfig::max_redirects` is zero by default, so a response comes back
as it came unless the caller asks: following a redirect sends a request
somewhere the caller did not name, and the crate does what is asked rather
than what has to be turned off.

`Client::redirect` follows RFC 9110 §15.4:

- 301, 302, 303, 307 and 308 with `Location`, resolved by `URL::resolve`
  (RFC 3986 §5.2, every example of §5.4 is a test); only `http` and `https`.
- 303 becomes `GET` (`HEAD` stays), and 301/302 answering `POST` becomes
  `GET`, which §15.4.2–3 allow and every browser does. The content goes with
  it: body, trailers, and the content fields of §15.4 item 5
  (`Client::CONTENT_FIELDS`, plus the framing fields of the dropped body).
- Anything else keeps method and content, which needs a body that can be
  sent again; a streamed one cannot, and the redirect is returned instead of
  failing the request.
- To another origin, `Authorization`, `Proxy-Authorization`, `Cookie` and
  `Host` that the caller set are dropped (§15.4 items 2–3). The jar's
  cookies are recomputed for each hop, since they are added after the copy
  kept for the redirect is taken.
- Past the limit the last redirect is returned, not an error: it is a valid
  response, and the caller can see where it points.

Rejected:

- Following by default, as `reqwest` and browsers do. It changes what every
  existing caller gets back, and sends requests the caller did not name.
- Keeping `Authorization` on a redirect within one registrable domain, or on
  an `http`→`https` upgrade of the same host. Both are different origins by
  RFC 6454; the simpler rule is the one that cannot leak.
- Exposing the final URL on `Response`. It would add a field to a public
  struct; a caller who needs it follows redirects itself with
  `Client::redirect`, which is public for that.

## Happy Eyeballs (Client::race)

`Client::race` runs RFC 8305 §5 over the addresses `Client::interleave`
ordered (§4): one attempt starts, each further one starts when
`connection_attempt_delay` passes with nothing finished or at once when an
attempt fails, the first success wins, and the attempts still running are
dropped, which cancels them. A delay that `Timeout::duration` rejects (zero,
negative, not finite) starts every attempt at once.

It is a loop: each turn starts the next attempt, then `tokio::select!` waits
for either the first attempt to finish (a `poll_fn` over the pending ones,
which takes the finished one out) or — while addresses remain — the delay.
`biased` looks at the attempts first, so a success that is ready is never
passed over to start another. It replaced a single hand-written `poll_fn`
that carried `failed`, `timer` and `next` between polls.

Rejected: `tokio::task::JoinSet`. Spawned attempts must be `Send + 'static`,
and the QUIC attempt borrows the client (`self.dial_quic(host, ..)`), so it
would have to be cloned into every attempt, and an abandoned attempt would
only be cancelled once `JoinSet` is dropped rather than when the future is.
`FuturesUnordered` would do the "first of many" part but needs the `futures`
crate, which nothing else uses.

The tests (`tests/client.rs`) run on Tokio's paused clock, so the delays are
checked exactly: starts 0, 250, 500, 750 ms apart; a failure 100 ms in starts
the next at 100 ms, which gets a full delay of its own; every loser dropped.
