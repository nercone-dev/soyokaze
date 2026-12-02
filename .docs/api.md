# The application API

How the surface a user of the library reaches for first — `Headers`,
`Request`, `Response`, the response types, `Handler`, `Client`, and the
WebSocket message calls — is shaped, and why. The connection layer below it
(`Message`, `versions::connection::Connection`, the version-specific connections and
codecs) is described in [architecture](architecture.md).

## The problem this layer solves

Up to 0.7 the only message type was `Message`, the type every connection
sends and receives. It describes a request and a response at once, so every
field that belongs to only one of them was an `Option` (`method`, `target`,
`status_code`), and so was the field section itself (`headers`). Using it
directly made ordinary code awkward:

- `Headers` had no `set`; replacing a field was called `insert`, a name that
  suggests adding one.
- Every response constructor took the connection's `Version`, which a handler
  has no reason to know.
- A Rust handler had to write the whole connection loop itself
  (`Handler::on_connection`), echo each request's `stream_id` onto its
  response, and decide on its own when the connection ends — while the C ABI
  and Python already had a callback per request. The two surfaces did not even
  look alike.
- The Python `Message` was a handle to the Rust one with its own method names
  (`header()`, `append_header()`, `insert_header()`, `body_kind()`, ...), not
  the Rust fields, so a program could not be carried from one language to the
  other.

Momiji (the HTTP/1.1 server this library grew beside) got this layer right:
a `Request` and a `Response`, a `Headers` with `get`/`set`/`append`/`remove`,
ready-made responses (`PlainTextResponse`, `JSONResponse`, ...), and a handler
that is just "take a request, return a response". Its weak points were
elsewhere: one `Headers` entry per name holding a list (so the order between
different names was lost), a `str` body meaning a file path, compression and
minification flags on every message, and response classes that skipped the
base class's constructor. This layer takes the former and leaves the latter.

## Shape

The application layer sits on top of `Message` and converts to and from it at
the boundary; nothing below it changed shape. `Message` remains the type
`Connection::send` and `Connection::receive` carry, for callers that drive a
connection themselves.

| Rust | Python | What it is |
|---|---|---|
| `Headers` | `Headers` | Ordered field section; `get`, `get_all`, `set`, `append`, `remove`, `contains`, `iter`, `len` |
| `Body` (`Data`, `Text`, `File`, `Stream`) | `bytes`, `str`, `pathlib.Path`, `BodyStream` (and `NativeBody`) | A payload; see [streaming.md](streaming.md) |
| `Request` | `Request` | `method`, `target`, `version`, `headers`, `body`, `trailers`, `client`, `security`; `bytes`/`text` read a body still arriving in |
| `Response` | `Response` | `status_code`, `version`, `headers`, `body`, `trailers`, `security` |
| `PlainTextResponse`, `HTMLResponse`, `MarkdownResponse`, `JSONResponse`, `FileResponse`, `RedirectResponse` | the same names | Ready-made responses |
| `Handler` (trait) | `Handler` (class) | `on_request`, `accept_websocket`, `on_websocket` |
| `async fn(Request) -> impl Into<Response>` | `async def f(request) -> Response` | A handler that only answers requests |
| `Client::get` / `post` / ... / `send` | `Client.get` / `post` / ... / `send` | One request, one `Response` |
| `WebSocketConnection::read` / `write` | `WebSocketConnection.read` / `write` | Whole messages, text or binary |

Every name, argument order and default is the same in both languages. Where a
language forces a difference it is the smallest one that language allows:

- A Rust constructor is `PlainTextResponse::new(content)` and returns a
  `Response`; the Python one is the class `PlainTextResponse(content)`, a
  subclass of `Response`. Python's constructors also take `status_code` and
  `headers` as keyword arguments; Rust reaches the same through
  `with_status_code` and `with_header`, which Python has as well.
- A Rust body is `Option<Body>`; a Python body is `None`, `bytes` (`Body::Data`),
  `str` (`Body::Text`), a `pathlib.Path` (`Body::File`) or a `BodyStream`
  (`Body::Stream`). A stream the library already holds comes back to Python
  as a `NativeBody`, since a Python `Response` is a plain object and cannot
  hold a native stream.
- Python has `Request.json()` and `JSONResponse(object)`, since the language
  has JSON built in; Rust's `JSONResponse::new` takes text that is already
  JSON, so that the crate does not pull in a serializer.
- A WebSocket message is `WebSocketMessage::Text`/`Binary` in Rust and
  `str`/`bytes` in Python.
- Python takes the same required arguments as Rust: `Response(status_code)`,
  `WebSocketConnection.close(code, reason)` and
  `Handshake.origin_allowed(request, allowed, absent)` have no defaults. A
  ready-made response's `headers=` argument, which Rust spells as
  `response.headers.set` after construction, may carry its own
  `Content-Type` (or `Location` on a redirect), which then replaces the
  label.

## Decisions

### `Request` and `Response` are separate types over `Message`

`status_code` on a response and `method` on a request are never absent, so
the types say so. They are plain structs with public fields, converted from
and into `Message` by moving fields — no copy of a header or a body is made.

Rejected: making `Request` and `Response` the types every connection carries.
The HTTP/1.1, HTTP/2 and HTTP/3 connections are role-agnostic by design (the
same `Connection` trait serves both ends) and hardened against a long list of
attacks; splitting their message type would rewrite that code for no change
in what a user can do. Rejected as well: keeping `Message` as the only type and
adding accessors, which leaves the `Option`s in every handler.

### `Message::headers` is no longer an `Option`

An absent section and an empty one meant the same thing everywhere, and every
user of the field had to unwrap it. Trailers stay optional, since "no trailer
section was sent" is a real state.

### `Headers::set` replaces `Headers::insert`

`set` drops every field of that name and appends the new one at the end, as
`insert` did. The name changed because `insert` reads as "add", which is what
`append` does. `insert` is removed rather than kept as an alias, so there is
one name for one operation.

Names are stored lowercase, in both languages, so iteration yields `content-type`
whatever was written. HTTP/2 and HTTP/3 require lowercase on the wire, and
HTTP/1.1 compares case-insensitively.

### A `Handler` answers requests; the connection loop is the library's

`Handler::on_request` takes a `Request` and returns a `Response`. The default
`Handler::on_connection` runs the loop — receive, hand over, stamp the
connection's version and the request's stream onto the response, send, stop when the
connection is no longer reusable or the server is closing — so the details
that used to be every handler's job cannot be forgotten. A handler that needs
the raw connection still overrides `on_connection`.

On HTTP/2 and HTTP/3 each request is answered on a task of its own, so
`on_connection` takes `self: Arc<Self>`: a spawned task outlives the borrow a
`&self` method has. The server already holds its handler in an `Arc`, so a
handler written against `&self` in `on_request` is unchanged.

### Reading a body reads it in

`Request::bytes` and `Response::bytes` (and `text`) take `&mut self`: a body
still arriving is read in, kept as `Body::Data`, and its trailer section put
in `trailers`, so it can be asked for again. Taking `&self` and refusing a
stream, as before, would have made every body that streams unreadable through
the call every program uses. A caller that wants the body as it arrives takes
it apart instead (`BodyStream::into_incoming`, or
`Message::next_body_piece`).

`on_request` has no default: a server whose handler forgot to answer should
not compile, rather than serve a placeholder.

A function is a handler too: in Rust any `Fn(Request) -> impl Future<Output =
impl Into<Response>>`, in Python any coroutine function taking a request. This
is the common case and needs no type.

### WebSockets are opted into per request

`Handler::accept_websocket(&Request) -> bool` decides whether an upgrade is
accepted; the default is `false`, and a refused upgrade reaches `on_request`
like any other request. The decision is made per request because that is
where an application's own `Origin` and cookie checks belong (cross-site
WebSocket hijacking, see [security/websocket.md](security/websocket.md)), so
the hook that enables WebSockets is the same one that guards them. A
same-origin check runs after it by default (`WebSocketLimits::origins`), so a
handler that forgets to check still refuses other sites' pages.

Rejected: accepting whenever `on_websocket` is implemented. Rust cannot tell
whether a default method was overridden, so the two languages would have
behaved differently.

### Errors in a handler

A Rust handler returns a `Response`; one that wants `?` returns
`Result<Response, Error>` from a function handler, and an `Err` is answered
with `500` (`Response` implements `From<Result<Response, E>>` for any error).
A Python handler that raises is answered with `500`, and the traceback goes to
stderr. Neither leaks the error text to the peer.
