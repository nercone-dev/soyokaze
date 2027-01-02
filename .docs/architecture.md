# Architecture

The crate is arranged in layers. Each layer is usable on its own, and a higher layer
drives a lower one exactly the way an outside caller would: there is no private
back door between layers. If a higher layer needs something the lower one does not
offer, the lower one is extended publicly.

```
          api            Client, Server, Gate, Cluster, Pool
           │
        versions         H1Connection, H2Connection, H3Connection, negotiation, QUIC seam
           │
 types ─ responses ─ cookies ─ hsts ─ finalizer ─ websocket ─ tls ─ body
       priority ─ tunnel ─ capsule ─ datagram ─ connectudp ─ blocking
           │
   codecs / helpers      huffman, hpack, qpack, fields, structured, varint, compression, base64, date, ...
```

`src/ffi/` wraps all of the above as a C ABI and is described in [ffi.md](ffi.md).

## `helpers` and `codecs`: nothing knows about connections

| Module | What it is |
|---|---|
| `helpers::octets` | `Octets`, the byte string field values are held in. Up to 30 octets inline, longer ones behind an `Arc<[u8]>`: a field section is mostly short values, and allocating each costs more than the message. Holds any octets, so `obs-text` survives byte for byte (see [security/messages.md](security/messages.md#field-values-are-octets-not-text)) |
| `helpers::text` | `Text`, the string field names are held in: an `Octets` that is always UTF-8, with the same inline layout |
| `helpers::scan` | Word-at-a-time (SWAR, eight octets) searching and class checking over raw octets; byte loop for the tail. Assumes no encoding |
| `helpers::sync` | `Lock` (a poisoned mutex is treated as an ordinary one), `Timeout`/`Elapsed`, drop guards |
| `helpers::sha1` | The digest the WebSocket handshake needs |
| `codecs::huffman` | HPACK/QPACK Huffman coding, as a general-purpose Huffman codec (not specific to either) |
| `codecs::fields` | The shared field vocabulary (`HeaderField`, validity rules, prefixed `Integer`s, `StringLiteral`s) used by both compression formats |
| `codecs::table` | Shared table machinery |
| `codecs::hpack`, `codecs::qpack` | Field compression for HTTP/2 and HTTP/3. Standalone libraries; they know nothing of frames or connections |
| `codecs::compression` | `zstd`, `br`, `gzip`, `deflate` as both token vocabulary and codec |
| `codecs::base64`, `percent`, `punycode`, `date` | Text encodings and the HTTP date |

`HTTPDate` reads the leap second `23:59:60` (RFC 9110 §5.6.7 gives
`time-of-day` that range) as `23:59:59`; `Civil` keeps seconds at 0 to 59,
since Unix time has no place for second 60 and every caller compares
seconds. Only `23:59:60` is taken, the one time a leap second is inserted
at; `12:00:60` names nothing. The structured-field Byte Sequence parser
refuses content base64 cannot decode (RFC 9651 §4.2.7): a last group of one
symbol, which the first version dropped silently, and padding of the wrong
length. Missing padding is still accepted, as the section asks.

The reason these are standalone is the design rule in [conventions.md](conventions.md):
no piece exists "only for internal use". HPACK and QPACK share a Huffman coder that
is a complete Huffman library, not a private helper, so it stays usable and testable
without either.

## `types` and the message-level modules

`types` is the vocabulary:

- `Message` is the one type every connection sends and receives. `Request` and
  `Response` are the application's views of it; `TryFrom<Message>` turns a
  message into either (it fails with `Error::Invalid` when it is not one).
- `Headers` keeps lowercase names, original order, a presence bitmask for
  well-known names (so a lookup of an absent name skips the walk), and never folds
  repeated fields.
- `Body` is `Data | Text | File | Stream`; only the first two are held in memory.
- `Method` is the nine methods RFC 9110 and RFC 5789 define plus
  `Other(ExtensionMethod)` for any other token; see
  [Extension methods](#extension-methods) for why it has that shape.
- `Limits` is the one list of ceilings; see [limits.md](../docs/limits.md).
- `Port`, `TransportKind` and `Version` are how transports and versions relate:
  **a port carries a version iff the transports agree** (`Port::carries`), and nothing
  keys on a version number (see [conventions.md](conventions.md#do-not-guess-the-version)).

Around it, one concern per module: `cookies`, `hsts`, `responses` (ready-made
responses, `FileResponse::serve`, status reasons), `finalizer` (the fields an
endpoint fills in for itself just before a message goes out: `Date`, `Server`, HSTS,
`Host`, `Accept-Encoding`), `body` (`IncomingBody`: bodies that arrive a piece at a
time with credit returned as they are read), `websocket`, `tls`, `errors`.

The body queue packs adjacent short copies into buffers of up to 4 KiB.
Lengths preserve piece boundaries, and only payload bytes count toward credit.
A reader collecting an already finished, uncoded body can detach that queue in
one lock acquisition. Its final allocation uses the actual bytes on hand.
Dropping the reader returns the outstanding credit exactly once. Wakeups
happen after the queue lock is released.

## `versions`

`versions::connection` defines what a connection is before any version makes it
concrete:

- `trait Connection`: send a `Message`, receive one, close; `version`, `role`, `id`,
  `reusable`, `security`, `client`.
- `trait Stream`: one stream within a multiplexed connection.
- `trait Transport`: `AsyncRead + AsyncWrite + Unpin + Send`, anything a connection can
  run over (TCP, Unix, TLS-wrapped, in-memory for tests).
- `enum AnyConnection { H1, H2, H3 }`: the one that was actually negotiated.

`H1Connection`, `H2Connection` and `H3Connection` implement it; **code is written
against `Connection`/`AnyConnection`**, so the three are drop-in replacements for each
other wherever the protocol does not force a difference.

`versions::common` holds what every version shares: `Buffer`, `Fields` (the
conversion between a `Message` and its fields in the version's framing, content
length handling), `Authority` and `StreamHasher`.

### HTTP/1 (`versions::h1`)

One message at a time per direction: start line, field section, body framed by
`Content-Length`, `Transfer-Encoding` or close (`BodyLength::of`). `H1Connection`
tracks pipelined requests so a response is matched to the request's method (a
response to `HEAD` has no body however it is labelled). Parsing is strict about what
request smuggling is built from (see [security/http1.md](security/http1.md)).

The field scanner keeps the last possible terminator across reads. Chunked
lookahead keeps the next size-line offset, the part searched so far and the
transition to trailers. It stops on a pending read and leaves validation to
the consuming parser. The read buffer limits each poll to the current step of
its ramp even when an earlier message left it with spare capacity.

**A close is staged, in every version over TCP** (`common::Linger`). A socket closed
with input unread, or that receives more afterwards, answers with a reset, and the reset
takes with it whatever the peer had not read yet. HTTP/2 lingered after a connection
error from the start; HTTP/1.x and WebSocket did not, and a handler that answered a
300 KB upload without reading it lost the end of a 3 MB response every time. HTTP/2's
orderly close did not either, and a client's own WINDOW_UPDATE for the last response
drew the reset. Now each closes its writing side, then reads and discards until the peer
closes, until nothing has come for `Linger::QUIET` (a reset answers only what arrives, so
a silent peer is safe to leave), or until the version's linger timeout. HTTP/1.x lingers
only when something was left unread, so an ordinary close keeps the connection's permit
no longer than before. A WebSocket's reading half goes with the handler, so
`WebSocketReader` leaves it to the writers when it is dropped (`WebSocketWriter::drain`).
Rejected: lingering for the whole timeout whatever the peer does, which made a server's
shutdown wait for every client that leaves its socket open.

**A client keeps a connection until the last body has arrived** (`Pool::release`), even
one it will not use again. It used to close its side as soon as the head said
`Connection: close`, and nginx and Go's server take that for a client that has gone and
cut the body off (RFC 9112 §9.6 has the client close after reading the response).
soyox's upstreams use the same function, so the two cannot drift.

Opening another protocol goes through `AnyConnection::request_switch` in every version
(`open_tunnel`, `open_websocket_with`, soyox's proxy): it reads past interim responses,
takes a `101` as the answer, and holds the wait to `receive_timeout`.
`AnyConnection::request` was not made to return a `101`, since to an ordinary request it
is no answer.

### HTTP/2 (`versions::h2`, `h2/frames.rs`)

Three parts:

- **`H2Session`** is the protocol and nothing else: it takes in the octets the peer
  sent, queues the octets owed back, and holds every stream's state and every flood
  counter. It **never waits on anything**, so nothing it does can be cut off half
  way. This is what makes it directly testable with scripted frames.
- **`H2Driver`** owns the transport and runs the session on a task of its own:
  reading, writing and taking commands as each becomes possible. PING and SETTINGS
  are answered as they arrive, whatever any stream is doing.
- **`H2Connection`** is the cheap-to-clone handle the rest of the crate holds; every
  clone sends and receives on the one connection, so the streams of one connection can
  be answered at once from as many tasks.

`h2/frames.rs` encodes and decodes frames and knows nothing of connections, exactly
as `codecs::hpack` does for field compression. Flow-control windows are `i64` rather
than `u32` because a `SETTINGS_INITIAL_WINDOW_SIZE` that shrinks mid-connection can
leave a window legitimately negative.

A message is handed over as soon as its field section has arrived; its body follows
through an `IncomingBody`, and a stream's credit is returned only as the body is
read, so a reader that stops reading stops the peer. Both END_STREAM paths check
the declared length before the reader can observe EOF or trailers. A body whose
stream is reset stays readable up to where it was cut, so what is left of it stays
in memory, and keeps counting (`H2Session::draining`), until its reader has taken or
dropped it.

What a stream is once it is gone is decided by who ended it. RFC 9113 §5.1 has frames
on a stream this end reset ignored, and lets frames on one that closed otherwise fail
the connection. The resets are remembered by name up to `max_concurrent_streams`, and
past that only the highest forgotten identifier is kept, below which a stream is given
the benefit of the doubt: a client that cancelled 150 requests at once used to lose the
connection to the answer to the first. A tunnel with nothing to say does not count as
a peer that is late (`H2Session::awaiting_peer`), so `read_timeout` does not end it.

GOAWAY names every request handed over, taken from the queue or not, when the
connection fails, since a receiver may still take it. A graceful close is not announced
with a first GOAWAY of 2^31-1 as RFC 9113 §6.8 suggests: a request that crosses with
it is refused with `REFUSED_STREAM`, which says the same thing, that it is safe to send
again.

Each stream's receive window is `h2_initial_window_size` (1 MiB by default, as Go's
server gives). It used to be fixed at RFC 9113's 65,535, which capped one upload at
one window per round trip. A window below 65,535 is only held to once the peer has
acknowledged it: until then the peer sends by 65,535, and RFC 9113 §6.9.3 has the
receiver accept that, so streams opened before the acknowledgement start at 65,535
and are shrunk by the difference when it arrives (`H2Session::acknowledged`), as the
peer shrinks its own view (§6.9.2). Outgoing DATA and field-block frames are held to
`h2_max_send_frame_size` (16 384) even when the peer allows 16 MiB, since a frame is
written whole before any other stream's.

Output is held to two marks. DATA is framed only up to `output_high_water`
(`H2Session::output_full`); reading stops at about twice that
(`H2Session::output_choked`), which only answers to what was read can reach. One mark
for both was a deadlock: a long body keeps the output at the mark for as long as it
lasts, so a connection that was sending read nothing, neither the peer's RST_STREAM and
PING nor, when both ends were sending, the octets the other end was waiting to have
taken. For the same reason the driver's `select!` is not biased: with a peer that takes
output as fast as it is written the write is always ready, and tried first every time it
would starve the rest.

A stream is given up when whoever asked for it stops waiting. A request's future dropped
before its response sends `Command::Withdraw`, which names the request by a ticket,
since the future may be dropped before it has learnt the stream's identifier; commands
arrive in order, so the request is always taken in first. A response dropped part way
(the send deadline) and an `H2Tunnel` dropped without a shutdown reset their stream too.
Without this a timed-out request held one of the peer's
`SETTINGS_MAX_CONCURRENT_STREAMS` for the life of a pooled connection. `Command::Request`
is separate from `Command::Head`, rather than `Head` having more fields, because `Head`
is public and built by literal.

Streams that have closed but whose body a reader has not finished are kept in the
stream map until it has; `H2Session::open_streams` counts only those not closed, as
RFC 9113 §5.1.2 counts, so they do not hold back new streams.

The HPACK encoder's dynamic table is a `codecs::table::Table::indexed`: beside the
entries it keeps, per name mark and per name-and-value mark, the insertion numbers
of the entries carrying them. Entries leave oldest first, so the evicted one is the
front of each list it is on and upkeep is constant per insertion and eviction. The
index is made once a table holds more than `Table::WALKED` entries (32): below that,
comparing every mark is cheaper than hashing one value, and most tables are small. The
alternative of keeping the table small was rejected because `max_encoder_table_size`
is the user's choice, and at 64 KiB a table holds up to 2048 entries, each compared
for every field encoded. The QPACK encoder's is indexed too. It may refer only to
entries the peer has acknowledged, and the insertion numbers the index keeps are what
RFC 9204 counts those by, so `Table::find_below` passes over the rest. Decoders never
search, so their tables are not indexed. A field larger than the whole table is sent without
indexing over HTTP/2: RFC 7541 §4.4 has its insertion empty the table, so one long
`content-security-policy` per response left nothing indexed.

### HTTP/3 and QUIC (`versions::h3`, `versions::quic`)

QUIC supplies streams and flow control, so HTTP/3 keeps only frames inside a stream,
a control stream, and QPACK on its own pair of unidirectional streams. QUIC may
deliver streams out of order, so a field block can arrive before the QPACK insertions
it depends on, and a stream can sit *blocked* (bounded by `qpack_block_timeout`).

This is the one place the design differs from H1 and H2: the QUIC connection belongs
to its `QUICDriver`, which owns the read loop and calls into HTTP/3 through
`QUICApplication` callbacks, rather than HTTP/3 reading a transport of its own. The
work is therefore split: `H3Worker` runs inside those callbacks, `H3Connection` is the
handle callers hold (talking to the worker over channels), and `H3Session` holds the
protocol itself, shared by both.

`versions::quic` is the seam QUIC is consumed through: `QUICTransport` is the stream
surface an established connection offers, `QUICListener`/`QUICDialer` stand up an
endpoint, and `QUICApplication` is what an application written over QUIC implements.
It is the transport counterpart of `Transport`, and nothing in it knows which
application protocol runs on top. `quiche` is a state machine over buffers; everything
around it (UDP sockets, routing each datagram to its connection by destination CID,
timers, handshake deadline, address validation, Version Negotiation, Retry, Stateless
Reset) is this crate's, in `quic/endpoint.rs`, `token.rs`, `reset.rs`, `initial.rs`
and `udp.rs` (UDP segmentation offload on Linux, and source addresses). Each connection runs in a task of its
own, so connections spread over the runtime's threads, and the listener does nothing
per datagram but parse a header and look up a table.

Decisions in the HTTP/3 and QUIC layers, and why:

- **A stream this end stopped reading reads as done.** `quiche` forgets a stream
  once both sides are finished, and a later `stream_recv` answers
  `InvalidStreamState`. The read loop met this after abandoning a unidirectional
  stream of unknown type (RFC 9114 §6.2, which forbids treating one as a
  connection error) and after refusing a request past GOAWAY, and took it for a
  failure of the connection. `StreamRead::from_quiche` now reads a gone stream as
  `Done` (only a read of a local unidirectional stream, which has no receiving
  side, stays an error), and the loop also stops reading a unidirectional stream
  it has abandoned. Rejected: a new `StreamRead` variant, which would break every
  exhaustive match for a case callers treat as `Done` anyway.
- **A stream past the peer's MAX_STREAMS is blocked, not failed.**
  `QUICTransport::send` answers `quiche`'s `StreamLimit` with
  `StreamWrite::Blocked`, as it does running out of flow-control credit (RFC 9000
  §4.6). What was framed stays in the worker's outbound buffer, which is flushed
  on every pass, so it goes out once the peer grants streams; the buffer stays
  bounded by `accepting_writes`.
- **STOP_SENDING on this end's control or QPACK stream** is
  `H3_CLOSED_CRITICAL_STREAM` (RFC 9114 §6.2.1, RFC 9204 §4.2), whether a write
  meets it or `notice_stops` (asked on every read pass) finds it first: these
  streams can go long without a write.
- **No request after GOAWAY.** `H3Session::open_request` refuses with
  `Error::Closed` once the peer's GOAWAY has arrived (RFC 9114 §5.2), and the
  worker opens request streams only through it, so neither `H3Connection::open`
  nor a message without a stream reaches the network. The handle also checks the
  shared `going_away` flag first, to fail without a round trip to the worker.
- **A stream ends on both sides, or the peer never gets it back.** QUIC grants a
  peer another stream only as one closes (RFC 9000 §4.6), a bidirectional stream
  closes only once both sides have ended, and `quiche` keeps one the peer stopped
  until the application has learnt of the stop. So a stream the peer resets is
  reset by this end as well, unless its response has gone out in full, and
  `QUICTransport::next_stopped` reports every stop, on streams nothing is being
  sent on too. It takes streams off `quiche`'s list of writable ones
  (`stream_writable_next`) rather than copying the list on each pass; nothing
  else here uses that list. A client that gives up a request before QUIC let it
  open the stream (MAX_STREAMS) still opens it, to reset it: opening a later
  stream opens every earlier one (§2.1), and one skipped would count against the
  limit for good.
- **A request cancelled before it was read is not read.** A client cancels a
  request it has sent whole with STOP_SENDING alone (RFC 9114 §4.1.1), which can
  arrive with the request or ahead of it, when the session knows no such stream.
  `H3Worker::refuse_stopped` asks about every new request stream before its first
  read, and refuses one already stopped, counting it with the other resets.
  The stop used to be forgotten: the handler ran, `quiche` let the stream go
  meanwhile, and the response waited for credit until `send_timeout`, counted
  against the connection's buffer all along. `QUICTransport::send` now also tells
  a stream `quiche` has let go of from one out of credit, as
  `StreamWrite::Stopped(0)`. Rejected: remembering stops by stream, which needs
  a bound and a rule for when to forget; and a new `StreamWrite` variant, for the
  reason given for `StreamRead` above.
- **A request belongs to whoever waits for it.** `H3Connection::request` sends
  one command (`H3Command::Request`) that opens the stream, registers the
  responder and sends the head, and holds a guard that withdraws it
  (`H3Command::Withdraw`) if the future is dropped, by the ticket it was sent
  under since the sender does not know the stream yet. It is HTTP/2's
  `Command::Request` over again. After the response its body answers for the
  stream: let go of unread, it cancels the request on a client, and on a server
  has the peer stopped with `H3_NO_ERROR` once the response is complete.
- **Closing waits for acknowledgements.** `quiche` sends no stream data once
  `close` has been called, neither what it still holds nor what was lost, so
  "handed to QUIC" is not "sent". `H3Worker::wind_down` closes only when
  `QUICTransport::delivered` says so of every stream this end finished or reset,
  or when nothing has moved for `write_timeout`. `H3Connection::close` returns
  then, after the driver has sent the close itself, so a server that drops its
  runtime next loses nothing. While somebody still uses a stream
  (`H3Worker::in_use`) it returns once the GOAWAY has gone out instead, as
  HTTP/2's does: a caller that closes and then reads on would otherwise wait for
  itself. `Exchange::run` relies on both, closing before and after its streams
  finish. `quiche` has no way to ask about one side of a stream, so what is
  asked is whether it still holds the stream (`stream_capacity`). The last
  handle going asks for a close too, as on HTTP/2. Nobody can then finish what
  was left to send, so streams still open for sending are reset rather than
  waited for: `H3_REQUEST_REJECTED` for requests no handle took,
  `H3_REQUEST_CANCELLED` for the rest, which may have been processed. A close
  after the GOAWAY of `max_requests_per_connection` sends a second, lower one
  (RFC 9114 §5.2), since the first named requests nobody had taken yet. Rejected:
  returning at once and having the server sleep, which is either too short or a
  delay for everybody.
- **Commands held for want of room do not hold up the rest.** Those that frame
  octets wait in order in the worker; a reset, a close or a new tunnel behind
  them runs at once. No more than `command_backlog` are held, after which the
  handles wait. A message handed over whole has `send_timeout` to be taken by
  the peer, as a body sent a piece at a time has, and its stream is then reset.
- **A tunnel's two directions report to its `H3Stream`.** Its writer fails once
  the stream is reset or stopped, and its reader gets an error, not an end of
  file, when it ended without a FIN (RFC 9114 §4.4). What the worker queues for
  the reader is counted (`TunnelQueue`) with the connection's other unread data,
  and past two `stream_chunk_size` the stream is read no further. The reader
  wakes the worker once it has made room, since the peer may have nothing more
  to send that would. Dropped before it was shut down, it resets the stream.
- **Large payloads are not copied into the outbound buffer.** A body of
  `BodyFeed::COPY_BELOW` octets or more waits as it was handed over, with only
  its frame header in the buffer; `quiche` makes the one copy. `quiche` can take
  a buffer without copying (`stream_send_zc`), but only on a connection made
  with a buffer factory of ours, which would change the public
  `QUICConnection` type.
- **Greasing.** SETTINGS carries one reserved setting, `0x1f * N + 0x21` with a
  random `N` and value (RFC 9114 §7.2.4.1 SHOULD), unless `Limits::grease` is
  off. It is added where the frame is built (`H3Session::control_frame`) rather
  than kept in `Settings`, which describes what an end means, and a grease
  setting means nothing. Rejected: a fixed identifier, which a peer could
  special-case.
- **Check each DATA piece before delivery.** HTTP/3 counts field blocks on
  arrival, once even when QPACK retries them. It checks a DATA piece against
  the declared length and cumulative limits before waking the reader. Unread
  data stays charged to the connection through a counter shared with the
  readers, which may outlive the corresponding stream entries.
- **Messages handed over count until taken.** The worker's event channel is
  unbounded so that no failure is dropped for want of room; the bodies held in
  memory by the messages in it are counted in `H3Session::handed`, shared with
  the handle, so `max_connection_buffer_size` still bounds a connection whose
  caller has stopped receiving. Rejected: a bounded channel with put-back,
  which would need the worker to hold failures it could not deliver.
- **Request streams are read straight into their frame reader.** A request
  stream the session already holds is read with `QUICTransport::receive_into`
  (`quiche`'s `stream_recv_buf`) into the stream's `FrameReader` buffer, saving
  the copy out of the worker's scratch buffer. The first read of a new stream,
  and every unidirectional stream, still goes through the scratch buffer, since
  where those octets go depends on what they are.
- **Initials under 1200 octets are dropped at the listener**, a connection's
  included (RFC 9000 §14.1: a server MUST discard them). Only version 1 headers
  are read to find one (`InitialHeader::carried`); every other version is
  answered by Version Negotiation before this point.
- **Routing without per-datagram clones.** `QUICRoutes::deliver` hands the
  datagram over while the table's lock is held (`try_send` never waits), so no
  sender is cloned and a datagram for nothing, or for a full queue, is never
  copied; a long header is read in place (`LongHeader`) and copied only once it
  is wanted. The table stays a plain mutex: its only reader is the listener task,
  so a read-write lock would cost more and relieve nothing.
- **QUIC needs ALPN.** `QUICNegotiated::negotiated` refuses a handshake that
  settled on no protocol (RFC 9001 §8.1) and any version whose transport is not
  QUIC. It used to fall back to HTTP/1.x as TLS over TCP does, which would have
  named a version that cannot run over the connection.
- **Transport knobs are configuration.** `QUICConfig` carries `max_data`,
  `max_stream_data`, `max_connection_window`, `max_stream_window`,
  `max_udp_payload`, `active_connection_id_limit`, `retired_for`, `max_retired`
  and `read_error_pause`, defaulting to the constants that used to be fixed. The
  transport parameters among them are held to the sizes the defaults take
  (`MAX_PARAMETER`, `MAX_UDP_PAYLOAD_CEILING`, `MAX_ACTIVE_CONNECTION_IDS`), for
  the budget described in "The 128-octet transport parameter budget" below.
- **The path MTU is probed, not assumed.** Packets are 1200 octets until a probe of
  `max_udp_payload` has been acknowledged (RFC 9000 §14.2). They used to be 1350 from
  the end of the handshake, on the belief that every common path carries that; VPNs
  with an MTU of 1280 do not, and there the handshake succeeded and every response
  then hung. `quiche`'s own search (`discover_pmtu`) does the probing, and three
  things it leaves out are made up for here:
  it does not look again when a path comes to carry less, so
  `QUICDriver::watch_path_mtu` has it do so after three probe timeouts with nothing
  acknowledged (RFC 8899 §4.3); it searches only the path a connection began on, so
  on a path a peer moved to `flush` keeps to 1200; and
  `dgram_max_writable_len` answers for the size being probed, so
  `QUICTransport::datagram_room` answers for the size known to work (a datagram
  between the two would block the queue). Probes are not counted as congestion.
  Rejected: 1200 always, which is as safe and costs an eighth more packets on every
  ordinary path. This needs Don't Fragment set, which `UDPBatching::enable` does.
- **A wildcard socket answers from the address it was reached at.** The kernel would
  pick a source address by route, and a client discards packets from an address it
  did not send to (RFC 9000 §9), so a host with several addresses could be reached
  at only one of them. `UDPBatching` asks for each datagram's destination
  (`IP_PKTINFO`, `IPV6_RECVPKTINFO`) and sends from it; the message rides on the
  same `recvmsg` and `sendmsg`, so it costs no system call. A socket bound to one
  address does without. Rejected: a socket per address, which has to follow the host's
  addresses as they change.
- **The listener yields every 64 datagrams.** Reading a socket that always has
  something waiting never suspends, and a server worker is one thread, so a flood
  that kept the queue full stopped every connection and timer on it for seconds.
- **A refused QUIC connection is one packet.** `QUICIncoming::refuse` answers the
  Initial with CONNECTION_REFUSED (RFC 9000 §5.2.2) and drops the connection before
  any handshake. It used to be handshaken and then closed, in a task of its own with
  no bound on how many, so refusing cost more than the flood it turned away. The
  gate is asked after the listener hands the connection over, so `quiche`'s state for
  it has been made; making the listener ask would put admission into the transport.
- **Early data is told by when it is read, not by its packet alone.** `quiche`
  holds a 0-RTT packet that overtakes the end of the ClientHello and reads it
  along with a later Initial, so comparing the readable streams around 0-RTT
  packets only missed it, and whoever replays a flight chooses its order. A server
  reads no 1-RTT packet before its handshake completes (RFC 9001 §5.7), so
  `QUICDriver::take_in` counts everything readable until then as early, and
  compares around 0-RTT packets only after it.
- **The application goes when the peer closes**, once it has read what came before,
  which a slow reader of a body may have held back; at the latest when `quiche`
  calls the connection closed.
  That comes only after a draining period of three probe
  timeouts (RFC 9000 §10.2), during which a handle would look usable and a request
  on it would wait for nothing. The driver stays for that period by itself. What a
  waiting request gets is `Error::Closed`, without the peer's code: `Error` has no
  place for a connection's.
- **The ID a client first sent to is retired, not freed**, once its handshake
  completes. A late copy of its Initial, whose token was still valid, otherwise
  opened a second connection that lived until its handshake timed out.

### Negotiation (`versions::negotiation`)

An `Incoming` is what a listener's socket hands over: a stream transport (TCP or
Unix) or a QUIC connection. `Negotiation` settles the version and builds the
`AnyConnection`:

- by ALPN over TLS;
- by sniffing the HTTP/2 preface on a plaintext port;
- by ALPN again for QUIC, **verified** in `QUICApplication` once the handshake
  completes.

Every transport is bridged the same way, so the server above never cares which
one a connection arrived over.

## `api`

| Module | Role |
|---|---|
| `api::common` | `VERSIONS`, the default offered list (`[V3_0, V2_0, V1_1]`; HTTP/1.0 is a known `Version` but is not offered by default) |
| `api::client` | `Client`, `ClientConfig`, `ClientLimits`: dialling (Happy Eyeballs, QUIC, TLS, proxies, Unix sockets, `Alt-Svc`), `send`, redirects, retries, authentication, cookies, HSTS |
| `api::pool` | `Pool`: idle connection reuse per origin, and one shared HTTP/2 connection per origin |
| `api::server` | `Server`, `ServerConfig`, `ServerLimits`, `Handler`, `ServerHandle`, listeners, sockets, `Shutdown` |
| `api::gate` | `Gate`, `Permit`: admission control |
| `api::cluster` | `Cluster`: `Server::run`'s worker threads |

### Request flow on the server

```
accept (Listener) → Gate::admit (Permit held for the connection's life)
  → Negotiation (PROXY header, if configured; then TLS or sniffing) → AnyConnection
  → Observation::watch (only with an observer) → Handler::on_connection
      → receive Message → (H2/H3: spawn a task per stream) → Exchange::answer
          → Handler::on_request / accept_websocket + on_websocket
             (relayed by Exchange::relay: interim responses, deferred 100-continue)
          → ResponseFinalizer → AnyConnection::send
```

The `Permit` is held from the accept right through the handshake so the count stays
honest: a connection that never finishes negotiating is exactly what a ceiling is for.

### Shutdown

`ServerHandle::close` flips a `watch` channel. `Shutdown::current()` is a task-local
the default connection loop reads, so a connection waiting for its next request stops
waiting, and one mid-exchange answers it with `Connection: close` (H1) or sends
`GOAWAY` (H2/H3). Overriding `on_connection` must observe `Shutdown::current()` or
shutdown will hang until the timeout aborts the task.

### Workers (`Server::run`)

Each worker is a thread with its own runtime and (by `SO_REUSEPORT`) its own socket.
The `Gate` and the ticket keys are shared across workers. Where one socket must be
shared, `RawSocket::share` duplicates the descriptor. On macOS the kernel does not
balance reuseport sockets, which is why `reuseport = false` exists (see
[docs/server.md](../docs/server.md#several-worker-threads)).

### Client features and why they are shaped as they are

The client-side modules `auth`, `proxy`, `altsvc` and `sse` stand alone (each is
a parser or a state machine usable without a `Client`); `api::client` wires them
in. The decisions, with what was rejected:

- **Unix sockets are a map from origin to path** (`ClientConfig::unix_sockets`),
  not a `http+unix://%2Fpath/` URL scheme. A URL scheme puts the socket where the
  host goes, so `Host`, cookies, HSTS, redirects and certificate checks would all
  see a path. With the map, every one of them sees the origin, and the transport
  alone changes.
- **Every proxied request is tunnelled** (`CONNECT` for HTTP and HTTPS proxies,
  SOCKS5 `CONNECT`), `http` URLs included. Absolute-form forwarding of `http`
  requests (what curl does by default) was rejected: it lets the proxy read and
  change the request, needs a second request path through the client, and buys
  only caching, which the client does not do. HTTP/3 is not used through a proxy
  (CONNECT-UDP would be needed). The environment is read only when
  `proxy_from_environment` asks for it, so a program never starts using a proxy
  it was not told about, and only the lowercase `http_proxy` is read (httpoxy).
- **TLS sessions are kept by the client, not by BoringSSL** (`SessionCache`,
  `SSL_SESS_CACHE_CLIENT | NO_INTERNAL` and a new-session callback keyed by the
  authority set as ex-data). BoringSSL's client cache cannot be keyed by origin.
  Each session is taken once (RFC 8446 Appendix C.4) and at most two are kept per
  origin. 0-RTT is never sent: replay protection is the server's job and most
  servers do not do it, so the round trip it saves is not worth a replayed POST.
  For QUIC only the first ticket of a connection is kept; quiche hands out one
  session blob at a time.
- **`Alt-Svc` races, and forgets on loss.** A learnt `h3` alternative is tried
  first, with TCP started after `connection_attempt_delay`. An alternative that
  fails *or loses the race* is forgotten. Keeping one that lost (only forgetting
  on failure) was the first design; it made every later connection on a network
  that drops UDP pay the delay, about 250 ms each, which a test caught. The cost of
  forgetting is one more TCP connection before the server's next `Alt-Svc`
  teaches it again. A connection the alternative won gets a `RequestFinalizer`
  carrying `Alt-Used` (RFC 7838 §5), so every request over it, on any handle
  the pool lends, names the alternative. Recording the alternative on the
  finalizer, which every version already applies the same way, was chosen over
  a pool key per alternative (the pool would need to know about `Alt-Svc`) and
  over a field on the HTTP/3 connection (an alternative is not tied to one
  version).
- **`ws` and `wss` URLs are keyed by their HTTP origin** (`URL::http_origin`)
  for `unix_sockets` and `credentials`, as the proxy selection already does:
  the handshake is an HTTP request to that origin (RFC 6455 §3), and keying by
  `URL::origin` made `wss://h` never match a key `https://h`.
- **HTTP/2 connections are shared through exact stream reservations.** The pool
  keeps one shared HTTP/2 connection per origin. `H2Connection::reserve` hands out
  a handle only when `open + reserved` is below the peer's
  `SETTINGS_MAX_CONCURRENT_STREAMS`; the reservation is given back when the
  stream opens (the driver subtracts it after publishing `open`) or when an unused
  handle is dropped. Counting lent handles instead was tried first and
  double-counted a stream between being lent and being opened, so a second
  connection was dialled at about half the limit. A count of lent handles was
  kept beside the reservations until it turned out that a request dropped before
  its response never gave its handle back: the connection then counted as in use
  for good and was never closed. The pool now counts nothing, and lets go of an
  HTTP/2 connection by dropping its handle, since the connection closes itself
  once its last handle and stream are gone. HTTP/3 connections are still
  pooled one request at a time; concurrent first requests each dial their own
  connection rather than wait for one being dialled.
- **A connection that stops answering is retired, not probed.** A path that dies
  silently leaves an HTTP/2 connection looking healthy until TCP gives up, many
  minutes later, and every request to the origin would time out on it
  meanwhile. So `Client` hands a connection a request timed out on to
  `Pool::retire`, and the pool stops lending a shared one that has answered
  nothing for `idle_timeout` since a request first waited on it, which catches
  requests the caller dropped. Neither closes it: its other requests go on, and
  one that is answered puts it back. The price is a new connection where a server
  was only slow. Set aside: turning `keepalive_interval` on by default (a
  PING on every idle connection wakes phones and servers for the sake of a rare
  failure; it remains the way to notice a dead peer while a request waits); and
  retiring on every cancelled request (a caller that cancels often, as a search
  box does, would pay a handshake each time).
- **A request the server did not process is sent again whatever its method.**
  HTTP/2 and HTTP/3 servers say so for certain (`REFUSED_STREAM`, GOAWAY's last
  stream ID, `H3_REQUEST_REJECTED`), and since connections are shared, each one a
  server winds down would otherwise fail every request opened just behind its
  GOAWAY, where HTTP/1.1 loses none. `Client::unprocessed` is the one place that
  knows the codes; it takes the version, because a code means nothing outside its
  own. The resend goes over a connection dialled for it, not through the pool,
  which may still be lending the one that refused, and is bounded
  (`Client::MAX_RESENDS`), since the peer chooses the code. Set aside: leaving it
  to `RetryPolicy`, which is off by default and holds back non-idempotent methods.
- **A WebSocket falls back to HTTP/1.1.** Whether a server allows extended
  `CONNECT` is known only from its SETTINGS, after ALPN has settled the version, so
  `Client::open_switchable` asks and, when refused, dials once more offering
  HTTP/1.1 alone. Set aside: offering only HTTP/1.1 for every WebSocket, as browsers
  do without an HTTP/2 connection at hand, which would give up RFC 8441 and 9220
  where they work; and remembering the answer per origin, which would save the
  first dial at the cost of state that goes stale.
- **Retries are off by default.** `RetryPolicy::max_retries` is 0, since a
  library that retries on its own hides load from the server that asked for it
  to stop; when on, only idempotent methods and replayable bodies are retried, on
  I/O errors, closed connections, timeouts and 429/503, with equal-jitter
  exponential backoff and `Retry-After` capped at `max_retry_after` (a longer one
  hands the response back rather than sleeping for it).
- **Authentication is per origin, answered once.** Credentials are configured
  by origin and never cross to another, a redirect's included. Digest is
  preferred over Basic, and the strongest Digest algorithm offered is used;
  RFC 7616 §3.7 leaves the choice among several challenges to the client. Basic
  goes over TLS only unless `basic_over_plaintext`. Credentials sent unprompted
  and refused by the same challenge are not sent again (RFC 9110 §15.5.2), which
  would double every request and the count towards a lockout. A Digest challenge
  with a new nonce is answered even without `stale=true`, which RFC 7616 §3.3
  has mean refused credentials: a server that changes nonces without saying so
  would otherwise fail a request at each change. What answered a challenge is
  sent pre-emptively to the whole origin (not path-scoped, which RFC 7617 §2.2
  allows a client to do but does not require).
- **`Expect: 100-continue` waits on HTTP/1.1 only.** `H1Connection` writes the
  head, waits up to `expect_timeout` for a first octet, and if a final response
  came instead stashes it, skips the body and marks the connection to close
  (the body was announced and not sent). HTTP/2 and HTTP/3 send the body at once,
  as RFC 9110 §10.1.1 allows; waiting there would need a per-stream state the
  drivers do not have, for no protocol gain.
- **A response is handed over before the request body ends.**
  `H2Connection::request` and `H3Connection::request` race sending the body
  against the response. If the response arrives first, it is returned, and the
  rest of the send moves to a task of its own, held to `send_timeout` from
  that point. RFC 9113 §8.1 and RFC 9114 §4.1 let a server answer early, and
  RFC 9114 §4.1 has the client "continue sending the content of the request"
  unless the server stops reading, so full-duplex exchanges also work. A task
  left waiting on a source with nothing to give could outlive its stream and
  keep the connection open. So each streamed send registers a watch
  (`Command::Watch`, `H3Command::Watch`): a oneshot sender the connection fails
  or drops once the stream can no longer be sent on. The send races its source
  against the watch. The task is spawned only once the response is in hand,
  so dropping `request()` before that still resets the stream through the
  abandon guard. A body held in memory is never spawned.
  *Set aside:*
  waiting for the whole body first (the old behaviour: a body that never ends
  hung the request even though the response was there);
  resetting the stream with `CANCEL` once a complete response arrives (it breaks
  full-duplex exchanges where the response streams while the request still
  uploads, and RFC 9114 §4.1 asks the client to keep sending unless the server
  stops reading. RFC 9113 §8.1 leaves asking to stop to the server, through
  `NO_ERROR`);
  driving the rest of the send from reads of the response body (a caller that
  never reads a complete response would never finish its upload, and it ties
  two independent directions together);
  no deadline on the spawned part (a peer that stops granting credit would keep
  the stream and connection open for as long as the source lived).
  *On HTTP/3, a server's STOP_SENDING with `H3_NO_ERROR` ends the body, not the
  exchange.* RFC 9114 §4.1 has a server that needs no more of a request ask for
  no more with `H3_NO_ERROR`, and "Clients MUST NOT discard complete responses
  as a result of having their request terminated abruptly". So
  `H3Worker::stop_stream`, which both ways of learning of a stop go through,
  drops what waits to be written and tells the body's watch, and for a client
  with `H3_NO_ERROR` (`H3Worker::stop_is_clean`) stops there: nothing is
  reported, the response is left to arrive or be read, and the stream is
  retired once it has. `H3Connection::send_stream` takes that stop as the end
  of the body: it returns `Ok` and disarms its abandon guard, so no
  `H3_REQUEST_CANCELLED` reset follows and the read side is not stopped. This
  mirrors `H2Connection::send_stream`, which takes a server's `NO_ERROR` reset
  as `Ok` for a client. QUIC itself answers STOP_SENDING with RESET_STREAM
  (RFC 9000 §3.5; quiche does it on receipt), so the client writes nothing more.
  Any other code, `H3_NO_ERROR` sent to a server, and any stop on a tunnel
  (which has no complete response to keep, RFC 9114 §4.4) is reported as
  before. A `Finish` whose flush meets a stop replies `false`, so the send
  learns the stop's code from its watch rather than taking the body as sent.
  A stop is learnt either when a write meets it (`StreamWrite::Stopped`) or,
  for a body whose source has nothing to give, without a write:
  `QUICTransport::stopped` asks the transport (quiche's `stream_capacity`
  returns `StreamStopped`), and `H3Worker::notice_stops` asks it for every
  watched stream each time packets have been read. `H3Command::Watch` asks once
  more as it registers, since a stop that came in before it would not be
  brought up again; if a write already met that stop, the watch is told its
  code at once rather than dropped, so the send does not take it for a
  cancellation and reset the stream. `quiche` also reports stops on every other
  stream (`QUICTransport::next_stopped`, see above); the watched ones are asked
  as well for a transport that cannot.
  *Set aside:* resetting the stream when a write meets a `H3_NO_ERROR` stop (the
  old behaviour: it failed the response body, or the response itself if it had
  not arrived, which RFC 9114 §4.1 forbids); walking quiche's `writable()` list
  (it returns every stream with credit on every call, and allocates to do it);
  asking about every open request stream on each read;
  leaving the idle case to `send_timeout` (30 minutes by default holds the
  source and its stream state long after the exchange ended).
  *HTTP/1.1 does the same with its two halves* (`H1Connection::request`). The
  writing half (`H1Output`) is a part of its own, as the reading half
  (`H1Input`) was already, and is moved into the future that sends the body, so
  the connection can be read meanwhile and the send can go on as a task once the
  response is here. The half comes back through the same `Lent` slot a body
  being read uses, and until it does the connection is `uploading` and the pool keeps
  it back (`Pool::release`, `H1Connection::settle`): a request written then would
  land in the middle of the body. It used to send the whole request before
  reading, which lost the answer of a server that answered and closed, and
  hung on an exchange where each end waits for the other.
  HTTP/1.1 has no way for the server to say "no more", so the client has to
  tell from what it does say. Not a 2xx and `Connection: close` is RFC 9112
  §9.5's "does not wish to receive the message body and is closing", and stops
  the body at once. A 2xx does not, whatever its `Connection`, since the server
  may be answering as it reads. Once the response is over, anything that arrives
  (the end of the stream above all) stops it. When the send itself fails the
  transport is read once more, for no longer than `Linger::QUIET`, since what
  the server said before it closed is usually there.
  While the body goes out the response has no deadline of its own, neither its
  head nor a body it has begun: a server may send its head, then read the whole
  upload, and only then go on. So a read that runs out of time waits again
  (`Patience`), and the full `read_timeout` and `receive_timeout` are allowed
  from when the request is out. A response body is streamed then however small,
  since the head must not wait for it. The first version held the response to
  `read_timeout` from its first octet, and cut off every upload that outlasted
  it. HTTP/2 leaves such a stream out of `H2Session::awaiting_peer`.
  A body whose source fails would leave each end waiting for the other, so the
  writing side is shut, and the read of the response ends with the reason.
  The writing half is lent, not given (`Loan`): it comes back when the send is
  done, fails or is dropped, so a request that times out part way can still be
  closed with TLS's closure alert (RFC 9112 §9.8), and a `settle` that is
  dropped can be called again. `settle` says why a request that was answered did
  not go out whole, since the response alone does not show it.
  *Set aside:* watching for every request, a small one included (a body up to
  `inline_body_size` goes out in one write with its head, and a task and a
  channel for each would cost every request for nothing); stopping the body as
  soon as a complete response is there (a server may answer first and then read
  on, and HTTP/2 and HTTP/3 keep sending).

- **Interim responses are kept, bounded, and delivered as they arrive.**
  `Message::informational` holds up to `Message::MAX_INFORMATIONAL` (16) 1xx
  responses on the final response; `max_informational_responses` still bounds
  how many are read past. The same ones are posted to the request's
  `Message::interim` as each arrives: by `AnyConnection::request` for
  HTTP/1.x, and by the HTTP/2 session and the HTTP/3 worker, which take the
  request's `Interim` with its responder (`Head::interim`,
  `H3Command::Expect`). Posting never waits (`Interim::post`), because the
  session and the worker must go on reading; only those kept are posted, so
  what waits to be sent on is bounded however many 1xx a peer sends. The
  request's own `interim` is reused rather than a separate client-side type:
  on a request a server received it already is "where interim responses to
  this request go", so a proxy that sends such a request on forwards the next
  hop's 1xx with no code of its own. *Set aside:* a callback argument to
  `request` (a second way to say the same thing, and one each version's
  internals would have to carry anyway), and handing them over only with the
  final response, which is what made `103 Early Hints` useless through a
  proxy.
- **A read into memory stays in the message until it is whole.** `Body::read_in`
  reads a stream where it is (`Source::Reading`, or `BodyStream::gathered` beside
  a body arriving from a peer), so a cancelled `bytes()` loses nothing, and a
  failed one leaves a stream that fails (`Source::Failed`). Taking the stream out
  first left an empty body behind in both cases, which no caller could tell from
  a body that was empty. *Set aside:* keeping the read's future in the message,
  which would tie a later call to the first one's limit and hide what was read
  from `chunk()`.
- **Trailers end a stream.** A trailer section used to have to be on the
  message before it was sent, and a streamed body's is only known at its
  end, so a proxy could not forward one without holding the body.
  `BodyReader::trailers` gives the source's section once `Piece::End` has
  been read: a body arriving from a peer (`IncomingBody::trailers`) or a
  channel (`BodySender::set_trailers`). Each version asks
  `BodyReader::end_trailers` (the message's own section, then the stream's)
  after the last piece and frames the result. A body arriving from a peer is
  read to its own end even after its declared length has arrived (its
  framing bounds the wait), because HTTP/2 and HTTP/3 allow a trailer
  section after a `Content-Length` body and because a body cut off after its
  last octet must not pass for complete. A channel with a length still ends
  at its length without waiting for its senders, so a producer sets its
  trailers before the last piece. HTTP/1.1 chunks a message whose own
  trailer section is known even when the length is too (RFC 9112 §7.1.2:
  only chunked carries one); a stream's trailers after a `Content-Length`
  body are dropped there, since the length went out in the head. *Set
  aside:* sending trailers in band through the channel (a second item type
  for every reader, for no gain in ordering, since the end is what reads
  them).
- **A client may act as a proxy.** `ClientConfig::role` (default
  `Role::UserAgent`) is the role `Client::assemble` and the QUIC dial give
  their connections. `Role::Proxy` turns off adding `Accept-Encoding` and
  decoding (RFC 9110 §7.7) in the connections themselves, where the role was
  already consulted (`RequestFinalizer`, `Message::decode_received`). A role
  that sends no requests is refused when a connection opens rather than
  when the client is made, because `Client::new` cannot fail. soyox was the
  reason: it duplicated the connection assembly to get `Role::Proxy`.
- **The Public Suffix List is built in** (`BundledSuffixes`, feature `psl`), as
  three sorted newline-joined blobs searched by binary search over line
  boundaries: no index, no allocation, no start-up cost. A `phf` map or a `HashSet`
  built at start-up were rejected (a dependency, or ~9000 allocations). The data
  is generated by `tools/public_suffix_list.py`, which never downloads; see
  [docs/limits.md](../docs/limits.md#the-public-suffix-list) for the copy built
  in and how to refresh it. The list is under the MPL 2.0, which applies file by
  file, so `src/data/public_suffix_list.rs` carries the MPL notice and the
  crate's `license` stays `MIT`. *Set aside:* `MIT AND MPL-2.0` in `Cargo.toml`
  (it would read as if all of Soyokaze were under both), and not bundling the
  list (every user would have to find, fetch and refresh it before cookies are
  safe, which is what the default is meant to spare them).

### Serving features beyond `on_request`

**Interim responses.** `Request::send_interim` writes through an `Interim`, a
small `Arc` (a queue, a `Notify`, and two flags) that `Exchange::answer` hands
the request for HTTP/1.1, HTTP/2 and HTTP/3, never HTTP/1.0 (RFC 9110 §15.2).
`Exchange::relay` polls the handler's future and the queue in one
`tokio::select!`, sends each interim response on the request's stream, and
answers the handler's `oneshot` once it is written. Rejected: giving the
handler a `&mut AnyConnection` (the handler would then own framing and could
send a final response twice), and a callback on `Response` (an interim
response has to go out *while* the handler is still working). The channel is
dropped before the final response is sent, so a late `send_interim` fails with
`Closed` instead of following it.

**Deferred 100-continue.** HTTP/1 `admit` no longer writes `100 Continue` as
soon as it reads the head. A request that asked for it streams its body even
when it is small (an inline read would wait for the octets the client is
holding back), and `IncomingBody` carries a `BodyProgress` (a demand flag, a
`Notify`, and a count of octets received). `relay` sends the 100 the first time
the handler polls the body, unless it sent one itself. Rejected: sending it
eagerly (what nginx does) forces the upload even when the handler is about to
answer 401 or 413, which is what RFC 9110 §10.1.1 lets a server avoid; and
asking handlers to send it themselves (most would forget, and the client then
waits out its own timer). An `on_connection` override that drives exchanges
itself does not get this, and the docs say so.

**Observer.** `ServerConfig::observer` is an `Arc<dyn Observer>`. `launch`
wraps the connection in `Observation::watch`, which emits the connection events
and sets a tokio task-local that `Exchange::answer` reads for the request
events (H2/H3 stream tasks re-enter it with `Observation::scope`). Without an
observer the task-local is never set, so no clock is read and no counter
allocated: the cost of the feature when unused is one task-local lookup per
exchange. Response octets are counted by a shared `AtomicU64` that
`BodyStream::tally` hands out and `BodyReader::next` adds to; a file body is
opened before sending when observed, so its length is known. Rejected: the
`tracing` crate (a dependency every user pays for, and a format choice that
belongs to the application) and a `Stream` of events (backpressure from a slow
consumer would stall connections, or the events would need an unbounded
buffer). Request events come only from the default loop, and a WebSocket's
finished event carries no status, since the upgrade's 101 is not a final
response for the exchange.

The close is told by `ObservedConnection`'s `Drop`, not by a line after the
connection's `.await`. A shutdown aborts the connections still running when
its grace period ends, and an aborted task never runs code after the await
it was dropped at, so the first version told those connections opened and
never closed, and an open-connection gauge kept from the events drifted up
on every restart. `Drop` runs exactly once, so the close is told once
whichever way the task ends. `ObservedRequest` does the same for an exchange,
which a panicking handler also leaves without reaching the code after it. The
observer is called inside `catch_unwind`
there: a drop during the unwinding from a handler's panic that panicked
again would abort the process. Rejected: emitting the close from
`ServerHandle::close` for the aborted tasks (the handle would need the
observation of every connection, which only the task has).

**File serving.** `FileResponse::serve` opens the file through
`BodyStream::open_file`, which opens with `O_NONBLOCK | O_NOCTTY`, checks the
type on the descriptor, and clears `O_NONBLOCK` before reading. A plain open
of a FIFO waits for a writer and one of some devices waits on the device,
each holding a thread of tokio's blocking pool, so a FIFO in a served tree
was a way to exhaust the pool. Rejected: `stat` on the path before the open
(the path can be swapped for a FIFO between the two), and keeping
`O_NONBLOCK` on the regular file (Linux and macOS ignore it there, but POSIX
leaves it unspecified). The path is not confined to a directory: that is a
policy of whoever maps targets to paths, and the docs say so.

**Ranges and conditions.** `ByteRange::parse_set` merges on a copy sorted by
offset that keeps each range's position in the request, then puts the merged
ranges back in request order, a merged one at the earliest position it
absorbed: RFC 9110 §14.6 says the parts SHOULD keep the request's order,
and merging "regardless of the order" is allowed by the same section.
Sorting for good (the first version) was simpler but ignored the SHOULD. A
non-zero suffix of an empty file is satisfiable (§14.1.1) yet selects no
octets, and `Content-Range` has no form for zero octets (`first-pos` and
`last-pos` are inclusive), so it is answered as an ignored range: `200`
with the empty file, never `416`. `If-Modified-Since`,
`If-Unmodified-Since`, `If-Range` and `Range` are read only when exactly
one field line carries them. RFC 9110 §13.1.3 and §13.1.4 say to ignore a
date field with more than one member; an HTTP-date holds a comma, so one
line cannot be split into members without parsing it as a date, and a list
on one line simply fails to parse. Reading the first line (the first
version) acted on half of what the client sent, and a cache in front that
read the last line would disagree with the origin.

`BodyStream::tally` made `Body` 8 octets larger, which trips
`clippy::result_large_err` on `Body::into_inline` and
`BodyStream::into_incoming`; both are allowed there, since the value handed back
is the one passed in, and boxing it would allocate on every call. Considered:
a `Source::Counted` variant (size-neutral, but every match on `Source` would
have to see through it).

**Server names and reload.** `IdentityStore` holds an
`RwLock<Option<Arc<IdentitySet>>>`, shared by every acceptor a server builds
(TCP and QUIC, every worker). The BoringSSL `select_certificate` callback
reads the set once per handshake and picks an `SSL_CREDENTIAL` by name: exact
names in a hash map keyed by the lowercased name, wildcards by the name minus
its first label, so a lookup allocates nothing. `Server::reload` builds the
whole new set first (every identity turned into a credential, every OCSP
response checked as a DER `SEQUENCE`) and swaps it in one step, so an error
replaces nothing.

A BoringSSL credential carries its own signing preferences: the context's
`signature_algorithms` list reaches only a certificate set on the context, and a
credential without a list of its own signs with BoringSSL's built-in list, which
includes `ecdsa_sha1`. Every credential is therefore given the configured list
(`TLSConfig::signing_algorithms`, which reads the names through
`SSL_get_signature_algorithm_name` so no table of code points is kept here).
`tests/tls.rs` checks that an algorithm left off the list is never signed with. Rejected: rebuilding the `SslAcceptor` (QUIC listeners hold their
context, and swapping it under them would need a second reload path), and the
`servername` callback with `SSL_set_SSL_CTX` (one context per name, and
session tickets and ECH would have to be duplicated across them).

**OCSP stapling.** `Identity::ocsp` is a DER response the caller fetched; the
library staples it and does not fetch or refresh it. Fetching would mean an
HTTP client, a responder URL from the AIA extension, a cache and a refresh
schedule inside a server library, with failure modes (a responder that is down)
the application is better placed to handle. `reload` is the refresh path.

**Forwarded and trusted proxies.** `TrustedProxies::resolve` walks
`X-Forwarded-For`/`-Proto`/`-Host` (or `Forwarded`, when `fields` says so) from the
nearest hop outward and stops at the first hop that is not a trusted network:
everything further out was written by a party the server does not trust. The
server does not rewrite `request.client` from it. Rejected: an option that
makes the server rewrite the client address (a handler that logs
`request.client` would silently start logging forgeable data the day someone
misconfigures the list), and taking the left-most entry (the classic
spoofable choice).

**PROXY protocol.** Read under the handshake timeout, before TLS or HTTP/2
sniffing, so a slow header costs the same as
a slow handshake. Octets read past the header are put back with `Rewind`. The
header's source replaces the client address and the connection ID for
everything after it: admission, requests, the observer, logs. On such a port
`Listener` reads the header in one handshake slot, with `Gate::admit` counting the
total only, then takes the connection up again as if it had just arrived from the
client named: `Permit::claim` checks the per-address limits, and it negotiates in
that address's share of the slots. Counting the balancer's address, as an earlier
version did, capped a whole site at one address's allowance. QUIC ports do not read
one: the protocol is defined over streams, and QUIC load balancers forward the
client's own address.

**Keepalive.** HTTP/2's driver keeps a `Sleep` reset by every read; when it
fires it sends a `PING` and arms the timeout, and silence past the timeout ends
the connection with `Error::Timeout`. HTTP/3's worker tracks when it last heard
a datagram and asks quiche to send an ack-eliciting packet
(`send_ack_eliciting`, a QUIC `PING`). Any datagram counts as an answer for
HTTP/3, since quiche does not report which packet was acknowledged. Off by
default: a server that pings every idle connection costs packets and battery
on mobile clients for a benefit only some deployments need.

**Multipart.** `MultipartParser` is a push parser (`push`, `finish`,
`next_event`) rather than an `AsyncRead` adapter, so it works the same on
bytes in hand, on a body stream, and from C. Its delimiter search
looks for the delimiter's first octet and compares from there, with no
dependency added (a delimiter is at most 74 octets: CRLF, `--` and a boundary
of at most 70, RFC 2046 §5.1.1), and content is handed out as soon as it cannot be
the start of a delimiter, so a part is never held whole. Only the first
delimiter may come without the CRLF before it, and only at the very start of
the body: once preamble octets have been dropped, a `--boundary` found at the
head of what is left is mid-line and not a delimiter (RFC 2046 §5.1.1), so the
result never depends on how the body was split. The search for the end of a
part's field section resumes where it stopped, as `EventStream` does for its
lines, so a section arriving an octet at a time is scanned once rather than
once per octet. A quoted `name` or `filename` is read the
way both kinds of sender write one (`Parameters::quoted`): RFC 9110 §5.6.4 has a
backslash escape a quote, while a browser writes a quote as `%22` and a backslash
as itself, so `filename="C:\"` ends at its last quote. `Request::form` does
hold the form, bounded by `MultipartLimits`; uploads larger than memory are
what the parser is for.

**CONNECT tunnels** stay out of the default loop: it answers a 2xx to
`CONNECT` with 501, since it has no tunnel to run. The exception is a
`connect-udp` request the handler took on with `accept_udp_proxy`, which
`Exchange::udp_proxy` answers through `on_udp_proxy`. An `on_connection` override
takes the stream with `AnyConnection::into_transport`; in C,
`soyokaze_connection_tunnel` splits it into read and write halves behind tokio
mutexes so one thread can read while another writes.

### Priorities (RFC 9218)

`codecs::structured` is RFC 9651 (Structured Field Values) on its own. It
knows no field, so `Priority` and `Capsule-Protocol` share it, and so will
any later field. `priority::Priority` is the two parameters plus `parse`,
`of`, `merged` and `to_field`. `codecs::varint` is the QUIC variable-length
integer (RFC 9000 §16), which HTTP/3 frames and capsules share.

- **Keys are looked up, not compared with each other**, once a Dictionary or
  Parameters has more than a few. Every request's `Priority` is parsed, and with
  HPACK repeating it for an octet a time, a 64 KiB value of short keys compared
  pairwise held a worker for a third of a second per request. A length limit on
  `Priority` alone was set aside: the next field parsed would need its own.
- **Parse failures are ignored, not errors.** RFC 9218 §4 says a parameter
  that is missing, mistyped or out of range is ignored. A value that is not a
  valid Dictionary is treated the same way, leaving the current priority, in
  both the field and `PRIORITY_UPDATE`. Rejected: failing the stream or the
  connection over a malformed hint. Nothing in RFC 9218 asks for it, and an
  intermediary that rewrote the field would then break streams that work
  without it.
- **HTTP/2 scheduler.** `H2Session::next_sender` picks the next stream to
  write a frame for from the queue of streams with something to send. A
  client sends in turn. A server ranks by `(urgency, incremental, stream ID
  if not incremental)`. A non-incremental response is sent whole before the
  next at its urgency, lowest ID first, which suits a resource used only
  whole. Incremental ones compare equal and so rotate, one frame each. A
  tunnel counts as incremental whatever its field says (§11): it may never
  end, and as a non-incremental stream it would hold back everything at its
  urgency for good. Every `h2_fair_share`th frame goes to the head of the
  queue (the stream that has waited longest) instead, so a steady supply of
  urgent responses cannot starve the rest (§10 asks that none be). Rejected:
  weighted fair queueing over all eight urgencies, which costs more per frame
  and means more state per stream, with no ordering the RFC asks for that
  the simple rank does not already give; and no anti-starvation turn at all,
  which a client sending only `u=0` requests could exploit to stall others.
  The queue is short (streams with data ready, at most
  `max_concurrent_streams`), so the linear scan costs less than keeping a
  heap ordered as priorities change.
- **Early updates.** A `PRIORITY_UPDATE` can arrive before its request. They
  are kept in a `Vec` of `(StreamID, Priority)`, one per stream, bounded as
  RFC 9218 §7.1 requires (with the open streams, no more than
  `SETTINGS_MAX_CONCURRENT_STREAMS`; past it, `PROTOCOL_ERROR`), and taken
  when the stream opens, where an update outranks the request's own field.
  When a stream opens, entries for lower IDs are dropped, since those
  streams can no longer open. An update for a closed stream is discarded,
  which §7.1 permits.
- **Announcing.** A server sends `SETTINGS_NO_RFC7540_PRIORITIES = 1` (§2.1).
  A client sends `PRIORITY_UPDATE` until the server's SETTINGS arrive, as
  §2.1.1 recommends, and after that only if they said 1.
  §2.1 lets a client go on as if it had been 1 when it was absent, but an
  RFC 7540-only server is entitled to treat an unknown frame type as
  noise, so sending one there buys nothing. A peer that changes the value
  after its first SETTINGS is a `PROTOCOL_ERROR`, which §2.1 permits.
- **HTTP/3.** quiche schedules the streams. `QUICTransport::prioritize`
  passes urgency + 1 and the incremental flag through `stream_priority`, and
  this end's control and QPACK streams are set to 0, so a SETTINGS, GOAWAY or
  QPACK instruction is never queued behind a response body. Early updates
  are kept only for request streams the peer may open now (the QUIC stream
  limit). One past it is dropped rather than answered with `H3_ID_ERROR`,
  which §7.2 allows but does not require, so a client that runs slightly
  ahead of the stream credit does not lose its connection. The fairness
  turn is quiche's own round-robin among incremental streams; there is no
  `h2_fair_share` equivalent. A tunnel is kept incremental (§11) by
  `StreamState::scheduled`, which every place that hands a priority to
  quiche goes through: the request's own field, an early update, a
  `PRIORITY_UPDATE` and a server's `prioritize`. The first version forced
  the flag once, when the request arrived, and the next reprioritization
  took it away again, so a tunnel could hold back the other streams at its
  urgency. Rejected: storing the forced flag in the stream's `Priority`,
  which would then be reported back as what the client asked for.
- **API.** A request asks through `RequestBuilder::priority`, which writes
  the field. `AnyConnection::prioritize(stream_id, priority)` is the one call
  for both roles: on a client it sends `PRIORITY_UPDATE`, on a server it
  reorders. A handler overrides with its response's own `Priority` field,
  merged as §8 says. Rejected: a separate `Response::priority` setter. The
  field is what §8 defines, it reaches the client too, and it would be
  a second way to say the same thing.

### HTTP Datagrams, capsules and `connect-udp`

Four modules, each usable on its own:

- `tunnel::Tunnel` opens a tunnel for any named protocol: an HTTP/1.1
  `Upgrade` answered `101`, or an extended `CONNECT` (`:protocol`) over
  HTTP/2 (RFC 8441) and HTTP/3 (RFC 9220) answered `2xx`.
  `AnyConnection::open_tunnel` and `accept_tunnel` run it and hand back the
  stream as a `Transport`. WebSocket keeps its own handshake, which adds a
  nonce, but rides the same extended-CONNECT plumbing, so
  `SETTINGS_ENABLE_CONNECT_PROTOCOL` now means "any protocol" and is not
  checked against WebSocket. An HTTP/2 client does not send the setting,
  since a server makes nothing of it (RFC 8441 §3), and either end leaves
  out of its opening SETTINGS what is at its initial value: Apache Traffic
  Server up to 10.1 answers more than seven parameters with
  `ENHANCE_YOUR_CALM`. HTTP/3 has shown no such limit and is left as it was.
- `capsule` is the Capsule Protocol (RFC 9297 §3): `Capsule`, a
  `CapsuleReader` that holds at most one capsule (`max_capsule_size`), and
  the `Capsule-Protocol` field. A capsule too long to hold is reported once
  and then dropped as it arrives, and `HTTPDatagrams` reads on past it: §3.2
  has unknown types skipped whatever their length, and §3.5 advises it for
  a DATAGRAM. It used to fail the stream. A UDP payload past 65 527 octets
  in such a capsule is therefore skipped, not answered with an abort (RFC
  9298 §5), since its Context ID is never read.
- **A capsule is finished by whoever sends next.** What the stream has not
  taken of one is kept beside the writer, so a send that is cancelled part
  way does not leave the next capsule inside it. `abort` ends a send that is
  waiting on the peer, since a peer that stopped reading is a reason to abort.
- `datagram::HTTPDatagrams` sends and receives HTTP Datagrams over a tunnel.
  Over HTTP/3 a datagram goes in a QUIC DATAGRAM frame (quarter stream ID,
  RFC 9297 §2.1) when both ends sent `SETTINGS_H3_DATAGRAM = 1` (§2.1.1
  forbids sending otherwise) and the datagram fits, and otherwise in a
  DATAGRAM capsule. Over HTTP/1.1 and HTTP/2 it is always a capsule.
  `send_or_drop` drops a datagram too big for a QUIC DATAGRAM frame instead
  of falling back to a capsule, and one past `max_datagram_size` instead of
  failing, for a sender that would rather lose it.
  `abort` ends the stream with an error: `H3_DATAGRAM_ERROR` over HTTP/3,
  `PROTOCOL_ERROR` over HTTP/2, and over HTTP/1.1, which has no stream
  error, by shutting the connection's write side.
  Received QUIC datagrams are routed by `H3Worker` to the stream's queue,
  bounded by `max_queued_datagrams`, with the newest dropped past it.
  Datagrams are unreliable by definition (§5), and making the QUIC
  connection wait would stall every stream for one slow reader.
- **Which streams take datagrams.** RFC 9297 §2 says a datagram for a
  request without datagram semantics terminates that request, with
  `H3_DATAGRAM_ERROR` over HTTP/3. A stream has datagram semantics here when
  it is an extended `CONNECT` (any `:protocol`), which `StreamState` notes
  as its headers are sent or read. A datagram for a stream whose headers
  have not arrived, or for a stream that is gone, is dropped (§2.1 allows
  dropping or buffering; dropping needs no memory). One for a stream whose
  receive side has ended is dropped as §2.1 requires. One for an ordinary
  request resets that stream with `H3_DATAGRAM_ERROR`. Rejected: a list of
  `:protocol` tokens known to carry datagrams. It would make a tunnel
  protocol of the user's own fail until the library learned its name. The
  cost is that a WebSocket stream also takes datagrams, which a WebSocket
  peer never sends.
- **Nothing is sent once the send side is not open.** RFC 9297 §2.1: "HTTP/3
  Datagrams MUST NOT be sent unless the corresponding stream's send side is
  open." `H3Worker::send_datagram` answers `Error::Closed` once this end
  has finished the stream, reset it, or been stopped by the peer, and for a
  stream it never had. The stream's state says which while it has one; a
  tunnel loses its state when the peer finishes its side, while this end's
  side may still be open, so the worker also keeps the set of tunnels whose
  send side is open (`writable`), emptied as each ends. `HTTPDatagrams`
  also refuses after its own `close` or `abort`, on every version: a
  tunnel's end goes to the worker by the raw-write queue and a datagram by
  the command queue, so the datagram could overtake the end it follows.
  Rejected: dropping silently, as for a full queue. The caller closed the
  stream itself or is sending into a dead one, and `Error::Closed` is what
  every other send on a closed stream returns. Rejected too: asking quiche
  whether the stream is writable. The `QUICTransport` trait has no such
  call, and adding one for this would put a quiche detail into every
  transport the tests and other ends implement.
- **A queue is let go with its stream.** `H3Worker` holds the sending half
  of each stream's datagram queue. It is removed when the stream is
  forgotten, and the map is pruned of queues whose reader has gone, so a
  connection with many short tunnels does not accumulate them.
- **Whether this end takes QUIC datagrams.** quiche reports the peer's
  `SETTINGS_H3_DATAGRAM` but not the one this end sent, so
  `H3Session::with_datagrams` is told from `QUICConfig::enable_dgram`
  (through `QUICIncoming::datagrams` on a server). With it off, the setting
  is not sent and no QUIC datagram is sent or accepted.
- `connectudp` is RFC 9298: `UDPTemplate`, `UDPTarget`, `ConnectUDP` (the
  request and response shapes), `UDPProxySession` (Context ID 0 only),
  `UDPProxyRequest` and the optional `UDPForwarder`.
- **Templates.** RFC 9298 §2 limits a template to RFC 6570 level 3 with
  only simple string, `?` and `&` expressions, no fragment, and the
  variables only in the path or query; it MAY name other variables.
  `UDPTemplate::new` checks all of it, so a bad template fails when it is
  made rather than producing a URI a proxy cannot read. Variables other than
  the two expand to nothing (RFC 6570 §2.3, undefined variables) and are
  ignored when a request target is read. Reading treats `{?a}{&b}` as the
  `{?a,b}` it expands like (RFC 6570 §3.2.9), and ends a value at the `?` or `&`
  a following query expression starts with, which no expanded value contains.
  A template may also be only a path
  from `/`, which is what a server compares against;
  `ConnectUDP::request` refuses one, since a client needs the whole URI.
  Rejected: refusing other variables, as the first version did. §2 allows
  them, and a proxy that uses them (a template shared with other services,
  say) would have been unusable.
- **Capsule Protocol messages.** `CapsuleProtocol::check` holds a message
  that starts the Capsule Protocol to RFC 9297 §3.2: no `Content-Length`,
  `Content-Type` or `Transfer-Encoding`, and no `204`, `205` or `206`.
  `ConnectUDP::verify_request` (server, answered `400`) and
  `ConnectUDP::verify_response` (client, `Error::Protocol`, the tunnel
  dropped) both use it.
- **65 527 octets.** A UDP payload is at most 65 527 octets over IPv6 and
  less over IPv4, and RFC 9298 §5 forbids sending more and requires
  aborting the stream on receiving more. `ConnectUDP::MAX_PAYLOAD` holds
  the number; `UDPProxySession::send` refuses past it and `receive` aborts.
  It is not a `Limits` field, since the RFC fixes it.

Decisions:

- **QUIC datagrams on by default.** `QUICConfig::enable_dgram` is true and
  `SETTINGS_H3_DATAGRAM = 1` is sent. The cost when unused is a transport
  parameter and an empty queue. Off, an HTTP/3 UDP tunnel would fall back to
  capsules, which works but brings head-of-line blocking to traffic that
  would rather be lost than late. A datagram for a stream that cannot
  carry one is `H3_DATAGRAM_ERROR`, as RFC 9297 §2 requires. A peer that
  sends `SETTINGS_H3_DATAGRAM = 1` without the QUIC
  `max_datagram_frame_size` transport parameter is *not* an error: drafts
  of RFC 9297 made it `H3_SETTINGS_ERROR`, and this crate first followed
  them, but the published §2.1.1 has no such requirement. HTTP/3 Datagrams
  are then simply unavailable, and `H3Worker::send_datagram` sends none
  (a datagram falls back to a capsule).
- **Context ID 0 only.** RFC 9298 defines only 0 and leaves others to
  extensions; datagrams with other IDs are dropped (§4 allows dropping).
  Unknown capsule types are skipped (RFC 9297 §3.2).
- **The server never relays by itself.** `Handler::accept_udp_proxy` is
  false by default, the default `on_udp_proxy` refuses with 501, and
  `UDPForwarder` exists only if the handler builds one. Its
  `UDPProxyPolicy` permits nothing by default, and internal ranges take
  `allow_internal` even when an allow network covers them. See
  [security/README.md](security/README.md#proxying-udp). Rejected: a
  forwarder on by default with a deny list of internal ranges, which turns
  every deployment into an open UDP reflector the day the handler says yes.
- **The forwarder resolves before it answers** (RFC 9298 §3.1), while the
  client can still be told, rather than answering 2xx and then closing a
  tunnel that never worked. All resolved addresses are checked against the
  policy and only the permitted ones are tried, in order, so a name that
  resolves to both a public and an internal address cannot be used to reach
  the internal one. A name gets 10 s to resolve, and 64 resolve at once in a
  process: the system's resolver holds a thread of the runtime's blocking
  pool until it is done, and names whose servers never answer could
  otherwise take every one.
- **The two directions of a relay run side by side.** One loop for both, as
  it was, waited for the client to read before it relayed what the client
  had sent, so a client that wrote first and read later deadlocked until the
  idle timeout. What the client is slow to take now waits in the target
  socket's buffer, and the kernel drops the rest.
- **Refusals carry `Proxy-Status`.** §3.1 says a proxy SHOULD use it
  (RFC 9209) when it cannot reach the target. The status follows RFC
  9209's recommendation for each error: `502` for `dns_error` and
  `destination_ip_prohibited`, `500` for `proxy_internal_error`. The first
  version answered `403` for a forbidden target, which RFC 9209 does not
  recommend; that change is visible to clients and is in the user docs.
  The proxy names itself by the request's host, as an sf-string, since that
  is the name the client used. Rejected: a configurable proxy name, which
  is more API for a value only logs read.
- **No IP fragmentation.** §3.1 says the proxy MUST NOT fragment and SHOULD
  set Don't Fragment. `UDPForwarder::unfragmented` sets it with
  `setsockopt` through `libc`: `IP_MTU_DISCOVER`/`IPV6_MTU_DISCOVER` to
  `IP_PMTUDISC_DO` on Linux and Android, `IP_DONTFRAG`/`IPV6_DONTFRAG` on
  Apple systems and FreeBSD, `IPV6_DONTFRAG` alone on the other BSDs (they
  have no IPv4 option). Where none applies the socket is used as it is,
  since refusing every tunnel would help no one; the RFC's "if possible"
  allows that. A send the system refuses as too big (`EMSGSIZE`) is
  dropped, as a router would. socket2 0.6, already a dependency, has
  no setter for any of these options, so the one `unsafe` call is
  `setsockopt` itself (see [security/unsafe.md](security/unsafe.md)).
- **Which socket errors end a relay.** §3.1 ties the socket to the stream
  and says the proxy SHOULD close the stream when the system says the
  socket can no longer be used. `UDPForwarder::transient` lists the errors
  that leave a connected UDP socket usable, and they drop one datagram:
  `ECONNREFUSED` (an ICMP port unreachable), host and network unreachable,
  `ECONNRESET`, `EMSGSIZE`, `ENOBUFS`, `EWOULDBLOCK` and `EINTR`. Anything
  else (`ENETDOWN`, `EBADF`, ...) ends the relay, closes the stream and is
  returned. The RFC gives ICMP Destination Unreachable as its example of a
  closing error; it is treated as transient on purpose. The socket stays
  usable afterwards, the target may only be restarting, and one ICMP
  message is easy to forge, so honouring it would let anyone on the path end
  a tunnel. Rejected: ending on every error, which made a single lost
  target port fatal.
- **No capsule fallback in the forwarder.** §6.1 says a proxy SHOULD NOT
  turn a datagram too big for a QUIC DATAGRAM frame into a capsule, since
  the capsule would be reliable and hide the path's real size. The
  forwarder sends what comes from the target through
  `UDPProxySession::send_or_drop`. A client's own `send` still falls back,
  which §6.1 leaves to it.
- **Idle timeout.** 120 s by default, the least §3.1 advises. It goes
  through `Timeout::duration`, so 0, infinity and values past what a timer
  holds all mean no timeout instead of panicking.
- **Over HTTP/1.1 the connection is consumed**, as with any upgrade. Over
  HTTP/2 and HTTP/3 only the stream is, and the connection keeps serving.
- **Limits.** A tunnel takes its limits from `Handler::udp_proxy_limits`
  (server) or `ClientLimits::message` (client), since a handler may want
  smaller datagrams than its request limits imply. The default
  `udp_proxy_limits` is `Limits::default()` because a `Handler` has no view
  of `ServerConfig`. The C and Python bindings pass the configured limits
  through.

### The blocking API

`soyokaze::blocking` wraps the async client and server for code with no
runtime. It owns a current-thread Tokio runtime driven by a thread of its
own (`soyokaze-blocking`). Each call is `handle.block_on` on that runtime
from the caller's thread.

- **Why a driving thread**, rather than a runtime entered on each call:
  connections outlive calls. An HTTP/2 connection's driver task and a pooled
  connection's keepalive must keep running between calls, and a runtime
  entered only during calls would freeze them, so the peer's PINGs would go
  unanswered. Rejected: a multi-threaded runtime (more threads than a
  blocking program asks for) and the `reqwest::blocking` approach of a
  thread per client with channels (the same idea, but every call would be
  serialised through a channel instead of `block_on`).
- **Refused on a runtime's task.** `Runtime::block_on` calls
  `Handle::block_on` and turns Tokio's own refusal, a panic raised before
  the future is first polled, into `Error::Invalid`. The future is polled
  under `catch_unwind` of its own, so a panic of the future's is told apart
  and passed on. This matches the C ABI's `Runtime::block_on` (see
  [ffi.md](ffi.md#panics-and-blocking-inside-a-runtime)). Rejected: refusing
  whenever `Handle::try_current()` succeeds. That was the first version, and
  it also refused `spawn_blocking` closures, which carry a runtime context
  but may wait. That is where async code is told to put blocking calls, and
  where a `blocking::Server` handler runs, so a handler could not have used
  a `blocking::Client`. The cost of matching Tokio is that its panic message
  reaches the panic hook (stderr by default) once per refused call, and that
  with `panic = "abort"` a refused call aborts the program. Both are in the
  user docs. Tokio documents no way to ask whether the current thread is
  driving a runtime, which is what would avoid them. To keep the cost to
  where it can apply, the call goes straight to `Handle::block_on` when
  `Handle::try_current()` fails: a thread outside every runtime cannot be
  refused, so nothing is caught there.
- **Server handlers** are `Fn(Request) -> Response`, run under
  `spawn_blocking`. A body that is not inline is collected first (failure
  answers 400), since a blocking handler cannot poll a stream, and a panic
  answers 500.
- **No feature gate.** The module adds no dependency (Tokio is already
  required) and compiles in every build; a feature would add a build
  combination to test and gain nothing.
- **No C or Python counterpart.** Every C call already blocks on the
  library's runtime (with the same refusal inside a runtime, see
  [ffi.md](ffi.md#panics-and-blocking-inside-a-runtime)), and Python is
  `asyncio`, with blocking calls offloaded to threads.

### Not offered, and why

| Feature | Why not | What instead |
|---|---|---|
| Routing, middleware, ASGI, Tower | Framework concerns; each comes with opinions (path syntax, extractor types, error handling) that a protocol library should not impose. Akikaze, built on this crate, provides them | `Handler` is the seam a framework implements |
| HTTP/2 server push | Dropped by the major browsers, disabled by any client with `SETTINGS_ENABLE_PUSH` (RFC 9113 §8.4), and it sends octets the client may have cached | `103 Early Hints` (`send_interim`) |
| h2c via `Upgrade` | Removed from HTTP/2 by RFC 9113 §3.1, and an upgrade path is a second negotiation to keep correct | Prior knowledge (the preface), which the plaintext port sniffs |
| RFC 7540 priorities | Deprecated by RFC 9113 §5.3.2; few clients sent a consistent tree | PRIORITY frames are parsed and checked, and otherwise ignored; RFC 9218 (above) |
| WebTransport | Still a draft whose wire format has changed between versions; implementing it now means re-implementing it later | WebSocket over HTTP/1.1, HTTP/2 and HTTP/3 (RFC 6455, 8441, 9220); the pieces it would build on (extended CONNECT for any protocol, capsules, HTTP Datagrams) are in place |
| Windows | POSIX sockets, `SO_REUSEPORT` and Unix sockets are assumed throughout; see "Windows" below | Not planned; `cfg(not(unix))` is a `compile_error!` |
| `no_std` | Needs an async runtime, sockets and BoringSSL | none |

#### Windows

Windows was once built on a best-effort basis, in the benchmarks only, and ran a
cluster as one worker: it has no `SO_REUSEPORT`, and workers accepting from one
duplicated listener got stuck in `accept` now and then, which left `Cluster::close`
waiting for ever. A program with only tokio and socket2 did the same, so the fault
was not in this crate, and the way round it (one accepting thread handing connections
to the workers) would have been a second accept path to maintain.

Rejected: keeping the best-effort build. It carried a second branch beside every Unix
socket, descriptor and `SO_REUSEPORT` call, none of which any test on a supported
platform could run. The branches were removed, and the build is refused instead of
left to compile into something untested.

## Cross-cutting decisions

- **`Error` is graded.** `Stream` costs one stream; every other variant costs the
  connection; `Invalid` is the caller's fault and never reported as the peer's. A
  flood counter's failure is `Limit` and tears the connection down.
- **Timeouts are `f64` seconds with 0 = forever.** The same representation crosses the
  C ABI and Python unchanged.
- **Bodies stream.** `Body::File` and `Body::Stream` are read in `stream_chunk_size`
  pieces while sending, and a `Body` is not `Clone`.
- **`Message` is stamped by the connection**: `security`, `client`, `connection_id`,
  `stream_id` are set by the receiving connection, so handlers never need to ask the
  transport.
- **The response's version is replaced by the request's** at send time.
- **Panics in handlers are contained to their stream** (an armed guard ends the stream
  if the task ends without answering).

## Memory per connection

An idle connection is what a server holds most of, so its size decides how many
connections fit. Measured with 10 000 idle connections (resident size with them
open, less without, divided by the count; see
[docs/performance.md](../docs/performance.md#measuring-by-hand-cpu-per-request-and-memory-per-connection)),
an idle HTTP/1.1 connection went from about 16 KB to about 4.6 KB, and an idle h2c
connection from about 36 KB to about 13.5 KB. What made the difference:

- **A read that waits does not hold its room.** `Buffer::poll_read` gives the
  buffer's memory back when it finds the buffer empty and the read would wait, and
  while nothing is allocated it reads into room on the stack
  (`Buffer::IDLE_READ_SIZE`), copying only what arrived into a fresh allocation. A
  buffer that is never left empty and waiting keeps its memory, so a body arriving
  faster than it is read costs nothing extra. The copy is of octets that just
  arrived and are about to be parsed, so it is cheap; one allocation per wake-up
  from idle is the price.
- **Large futures are boxed where they are not always alive.** The server's
  exchange (handler call and response send) and the WebSocket handshake are
  `Box::pin`ned inside the connection's future, so a connection waiting for its next
  request does not carry room for the state of one being answered. That is one
  allocation per request, small next to what a request already allocates.
  Rejected: boxing the whole connection task (an allocation for a few hundred
  octets), and boxing the HTTP/1 receive future (it is alive while idle, so boxing
  only moves it).
- **Channel items are small.** tokio's `mpsc` sets aside a block of 32 slots as soon
  as the channel is made, so an item the size of a `Message` (about 320 octets)
  costs some 10 KB on every connection whether or not anything is sent. `h2::Delivery`
  and `h3::H3Event` carry a `Box<Message>` instead. Rejected: a queue of our own
  (`VecDeque` behind a lock with a `Notify`), which saves the allocation per message
  but re-creates a channel, with its wake-up and close races, to save little.
- **HTTP/2 announces the peer's settings through a command, not a `watch`.** A
  `tokio::sync::watch` holds a lock and eight `Notify`s, which on macOS each become a
  pthread mutex once used; reading the peer's settings is rare, so
  `h2::Command::Settings` asks the driver and gets a `oneshot` answer (dropped
  unanswered if the connection shuts first). HTTP/3 still uses a `watch`
  (`H3Connection::announced_settings` returns its receiver, which is public), and
  QUIC connections are few enough that it was left.

## CPU per request

Measured as server CPU time over requests answered, one worker, against nginx on
the same machine (method in docs/performance.md). The changes that mattered:

- **`Text::as_str` does not validate.** Field names and other `Text` values were
  checked as UTF-8 on every read, about 5% of the CPU of an h2c request. Every way of
  making a `Text` checks its octets once, so reading uses `str::from_utf8_unchecked`;
  the invariant is recorded in [security/unsafe.md](security/unsafe.md), and a debug
  build still checks. Safe Rust has no way to skip the check, so keeping it was the
  only alternative; it was rejected for its cost on every field of every request.
- **Fewer copies of large futures.** The boxing above also removed copies of the
  exchange future as it moved through the spawn path. An `async fn` that takes a
  future by value and awaits it holds room for it twice (as the argument and as what
  it awaits), and each move copies all of it, so `Observation::scope` around an
  exchange made every HTTP/2 stream's task 23 KB and copied that several times.
  `Exchange::run` now boxes the exchange before anything wraps it, `relay` is handed a
  pinned reference, and the sends few exchanges make (an interim response, the `400`
  for what is no request) are boxed: 8 KB, moved once, for the same number of
  allocations. `RUSTC_BOOTSTRAP=1 cargo rustc --example NAME -- -Zprint-type-sizes`
  shows where a future's size comes from.

What is left:

- **HTTP/1.1** is about 1.2 times nginx's CPU per request; the largest pieces are
  copying futures and messages between layers and request parsing. Shrinking
  `Message` itself would help everywhere but touches every layer, and was not done.
- **HTTP/3** is about 1.15 times nginx's; most of it is QUIC (quiche's packet
  processing, crypto, one `sendmsg` per packet), which is shared with any server on
  quiche.
- **Several workers on one shared socket** cost more per request than one worker,
  for nginx as much as for this crate (about 1.8 to 2 times on macOS). With
  long-lived connections accepts are rare, so it is not a thundering herd: a worker
  with fewer connections finds fewer requests ready per wake-up, and pays the
  runtime's park and unpark more often per request. `reuseport` does not change
  that; comparing a shared socket with one worker is comparing unbatched with
  batched work.

## Cargo features

| Feature | Brings | Implies |
|---|---|---|
| `tls` | BoringSSL (`boring`, `tokio-boring`), TLS ports, `https` | `flate2` (zlib certificate compression, RFC 8879) |
| `http3` | quiche, `versions::quic`, `versions::h3`, QUIC ports | `tls` |
| `gzip`, `deflate` | `flate2` | |
| `brotli` | `brotli` | |
| `zstd` | `zstd` (libzstd) | |
| `full` | all of the above | |
| `ffi` | `soyokaze::ffi`, tokio's multi-thread runtime | `full` |

`default = ["full", "ffi"]`: a build that names no features gets everything, as
before features existed. `cargo build --no-default-features` gives HTTP/1.1 and h2c
in plaintext with no C dependency at all (about 1.2 MB stripped for a plaintext
server, against 5.7 MB for the default).

Decisions:

- **The vocabulary does not change with the features.** `Version::V3_0`,
  `Port::QUIC`, `Compression::Zstd` and the rest, `Identity`, `TLSConfig` and the
  configuration fields exist in every build, so a program, a configuration file and
  the C layouts mean the same everywhere. Only what acts on them is left out.
  Rejected: removing the variants and fields, which would make every exhaustive
  `match` in a user's code depend on the features and change struct layouts.
- **Asking for something left out is `Error::Invalid`**, built by
  `Error::without(feature, what)`, which names the feature. A server with an
  identity but no `tls` refuses to start rather than serve plaintext; a QUIC port
  without `http3` is refused; an `https` URL without `tls` is refused; a coding left
  out is `compression::Error::Unavailable`, which converts to `Invalid`. A coding
  left out is never advertised (`Compression::ACCEPTED`, `CODINGS`), and a received
  body in such a coding is handed on as it came, as for any coding not understood.
  Never a silent downgrade.
- **`tls::Acceptor`** is `SslAcceptor` with `tls`, and an uninhabited `enum` without,
  so `Option<Arc<Acceptor>>` keeps its place in the server and negotiation, and the
  one place that would use it is `match **acceptor {}`. Rejected: a `#[cfg]` on every
  field and signature that carries it.
- **HTTP/3 is gated whole.** `H3Connection` drives quiche's connection directly, so
  building HTTP/3 framing without quiche would need the QUIC seam redone. The `H3`
  arm of every `AnyConnection` match carries a `#[cfg]`.
- **Random octets** (WebSocket masks, the Unix socket directory, ticket keys) come
  from `helpers::random::Random`: BoringSSL with `tls`, otherwise the OS
  (`getentropy`, or `/dev/urandom` where it is missing). Rejected: the `getrandom`
  crate (a new dependency for one call), and std's `RandomState` (not a
  cryptographic source, which RFC 6455 §5.3 asks for). `Frame::random` now reports a
  failing source as `Error::IO` rather than panicking.
- **`Secret::cleanse`** uses `OPENSSL_cleanse` with `tls`, and volatile writes
  without.
- **tokio's multi-thread runtime is only `ffi`'s**: the C and Python layers run their
  own runtime, while a Rust program brings its own. The test and bench targets need
  it, so a dev-dependency turns it on for them; CI's `features` job checks the library
  alone so that unification does not hide a missing feature.
- **C and Python use the default features.** The header and the ctypes layouts are
  fixed, and a library built without a feature still answers every call (with
  `Invalid`), so a reduced build stays ABI-compatible; see [ffi.md](ffi.md).

## Content-coding settings

`Limits` carries `zstd_level`, `brotli_quality`, `brotli_window` and
`deflate_level` (as `EncoderSettings`), and every version's send path compresses
with them. The defaults are the values that were constants before (zstd 3, brotli
quality 5 with a 4 MiB window, level 6), so output did not change. Each value is
clamped where it is used rather than rejected, so no setting can fail a message.

- **zstd stops at level 19.** RFC 9659 §3 caps the window a zstd body may need at
  8 MiB, and levels above 19 use more.
- **A body whose size is known gets the window it needs.** Brotli's window is
  narrowed to the smallest that holds the body (RFC 7932 §9.1: window `2^w` holds
  `2^w - 16` octets), and zstd is told the size (`set_pledged_src_size`), which sizes
  its tables to it: about 0.1 to 0.3 MB for a 4 KiB body instead of 1.4 to 94 MB.
- **But not below 17 at brotli qualities 5 to 9.** Measured with brotli 9.1: at those
  qualities a window of 16 or less makes the encoder pick a match finder holding some
  32 MiB whatever the body's size, where 17 costs 1 to 2 MB. The first version of the
  narrowing did exactly that, and a 4 KiB body at the default quality cost 33 MB. The
  floor is `EncoderSettings::BROTLI_WINDOW_HASHED`, and a test checks the property
  rather than the number.
- The measured costs are in [docs/limits.md](../docs/limits.md#what-an-encoder-holds).
  Rejected: pooling encoders across messages (state that outlives a message, for
  bodies that are mostly small), and lowering the defaults (would change what every
  existing user sends; `Limits::compact()` lowers them instead).

**The DEFLATE backend is zlib-rs**, not flate2's default, miniz_oxide. miniz_oxide
builds its decoding tables anew for every fixed-Huffman block, and an empty one is ten
bits, so input made of them cost 1.2 s of CPU per MiB (Apple silicon, release build): a
request body or a compressed WebSocket message could buy a worker's time some two
hundred times more cheaply than with zlib-rs, where the same input takes 5 ms. Limiting
the blocks was rejected, since no count tells hostile input from legal input that is
merely odd. zlib-rs also compresses text at level 6 in under half the time, for output
about 5 % larger. It is Rust like the crate it replaces; its one advisory
(RUSTSEC-2024-0401) was fixed in 0.4.0. The C backends would bring a second language
into parsing what peers send, and were not considered further.

## Extension methods

RFC 9110 §9.1 makes a method any `token`, case-sensitive, from a set that is
open (§16.1). `Method` was a closed, field-less enum of nine, so a client could
not send `PROPFIND` and a server answered any other method `501` from the
HTTP/1 parser before a handler saw it. It is now the nine plus
`Other(ExtensionMethod)`, where `ExtensionMethod` is a token of at most 32
octets held inline (`[u8; 32]` and a length).

- **Inline and bounded, so `Method` stays `Copy`.** `Method` is copied all over
  the crate (`Option<Method>` on `Message`, on the HTTP/2 command structs, in
  redirect and retry decisions, in the observer's events) and compared with
  `==` in match arms. A `Copy` value keeps all of that as it was and costs no
  allocation per request. `Method` grows from one octet to 34, which a
  `Message` (hundreds of octets) does not notice.
- **Why 32.** The IANA HTTP Method Registry's longest name is
  `UPDATEREDIRECTREF`, 17 octets; 32 leaves room for private methods and
  future ones while keeping the inline array at half a cache line. RFC 9112 §3
  has a server answer a method "longer than any that it implements" with
  `501`, which is what a longer one gets over HTTP/1.x
  (`StartLine::error_status`); over HTTP/2 and HTTP/3 it is refused as a
  malformed field section, like a `:method` that is not a token.
- **One form per method.** `ExtensionMethod` refuses the nine standard names,
  and `Method::from_bytes` maps those to their variants, so the derived
  equality is equality of names: `Other("GET")` cannot exist beside `GET`.
- **Semantics of an unknown method.** Not safe and not idempotent (§9.2: this
  end cannot know), so a client never retries it on its own; it may carry
  content; only `HEAD` and `CONNECT` change how a response is framed, so a
  response to it is framed like any other; target forms other than origin and
  absolute are refused for it (`TargetForm::allows`, RFC 9112 §3.2.3–3.2.4);
  a redirect keeps it except a 303, which makes it `GET` (§15.4.4; the
  POST-only rewrite of 301 and 302 does not reach it).
- **The server.** A method that is a token reaches the handler; whether it is
  implemented is the handler's to say. Where the library answers on its own
  (`FileResponse::serve`), an extension method gets `501` and a known method the
  resource does not allow `405` (RFC 9110 §9.1, §15.5.6).
- **Not taken:** `Other(Text)` or `Other(Box<str>)`, which would make `Method`
  `Clone` but not `Copy` (every `message.method` read becomes a clone and many
  call sites change, for the rare request with an unusual method) and allocate
  per request; an unbounded inline buffer (no such thing without allocation);
  a smaller bound such as 16 (would refuse `UPDATEREDIRECTREF`); and keeping the
  enum closed with a separate `method_name: Option<Text>` on `Message` (two
  fields that can disagree).
- **A source change for Rust callers:** `Method` is no longer `#[repr(C)]` and
  `method as i32` does not compile; the ABI's number is `Method::code` (ffi
  feature), and `as_str` returns `&str` borrowed from the method rather than
  `&'static str`.

The ABI keeps every `soyokaze_method_t` value and adds `SOYOKAZE_METHOD_OTHER`
(9) with the name crossing separately; see [ffi.md](ffi.md).

## A client that leaves content codings alone

`Limits::content_codings` (default `true`) lets a client connection neither add
`Accept-Encoding` nor decode a coded response. It is a per-connection `Limits`
field, rather than a `ClientConfig` field, because the two places that act on it
are the connections' own (`RequestFinalizer::finalize_with`, called from each
version's send path, and the guard on `Message::decode_received` in each
version's receive path), and `H1Limits`/`H2Limits`/`H3Limits` are views of one
`Limits`; a `Client` passes `ClientLimits::message` to every connection it makes.
Off means off for the response too: a request that carries its own
`Accept-Encoding` is sent as written and its response is not decoded, since a
caller that wanted decoding leaves the switch on. Rejected: a per-request option
(the decision is made by the connection that reads the response, which a
pooled HTTP/2 connection shares between requests) and deciding by whether the
caller wrote `Accept-Encoding` (the default behaviour already leaves such a
field alone but still decodes, which many callers rely on).

## Compact presets

`Limits::compact()`, `ServerLimits::compact()`, `ServerConfig::compact()`,
`ClientLimits::compact()`, `ClientConfig::compact()` and `PoolLimits::compact()`
are presets for small memory, documented field by field in docs/limits.md and
docs/server.md. They only lower ceilings, keep what a specification requires
(the one SHOULD relaxed is RFC 9113 §5.1.2's 100 concurrent streams, to 32), and
keep timeouts and flood counters at their defaults, since those protect the
server rather than cost it memory. Rejected: a `Profile` enum chosen in the
configuration (a second way to say what the fields already say).

## Portability of 64-bit atomics

`helpers::sync::Counter` is an `AtomicU64` where `cfg(target_has_atomic = "64")`,
and a `Mutex<u64>` elsewhere (32-bit MIPS and PowerPC, ARMv5). Nothing else in the
crate names `AtomicU64`. Checked with `cargo check --lib --no-default-features`
(and with `gzip,deflate,brotli`) for `armv7-unknown-linux-gnueabihf`,
`powerpc-unknown-linux-gnu` and `armv5te-unknown-linux-gnueabi`; the features with C
code (`tls`, `http3`, `zstd`) need a C cross compiler for the target. Rejected: the
`portable-atomic` crate (a dependency for one type whose operations are all
`Relaxed` counts).

## The 128-octet transport parameter budget

`quiche` encodes this end's QUIC transport parameters into a fixed 128-octet buffer,
and a configuration that does not fit makes `quiche::accept_with_retry` fail with
`BufferTooShort`: the server drops the connection without a word and the client
times out. It shows only for a client that is asked to retry (every client, with
`quic_retry` on, which is the default), and only when the client's first destination
ID is long (curl's ngtcp2 sends 18 octets, `quiche` up to 20), so a short-ID client
in a test passes while curl does not. A server that has sent a Retry states, besides
its own parameters, the client's first destination ID (up to 20 octets, RFC 9000
§7.3), its own source ID and the Retry's source ID.

Enabling QUIC datagrams (RFC 9297, `max_datagram_frame_size`, 6 octets) spent the
last of the margin, and HTTP/3 stopped working against any such client; found
as a timeout of curl's HTTP/3 check on macOS (Linux CI's curl has no HTTP/3 and skips
it). The budget is now kept by two things, both pinned by
`a_server_accepts_a_retried_connection_for_every_original_connection_id_length`
(`tests/quic.rs`), which tries every legal first-ID length with the largest values a
`Server` can configure:

- Connection IDs this crate issues are 12 octets (8 random, 4 MAC;
  `StatelessResets::ID_LEN`, shared with `QUICRoutes::ID_LEN`), down from 16: two
  fewer octets each for the two IDs a retrying server states. Rejected: dropping
  the MAC (the ID is how a stateless reset is told to be ours), and giving up
  datagrams by default (CONNECT-UDP would then need a server-wide switch).
- The initial bidirectional stream credit is held to 16383
  (`QUICConfig::MAX_STREAMS_INITIAL`), what a two-octet integer carries; more is
  granted as streams close.

Anything added to the parameters (a new `set_*` on the `quiche` configuration) must
be checked against that test; the next one to overflow it is a build that fails, not a
handshake that hangs.
