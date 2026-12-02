# Upgrading

What changed incompatibly between releases, newest first, and what to change
in code that used it. Changes that keep existing code working are not listed.

## After 0.7.0: a tidier API, and the Python API follows the crate

The crate's internals were reorganised to be simpler and to need less
`unsafe`, and the Python bindings now mirror the crate. Code that only uses
`Server`, `Client`, `Message`, the ready-made responses and `WebSocket`
needs at most the changes under "Bodies and the server" and "WebSocket";
the rest concerns code that drives a protocol layer or codec itself.

### Rust

#### Bodies and the server

| If you | Then |
|---|---|
| Send pieces through a `BodySender` of a stream with a length | `send` and `blocking_send` return `Error::Limit` for a piece that would take the body past it, and send nothing of that piece |
| Called `Server::serve` or `Server::run` with no ports | They return `Error::Invalid` (`Server::require_ports`) instead of starting a server that listens nowhere |
| Built a text response of your own media type by hand | `TextResponse::new(content_type, content)` does it; `PlainTextResponse`, `HTMLResponse`, `MarkdownResponse` and `JSONResponse` are built on it and are otherwise unchanged |
| Used `Version::parse_all(pointer, count)` | Removed: it read a C array and was `unsafe`. Use `Version::from_code` on each code |

#### Text and Huffman (`helpers::text`, `codecs::huffman`, `codecs::fields`)

| Removed | Use instead |
|---|---|
| `Text::from_verified_ascii`, `from_verified_ascii_lowercase` (`unsafe`) | `Text::from_utf8_lossy`, `Text::from_ascii_lowercase`; both check, and lose nothing on ASCII |
| `Text::from_ascii` | `Text::from_utf8_lossy` (the same result) |
| `Text::copy_inline`, `same_inline`, `from_utf8_lossy_after`, `helpers::text::Repr` | Nothing: they were the inside of `Text` |
| `huffman::DecodeTable`, `decode_table`, `Transition`, `Branch`, `NIBBLE`, `EMIT`, `FAIL`, `ENDED`, `LENGTHS`, `Canonical`, `CANONICAL`, `Bits` | `huffman::decode` / `decode_into`. The decoder's table is now `Codebook` (`CODEBOOK`); code lengths are `TABLE[i].length` |
| `huffman::decode_into_ascii` | `decode_into`, then `is_ascii()` on what it wrote |
| `StringLiteral::decode_into_ascii` | `StringLiteral::decode_into` (or `decode_text_into` for a `Text`) |

#### TLS (`tls`)

| Before | After |
|---|---|
| `TicketKeys::index`, `TicketKeys::callback` | Removed; `TicketKeys::install(builder)` installs the keys on a context |
| `TicketKeys::answer(*mut u8, *mut u8, *mut EVP_CIPHER_CTX, *mut HMAC_CTX, bool) -> i32` (`unsafe`) | `answer(&mut [u8; 16], &mut [u8; 16], &mut CipherCtxRef, &mut HmacCtxRef, bool) -> TicketKeyCallbackResult`, safe |
| `TicketKey::initialise(*const u8, *mut EVP_CIPHER_CTX, *mut HMAC_CTX, bool)` (`unsafe`) | `initialise(&[u8; 16], &mut CipherCtxRef, &mut HmacCtxRef, bool)`, safe |

#### Authorities (`versions::common`, `versions::h1`)

Every version now reads an authority the same way.

| Before | After |
|---|---|
| `h1::Authority` (`split`, `is_reg_name`) | `common::Authority`, the same functions |
| `common::Fields::is_authority` | `URL::is_authority` |
| `common::Fields::is_ip_literal`, `is_reg_name`, `unreserved_or_sub_delim` | `Authority::split`, `Authority::is_reg_name` |

#### HTTP/1 (`versions::h1`)

| Before | After |
|---|---|
| `StartLine::encode`, `Field::encode`, `Field::encode_all` returning `Result<String, Error>` | They return `Result<Vec<u8>, Error>`; a message they cannot write is an error rather than an empty string |
| `Number::write_hexadecimal(value, &mut Vec<u8>)` | Takes `&mut BytesMut` |
| `Field::parse_lines(lines)` | `Field::parse_block(block, max_count)`, which also bounds the count |
| `BodyLength::content_length(value)` | `common::Fields::content_length_value(value)` |
| `H1Connection::refusal(error, limit)` | `Refused::status(error, limit)`; `Refused` pairs an error with the status a server owes for it |
| `FieldSpans::ascii` | Removed; check the octets of `spans.value` with `is_ascii()` if you need to |

#### HTTP/2 (`versions::h2`)

| Before | After |
|---|---|
| `Frame::Headers { stream_id, end_stream, end_headers, block }` | Add `dependency: Option<StreamID>`; `None` writes no priority. A read frame carries the dependency its `PRIORITY` flag gave |
| `Frame::dependency(payload)` | The `dependency` field of `Frame::Headers` |
| `Frame::take` returning `Option<Result<Frame, u8>>`, and `Frame::take_measured` | `Frame::take` returns `Option<Measured>`, that is `(Result<Frame, u8>, u32)`: the frame (or an unknown type's code) and its payload length on the wire |
| `Frame::decode(header, &[u8])`, `Frame::decode_shared(header, &Bytes)`, `Frame::assemble(header, payload, shared)` | `Frame::decode(header, Bytes)`; pass `Bytes::copy_from_slice` for a slice |
| `StreamState::ReservedLocal`, `ReservedRemote` | Removed: server push is never used, so no stream is ever reserved |
| `H2Abandon::new(connection, stream_id)`, `disarm` | `H2Connection::abandon(stream_id)`, returning a `helpers::sync::SendOnDrop` with `disarm` |
| `StreamGuard::H2(H2Abandon)`, `StreamGuard::H3(H3Abandon)` | They hold a `SendOnDrop` |

#### HTTP/3 (`versions::h3`)

The connection's state is now private and reached through methods, so that
it cannot be left half-changed. See `H3Session`, `H3Worker`, `StreamState`
and `PeerUni` in the API reference for the accessors.

| Before | After |
|---|---|
| Building or reading the fields of `H3Session`, `H3Connection`, `H3Stream`, `H3Worker`, `StreamState` or `PeerUni` | Build with `H3Session::new`, `H3Connection::pair`, `H3Stream::new`, `H3Worker::new`, `StreamState::new(max_frame_size)`; read through `H3Session::role`, `limits`, `settings_local`, `settings_remote`, `encoder`, `decoder`, `stream`, `goaway`, `closing` (and the rest), `H3Worker::session`, `outbound_bytes`, `peer_uni`, `PeerUni::kind`, `held`, `StreamState::receiving`, `sending`, `eof`, `unparsed` |
| `StreamState::default()` | `StreamState::new(max_frame_size)` |
| `H3Connection::start()` | Removed: it did nothing. Drop the call |
| `H3Session::early_data` | `H3Session::arrived_early_on(stream_id)`; a request is marked through `Security::early_data` as before |
| `H3Worker::fail(error)` | `H3Worker::abort(transport, error)`, the one place a connection error closes the connection |
| `H3Worker::overloaded(transport, reason)` | Return `session.closing_with(Code::EXCESSIVE_LOAD, Error::Limit(reason))` and let it reach `abort` |
| `H3Abandon::new(commands, stream_id)`, `disarm`, `code` | `H3Connection::abandon(stream_id)`, returning a `SendOnDrop`; `replace((stream_id, code))` changes the code it sends |

#### QPACK (`codecs::qpack`)

| Before | After |
|---|---|
| `Decoder::resolve(from_static, base, index) -> Result<HeaderField, Error>` | `resolve(from_static, base, index, required) -> Result<&HeaderField, Error>`: `required` is the field section's Required Insert Count, and an entry at or above it is refused (RFC 9204 §2.2.3). Pass `u64::MAX` for a reference outside any section; `.clone()` for an owned field |
| `Decoder::resolve_name`, `resolve_within`, `resolve_name_within` | `resolve(...)` as above, then `.name.clone()` for the name |

#### QUIC (`versions::quic`)

| Before | After |
|---|---|
| `InitialKeys::extract(salt, ikm)` | `InitialKeys::secret(dcid)`; the RFC 9001 salt is `InitialKeys::SALT` |
| `InitialKeys::expand_label(secret, label, len) -> Vec<u8>` | `expand_label::<N>(secret, label) -> [u8; N]` |

#### WebSocket (`websocket`)

| Before | After |
|---|---|
| `Frame::decode(&[u8])` returning `(read, frame)` | `Frame::take(&mut BytesMut)`, which removes the frame's octets from the buffer; or `FrameHead::decode` to read the head and leave the payload where it is |
| `verify_close(payload) -> Result<(), Error>` on `Frame`, `WebSocketReader` and `WebSocketConnection` | Returns `Result<(), (CloseCode, Error)>`: the code to fail the connection with, 1007 for a reason that is not UTF-8 (RFC 6455 §8.1) and 1002 for the rest (§7.4.1) |

New, for code that drives these layers itself: `Refused`,
`OutboundFraming` and `H1Connection::write_head` (h1); `SendBudget`
(`types`); `Message::stamp`, `decode_received` and `measure_stream`;
`common::Fields::check_trailers`; `H2Session::max_continuations`;
`h3::FrameHeader`, `FrameReader` and `FramePiece`; `InitialHeader::parse_long`
and `LongHeader` (`quic::initial`); `quic::UDPRun`; `helpers::sync::SendOnDrop`.

#### Behaviour changes

- **HTTP/1:** a status line with no space before an empty reason phrase
  (`HTTP/1.1 200`) is read as a status with no reason, since RFC 9112 §4 has
  recipients tolerate it and the reason is not used. Other whitespace there
  is still refused.
- **HTTP/1:** an HTTP/1.0 message on a connection that stays open carries
  `Connection: keep-alive`, without which an HTTP/1.0 peer closes it
  (RFC 9112 §9.3).
- **HTTP/1:** a client holds a response body with `Content-Length` to
  `max_message_size` as well; the field section is counted exactly (it was
  counted two octets long, so a section right at `max_headers_size` was
  refused).
- **Streamed bodies with a length** end once the length has been read,
  without waiting for the source. Octets past the length in the same piece
  fail the read with `std::io::ErrorKind::InvalidData` instead of being cut
  off silently, since a body must match its `Content-Length` (RFC 9110 §8.6).
- **HTTP/2:** a message past `max_header_count` or `max_message_size` resets
  its stream (`CANCEL`, `Error::Limit` to whoever waits on it) instead of
  closing the connection.
- **HTTP/2:** a field block may span at most `max_headers_size / 9`
  CONTINUATION frames (`H2Session::max_continuations`), instead of
  `max_header_count`: empty CONTINUATION frames could otherwise be sent
  without end.
- **HTTP/2:** a peer that advertises `SETTINGS_MAX_CONCURRENT_STREAMS` of 0
  gets no stream: opening one fails with `Error::Limit` until it raises the
  ceiling (RFC 9113 §5.1.2).
- **HTTP/3:** a frame of unknown type is skipped as it arrives, however long
  (RFC 9114 §9); one on the control stream no longer closes the connection.
  DATA reaches the body as it arrives. A known frame longer than
  `max_headers_size` is refused from its header (`H3_EXCESSIVE_LOAD`), and an
  HTTP/2 frame type from its header (§7.2.8). A response that cannot be framed
  resets its own stream rather than closing the connection.
- **QUIC:** a long header naming a connection ID longer than 20 octets is
  refused everywhere (RFC 9000 §17.2). Segmentation offload sends no more
  packets in one call than the kernel allows; before, a run of small packets
  could exceed it and turn offload off for the socket.
- **WebSocket:** on a 32-bit platform a payload length the platform cannot
  address fails with `Error::Limit` instead of waiting for more octets.
- **Server:** a message that is not a request (no method or no target) is
  answered `400 Bad Request` before the connection closes (RFC 9110
  §15.5.1); it used to close without an answer.

### C

Rebuild against the new header. Removed, with no replacement (they exposed
the inside of the Huffman decoder and of `Text`; `soyokaze_huffman_decode`,
`soyokaze_huffman_symbol` and the checked `soyokaze_text_from_*` calls
remain):

- `soyokaze_huffman_nibble`, `_emit`, `_fail`, `_ended`, `_states`,
  `_nodes`, `_transition`, `_accepting`, `_step`, `_length` (use
  `soyokaze_huffman_symbol(i).length`) and `_decode_ascii` (use
  `soyokaze_huffman_decode`), with the types `soyokaze_huffman_transition_t`
  and `soyokaze_huffman_branch_t` (`SOYOKAZE_HUFFMAN_BRANCH_*`).
- `soyokaze_text_from_ascii` (use `soyokaze_text_from_utf8_lossy`),
  `soyokaze_text_from_verified_ascii`,
  `soyokaze_text_from_verified_ascii_lowercase` (use
  `soyokaze_text_from_utf8_lossy` or `soyokaze_text_from_ascii_lowercase`)
  and `soyokaze_text_copy_inline`.

No other declaration changed. The rules at the top of the header are now
stated, and some calls behave differently because of them:

| If you | Then |
|---|---|
| Passed a NULL array with a count above zero | It is the empty array, whatever the count, in every call. Calls that refused it now act on nothing: `soyokaze_hpack_encode` / `soyokaze_qpack_encode` encode an empty section, `soyokaze_qpack_encoder_queue` / `_decoder_queue` and `soyokaze_cookiejar_learn` do nothing and return true, `soyokaze_websocket_origin_allowed` judges against no origins, `soyokaze_identity_new` makes an identity with no chain. `soyokaze_alpn_negotiated` and `soyokaze_quic_handshake_negotiated` fail with `SOYOKAZE_VERSION` (nothing to agree on) instead of `SOYOKAZE_INVALID`. `soyokaze_server_serve` / `_run` still return `SOYOKAZE_INVALID`, since a server needs a port. A call that needs at least one entry refuses an empty array |
| Passed text or octets that point into a handle the same call changes (`s = soyokaze_headers_get(h, ...); soyokaze_headers_set(h, ..., s.data, s.len)`) | Not allowed: copy them out first, since the change may move or free what they point into |
| Passed one pointer as both `block` and `instructions` to `soyokaze_qpack_encode` / `_encode_fields` | Refused (false) before the encoder changes; it used to lose the block the encoder had counted as sent |
| Called `soyokaze_cookiejar_entry` with a NULL `storage` | `out` is not written, since its slices would point into a buffer with nowhere to go; the call only tells whether the cookie exists |
| Pass the same pointer for two out parameters | Only allowed when they are one C type as the platform sees it (`uint64_t` and `size_t` are one on LP64 Linux); the later result is what remains |

### Python

The Python bindings now have the crate's names, modules, arguments and
argument order, with no defaults the crate does not have; a call that returns
a `Result` in the crate raises its error. What remains different, because the
language is, is listed in [Python](python.md#the-same-api-as-rust).

Arguments that lost their default:

| Before | After |
|---|---|
| `Response()` | `Response(200)` |
| `PlainTextResponse(text, 404)`, likewise `HTMLResponse`, `MarkdownResponse`, `JSONResponse`, `FileResponse` (`status_code=`) | `PlainTextResponse(text).with_status_code(404)` |
| `RedirectResponse(location, 308)` | `RedirectResponse(location).with_status_code(308)` |
| `await handle.close()`, `await cluster.close()` | `await handle.close(None)` (waits for every connection) or `close(seconds)`; `async with` still closes with `None` |
| `BodyStream(source)`, `BodyStream(source, length=n, capacity=c)` | `BodyStream(source, None, BodyStream.CAPACITY)`, `BodyStream(source, n, c)` |
| `Message()`, `Message.request(method, target)`, `Message.response(code)` | Pass the version: `Message(Version.V1_1)`, `Message.request(method, target, version)`, `Message.response(code, version)` |
| `Message.upgrade_required(request)` | `Message.upgrade_required(request, version, "HTTP/2.0")` |
| `message.finalize_response()` | `message.finalize_response(DateCache(), None)` (or an `HSTSPolicy`) |
| `ResponseFinalizer()`, `RequestFinalizer()` | `ResponseFinalizer(None)`, `RequestFinalizer(None)` |
| `Upgrade.request(host, target, key)`, `Upgrade.response(key)` | Add `Version.V1_1` (or the version in use) |
| `Connect.request(authority, target)`, `Connect.response()` | Add `Version.V2_0` (or `V3_0`) |
| `Handshake.refusal(request)`, `Handshake.forbidden(request)` | `Handshake.refusal(request, version)`, `Handshake.forbidden(request, version)` |
| `await websocket.close()` | `await websocket.close(CloseCode.NORMAL, "")` |
| `Handshake.origin_allowed(request, allowed)` (`absent` defaulted to `True`) | `Handshake.origin_allowed(request.headers, allowed, True)` |
| `websocket.Frame(opcode)`, `Frame(opcode, payload, fin, mask)` | `Frame(opcode, payload)`; set `frame.fin` and `frame.mask` afterwards |
| `h1.Persistence.keep_alive(headers)` | `keep_alive(headers, version)` |
| `h1.Field.encode(name, value)`, `encode_all(headers)` (`header_case=`) | `encode(name, value, case)`, `encode_all(headers, case)` |
| `h1.BodyLength.of(message)` | `h1.BodyLength.of(message, method)`: the request's method for a response, `None` for a request |
| `h1.Field.block_end(data)` | `block_end(data, 0)` |
| `common.Fields.message(fields)`, `into_message(fields)` | Add `Version.V2_0` (or `V3_0`) |
| `Integer.encode(value, prefix_bits)`, `StringLiteral.encode(value, prefix_bits)`, `encode_shorter(...)` | Pass `flags` (and `huffman` for `encode`) |
| `h2.Frame.Data(stream_id, data, end_stream=False)` and the other `h2.Frame` constructors with defaults | The variant's fields in order, all required: `Data(stream_id, end_stream, data)`, `Headers(stream_id, end_stream, end_headers, block)`, `Priority(stream_id, dependency, exclusive, weight)`, `RstStream(stream_id, error_code)`, `Settings(ack, params)`, `PushPromise(stream_id, promised_stream_id, block)`, `Ping(ack, payload)`, `GoAway(last_stream_id, error_code, debug_data)`, `Continuation(stream_id, end_headers, block)` |
| `h2.Frame.parse(data)` | `h2.Frame.parse(buffer, max_frame_size)`; pass `h2.Settings.DEFAULT_MAX_FRAME_SIZE` unless you advertised another |
| `h3.Frame.Data()`, `Headers()`, `Settings()`, `PushPromise(push_id)` | The payload is required: `Data(data)`, `Headers(block)`, `Settings(params)`, `PushPromise(push_id, block)` |
| `h2.Settings(max_frame_size=...)`, `h3.Settings()` with keywords | `settings = h2.Settings.default()`, then set the attribute; the constructor takes every field in order |
| `HSTSStore.learn(host, header)` | `learn(host, header, secure)` |
| `SetCookie()`, `Identity()`, `ECHKeys()`, `Gate()` with no arguments, or `handle=` | Their fields are required (`SetCookie(name, value)`, `Gate(max_connections, max_connections_per_ip, max_connection_rate, max_connection_history)`); wrap a native handle with `X.adopt(handle)` |
| `ECHKeys.generate(public_name)` | `generate(public_name, config_id)` |
| `Identity.from_pkcs12(data)` | `from_pkcs12(raw, passphrase)` (`""` for none) |
| `gate.admit()` | `gate.admit(None)` |
| `gate.count(ip)` | `gate.count_for(ip)`; `gate.count()` counts everything |

Names, modules and arguments renamed:

| Before | After |
|---|---|
| `soyokaze.versions.quic.Handshake` | `QUICNegotiated(alpn, version)`; `Handshake` is the WebSocket one only |
| `h1.BodyKind.FIXED` and the other kinds | `h1.BodyLength.Kind.FIXED` |
| `soyokaze.finalizer.DAY_NAMES`, `MONTH_NAMES`, `DATE_LENGTH` | `soyokaze.codecs.date.HTTPDate.DAYS`, `MONTHS`, `LENGTH` |
| `DateCache.civil_from_days(days)` returning `(year, month, day)` | `Civil.from_days(days)` from `soyokaze.codecs.date`, a `Civil` with `year`, `month`, `day` (and a midnight time) |
| `DateCache.http_date(seconds)` | `HTTPDate.format(seconds)` (or `DateCache.format`); a negative time raises `InvalidError` |
| `DateCache.shared()`, `DateCache(handle)` | `DateCache()`: the cache is per thread, so every handle is the same |
| `Handshake.same_origin(request)` | `Handshake.same_origin(request.headers, request.security.secure)` |
| `websocket.Frame.decode(data)` returning `(read, frame)` | `Frame.take(buffer)` with a `bytearray`: the frame's octets are removed from it |
| `BodySender.send(data)` blocking | `await sender.send(data)`, or `sender.blocking_send(data)` on a thread of its own |
| `Error(message, status, stream_id, code, reason)`, `error.stream_id`, `Error.stream(stream_id, ...)`, `on_stream(stream_id, code)` | `Error(reason, id=..., code=...)`, `error.id`, `Error.stream(id, code, reason)`, `on_stream(id, code)` |
| Arguments named `data`, `text`, `octet`, `name`, `stream_id`, `header_case` in codecs, `quic`, `h1`, `cookies` and `tls` (`base64.encode(data)`, `Varint.decode(data)`, `SameSite.parse(name)`, `QUICStreamID.is_bidi(stream_id)`, ...) | The crate's names (`input`, `raw`, `byte`, `value`, `id`, `case`); only keyword calls change |
| `hpack`/`qpack` `encode` taking `(name, value)` pairs, `decode` returning pairs | `encode` takes and `decode` returns `HeaderField` values, never-indexed marks included |
| `encode_fields`, `decode_fields` | Removed: use `encode` and `decode` |
| `huffman.DecodeTable`, `Transition`, `Branch`, `NIBBLE`, `EMIT`, `FAIL`, `ENDED`, `length`, `lengths`, `decode_table`, `decode_into_ascii` | Removed with the crate's; `encode`, `decode`, `encoded_len`, `table` and `symbol` remain |
| `Text.from_ascii`, `from_verified_ascii`, `from_verified_ascii_lowercase`, `copy_inline`, `verified` | Removed with the crate's |
| `responses.Labelled.label` | Removed; the named text responses are now subclasses of the new `TextResponse(content_type, content)` |

Results that now raise or read differently:

| Before | After |
|---|---|
| `BodySender.send` returning `False` once nothing reads the stream | Raises `ClosedError`, as the crate's `Error::Closed` |
| `HSTSPolicy.parse` raising `ProtocolError` | Returns `None`, as the crate's `Option` |
| `Request("FOO", ...)` with a method it cannot name | Raises `InvalidError` |
| `hpack.Decoder.resolve`, `qpack.Decoder.resolve` and `resolve_name` returning `None` for an index that addresses nothing | They raise `ProtocolError` |
| `hpack.Encoder.encode_field` with a field marked `never_indexed` | Raises `InvalidError`, since its C call cannot carry the mark; use `encode` |
| `h2.Frame.Ping` with a payload of any length | Exactly eight octets; anything else raises `InvalidError` |
| A ready-made response's `headers=` adding a second `Content-Type` (or `Location`) | It replaces the response's own, since the field carries one value |
| `CookieJar(limits)`, `HSTSStore(limits)` taking only a full `Limits` | They also take `CookieLimits` / `HSTSLimits`, and refuse anything else with `InvalidError` |

## After 0.7.0: one calendar for every date

Reading and writing dates moved into `codecs::date`: `Civil` is the calendar,
`HTTPDate` reads and writes an `HTTP-date`. The C ABI is unchanged; for
Python, see the Python section above.

| If you | Then |
|---|---|
| Called `DateCache::write`, `DateCache::civil_from_days` or `DateCache::two_digits` | Use `HTTPDate::write`, `Civil::from_days` (fields `year`, `month`, `day`) or `HTTPDate::write_digits` |
| Used `finalizer::DAY_NAMES`, `MONTH_NAMES` or `DATE_LENGTH` | Use `HTTPDate::DAYS`, `HTTPDate::MONTHS` or `HTTPDate::LENGTH` |
| Called `DateCache::shared()` | Use `&DateCache` (or `DateCache::new()`); the cache is per thread, so every handle is the same |
| Called `HTTPDate::seconds` | Build a `Civil` and call `to_unix` |
| Called `HTTPDate::fixdate`, `rfc850` or `asctime` | They return a `Civil`, unchecked; call `to_unix` on it, or call `HTTPDate::parse` |
| Called `HTTPDate::digits`, `month` or `time` | They return `u32`, `u8` and `(u8, u8, u8)` instead of `u64` |
| Formatted a time past 9999-12-31 | It is written as `Fri, 31 Dec 9999 23:59:59 GMT` rather than a date with the wrong weekday and the year cut to 9999 |

## After 0.7.0: HTTP/3 0-RTT, stateless resets, held acknowledgements

| If you | Then |
|---|---|
| Set `TLSConfig::early_data` on a server that also serves HTTP/3 | 0-RTT is now accepted over QUIC too; check `Message::security.early_data` there as over TCP ([TLS](tls.md#early-data-0-rtt)) |
| Share `Server::tickets` between servers | With early data on, give them the same limits as well |
| Built a `QUICConfig` or `Limits` as a struct literal | Add `stateless_resets` and `ack_hold` (`QUICConfig`) and `quic_ack_hold` (`Limits`), or start from the defaults. (`H3Session` and `H3Connection` can no longer be built as literals at all: use `H3Session::new` and `H3Connection::pair`, as the section above says) |
| Use the C ABI | `soyokaze_limits_t` grew `quic_ack_hold` at its end, which moves every field after a `soyokaze_limits_t` in `soyokaze_client_limits_t` and `soyokaze_server_limits_t`; rebuild against the new header. Zero takes the default (1 ms), a negative value turns the hold off |
| Kept Retry tokens across an upgrade | Tokens now begin with a format mark; ones issued before are answered with a Retry, as tokens never issued are |
| Implemented `QUICApplication` | Nothing to do; `early_data_arrived` and `awaiting_answer` have defaults. A wrapper around another application should pass both on, as `ALPNCheckedApplication` does |
| Relied on a QUIC server's connection IDs being wholly random | Their last four octets are now a MAC under the listener's reset key, so it can tell its own IDs |

## After 0.7.0: the client reuses connections

`Client::send` now keeps idle connections and reuses them for the next
request to the same origin (see [Client](client.md#connection-reuse)), and
can follow redirects when asked (`max_redirects`, off by default).

| If you | Then |
|---|---|
| Relied on each `send` opening a fresh connection | Set `ClientConfig::pool.per_origin` to 0 (Python: `pool_idle_per_origin=0`; C: `disable_pool = true`) |
| Built a `ClientConfig` or `Client` as a struct literal | Add `pool` and `max_redirects` (`ClientConfig`) or `pool` (`Client`), or start from `..ClientConfig::default()` |
| Use the C ABI | `soyokaze_client_config_t` grew `max_redirects`, `disable_pool`, `pool_idle_per_origin`, `pool_idle_total` and `pool_idle_timeout` at its end; zero takes each default |
| Count on `request_timeout` covering a compressed body | It now ends at the response head, as for any body; the body is held to the per-read timeouts |

## After 0.7.0: coded responses stream

A client now decodes a response's content coding as the body is read instead
of reading the body in first. See [Client](client.md).

| If you | Then |
|---|---|
| Expected a coded response's body to be `Body::Data` | Read it as any streamed body (`next_body_piece`, `read_in`, `Response::bytes`); short bodies are still `Body::Data` |
| Relied on `send`/`receive` failing for a body that will not decode or decodes past `max_decompressed_body_size` | That failure now comes from reading the body when the body streams |
| Read `Content-Length` of a decoded response | It is removed when the body is decoded as it streams, since the decoded length is not known |
| Called `Compression::drain` or `Compression::ended` | Use `Compression::decode_into`, or `codecs::compression::Decoder` to decode in pieces |
| Decoded `br` bodies using the large-window extension | They are refused: RFC 7932 does not define them |
| Called `Message::decompress` on a message whose body is still arriving | It now decodes that body as it is read, where it used to leave it coded |
| Read a C/Python response with `soyokaze_message_materialize` / `body()` only when it was small | A large coded response is now a streamed body like any other large one |

## After 0.7.0: safe TLS lists by default

`TLSConfig` no longer falls back on BoringSSL's lists. With no change to your
code, every context now allows only TLS 1.2/1.3, the suites
`TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256` and
`ECDHE-ECDSA-AES256-GCM-SHA384`, the post-quantum groups and P-384/P-256,
and ECDSA signatures; and `prefer_server_ciphers` is on. See
[TLS](tls.md#tls-settings).

| If you | Then |
|---|---|
| Serve an RSA certificate, or dial servers that have only one | Switch to an ECDSA certificate, or widen `ciphers` and `signature_algorithms` as [TLS](tls.md#what-the-defaults-rule-out) shows |
| Need ChaCha20-Poly1305 or plain X25519 | List them in `ciphers` / `groups` |
| Relied on the client's suite order | Set `prefer_server_ciphers: false` (Python: `prefer_server_ciphers=False`) |
| Passed a `ciphers` list with a name BoringSSL does not know | It now fails when the context is built instead of skipping the name; fix the name |
| Passed a `ciphers` list with TLS 1.3 names | They now restrict and order TLS 1.3, which they did not before |
| Passed a `ciphers` list with only TLS 1.3 names | Set `minimum_version` to TLS 1.3 as well |
| Built a `QUICConfig` from `QUICConfig::default()` | `idle_timeout` and `handshake_timeout` are now 30 s and 10 s instead of 0 (forever); set 0 to keep the old behaviour |
| Called `TLSConfig::implemented_groups()` | Ask about one name with `TLSConfig::implements_group(name)` |

C: `soyokaze_tls_config_default()` returns `prefer_server_ciphers = true`,
and an absent list slice now means the safe default list.

## After 0.7.0: connection ceilings and a request deadline by default

| Default | Before | Now |
|---|---|---|
| `ServerLimits::max_connections` | 0 (unbounded) | 4096 |
| `ServerLimits::max_connections_per_ip` | 0 (unbounded) | 256 (an IPv6 /64 counts as one address) |
| `ClientConfig::request_timeout` | 0 (forever) | 300 s |

A server that expects more connections, or many users behind one address,
raises the ceilings or sets them to 0. **A server behind a reverse proxy or
load balancer** sees every connection from the proxy's address: set
`max_connections_per_ip` to 0 there, or the proxy is held to 256 upstream
connections. A client that sends uploads taking more
than five minutes raises `request_timeout` or sets it to 0. Load tests that
dial from one address should lift the per-address ceiling. C: the values come
from `soyokaze_server_limits_default()` and `soyokaze_client_config_default()`;
a zero-initialised struct still means unbounded and forever.

## After 0.7.0: WebSocket same-origin by default

A WebSocket handshake whose `Origin` is not the host it was sent to is now
answered `403 Forbidden` by default, in Rust, C and Python alike, even when
`accept_websocket` accepts it. Handshakes without `Origin` (non-browser
clients) are still accepted. See [WebSocket](websocket.md#restricting-the-origin).

| If you | Then |
|---|---|
| Serve pages from one origin and the socket from another | Rust: `origins: Some(Origins::with_same_origin(&["https://pages.example"]))`. Python/C: set `websocket_any_origin` and check in `accept_websocket` |
| Sit behind a proxy that rewrites `Host` | List the public origin, as above |
| Relied on `WebSocketLimits::default().origins` being `None` | Set `origins: None` explicitly |
| Built `Origins { allowed, absent }` as a literal | Add `same_origin: false` (or use `Origins::new`) |

C: `soyokaze_handler_t` gained a field at the end, `websocket_any_origin`; a
zero keeps the default. Code built against an older header must be rebuilt.
`soyokaze_websocket_same_origin(request)` is new.

## After 0.7.0: QUIC without `tokio-quiche`

The crate now drives [`quiche`](https://github.com/cloudflare/quiche) itself
instead of through `tokio-quiche`. The build loses about 190 dependencies,
among them every crate the security advisories against 0.7.0 were filed on
(`foundations`, `opentelemetry_sdk`, `chrono`, `humantime`, `yaml-rust`).
HTTP/3 behaves as before; code that only uses `Server`, `Client`, `Port::QUIC`
and `AnyConnection` needs no change.

### Rust

Only code that reached into `soyokaze::versions::quic` or `versions::h3`
directly is affected.

| Before | After |
|---|---|
| `QUICApplication`, `QUICConnection`, `QUICHandshake`, `QUICError`, `QUICOutcome` re-exported from `tokio-quiche` | The crate's own: `QUICApplication` is a trait with the same five methods; `QUICConnection` is `quiche::Connection`; `QUICHandshake` is a struct with `started` and `elapsed` |
| `QUICGuard`, `H3Connection::guard`, `H3Connection::with_guard`, `H3Stream::guard` | Removed: the handle never kept the connection alive. Drop the calls |
| `H3Stream::new(id, writes, reads, guard)` | `H3Stream::new(id, writes, reads)` |
| `QUICListener::bind(udp, &config, Arc<hook>)` | `QUICListener::bind(udp, &config, &QUICServerTLS { .. })`; or `QUICListener::new` and `run` to spawn the task yourself |
| `QUICIncomingStream` yielding `io::Result<QUICIncoming>` | Yields `QUICIncoming`; `start(application)` returns nothing |
| `QUICDialer::connect(name, udp, &config, Arc<hook>, app)` returning `tokio_quiche::QuicConnection` | `QUICDialer::connect(name, udp, &config, &QUICClientTLS { .. }, app)` returning `()` |
| `QUICServerTLS`, `QUICClientTLS` as `ConnectionHook`s | Plain structs with `context()` |
| `QUICConfig::settings()`, `QUICConfig::placeholder_certificate()` | `QUICConfig::quiche(tls)` builds the `quiche::Config`; `QUICConfig::handshake_deadline(started)` |
| `QUICConfig { versions, idle_timeout, handshake_timeout, max_streams_bidi, enable_dgram }` | Also `backlog`, `datagram_backlog`, `address_validation`; add `..QUICConfig::default()` |

A QUIC dial whose handshake runs past `Limits::handshake_timeout` now fails
with `Error::Timeout` instead of `Error::TLS`.

New: `ServerConfig::quic_retry` (default `true`); `ServerLimits::backlog` now
also bounds a QUIC port's accept queue. See [Server](server.md#quic-ports).

### C

`soyokaze_server_config_t` gained a field at the end, `disable_quic_retry`, so
its size changed (144 to 152 octets on 64-bit platforms). Rebuild against the
new header. A struct obtained from `soyokaze_server_config_default()`, or
zeroed, keeps QUIC address validation on.

### Python

`ServerConfig` takes `quic_retry` (default `True`). Nothing else changed.
