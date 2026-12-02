# Open issues

Known gaps that were found while working on the crate and left for later. Each
entry says where the gap is and what fixing it would involve. Remove an entry
when it is fixed, and record the decision in the matching note under
`security/` or `performance/`.

## The word-at-a-time tricks in `scan.rs` are not measured

`src/helpers/scan.rs` reads several octets at once: `copy` and `same` copy and
compare with overlapping word-sized loads, and `classify_field_value` and
`all_visible` test eight octets per step (SWAR). `tests/helpers.rs` checks
each of them, and `find`, against a plain byte loop for every length from 0
to 80, three start offsets and every octet value at every position, and found
no error. Whether each is actually faster than the byte loop it replaced, by
enough to justify the harder code, was never benchmarked. Measuring needs a
bench in `benches/` per function, at the lengths a field name, value or token
really has (mostly under 64 octets), against the plain loop; any that does not
win should become the plain loop, which the compiler may vectorise anyway.

## C ABI gaps the Python bindings cannot mirror

The Python API matches the crate except where the language differs
(`docs/python.md`, "The same API as Rust"). The differences below come from
the C ABI instead, and are listed for users just below that table. Each goes
away by adding or widening a C function and then the Python wrapper.

- **Dates.** `codecs::date` exports only `soyokaze_http_date`,
  `soyokaze_date_length`, `soyokaze_day_name`, `soyokaze_month_name` and
  `soyokaze_civil_from_days`. `HTTPDate::parse`, `write`, `fixdate`,
  `rfc850`, `asctime`, `HTTPDate::LONG_DAYS` and `MAX`, and `Civil`'s
  `to_unix`, `from_unix`, `to_days`, `is_valid`, `weekday`, `is_leap_year`
  and `days_in_month` are therefore not in Python, which does not
  reimplement them so that the two cannot disagree. The
  most useful addition is `HTTPDate::parse`, for example
  `bool soyokaze_http_date_parse(const uint8_t *text, size_t len, uint64_t now, int64_t *out)`.
- **HTTP/2 HEADERS dependency.** `soyokaze_h2_frame_headers` always builds
  `Frame::Headers` with `dependency: None`, and no call returns the
  dependency of a frame that was read. `Frame::take` (which reports an
  unknown type and the payload length) and `Frame::decode(header, payload)`
  have no C counterpart either. A new constructor taking a dependency (a
  separate function, so the existing one keeps its ABI) and a getter would
  let `h2.Frame.Headers` carry it.
- **HPACK never-indexed.** `soyokaze_hpack_encode_field` cannot carry the
  never-indexed mark, so Python's `hpack.Encoder.encode_field` refuses a
  field marked `never_indexed` whose name is not sensitive anyway
  (`InvalidError`); `encode` keeps the mark because it goes through
  `soyokaze_hpack_encode_fields`, whose fields handle carries it. Fix: a new
  C function taking a `never_indexed` flag beside the name and value
  (`soyokaze_field_t` has no room for one without an ABI change).
- **QPACK `required`.** `soyokaze_qpack_decoder_resolve` and `_resolve_name`
  pass `u64::MAX` as the Required Insert Count to `Decoder::resolve`, so
  Python cannot resolve a reference as a field section would, refusing
  entries at or above the section's count (RFC 9204 §2.2.3). Fix: variants
  taking `required`.
- **QPACK encoder output.** `soyokaze_qpack_encode` and `_encode_fields`
  return the field section and the encoder stream instructions together, so
  Python's `qpack.Encoder.encode` returns `(block, instructions)` where the
  crate's `Encoder::encode` returns the block and leaves the instructions on
  the encoder stream (`encoder_stream`, `take_stream`). Matching the crate
  needs an encode call that leaves the instructions in the encoder, read
  with the existing `soyokaze_qpack_encoder_stream` / `_take_stream`.
- **`Handshake::same_origin(headers, secure)`.** The C function
  `soyokaze_websocket_same_origin` takes a request message, so Python's
  `Handshake.same_origin(headers, secure)` builds a temporary `Message` to
  pass it. A C function taking a header set and `secure` would remove that.

## Python's `Handshake.origin_allowed` takes more than the crate's

`Handshake::origin_allowed` takes a field section in Rust; the Python one
also accepts a `Request` or `Message` and takes its headers. This was kept
from before the bindings were made to follow the crate, and is listed in
`docs/python.md`. Either drop it (a breaking change for Python callers, who
then pass `request.headers`) or record it as a deliberate difference in the
table of language differences.

## The C ABI's `WebSocket` handle is still a raw pointer

Every `src/ffi/websocket.rs` call takes the handle as a raw pointer and reads
it through `WebSocket::get`, although every call only needs `&WebSocket`
(each half is behind its own lock, and every field is `Sync`, which is
checked at compile time there). `Option<&WebSocket>` in the signatures would
be sound, would remove those `unsafe` blocks and would not change the ABI. It
was left raw to stay uniform with `ConnectionHandle`, which must stay raw
(`security/ffi.md`, "What stays raw, and why"). Converting it is a safe,
local change whenever that uniformity is judged less important.
