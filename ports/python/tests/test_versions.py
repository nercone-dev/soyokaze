"""Each version's wire format, verified against the RFC that defines it."""

import pytest

import soyokaze
from soyokaze import Method, Version
from soyokaze.versions import common, h1, h2, h3, quic

def test_a_varint_uses_the_shortest_of_the_four_rfc_9000_forms():
    assert quic.Varint.len(0) == 1 and quic.Varint.len(63) == 1
    assert quic.Varint.len(64) == 2 and quic.Varint.len(16383) == 2
    assert quic.Varint.len(16384) == 4
    assert quic.Varint.len(1 << 30) == 8

    assert quic.Varint.encode(37) == bytes([0x25])
    assert quic.Varint.encode(15293) == bytes([0x7B, 0xBD])
    assert quic.Varint.encode(494878333) == bytes([0x9D, 0x7F, 0x3E, 0x7D])

    for value in (0, 1, 63, 64, 16383, 16384, 494878333, quic.Varint.MAXIMUM):
        assert quic.Varint.decode(quic.Varint.encode(value)) == (quic.Varint.len(value), value)

def test_quic_numbers_its_streams_two_bits_at_a_time():
    assert quic.QUICStreamID.STEP == 4

    assert quic.QUICStreamID.is_bidi(0) and quic.QUICStreamID.client_initiated(0)
    assert quic.QUICStreamID.is_bidi(1) and not quic.QUICStreamID.client_initiated(1)
    assert quic.QUICStreamID.is_uni(2) and quic.QUICStreamID.client_initiated(2)
    assert quic.QUICStreamID.is_uni(3) and not quic.QUICStreamID.client_initiated(3)

    assert quic.QUICStreamID.first_bidi(soyokaze.Role.USER_AGENT) == 0
    assert quic.QUICStreamID.first_bidi(soyokaze.Role.ORIGIN) == 1
    assert quic.QUICStreamID.first_uni(soyokaze.Role.USER_AGENT) == 2
    assert quic.QUICStreamID.first_uni(soyokaze.Role.ORIGIN) == 3

def test_a_quic_handshake_settles_on_the_version_its_alpn_names():
    assert quic.QUICNegotiated(b"h3", 1).negotiated([Version.V3_0]) == Version.V3_0

    with pytest.raises(soyokaze.VersionError):
        quic.QUICNegotiated(b"h3", 1).negotiated([Version.V1_1]), "an identifier outside the offered versions is refused"

    with pytest.raises(soyokaze.VersionError):
        quic.QUICNegotiated(b"h2", 1).negotiated([Version.V3_0]), "an identifier outside the offered versions is refused"

def test_a_quic_handshake_that_agreed_on_nothing_is_refused():
    """RFC 9001 §8.1: QUIC requires an application protocol by ALPN, so a
    handshake that settled on none is refused rather than taken for HTTP/1.x,
    which does not run over QUIC; so is one that settled on a version that
    does not."""
    with pytest.raises(soyokaze.VersionError):
        quic.QUICNegotiated(b"", 1).negotiated([Version.V3_0])

    with pytest.raises(soyokaze.VersionError):
        quic.QUICNegotiated(b"", 1).negotiated([Version.V3_0, Version.V1_1])

    with pytest.raises(soyokaze.VersionError):
        quic.QUICNegotiated(b"h2", 1).negotiated([Version.V2_0, Version.V3_0])

def test_a_quic_negotiation_keeps_its_alpn_and_version():
    negotiated = quic.QUICNegotiated(b"h3", 0x00000001)
    assert (negotiated.alpn, negotiated.version) == (b"h3", 1)

    with pytest.raises(TypeError):
        quic.QUICNegotiated(b"h3")  # type: ignore[call-arg]

def test_a_quic_connection_reports_tls_1_3_without_a_cipher_suite():
    security = quic.QUICNegotiated(b"h3", 1).security()

    assert security.quic and security.tls and security.secure
    assert security.tls_version == soyokaze.TLSVersion.V1_3
    assert security.tls_cipher is None and security.tls_group is None

def test_pseudo_fields_lead_a_section_and_connection_fields_never_travel():
    assert common.Fields.PSEUDO_REQUEST[:4] == (":method", ":scheme", ":authority", ":path")
    assert common.Fields.PSEUDO_RESPONSE == (":status",)

    for name in ("connection", "keep-alive", "transfer-encoding", "upgrade", "proxy-connection"):
        assert common.Fields.connection_specific(name)

    assert not common.Fields.connection_specific("content-length")
    assert common.Fields.status(200) == "200" and common.Fields.status(404) == "404"

def test_a_message_round_trips_through_the_field_section_it_travels_as():
    request = soyokaze.Message.request(Method.GET, "/a", Version.V2_0)
    request.append_header("host", "example.com")
    request.append_header("connection", "keep-alive")

    with pytest.raises(soyokaze.ProtocolError):
        common.Fields.of(request), "a connection-specific field must never travel above HTTP/1.x"

    request.remove_header("connection")
    section = common.Fields.of(request)
    names = [name for name, value in section]

    assert names[:4] == [":method", ":scheme", ":authority", ":path"]
    assert ("host", "example.com") not in section, "the authority travels as a pseudo-field"

    back = common.Fields.message(section, Version.V2_0)
    assert back.method == Method.GET and back.target == "/a"

def test_a_read_buffer_hands_back_what_was_put_into_it():
    buffer = common.Buffer()
    buffer.extend(b"hello world")

    assert len(buffer) == 11 and not buffer.is_empty()
    assert buffer.take(5) == b"hello"
    assert buffer.as_slice() == b" world"

    buffer.consume(1)
    assert buffer.as_slice() == b"world"

def test_an_http_1_start_line_round_trips():
    request = soyokaze.Message.request(Method.GET, "/a", soyokaze.Version.V1_1)
    assert h1.StartLine.encode(request) == "GET /a HTTP/1.1"

    parsed = h1.StartLine.parse("GET /a HTTP/1.1")
    assert parsed.method == Method.GET and parsed.target == "/a"
    assert parsed.version == Version.V1_1

    response = h1.StartLine.parse("HTTP/1.1 204 No Content")
    assert response.status_code == 204

def test_a_malformed_start_line_earns_the_status_its_fault_calls_for():
    # RFC 9112 §3: a method longer than any implemented SHOULD get 501; one
    # that is not a token makes an invalid request-line, answered 400.
    assert h1.StartLine.error_status("M" * 33 + " / HTTP/1.1") == 501, "a method longer than any held"
    assert h1.StartLine.error_status("BAD(METHOD / HTTP/1.1") == 400, "a method that is not a token"
    assert h1.StartLine.error_status("GET / HTTP/9.9") == 505, "a version this end will not speak"
    assert h1.StartLine.error_status("GET  HTTP/1.1") == 400, "an empty target"
    assert h1.StartLine.error_status("nonsense") == 400

def test_an_http_1_field_is_written_and_read_back():
    assert h1.Field.encode("content-length", "5", soyokaze.HeaderCase.TITLE) == b"Content-Length: 5\r\n"
    assert h1.Field.encode("content-length", "5", soyokaze.HeaderCase.LOWER) == b"content-length: 5\r\n"
    assert h1.Field.parse("Host: example.com") == ("host", "example.com")

    headers = h1.Field.parse_block(b"Host: a\r\nX-B: c\r\n", 8)
    assert list(headers) == [("host", "a"), ("x-b", "c")]

    with pytest.raises(soyokaze.LimitError):
        h1.Field.parse_block(b"Host: a\r\nX-B: c\r\n", 1)

def test_a_field_block_ends_at_the_empty_line():
    searched, fields_end, section_end = h1.Field.block_end(b"Host: a\r\n", 0)
    assert (fields_end, section_end) == (None, None), "an unfinished section must ask for more octets"

    block = b"Host: a\r\n\r\nbody"
    searched, fields_end, section_end = h1.Field.block_end(block, searched)

    assert block[:fields_end] == b"Host: a\r\n"
    assert block[section_end:] == b"body", "the section ends past its blank line"

    assert h1.Field.block_end(b"\r\nbody", 0)[1:] == (0, 2), "a section may hold no fields at all"

def test_a_chunk_carries_its_size_in_hexadecimal():
    assert h1.Chunk.encode(b"abc") == b"3\r\nabc\r\n"
    assert h1.Chunk.encode(b"") == b"0\r\n\r\n"

    assert h1.Chunk.parse_size(b"3\r\nabc\r\n") == (3, 3)
    assert h1.Chunk.parse_size(b"3") is None, "an unfinished header must ask for more octets"

    read, start, end = h1.Chunk.decode(b"3\r\nabc\r\n")
    assert (read, start, end) == (8, 3, 6)

def test_a_body_is_framed_by_what_the_message_says_about_it():
    request = soyokaze.Message.request(Method.POST, "/a", soyokaze.Version.V1_1)
    assert h1.BodyLength.of(request, None) == h1.BodyLength(h1.BodyLength.Kind.NONE)

    request.set_header("content-length", "5")
    framing = h1.BodyLength.of(request, None)
    assert framing.kind == h1.BodyLength.Kind.FIXED and framing.length == 5
    assert framing == h1.BodyLength(h1.BodyLength.Kind.FIXED, 5)
    assert framing != h1.BodyLength(h1.BodyLength.Kind.FIXED, 6), "the crate's Fixed(u64) compares its length too"

    request.remove_header("content-length")
    request.set_header("transfer-encoding", "chunked")
    assert h1.BodyLength.of(request, None).kind == h1.BodyLength.Kind.CHUNKED

    # RFC 9112 §6.1: both framings at once is a request smuggling vector.
    request.set_header("content-length", "5")
    with pytest.raises(soyokaze.ProtocolError):
        h1.BodyLength.of(request, None)

def test_the_one_framing_transfer_coding_is_chunked():
    """RFC 9112 §7: ``chunked`` is the coding that frames a body, the crate's
    ``BodyLength::CHUNKED``; the h1 framing is named ``BodyLength`` as in the
    crate, so nothing in ``h1`` collides with ``soyokaze.BodyKind``."""
    assert h1.BodyLength.CHUNKED == "chunked"
    assert not hasattr(h1, "BodyKind")

def test_a_response_to_head_never_has_a_body_however_it_is_labelled():
    response = soyokaze.Message.response(200, soyokaze.Version.V1_1)
    response.set_header("content-length", "10")

    assert h1.BodyLength.of(response, Method.HEAD).kind == h1.BodyLength.Kind.NONE
    assert h1.BodyLength.of(response, Method.GET).kind == h1.BodyLength.Kind.FIXED

def test_http_1_persistence_flips_between_1_0_and_1_1():
    assert h1.Persistence.keep_alive(None, Version.V1_1)
    assert not h1.Persistence.keep_alive(None, Version.V1_0)

    headers = soyokaze.Headers()
    headers.append("connection", "close")
    assert not h1.Persistence.keep_alive(headers, Version.V1_1)

    headers = soyokaze.Headers()
    headers.append("connection", "keep-alive")
    assert h1.Persistence.keep_alive(headers, Version.V1_0)

def test_the_http_2_preface_is_the_one_rfc_9113_sets():
    assert h2.PREFACE == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

def test_an_http_2_frame_header_is_nine_octets():
    assert h2.FrameHeader.SIZE == 9

    header = h2.FrameHeader(3, h2.FrameType.HEADERS, h2.Flag.END_STREAM, 1)
    encoded = header.encode()

    assert len(encoded) == 9
    assert encoded == bytes.fromhex("000003010100000001")

    length, back = h2.FrameHeader.decode(encoded)
    assert length == 3
    assert (back.kind, back.flags, back.stream_id) == (h2.FrameType.HEADERS, h2.Flag.END_STREAM, 1)

def test_every_http_2_frame_round_trips_through_the_wire():
    frames = [
        h2.Frame.Data(1, True, b"abc"),
        h2.Frame.Headers(1, False, True, b"\x82"),
        h2.Frame.Priority(3, 1, True, 16),
        h2.Frame.RstStream(1, h2.Code.CANCEL),
        h2.Frame.Settings(False, [(h2.Settings.MAX_FRAME_SIZE, 16384)]),
        h2.Frame.Ping(False, b"12345678"),
        h2.Frame.GoAway(7, h2.Code.NO_ERROR, b"bye"),
        h2.Frame.WindowUpdate(0, 1024),
        h2.Frame.Continuation(1, True, b"\x82"),
    ]

    for frame in frames:
        read, back = h2.Frame.parse(frame.encode(), h2.Settings.DEFAULT_MAX_FRAME_SIZE)
        assert back is not None, f"{frame} must decode from what it encoded"
        assert read == len(frame.encode())
        assert back.kind() == frame.kind()
        assert back.stream_id() == frame.stream_id()
        assert back.flags() == frame.flags()

def test_an_http_2_frame_carries_the_fields_its_kind_defines():
    _, data = h2.Frame.parse(h2.Frame.Data(1, True, b"abc").encode(), h2.Settings.DEFAULT_MAX_FRAME_SIZE)
    assert data.bytes() == b"abc" and data.flags() & h2.Flag.END_STREAM

    _, reset = h2.Frame.parse(h2.Frame.RstStream(1, h2.Code.REFUSED_STREAM).encode(), h2.Settings.DEFAULT_MAX_FRAME_SIZE)
    assert reset.error_code() == h2.Code.REFUSED_STREAM

    _, credit = h2.Frame.parse(h2.Frame.WindowUpdate(0, 1024).encode(), h2.Settings.DEFAULT_MAX_FRAME_SIZE)
    assert credit.increment() == 1024

    _, away = h2.Frame.parse(h2.Frame.GoAway(7, h2.Code.NO_ERROR, b"bye").encode(), h2.Settings.DEFAULT_MAX_FRAME_SIZE)
    assert away.other_stream_id() == 7 and away.bytes() == b"bye"

    _, settings = h2.Frame.parse(h2.Frame.Settings(False, [(h2.Settings.MAX_FRAME_SIZE, 16384)]).encode(), h2.Settings.DEFAULT_MAX_FRAME_SIZE)
    assert settings.parameters() == [(h2.Settings.MAX_FRAME_SIZE, 16384)]

def test_an_incomplete_http_2_frame_asks_for_more_octets():
    encoded = h2.Frame.Data(1, False, b"abcdef").encode()
    read, frame = h2.Frame.parse(encoded[:5], h2.Settings.DEFAULT_MAX_FRAME_SIZE)

    assert frame is None and read == 0

def test_http_2_frames_belong_on_a_stream_or_on_the_connection():
    for kind in (h2.FrameType.DATA, h2.FrameType.HEADERS, h2.FrameType.RST_STREAM, h2.FrameType.CONTINUATION):
        assert kind.streamed() is True

    for kind in (h2.FrameType.SETTINGS, h2.FrameType.PING, h2.FrameType.GOAWAY):
        assert kind.streamed() is False

    assert h2.FrameType.WINDOW_UPDATE.streamed() is None

def test_http_2_settings_carry_the_rfc_9113_identifiers_and_defaults():
    assert (h2.Settings.HEADER_TABLE_SIZE, h2.Settings.ENABLE_PUSH) == (0x1, 0x2)
    assert (h2.Settings.MAX_CONCURRENT_STREAMS, h2.Settings.INITIAL_WINDOW_SIZE) == (0x3, 0x4)
    assert (h2.Settings.MAX_FRAME_SIZE, h2.Settings.MAX_HEADER_LIST_SIZE) == (0x5, 0x6)
    assert h2.Settings.ENABLE_CONNECT_PROTOCOL == 0x8

    assert h2.Settings.DEFAULT_INITIAL_WINDOW_SIZE == 65535
    assert h2.Settings.DEFAULT_MAX_FRAME_SIZE == 16384
    assert h2.Settings.MAXIMUM_FRAME_SIZE == 16777215
    assert h2.Settings.MAXIMUM_WINDOW_SIZE == 0x7FFFFFFF

    peer = h2.Settings.peer()
    assert peer.initial_window_size == h2.Settings.DEFAULT_INITIAL_WINDOW_SIZE
    assert peer.max_frame_size == h2.Settings.DEFAULT_MAX_FRAME_SIZE

def test_only_the_window_setting_moves_an_open_streams_window():
    settings = h2.Settings.peer()

    assert settings.apply(h2.Settings.INITIAL_WINDOW_SIZE, 1000) == 1000 - 65535
    assert settings.initial_window_size == 1000
    assert settings.apply(h2.Settings.MAX_FRAME_SIZE, 32768) == 0
    assert settings.apply(0xFF, 1) == 0, "an unknown parameter is accepted and ignored"

    with pytest.raises(soyokaze.ProtocolError):
        settings.apply(h2.Settings.MAX_FRAME_SIZE, 1)

def test_an_http_3_unidirectional_stream_announces_which_kind_it_is():
    assert h3.StreamKind.CONTROL.code() == 0x00
    assert h3.StreamKind.PUSH.code() == 0x01
    assert h3.StreamKind.QPACK_ENCODER.code() == 0x02
    assert h3.StreamKind.QPACK_DECODER.code() == 0x03
    assert h3.StreamKind.REQUEST.code() is None, "a request stream announces nothing"

    assert h3.StreamKind.from_code(0x00) == h3.StreamKind.CONTROL
    assert h3.StreamKind.from_code(0x99) is None

def test_every_http_3_frame_round_trips_through_the_wire():
    frames = [
        h3.Frame.Data(b"abc"),
        h3.Frame.Headers(b"\x00\x00\xd1"),
        h3.Frame.CancelPush(3),
        h3.Frame.Settings([(h3.Settings.QPACK_MAX_TABLE_CAPACITY, 4096)]),
        h3.Frame.PushPromise(3, b"\x00"),
        h3.Frame.GoAway(7),
        h3.Frame.MaxPushID(9),
    ]

    for frame in frames:
        encoded = frame.encode()
        read, back = h3.Frame.parse(encoded)

        assert back is not None, f"{frame} must decode from what it encoded"
        assert read == len(encoded) and back.kind() == frame.kind()

def test_an_http_3_frame_carries_the_fields_its_kind_defines():
    _, data = h3.Frame.parse(h3.Frame.Data(b"abc").encode())
    assert data.bytes() == b"abc" and data.payload_len() == 3

    _, away = h3.Frame.parse(h3.Frame.GoAway(7).encode())
    assert away.id() == 7

    _, settings = h3.Frame.parse(h3.Frame.Settings([(h3.Settings.QPACK_BLOCKED_STREAMS, 16)]).encode())
    assert settings.parameters() == [(h3.Settings.QPACK_BLOCKED_STREAMS, 16)]

def test_http_3_reserves_the_codes_that_would_mean_an_http_2_peer():
    assert set(h3.FrameType.RESERVED) == {0x02, 0x06, 0x08, 0x09}
    assert set(h3.Settings.RESERVED) == {0x00, 0x02, 0x03, 0x04, 0x05}

    settings = h3.Settings.default()
    for reserved in h3.Settings.RESERVED:
        with pytest.raises(soyokaze.ProtocolError):
            settings.apply(reserved, 1)

def test_http_3_settings_carry_the_rfc_9114_identifiers():
    assert h3.Settings.QPACK_MAX_TABLE_CAPACITY == 0x01
    assert h3.Settings.MAX_FIELD_SECTION_SIZE == 0x06
    assert h3.Settings.QPACK_BLOCKED_STREAMS == 0x07
    assert h3.Settings.ENABLE_CONNECT_PROTOCOL == 0x08

    settings = h3.Settings.default()
    settings.apply(h3.Settings.MAX_FIELD_SECTION_SIZE, 8192)
    assert settings.max_field_section_size == 8192
    settings.apply(0xFF, 1)

def test_error_codes_read_back_under_the_names_their_rfcs_give_them():
    assert h2.Code.ENHANCE_YOUR_CALM.name_of() == "ENHANCE_YOUR_CALM"
    assert h2.Code.HTTP_1_1_REQUIRED.name_of() == "HTTP_1_1_REQUIRED"
    assert h3.Code.EXCESSIVE_LOAD.name_of() == "H3_EXCESSIVE_LOAD"
    assert h3.Code.QPACK_DECOMPRESSION_FAILED.name_of() == "QPACK_DECOMPRESSION_FAILED"

def test_each_versions_limits_are_narrowed_from_the_one_set_of_limits():
    limits = soyokaze.Limits(max_header_count=32, max_message_size=1024)

    assert h1.H1Limits.of(limits).max_header_count == 32
    assert h2.H2Limits.of(limits).max_header_count == 32
    assert h3.H3Limits.of(limits).max_header_count == 32

    assert h1.H1Limits.of(limits).max_message_size == 1024
    assert h2.H2Limits.of(limits).max_message_size == 1024
    assert h3.H3Limits.of(limits).max_message_size == 1024

def test_an_http_1_field_section_is_written_one_field_line_each_in_order():
    """RFC 9112 §5: field-line = field-name ":" OWS field-value OWS, each ended by CRLF."""
    headers = soyokaze.Headers([("content-type", "a"), ("x-b", "c"), ("x-b", "d")])

    lines = h1.Field.encode_all(headers, soyokaze.HeaderCase.LOWER)
    assert lines == b"content-type: a\r\nx-b: c\r\nx-b: d\r\n", "repeats are kept as separate lines, in order"

    # RFC 9110 §5.1: names are case-insensitive, so any casing reads back the same.
    titled = h1.Field.encode_all(headers, soyokaze.HeaderCase.TITLE)
    assert [h1.Field.parse(line) for line in titled.split(b"\r\n") if line] == list(headers)

def test_a_list_field_is_searched_for_a_token_without_regard_to_case():
    """RFC 9110 §5.6.1: a list may be split across fields and elements are
    comma-separated; §7.6.1: connection options are case-insensitive."""
    from soyokaze.websocket import Handshake

    def present(*values: str) -> bool:
        return Handshake.token_present(soyokaze.Headers([("connection", value) for value in values]), "connection", "upgrade")

    assert present("keep-alive, Upgrade")
    assert present("keep-alive", "UPGRADE")
    assert present("keep-alive ,upgrade")
    assert not present("upgraded")
    assert not present()

def test_an_http_1_field_line_keeps_obs_text_and_refuses_cr_lf_and_nul():
    # RFC 9110 §5.5: obs-text is allowed and goes out as it is; CR, LF and NUL
    # never are.
    assert h1.Field.encode("x-opaque", b"caf\xe9", soyokaze.HeaderCase.LOWER) == b"x-opaque: caf\xe9\r\n"
    assert h1.Field.parse_bytes(b"X-Opaque: caf\xe9") == ("x-opaque", b"caf\xe9")
    for value in (b"a\rb", b"a\nb", b"a\x00b", b"\xff\r\n"):
        assert h1.Field.encode("x-opaque", value, soyokaze.HeaderCase.LOWER) == b"", f"{value!r} was written"

    headers = h1.Field.parse_block(b"X-Opaque: caf\xe9\r\n", 8)
    assert headers.get_bytes("x-opaque") == b"caf\xe9"
    assert h1.Field.encode_all(headers, soyokaze.HeaderCase.LOWER) == b"x-opaque: caf\xe9\r\n"

def test_obs_text_values_round_trip_through_hpack_and_qpack_and_stay_apart():
    # RFC 7541 §5.2 and RFC 9204 §4.1.2 carry a string literal's octets as
    # they are, so a decoded value is the octets that were sent.
    from soyokaze.codecs import hpack, qpack
    from soyokaze.codecs.fields import HeaderField

    fields = [HeaderField("x-opaque", b"caf\xe9"), HeaderField("x-opaque", b"caf\xe8"), HeaderField("x-opaque", b"\x80" * 40)]
    encoder, decoder = hpack.Encoder(), hpack.Decoder()
    for _ in range(2):
        decoded = decoder.decode(encoder.encode(fields))
        assert [field.value for field in decoded] == [b"caf\xe9", b"caf\xe8", b"\x80" * 40]

    section, _ = qpack.Encoder().encode(0, fields)
    decoded, _ = qpack.Decoder().decode(0, section)
    assert [field.value for field in decoded] == [b"caf\xe9", b"caf\xe8", b"\x80" * 40]
