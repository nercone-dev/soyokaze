"""The vocabulary types, verified against what HTTP itself says of them."""

import pathlib

import pytest

import soyokaze
from soyokaze import Compression, Headers, Message, Method, URL, Version
from soyokaze.codecs.date import Civil, HTTPDate

def test_a_url_is_taken_apart_into_the_pieces_a_request_needs():
    url = URL("https://example.test:8443/a/b?q=1")

    assert url.scheme == "https"
    assert url.host == "example.test"
    assert url.target == "/a/b?q=1"
    assert url.port == 8443
    assert url.is_secure()
    assert url.authority() == "example.test:8443"

def test_a_url_defaults_its_port_and_target_from_the_scheme():
    assert URL("http://example.test").port == 80
    assert URL("https://example.test").port == 443
    assert URL("wss://example.test").port == 443
    assert URL("http://example.test").target == "/"

def test_a_url_that_will_not_parse_raises_an_invalid_error():
    with pytest.raises(soyokaze.InvalidError):
        URL("not a url")

def test_a_request_and_a_response_each_carry_only_what_belongs_to_them():
    request = Message.request(Method.GET, "/index.html", Version.V1_1)
    assert request.is_request() and not request.is_response()
    assert request.method == Method.GET
    assert request.status_code is None
    assert request.target == "/index.html"

    response = Message.response(404, Version.V2_0)
    assert response.is_response() and not response.is_request()
    assert response.status_code == 404
    assert response.method is None
    assert response.target is None
    assert response.version == Version.V2_0

def test_appending_keeps_every_field_and_setting_keeps_one():
    response = Message.response(200, soyokaze.Version.V1_1)
    response.append_header("Set-Cookie", "a=1")
    response.append_header("set-cookie", "b=2")
    assert len(response.headers) == 2, "appending must never fold fields together"
    assert response.header("SET-COOKIE") == "a=1", "names are matched without regard to case"

    response.set_header("set-cookie", "c=3")
    assert list(response.headers) == [("set-cookie", "c=3")], "setting must drop what was there"

    assert response.remove_header("set-cookie")
    assert not response.remove_header("set-cookie"), "removing twice finds nothing"

def test_a_messages_section_is_a_copy_until_it_is_assigned_back():
    message = Message.response(200, soyokaze.Version.V1_1)
    message.append_header("x-a", "1")

    copy = message.headers
    copy.append("x-b", "2")
    assert message.header("x-b") is None, "changing the copy leaves the message as it is"

    message.headers = copy
    assert list(message.headers) == [("x-a", "1"), ("x-b", "2")], "assigning writes every field back, in order"

    message.headers = Headers([("x-c", "3")])
    assert list(message.headers) == [("x-c", "3")], "assigning replaces the section rather than adding to it"

def test_an_absent_field_is_told_apart_from_an_empty_one():
    response = Message.response(200, soyokaze.Version.V1_1)
    response.append_header("x-empty", "")

    assert response.header("x-empty") == ""
    assert response.header("x-missing") is None

def test_trailers_mirror_headers():
    message = Message.response(200, soyokaze.Version.V1_1)
    assert message.trailers is None, "a message with no trailer section says so"

    message.append_trailer("checksum", "abc")
    message.append_trailer("checksum", "def")
    assert list(message.trailers) == [("checksum", "abc"), ("checksum", "def")]
    assert message.trailer("Checksum") == "abc"

    message.set_trailer("checksum", "ghi")
    assert list(message.trailers) == [("checksum", "ghi")]
    assert message.remove_trailer("checksum")
    assert not message.remove_trailer("checksum")
    assert not message.trailers

    message.trailers = Headers([("x-sum", "1"), ("x-sum", "2")])
    assert message.trailers.get_all("x-sum") == ["1", "2"]
    message.trailers = None
    assert not message.trailers, "assigning None clears the trailer section"

async def test_a_body_reads_back_whichever_way_it_was_set(tmp_path):
    message = Message.response(200, soyokaze.Version.V1_1)
    assert message.body_len() is None
    assert await message.body() == b""

    message.set_body(b"octets")
    assert message.body_len() == 6
    assert await message.body() == b"octets"

    message.set_body("text")
    assert await message.body() == b"text"

    path = tmp_path / "payload"
    path.write_bytes(b"from a file")
    message.set_body(pathlib.Path(path))
    assert message.body_len() is None, "a file body has no length until it is read"
    assert await message.body() == b"from a file", "a file body is read on a worker thread, not on the loop"

    message.set_body(pathlib.Path(tmp_path / "missing"))
    with pytest.raises(soyokaze.IOError):
        await message.body()

def test_stream_and_connection_facts_default_to_absent():
    message = Message.response(200, soyokaze.Version.V1_1)
    assert message.stream_id is None
    assert message.connection_id is None
    assert not message.early_data
    assert not message.tls and message.tls_version is None
    assert not message.quic and message.quic_version is None

    message.stream_id = 7
    assert message.stream_id == 7
    message.stream_id = None
    assert message.stream_id is None

    message.secure = True
    assert message.secure

def test_a_consumed_message_refuses_its_sections_too():
    message = Message.request(Method.GET, "/", soyokaze.Version.V1_1)
    message.take()

    with pytest.raises(soyokaze.InvalidError):
        message.headers
    with pytest.raises(soyokaze.InvalidError):
        message.trailers
    with pytest.raises(soyokaze.InvalidError):
        message.append_header("x-late", "1")

def test_a_consumed_message_refuses_further_use():
    message = Message.response(200, soyokaze.Version.V1_1)
    message.take()
    with pytest.raises(soyokaze.InvalidError):
        message.take()

def test_http_date_renders_the_imf_fixdate():
    # RFC 9110 §5.6.7's own example.
    assert HTTPDate.format(784111777) == "Sun, 06 Nov 1994 08:49:37 GMT"
    assert soyokaze.DateCache.format(784111777) == "Sun, 06 Nov 1994 08:49:37 GMT"
    assert HTTPDate.format(0) == "Thu, 01 Jan 1970 00:00:00 GMT"
    assert len(HTTPDate.format(0)) == HTTPDate.LENGTH == 29
    # The year has four digits, so a later time is written as the last one.
    assert HTTPDate.format(253_402_300_799 + 86_400) == "Fri, 31 Dec 9999 23:59:59 GMT"
    with pytest.raises(soyokaze.InvalidError):
        HTTPDate.format(-1)

def test_http_date_names_are_the_grammars():
    # RFC 9110 §5.6.7: day-name and month.
    assert HTTPDate.DAYS == ("Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat")
    assert HTTPDate.MONTHS == ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

def test_a_count_of_days_falls_on_its_gregorian_date():
    assert Civil.from_days(0) == Civil(1970, 1, 1, 0, 0, 0)
    assert Civil.from_days(784111777 // 86_400) == Civil(1994, 11, 6, 0, 0, 0)
    assert Civil.from_days(11_016) == Civil(2000, 2, 29, 0, 0, 0), "2000 is a leap year: a multiple of 400"
    assert Civil.from_days(-1) == Civil(1969, 12, 31, 0, 0, 0)
    assert Civil.from_days(-719_528) == Civil(0, 1, 1, 0, 0, 0), "year 0 is 1 BC, astronomically numbered"

def test_the_date_cache_writes_the_current_time():
    cache = soyokaze.DateCache()
    now = cache.now()
    assert now is not None, "a working clock gives a date"
    assert len(now) == HTTPDate.LENGTH and now.endswith(" GMT")
    assert now[:3] in HTTPDate.DAYS

def test_every_role_carries_the_number_the_c_abi_gives_it():
    assert (soyokaze.Role.USER_AGENT, soyokaze.Role.ORIGIN) == (0, 1)
    assert (soyokaze.Role.PROXY, soyokaze.Role.GATEWAY, soyokaze.Role.TUNNEL) == (2, 3, 4)

    assert soyokaze.Role.USER_AGENT.is_client() and soyokaze.Role.PROXY.is_client()
    assert soyokaze.Role.ORIGIN.is_server() and soyokaze.Role.GATEWAY.is_server()

    assert not soyokaze.Role.TUNNEL.is_client(), "a tunnel originates nothing"
    assert not soyokaze.Role.TUNNEL.is_server(), "a tunnel answers nothing either"

def test_a_message_that_crossed_nothing_reports_no_transport_underneath():
    message = Message.response(200, soyokaze.Version.V1_1)

    assert message.tls is False
    assert message.tls_version is None
    assert message.tls_group is None
    assert message.tls_cipher is None
    assert message.quic is False
    assert message.quic_version is None
    assert message.early_data is False

def test_a_failure_that_names_no_stream_leaves_its_stream_fields_unset():
    with pytest.raises(soyokaze.InvalidError) as raised:
        URL("not a url")

    assert raised.value.status == soyokaze.errors.Status.INVALID
    assert raised.value.id is None, "a failure that took the whole connection names no stream"
    assert raised.value.code is None, "and carries no code to reset one with"

def test_a_message_the_caller_built_has_crossed_nothing():
    message = Message.request(Method.GET, "/", soyokaze.Version.V1_1)

    assert message.client is None, "a message you built has no access source"
    assert message.compression is None, "a message you built is coded in nothing"
    assert not message.is_compressed()
    assert message.accepted() is None

def test_a_message_reports_the_coding_its_body_will_go_out_in():
    message = Message.response(200, soyokaze.Version.V1_1)

    message.compression = Compression.BROTLI
    assert message.compression is Compression.BROTLI

    message.compression = None
    assert message.compression is None

    # Judged from Content-Encoding alone: RFC 9110 §8.4 gives nothing else the
    # job of saying a representation is coded.
    message.append_header("content-encoding", "gzip")
    assert message.is_compressed()

    message.append_header("accept-encoding", "br, gzip")
    assert message.accepted() is Compression.BROTLI

def test_a_body_round_trips_through_a_coding():
    body = b"a" * 4096

    for coding in Compression.codings():
        message = Message.response(200, soyokaze.Version.V1_1)
        message.set_body(body)
        message.compression = coding
        message.compress()

        assert message.is_compressed()
        assert message.header("content-encoding") == coding.as_str()
        assert message.body_len() < len(body), f"{coding} did not shrink a compressible body"

        message.decompress(1 << 20)

        assert not message.is_compressed()
        assert message.header("content-encoding") is None
        assert message.compression is coding, "the message must say what came off the body"
        assert message.body_inline() == body

def test_an_automatic_coding_needs_something_to_settle_against():
    message = Message.response(200, soyokaze.Version.V1_1)
    message.set_body(b"a" * 4096)
    message.compression = Compression.AUTO

    message.compress()
    assert not message.is_compressed(), "a client has nothing to settle Auto against"
    assert message.compression is None

    message.compression = Compression.AUTO
    message.compress(Compression.ZSTD)

    assert message.compression is Compression.ZSTD
    # RFC 9110 §12.5.5: a response that varies on Accept-Encoding must say so.
    assert message.header("vary") == "Accept-Encoding"

def test_a_body_past_the_decoded_ceiling_is_refused():
    message = Message.response(200, soyokaze.Version.V1_1)
    message.set_body(Compression.GZIP.encode(bytes(1024 * 1024)))
    message.append_header("content-encoding", "gzip")

    with pytest.raises(soyokaze.LimitError):
        message.decompress(1024)

def test_a_coding_the_library_does_not_implement_leaves_the_body_alone():
    for value in ("compress", "gzip, br"):
        message = Message.response(200, soyokaze.Version.V1_1)
        message.set_body(b"opaque octets")
        message.append_header("content-encoding", value)

        message.decompress(1 << 20)

        assert message.is_compressed(), f"{value!r} must leave the body reported as coded"
        assert message.compression is None
        assert message.body_inline() == b"opaque octets"

async def test_a_file_body_is_read_before_it_is_coded(tmp_path):
    path = tmp_path / "body.txt"
    path.write_bytes(b"a" * 4096)

    message = Message.response(200, soyokaze.Version.V1_1)
    message.set_body(path)
    message.compression = Compression.GZIP

    with pytest.raises(soyokaze.InvalidError):
        message.compress()

    await message.materialize()
    message.compress()

    assert message.is_compressed()
    assert message.body_len() < 4096

def test_a_section_keeps_each_value_as_its_octets():
    # RFC 9110 §5.5: obs-text is allowed in a field value and kept opaque.
    headers = Headers([("x-opaque", b"caf\xe9"), ("x-opaque", "café"), ("x-opaque", b"caf\xe8")])

    assert headers.get_bytes("X-Opaque") == b"caf\xe9"
    assert headers.get_all_bytes("x-opaque") == [b"caf\xe9", "café".encode(), b"caf\xe8"]
    assert list(headers.iter_bytes()) == [("x-opaque", b"caf\xe9"), ("x-opaque", "café".encode()), ("x-opaque", b"caf\xe8")]

def test_a_string_view_has_nothing_to_show_for_a_value_that_is_not_utf_8():
    headers = Headers([("x-opaque", b"caf\xe9"), ("x-opaque", "café")])

    assert headers.get("x-opaque") is None, "the first value is not UTF-8, and a later one does not stand in for it"
    assert headers.get_all("x-opaque") == ["café"]
    assert headers.get_all_utf8("x-opaque") is None
    assert list(headers) == [("x-opaque", "café")]
    with pytest.raises(UnicodeDecodeError):
        headers["x-opaque"]
    with pytest.raises(KeyError):
        headers["x-absent"]

def test_two_sections_differing_in_one_octet_stay_apart():
    first, second = Headers([("x-opaque", b"\xe9")]), Headers([("x-opaque", b"\xe8")])

    assert first.get_bytes("x-opaque") != second.get_bytes("x-opaque")
    assert list(first.iter_bytes()) != list(second.iter_bytes())

def test_a_message_keeps_a_header_value_as_its_octets():
    message = Message.request(Method.GET, "/", Version.V1_1)
    message.headers = Headers([("x-opaque", b"\x80\xff")])

    assert message.header("x-opaque") is None
    assert message.header_bytes("x-opaque") == b"\x80\xff"
    assert message.headers.get_bytes("x-opaque") == b"\x80\xff"

def test_octets_hold_any_octets_and_have_a_string_view_only_when_utf_8():
    from soyokaze import Octets
    from soyokaze.helpers.octets import INLINE

    for value in (b"", b"plain", b"caf\xe9", bytes(range(256)), b"\xff" * INLINE, b"\xff" * (INLINE + 1)):
        octets = Octets.from_slice(value)
        assert octets.as_bytes() == value
        assert octets.len() == len(value)
        assert octets.is_inline() == (len(value) <= INLINE)
        try:
            text = value.decode("utf-8")
        except UnicodeDecodeError:
            text = None
        assert octets.to_str() == text

    assert Octets.from_slice(b"\xe9") != Octets.from_slice(b"\xe8")
    assert Octets.from_slice(b"\xe9") == Octets.from_slice(b"\xe9")
