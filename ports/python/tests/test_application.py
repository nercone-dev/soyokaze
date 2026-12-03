"""The application layer — Headers, Request, Response and the ready-made
responses — verified against the specifications they model.

Everything here is plain Python data, so no server is started; the tests
that put these types on the wire are in ``test_handler.py``.
"""

import json
import pathlib

from typing import Dict, List, Tuple

import pytest

import soyokaze
from soyokaze import FileResponse, HTMLResponse, Headers, JSONResponse, MarkdownResponse, Message, Method, PlainTextResponse, RedirectResponse, Request, Response, SetCookie, Status, TextResponse, Version

def media_type(value: str) -> Tuple[str, Dict[str, str]]:
    """A ``Content-Type`` value taken apart as RFC 9110 §8.3.1 writes it.

    The type and subtype, and the parameter names, are case-insensitive, so
    they come back lowercased; a quoted parameter value is unquoted.
    """
    essence, *parameters = value.split(";")
    named: Dict[str, str] = {}
    for parameter in parameters:
        name, _, argument = parameter.strip().partition("=")
        named[name.lower()] = argument.strip('"')
    return essence.strip().lower(), named

# ---------------------------------------------------------------- Headers

def test_a_section_is_built_from_a_mapping_or_from_pairs_in_order():
    assert list(Headers({"Accept": "*/*", "Host": "a"})) == [("accept", "*/*"), ("host", "a")]
    assert list(Headers([("x-a", "1"), ("X-A", "2"), ("x-b", "3")])) == [("x-a", "1"), ("x-a", "2"), ("x-b", "3")]
    assert Headers().is_empty() and len(Headers()) == 0

def test_get_finds_the_first_field_and_get_all_finds_every_one():
    """RFC 9110 §5.3: fields of one name are a list, in the order received."""
    headers = Headers([("accept", "a"), ("x-other", "o"), ("Accept", "b")])

    assert headers.get("ACCEPT") == "a"
    assert headers.get_all("accept") == ["a", "b"]
    assert headers.get("missing") is None
    assert headers.get_all("missing") == []

def test_a_field_value_keeps_its_case_and_an_empty_one_is_not_an_absent_one():
    """RFC 9110 §5.5: a field value is opaque here, and may be empty."""
    headers = Headers([("x-token", "AbC"), ("x-empty", "")])

    assert headers.get("x-token") == "AbC"
    assert headers.get("x-empty") == "" and headers.contains("x-empty")
    assert headers.get("x-missing") is None and not headers.contains("x-missing")

def test_set_replaces_every_field_of_the_name_and_puts_the_new_one_last():
    headers = Headers([("x-a", "1"), ("x-b", "2"), ("x-a", "3")])
    headers.set("X-A", "4")

    assert list(headers) == [("x-b", "2"), ("x-a", "4")]

def test_append_keeps_what_was_there_and_never_folds():
    """RFC 6265bis §3: Set-Cookie fields must never be folded into one."""
    headers = Headers()
    headers.append("Set-Cookie", "a=1")
    headers.append("set-cookie", "b=2")

    assert headers.len() == 2
    assert headers.get_all("set-cookie") == ["a=1", "b=2"]

def test_remove_drops_every_field_of_the_name_and_says_whether_there_were_any():
    headers = Headers([("x-a", "1"), ("x-b", "2"), ("x-a", "3")])

    assert headers.remove("X-A") is True
    assert list(headers) == [("x-b", "2")]
    assert headers.remove("x-a") is False

def test_extend_appends_in_order_from_a_mapping_or_pairs():
    headers = Headers([("x-a", "1")])
    headers.extend([("x-a", "2"), ("X-B", "3")])
    headers.extend({"x-c": "4"})

    assert list(headers) == [("x-a", "1"), ("x-a", "2"), ("x-b", "3"), ("x-c", "4")]

def test_iteration_is_over_a_snapshot_of_the_pairs():
    headers = Headers([("x-a", "1"), ("x-b", "2")])

    seen: List[Tuple[str, str]] = []
    for name, value in headers.iter():
        seen.append((name, value))
        headers.append("x-added", value)

    assert seen == [("x-a", "1"), ("x-b", "2")], "changing a section while iterating it must not change what is iterated"
    assert len(headers) == 4

def test_a_copy_changes_independently():
    original = Headers([("x-a", "1")])
    copy = original.copy()
    copy.set("x-a", "2")
    copy.append("x-b", "3")

    assert list(original) == [("x-a", "1")]
    assert original != copy
    assert original == Headers({"X-A": "1"}), "equal sections hold the same fields in the same order"
    assert Headers([("x-a", "1"), ("x-b", "2")]) != Headers([("x-b", "2"), ("x-a", "1")]), "order between names is kept, so it counts"

def test_the_mapping_operators_follow_the_methods():
    headers = Headers()
    headers["Content-Type"] = "text/plain"
    headers["content-type"] = "text/html"

    assert headers["CONTENT-TYPE"] == "text/html"
    assert len(headers) == 1, "item assignment sets rather than appends"
    assert "content-type" in headers and "Content-Type" in headers
    assert 42 not in headers, "only a name can be in a section"

    del headers["content-type"]
    assert "content-type" not in headers

    with pytest.raises(KeyError):
        headers["content-type"]
    with pytest.raises(KeyError):
        del headers["content-type"]

def test_a_section_crosses_into_the_library_and_back_unchanged():
    headers = Headers([("X-A", "1"), ("set-cookie", "a=1"), ("set-cookie", "b=2"), ("x-empty", "")])
    native = headers.build()
    try:
        assert Headers.read(native.peek()) == headers
    finally:
        native.release()

# ---------------------------------------------------------------- Request

def test_a_request_takes_its_method_as_an_enum_or_by_name():
    assert Request("POST", "/").method == Method.POST
    assert Request(Method.PUT, "/").method == Method.PUT
    assert Request(Method.GET, "/").version == Version.V1_1

def test_with_header_and_with_body_change_the_request_and_hand_it_back():
    request = Request(Method.POST, "/")
    same = request.with_header("Accept", "a").with_header("accept", "b").with_body(b"x")

    assert same is request
    assert request.headers.get_all("accept") == ["a", "b"], "with_header appends"
    assert request.body == b"x"

def test_the_path_is_read_out_of_each_form_of_request_target():
    """RFC 9112 §3.2: origin-form, absolute-form, authority-form and asterisk-form."""
    assert Request(Method.GET, "/a/b?c=d").path() == "/a/b"
    assert Request(Method.GET, "/").path() == "/"
    assert Request(Method.GET, "http://example.test/a/b?c").path() == "/a/b"
    # RFC 9110 §4.2.3: an empty path is equivalent to "/".
    assert Request(Method.GET, "http://example.test").path() == "/"
    assert Request(Method.GET, "http://example.test?q").path() == "/"
    assert Request(Method.OPTIONS, "*").path() == "*"
    assert Request(Method.CONNECT, "example.test:443").path() == "", "the authority-form has no path"

def test_the_path_is_not_percent_decoded():
    """RFC 3986 §2.2: an encoded reserved character is not the delimiter it encodes."""
    assert Request(Method.GET, "/a%2Fb").path() == "/a%2Fb"

def test_the_query_is_told_apart_when_absent_and_when_empty():
    """RFC 3986 §3.4: the query follows the first "?", which is not part of it."""
    assert Request(Method.GET, "/a").query() is None
    assert Request(Method.GET, "/a?").query() == ""
    assert Request(Method.GET, "/a?x=1&y=2").query() == "x=1&y=2"
    assert Request(Method.GET, "/a?x=?").query() == "x=?", "only the first ? starts the query"
    assert Request(Method.GET, "http://example.test/a?q=1").query() == "q=1"

def params(query: str) -> List[Tuple[str, str]]:
    """The pairs a request whose query is ``query`` reports."""
    return Request(Method.GET, f"/?{query}").params()

def test_params_are_parsed_as_application_x_www_form_urlencoded():
    """WHATWG URL §5.1, step by step."""
    # Step 1: split on "&"; step 3.1: an empty sequence is skipped.
    assert params("a=1&b=2") == [("a", "1"), ("b", "2")]
    assert params("&&a=1&&") == [("a", "1")]
    assert params("") == []
    # Step 3.2: split on the first "=" only.
    assert params("a=b=c") == [("a", "b=c")]
    # Step 3.3: no "=" means the whole sequence is the name and the value is empty.
    assert params("flag") == [("flag", "")]
    assert params("=v") == [("", "v")]
    # Step 3.4: "+" is a space, replaced before percent-decoding.
    assert params("q=a+b") == [("q", "a b")]
    assert params("q=a%2Bb") == [("q", "a+b")]
    # Step 3.5: percent-decode, then UTF-8 decode without BOM, invalid octets
    # becoming U+FFFD; a "%" not followed by two hex digits stays as it is.
    assert params("q=%E3%81%82&%41=%20") == [("q", "あ"), ("A", " ")]
    assert params("q=%FF") == [("q", "�")]
    assert params("q=%zz&r=%4") == [("q", "%zz"), ("r", "%4")]
    assert params("q=%EF%BB%BFx") == [("q", "﻿x")], "a BOM is kept, not stripped"
    # Every pair is kept, in order, repeats included.
    assert params("a=1&a=2") == [("a", "1"), ("a", "2")]

def test_a_single_param_is_the_first_of_its_name_decoded():
    request = Request(Method.GET, "/search?q=one+two&q=three&empty=")

    assert request.param("q") == "one two"
    assert request.param("empty") == ""
    assert request.param("missing") is None
    assert Request(Method.GET, "/").param("q") is None

def test_cookies_are_read_from_every_cookie_field():
    """RFC 9113 §8.2.3 and RFC 9114 §4.2.1 let the Cookie field be split, and
    the pieces are joined back with "; " before use."""
    request = Request(Method.GET, "/", headers=[("cookie", "a=1; b=2"), ("cookie", "c=3")])
    cookies = request.cookies()

    assert cookies.pairs() == [("a", "1"), ("b", "2"), ("c", "3")]
    assert cookies.get("b") == "2"
    assert Request(Method.GET, "/").cookies().pairs() == []

def websocket(method: Method, version: Version, *fields: Tuple[str, str]) -> bool:
    """Whether a request built of these parts asks for a WebSocket."""
    return Request(method, "/chat", version=version, headers=list(fields)).is_websocket()

def test_an_http_1_1_upgrade_asks_for_a_websocket():
    """RFC 6455 §4.1 and §4.2.1: a GET, HTTP/1.1, an Upgrade field holding
    "websocket" and a Connection field holding "Upgrade", both matched
    without regard to case."""
    assert websocket(Method.GET, Version.V1_1, ("upgrade", "websocket"), ("connection", "Upgrade"))
    assert websocket(Method.GET, Version.V1_1, ("upgrade", "WebSocket"), ("connection", "upgrade"))
    # RFC 9110 §7.6.1: Connection is a list of options.
    assert websocket(Method.GET, Version.V1_1, ("upgrade", "websocket"), ("connection", "keep-alive, Upgrade"))
    assert websocket(Method.GET, Version.V1_1, ("upgrade", "websocket"), ("connection", "keep-alive"), ("connection", "upgrade"))

    assert not websocket(Method.POST, Version.V1_1, ("upgrade", "websocket"), ("connection", "upgrade")), "the method must be GET"
    assert not websocket(Method.GET, Version.V1_1, ("connection", "upgrade")), "Upgrade must name websocket"
    assert not websocket(Method.GET, Version.V1_1, ("upgrade", "h2c"), ("connection", "upgrade"))
    assert not websocket(Method.GET, Version.V1_1, ("upgrade", "websocket")), "Connection must carry the upgrade option"
    assert not websocket(Method.GET, Version.V1_0, ("upgrade", "websocket"), ("connection", "upgrade")), "the version must be at least 1.1"

def test_an_extended_connect_asks_for_a_websocket_over_http_2_and_http_3():
    """RFC 8441 §4 and RFC 9220 §3: a CONNECT whose :protocol is "websocket"."""
    for version in (Version.V2_0, Version.V3_0):
        assert websocket(Method.CONNECT, version, (":protocol", "websocket"))
        assert not websocket(Method.CONNECT, version), "a plain CONNECT is a tunnel, not a WebSocket"
        # RFC 9113 §8.6: the HTTP/1.1 Upgrade mechanism does not exist here.
        assert not websocket(Method.GET, version, ("upgrade", "websocket"), ("connection", "upgrade"))

async def test_a_request_body_reads_back_whichever_form_it_was_given_in(tmp_path: pathlib.Path):
    assert await Request(Method.GET, "/").bytes() == b""
    assert await Request(Method.GET, "/").text() == ""
    assert await Request(Method.POST, "/", body=b"\x00\x01").bytes() == b"\x00\x01"
    assert await Request(Method.POST, "/", body="あ").bytes() == "あ".encode("utf-8")
    assert await Request(Method.POST, "/", body="あ".encode("utf-8")).text() == "あ"

    path = tmp_path / "body.json"
    path.write_bytes(json.dumps({"k": ["あ", 1, None]}, ensure_ascii=False).encode("utf-8"))
    request = Request(Method.POST, "/", body=path)
    assert await request.bytes() == path.read_bytes()
    # RFC 8259 §8.1: JSON exchanged between systems is UTF-8.
    assert await request.json() == {"k": ["あ", 1, None]}

def test_a_request_is_read_out_of_the_message_that_carries_it():
    message = Message.request(Method.POST, "/a?b=c", Version.V2_0)
    message.append_header("x-a", "1")
    message.append_header("x-a", "2")
    message.set_body(b"payload")
    message.append_trailer("x-sum", "9")

    request = Request.from_message(message)

    assert (request.method, request.target, request.version) == (Method.POST, "/a?b=c", Version.V2_0)
    assert request.headers.get_all("x-a") == ["1", "2"]
    assert request.body == b"payload"
    assert request.trailers is not None and request.trailers.get("x-sum") == "9"
    assert request.client is None, "a message built here crossed no connection"
    assert message.header("x-a") == "1", "the message is read, not consumed"

def test_a_text_and_a_file_body_keep_their_form_across_a_message(tmp_path: pathlib.Path):
    message = Message.from_request(Request(Method.POST, "/", body="text"))
    assert Request.from_message(message).body == "text"

    path = tmp_path / "file"
    message = Message.from_request(Request(Method.POST, "/", body=path))
    assert Request.from_message(message).body == path, "a file body stays a path until it is sent"

def test_a_request_round_trips_through_a_message():
    request = Request(Method.PUT, "/x", headers={"X-A": "1"}, body=b"b", version=Version.V3_0, trailers=Headers([("x-t", "2")]))
    back = Request.from_message(Message.from_request(request))

    assert (back.method, back.target, back.version, back.body) == (Method.PUT, "/x", Version.V3_0, b"b")
    assert back.headers == request.headers
    assert back.trailers == request.trailers

def test_a_response_message_is_not_a_request():
    with pytest.raises(soyokaze.InvalidError):
        Request.from_message(Message.response(200, soyokaze.Version.V1_1))

# ---------------------------------------------------------------- Response

def test_a_response_is_a_200_with_nothing_in_it_by_default():
    response = Response(200)

    assert response.status_code == 200
    assert response.headers.is_empty()
    assert response.body is None and response.trailers is None and response.compression is None

def test_the_with_methods_change_the_response_and_hand_it_back():
    response = Response(200)
    same = response.with_status_code(404).with_header("X-A", "1").with_header("x-a", "2").with_body("gone").with_compression(soyokaze.Compression.GZIP)

    assert same is response
    assert response.status_code == 404
    assert response.headers.get_all("x-a") == ["1", "2"], "with_header appends"
    assert response.body == "gone"
    assert response.compression is soyokaze.Compression.GZIP

def test_a_status_code_falls_into_the_class_its_first_digit_names():
    """RFC 9110 §15: the first digit is the class, and 100..599 is the range."""
    classes = {
        "is_informational": range(100, 200),
        "is_success": range(200, 300),
        "is_redirection": range(300, 400),
        "is_client_error": range(400, 500),
        "is_server_error": range(500, 600),
    }
    for code in (100, 101, 199, 200, 204, 299, 300, 308, 399, 400, 404, 499, 500, 503, 599):
        response = Response(code)
        for method, members in classes.items():
            assert getattr(response, method)() == (code in members), f"{code} {method}"

    for code in (99, 600):
        response = Response(code)
        assert not any(getattr(response, method)() for method in classes), f"{code} is outside every class"

REASONS: Dict[int, str] = {
    # RFC 9110 §15.2 to §15.6.
    100: "Continue", 101: "Switching Protocols",
    200: "OK", 201: "Created", 202: "Accepted", 203: "Non-Authoritative Information", 204: "No Content", 205: "Reset Content", 206: "Partial Content",
    300: "Multiple Choices", 301: "Moved Permanently", 302: "Found", 303: "See Other", 304: "Not Modified", 305: "Use Proxy", 307: "Temporary Redirect", 308: "Permanent Redirect",
    400: "Bad Request", 401: "Unauthorized", 402: "Payment Required", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 406: "Not Acceptable",
    407: "Proxy Authentication Required", 408: "Request Timeout", 409: "Conflict", 410: "Gone", 411: "Length Required", 412: "Precondition Failed",
    413: "Content Too Large", 414: "URI Too Long", 415: "Unsupported Media Type", 416: "Range Not Satisfiable", 417: "Expectation Failed",
    421: "Misdirected Request", 422: "Unprocessable Content", 426: "Upgrade Required",
    500: "Internal Server Error", 501: "Not Implemented", 502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout", 505: "HTTP Version Not Supported",
    # RFC 8297 §2, RFC 8470 §5.2, RFC 6585 §3 to §6, RFC 7725 §3.
    103: "Early Hints", 425: "Too Early", 428: "Precondition Required", 429: "Too Many Requests", 431: "Request Header Fields Too Large",
    511: "Network Authentication Required", 451: "Unavailable For Legal Reasons",
}

def test_every_registered_status_code_has_the_reason_phrase_its_rfc_gives():
    for code, reason in REASONS.items():
        assert Status.reason(code) == reason, code
        assert Response(code).reason() == reason, code

def test_soyokaze_status_is_the_response_vocabulary_and_the_error_status_stays_apart():
    assert soyokaze.Status is soyokaze.responses.Status
    assert soyokaze.errors.Status is not soyokaze.Status

def test_a_cookie_set_on_a_response_is_one_set_cookie_field_each():
    response = Response(200)
    first = SetCookie("a", "1")
    first.path = "/"
    response.set_cookie(first)
    response.set_cookie(SetCookie("b", "2"))

    values = response.headers.get_all("set-cookie")
    assert len(values) == 2, "RFC 6265bis §3: one cookie per Set-Cookie field"
    assert (SetCookie.parse(values[0]).name, SetCookie.parse(values[0]).path) == ("a", "/")
    assert SetCookie.parse(values[1]).value == "2"

def test_a_deleted_cookie_is_sent_expired_under_the_same_name_domain_and_path():
    cookie = SetCookie("sid", "abc")
    cookie.domain = "example.test"
    cookie.path = "/app"

    response = Response(200)
    response.delete_cookie(cookie)
    sent = SetCookie.parse(response.headers.get("set-cookie"))

    # RFC 6265bis §5.6.2: Max-Age of zero or less expires the cookie at once;
    # §5.7: only a cookie of the same name, domain and path replaces it.
    assert sent.max_age is not None and sent.max_age <= 0
    assert (sent.name, sent.domain, sent.path) == ("sid", "example.test", "/app")
    assert cookie.value == "abc", "the cookie passed in is left as it was"

async def test_a_response_body_reads_back_whichever_form_it_was_given_in(tmp_path: pathlib.Path):
    assert await Response(204).bytes() == b""
    assert await Response(200, body=b"\xff").bytes() == b"\xff"
    assert await Response(200, body="あ").bytes() == "あ".encode("utf-8")
    assert await Response(200, body='{"a": [1]}').json() == {"a": [1]}

    path = tmp_path / "body"
    path.write_bytes(b"file")
    assert await Response(200, body=path).text() == "file"

def test_a_response_is_read_out_of_the_message_that_carries_it():
    message = Message.response(404, Version.V2_0)
    message.append_header("x-a", "1")
    message.set_body("missing")

    response = Response.from_message(message)

    assert (response.status_code, response.version, response.body) == (404, Version.V2_0, "missing")
    assert response.headers.get("x-a") == "1"
    assert response.trailers is None

    with pytest.raises(soyokaze.InvalidError):
        Response.from_message(Message.request(Method.GET, "/", soyokaze.Version.V1_1))

def test_a_response_round_trips_through_a_message():
    response = Response(201, headers=[("Location", "/new")], body=b"made", trailers=Headers([("x-t", "1")]))
    back = Response.from_message(Message.from_response(response))

    assert (back.status_code, back.body) == (201, b"made")
    assert back.headers == response.headers
    assert back.trailers == response.trailers

# ---------------------------------------------------------------- ready-made responses

def test_a_plain_text_response_is_utf_8_text():
    """RFC 2046 §4.1.3 and RFC 6657 §4: text/plain with its charset named."""
    response = PlainTextResponse("hello")

    assert isinstance(response, Response)
    assert response.status_code == 200
    assert media_type(response.headers["content-type"]) == ("text/plain", {"charset": "utf-8"})
    assert response.body == "hello"
    assert len(response.headers.get_all("content-type")) == 1

def test_an_html_response_is_utf_8_html():
    """RFC 2854 §2 / WHATWG HTML §16.1: text/html, its charset named."""
    response = HTMLResponse("<p>hi</p>")

    assert media_type(response.headers["content-type"]) == ("text/html", {"charset": "utf-8"})
    assert response.body == "<p>hi</p>"

def test_a_markdown_response_names_the_charset_rfc_7763_requires():
    """RFC 7763 §2: charset is a required parameter of text/markdown."""
    response = MarkdownResponse("# title")

    kind, parameters = media_type(response.headers["content-type"])
    assert kind == "text/markdown"
    assert parameters.get("charset", "").lower() == "utf-8"
    assert response.body == "# title"

async def test_a_json_response_is_json_in_utf_8_with_no_charset():
    """RFC 8259 §11: application/json defines no charset parameter; §8.1: the
    text is UTF-8."""
    content = {"name": "あ", "list": [1, 2.5, True, None]}
    response = JSONResponse(content)

    assert media_type(response.headers["content-type"]) == ("application/json", {})
    assert json.loads((await response.bytes()).decode("utf-8")) == content

def test_the_ready_made_responses_take_extra_fields_and_another_status_code_afterwards():
    # The crate's X::new(content) takes no status code; with_status_code sets one.
    for kind, content in ((PlainTextResponse, "x"), (HTMLResponse, "x"), (MarkdownResponse, "x"), (JSONResponse, [])):
        response = kind(content, headers={"x-extra": "1"})

        assert response.status_code == 200, kind.__name__
        assert response.headers.get("x-extra") == "1", kind.__name__
        assert response.headers.contains("content-type"), kind.__name__
        assert response.with_status_code(404).status_code == 404, kind.__name__
        with pytest.raises(TypeError):
            kind(content, 404)  # type: ignore[call-arg]

    with pytest.raises(TypeError):
        RedirectResponse("/elsewhere", 308)  # type: ignore[call-arg]

def test_a_text_response_carries_text_labelled_with_the_media_type_it_is_given():
    # TextResponse::new(content_type, content): a 200 OK whose single
    # Content-Type (RFC 9110 §8.3) is the one given, carrying the text.
    response = TextResponse("text/csv; charset=utf-8", "a,b\n1,2\n")

    assert response.status_code == 200
    assert response.headers.get_all("content-type") == ["text/csv; charset=utf-8"]
    assert response.body == "a,b\n1,2\n"
    assert isinstance(response, Response)

def test_the_named_text_responses_are_text_responses():
    for kind, content, body in ((PlainTextResponse, "x", "x"), (HTMLResponse, "x", "x"), (MarkdownResponse, "x", "x"), (JSONResponse, {"a": 1}, '{"a": 1}')):
        response = kind(content)

        assert isinstance(response, TextResponse), kind.__name__
        assert response.headers.get_all("content-type") == [kind.CONTENT_TYPE], kind.__name__
        assert response.body == body, kind.__name__

def test_a_content_type_given_to_a_text_response_replaces_its_label():
    # Content-Type carries a single value (RFC 9110 §8.3).
    response = TextResponse("text/plain; charset=utf-8", "x", headers={"Content-Type": "text/csv; charset=utf-8", "x-extra": "1"})

    assert response.headers.get_all("content-type") == ["text/csv; charset=utf-8"]
    assert response.headers.get("x-extra") == "1"

async def test_a_file_response_serves_the_file_typed_by_its_extension(tmp_path: pathlib.Path):
    path = tmp_path / "style.css"
    path.write_bytes(b"p{}")
    response = FileResponse(path)

    assert response.status_code == 200
    assert response.body == path, "the body is the path, read only when it is sent"
    assert media_type(response.headers["content-type"])[0] == "text/css"
    assert await response.bytes() == b"p{}"
    assert FileResponse(str(path)).body == path, "a str path is taken as a path, not as text"

def test_a_file_response_names_the_registered_media_type_for_each_extension():
    expected = {
        "index.html": "text/html",        # RFC 2854
        "style.css": "text/css",          # RFC 2318
        "app.js": "text/javascript",      # RFC 9239 §6: the one type to use
        "app.mjs": "text/javascript",     # RFC 9239 §3
        "data.json": "application/json",  # RFC 8259 §11
        "notes.txt": "text/plain",        # RFC 2046 §4.1.3
        "image.png": "image/png",         # RFC 2083
        "image.svg": "image/svg+xml",     # SVG 1.1 Appendix P
        "module.wasm": "application/wasm",
        "doc.pdf": "application/pdf",     # RFC 8118
        "photo.jpg": "image/jpeg",        # RFC 2046 §4.2
    }
    for name, kind in expected.items():
        assert media_type(FileResponse.content_type(name))[0] == kind, name

def test_a_file_of_unknown_type_is_sent_as_an_octet_stream():
    """RFC 2046 §4.5.1: arbitrary binary data is application/octet-stream."""
    assert FileResponse.content_type("blob.unknownextension") == "application/octet-stream"
    assert FileResponse.content_type("noextension") == "application/octet-stream"

def test_a_markdown_file_names_the_charset_rfc_7763_requires():
    """RFC 7763 §2: charset is REQUIRED on text/markdown, whatever served it."""
    kind, parameters = media_type(FileResponse.content_type("readme.md"))

    assert kind == "text/markdown"
    assert "charset" in parameters

def test_a_redirect_names_its_target_in_location():
    """RFC 9110 §10.2.2: the redirect target goes in Location."""
    response = RedirectResponse("/elsewhere")

    # RFC 9110 §15.4.8: 307 keeps the method and body, the safest default.
    assert response.status_code == 307
    assert response.is_redirection()
    assert response.headers.get_all("location") == ["/elsewhere"]
    assert response.body is None

    for code in (301, 302, 303, 308):
        redirect = RedirectResponse("https://example.test/").with_status_code(code)
        assert redirect.status_code == code
        assert redirect.headers["location"] == "https://example.test/"
