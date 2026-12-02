"""A Handler, a function handler and the Client shorthands, on the wire.

Every server here listens on a kernel-chosen plaintext TCP port. What a
request or a response must look like is taken from the RFC that says so,
and where the bytes on the wire are the question they are read off a plain
socket rather than through the library's own client.
"""

import asyncio
import json
import pathlib

from typing import Any, Dict, List, Optional, Tuple

import pytest

import soyokaze
from soyokaze import Client, ClientConfig, CloseCode, Handler, HTMLResponse, JSONResponse, Method, Opcode, PlainTextResponse, Port, Request, Response, Server, ServerHandle, Version, WebSocketConnection
from soyokaze.websocket import Handshake

PATIENCE: float = 5.0
"""How long, in seconds, a step that should be prompt may take."""

async def serve(handler: Any) -> Tuple[ServerHandle, str]:
    """``handler`` served on a kernel-chosen port, and the origin to reach it by."""
    handle = await Server().serve(handler, [Port.TCP(0)])
    return handle, f"http://127.0.0.1:{handle.port}"

async def exchange(port: int, request: bytes) -> bytes:
    """Sends ``request`` over a plain socket and reads until the server closes."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(request)
        await writer.drain()
        return await asyncio.wait_for(reader.read(), PATIENCE)
    finally:
        writer.close()

def head_of(response: bytes) -> Tuple[str, List[str]]:
    """The status line and the field lines of a raw HTTP/1.1 response."""
    head = response.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    status, *fields = head.split("\r\n")
    return status, fields

# ---------------------------------------------------------------- on_request

async def test_a_handler_class_answers_with_an_ordinary_method():
    class Plain(Handler):
        def on_request(self, request: Request) -> Response:
            return PlainTextResponse(f"{request.method.as_str()} {request.path()}")

    handle, origin = await serve(Plain())
    async with handle:
        response = await Client().get(f"{origin}/sync")
        assert response.status_code == 200
        assert await response.text() == "GET /sync"

async def test_a_handler_class_answers_with_a_coroutine():
    class Waiting(Handler):
        async def on_request(self, request: Request) -> Response:
            await asyncio.sleep(0)
            return JSONResponse({"path": request.path(), "q": request.param("q")})

    handle, origin = await serve(Waiting())
    async with handle:
        response = await Client().get(f"{origin}/async?q=a+b")
        assert await response.json() == {"path": "/async", "q": "a b"}
        assert response.headers.get("content-type") == "application/json"

async def test_the_handler_sees_the_request_as_it_was_sent():
    seen: Dict[str, Any] = {}

    async def record(request: Request) -> Response:
        seen["request"] = request
        seen["body"] = await request.bytes()
        return Response(204)

    handle, origin = await serve(record)
    async with handle:
        request = Request(Method.POST, f"{origin}/submit?x=1", body=b"\x00payload").with_header("X-Probe", "Sent")
        response = await Client().send(request)
        assert response.status_code == 204
        # RFC 9110 §15.3.5: a 204 has no content.
        assert await response.bytes() == b""

    received: Request = seen["request"]
    assert received.method == Method.POST
    assert received.path() == "/submit" and received.query() == "x=1"
    assert received.version == Version.V1_1
    assert received.headers.get("x-probe") == "Sent", "the value arrives exactly as written"
    assert seen["body"] == b"\x00payload"
    assert received.client is not None
    host, port = received.client.rsplit(":", 1)
    # A dual-stack listener sees an IPv4 peer as its IPv4-mapped IPv6
    # address (RFC 4291 §2.5.5.2), written in brackets as RFC 3986 §3.2.2 does.
    assert host in ("127.0.0.1", "[::ffff:127.0.0.1]"), received.client
    assert port.isdigit()

async def test_a_handler_that_raises_is_answered_with_a_500(capsys: pytest.CaptureFixture):
    class Broken(Handler):
        async def on_request(self, request: Request) -> Response:
            raise RuntimeError("secret detail")

    handle, origin = await serve(Broken())
    async with handle:
        response = await Client().get(f"{origin}/")
        # RFC 9110 §15.6.1.
        assert response.status_code == 500
        assert b"secret detail" not in await response.bytes(), "the error text must not reach the peer"
    assert "secret detail" in capsys.readouterr().err

async def test_a_handler_that_returns_no_response_is_answered_with_a_500(capsys: pytest.CaptureFixture):
    answers: List[Any] = ["a string", None, 200, soyokaze.Message.response(200, soyokaze.Version.V1_1)]

    def wrong(request: Request) -> Any:
        return answers[int(request.param("index") or 0)]

    handle, origin = await serve(wrong)
    async with handle:
        client = Client()
        for index in range(len(answers)):
            response = await client.get(f"{origin}/?index={index}")
            assert response.status_code == 500, repr(answers[index])
    capsys.readouterr()

async def test_a_function_that_is_not_a_handler_is_refused():
    with pytest.raises(soyokaze.InvalidError):
        await Server().serve(42, [Port.TCP(0)])

async def test_the_response_goes_out_in_the_version_of_the_request():
    """RFC 9110 §6.2: a response is framed in the version the connection
    speaks, whatever version the handler's Response was built with."""

    def answer(request: Request) -> Response:
        return Response(200, version=Version.V2_0, body=b"ok")

    handle, origin = await serve(answer)
    async with handle:
        raw = await exchange(handle.port, b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        status, _ = head_of(raw)
        assert status.startswith("HTTP/1.1 200"), status

        response = await Client().get(f"{origin}/")
        assert response.version == Version.V1_1

async def test_an_http_1_0_request_is_answered_in_the_highest_1_x_version_the_server_speaks():
    """RFC 9110 §2.5: a server SHOULD send a response version equal to the
    highest version it conforms to whose major version is no greater than the
    request's — HTTP/1.1 for an HTTP/1.0 request."""

    def answer(request: Request) -> Response:
        return PlainTextResponse("ok")

    handle, _ = await serve(answer)
    async with handle:
        raw = await exchange(handle.port, b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
        status, _ = head_of(raw)
        assert status.startswith("HTTP/1.1 200"), status

async def test_a_field_value_with_a_line_break_never_splits_the_response():
    """RFC 9110 §5.5: CR and LF are not allowed in a field value, and RFC 9112
    §2.2 makes a bare line break a field boundary, so letting one through
    would let a handler's input inject fields of its own."""

    def answer(request: Request) -> Response:
        return PlainTextResponse("ok").with_header("x-echo", "a\r\nset-cookie: injected=1")

    handle, _ = await serve(answer)
    async with handle:
        raw = await exchange(handle.port, b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        _, fields = head_of(raw)
        assert not any(line.lower().startswith("set-cookie") for line in fields), raw
        assert b"\r\nset-cookie: injected=1" not in raw.lower(), raw

async def test_a_handler_may_answer_with_any_ready_made_response():
    class Pages(Handler):
        def on_request(self, request: Request) -> Response:
            if request.path() == "/html":
                return HTMLResponse("<p>x</p>")
            return soyokaze.RedirectResponse("/html").with_status_code(308)

    handle, origin = await serve(Pages())
    async with handle:
        client = Client()
        redirect = await client.get(f"{origin}/old")
        assert redirect.status_code == 308, "redirects are not followed"
        assert redirect.headers.get("location") == "/html"

        page = await client.get(f"{origin}/html")
        assert page.headers.get("content-type") == "text/html; charset=utf-8"
        assert await page.text() == "<p>x</p>"

# ---------------------------------------------------------------- Client

async def test_send_carries_the_method_headers_and_body_and_returns_a_response(tmp_path: pathlib.Path):
    seen: List[Tuple[Method, str, bytes, Optional[str]]] = []

    async def record(request: Request) -> Response:
        seen.append((request.method, request.target, await request.bytes(), request.headers.get("x-a")))
        return PlainTextResponse("done").with_status_code(201)

    path = tmp_path / "upload"
    path.write_bytes(b"from a file")

    handle, origin = await serve(record)
    async with handle:
        client = Client()
        response = await client.send(Request("PUT", f"{origin}/item?id=1", headers={"x-a": "1"}, body=path))

        assert isinstance(response, Response)
        assert response.status_code == 201 and response.reason() == "Created"
        assert await response.text() == "done"
        assert response.headers.get("content-type") == "text/plain; charset=utf-8"

    # RFC 9112 §3.2.1: a request to an origin server carries the origin-form.
    assert seen == [(Method.PUT, "/item?id=1", b"from a file", "1")]

async def test_every_shorthand_sends_its_own_method():
    seen: List[Tuple[Method, bytes]] = []

    async def record(request: Request) -> Response:
        seen.append((request.method, await request.bytes()))
        return PlainTextResponse(request.method.as_str())

    handle, origin = await serve(record)
    async with handle:
        client = Client()
        calls = [
            (client.get(f"{origin}/"), Method.GET, b""),
            (client.head(f"{origin}/"), Method.HEAD, b""),
            (client.post(f"{origin}/", b"post"), Method.POST, b"post"),
            (client.put(f"{origin}/", "put"), Method.PUT, b"put"),
            (client.patch(f"{origin}/", b"patch"), Method.PATCH, b"patch"),
            (client.delete(f"{origin}/"), Method.DELETE, b""),
            (client.options(f"{origin}/"), Method.OPTIONS, b""),
        ]
        for call, method, body in calls:
            response = await call
            assert isinstance(response, Response) and response.is_success(), method
            # RFC 9110 §9.3.2: the response to HEAD has no content.
            expected = b"" if method == Method.HEAD else method.as_str().encode()
            assert await response.bytes() == expected, method
            assert seen[-1] == (method, body)

async def test_a_post_of_json_round_trips():
    async def double(request: Request) -> Response:
        return JSONResponse([value * 2 for value in await request.json()])

    handle, origin = await serve(double)
    async with handle:
        response = await Client().post(f"{origin}/", json.dumps([1, 2, 3]))
        assert await response.json() == [2, 4, 6]

# ---------------------------------------------------------------- WebSockets

class Echo(Handler):
    """Echoes WebSocket messages with ``read`` and ``write``; plain requests get 404."""

    def __init__(self) -> None:
        self.requests: List[Request] = []
        self.upgrades: List[Request] = []

    async def on_request(self, request: Request) -> Response:
        self.requests.append(request)
        return Response(404)

    async def accept_websocket(self, request: Request) -> bool:
        return request.path() == "/echo"

    async def on_websocket(self, websocket: WebSocketConnection, request: Request) -> None:
        self.upgrades.append(request)
        while (message := await websocket.read()) is not None:
            await websocket.write(message)

async def test_a_websocket_reads_and_writes_text_as_str_and_binary_as_bytes():
    """RFC 6455 §5.6: a text frame carries UTF-8, a binary one any octets."""
    handler = Echo()
    handle, _ = await serve(handler)
    async with handle:
        socket = await Client().websocket(f"ws://127.0.0.1:{handle.port}/echo?room=1")

        for message in ["hello", "あ\U0001F600", "", b"\x00\xff\x10", b""]:
            await asyncio.wait_for(socket.write(message), PATIENCE)
            back = await asyncio.wait_for(socket.read(), PATIENCE)
            assert back == message and type(back) is type(message), repr(message)

        await asyncio.wait_for(socket.close(CloseCode.NORMAL, ""), PATIENCE)

    assert len(handler.upgrades) == 1, "on_websocket is handed the request that asked for the upgrade"
    upgrade = handler.upgrades[0]
    assert upgrade.path() == "/echo" and upgrade.param("room") == "1"
    assert upgrade.is_websocket()
    # RFC 6455 §4.1: the opening handshake carries a key and version 13.
    assert upgrade.headers.get("sec-websocket-version") == "13"
    assert upgrade.headers.contains("sec-websocket-key")
    assert handler.requests == [], "an accepted upgrade never reaches on_request"

async def test_a_read_returns_none_once_the_peer_has_closed():
    class CloseAtOnce(Handler):
        def on_request(self, request: Request) -> Response:
            return Response(404)

        def accept_websocket(self, request: Request) -> bool:
            return True

        async def on_websocket(self, websocket: WebSocketConnection, request: Request) -> None:
            await websocket.write("bye")
            await websocket.close(CloseCode.NORMAL, "")

    handle, _ = await serve(CloseAtOnce())
    async with handle:
        socket = await Client().websocket(f"ws://127.0.0.1:{handle.port}/")
        assert await asyncio.wait_for(socket.read(), PATIENCE) == "bye"
        assert await asyncio.wait_for(socket.read(), PATIENCE) is None, "the close reads as None"
        assert await asyncio.wait_for(socket.read(), PATIENCE) is None, "and keeps reading as None"

async def test_a_read_on_the_server_returns_none_once_the_client_has_closed():
    ended = asyncio.Event()
    heard: List[Any] = []

    class Listen(Handler):
        def on_request(self, request: Request) -> Response:
            return Response(404)

        def accept_websocket(self, request: Request) -> bool:
            return True

        async def on_websocket(self, websocket: WebSocketConnection, request: Request) -> None:
            while True:
                message = await websocket.read()
                heard.append(message)
                if message is None:
                    break
            ended.set()

    handle, _ = await serve(Listen())
    async with handle:
        socket = await Client().websocket(f"ws://127.0.0.1:{handle.port}/")
        await socket.write(b"one")
        await asyncio.wait_for(socket.close(CloseCode.NORMAL, ""), PATIENCE)
        await asyncio.wait_for(ended.wait(), PATIENCE)

    assert heard == [b"one", None]

async def test_a_refused_upgrade_reaches_on_request_and_the_client_is_told():
    handler = Echo()
    handle, _ = await serve(handler)
    async with handle:
        with pytest.raises(soyokaze.Error):
            await Client().websocket(f"ws://127.0.0.1:{handle.port}/elsewhere")

    assert handler.upgrades == []
    assert len(handler.requests) == 1, "a refused upgrade is an ordinary request"
    assert handler.requests[0].path() == "/elsewhere"
    assert handler.requests[0].is_websocket()

async def test_a_handler_accepts_no_websocket_unless_it_says_so():
    seen: List[Request] = []

    class Default(Handler):
        def on_request(self, request: Request) -> Response:
            seen.append(request)
            return Response(400)

    handle, _ = await serve(Default())
    async with handle:
        with pytest.raises(soyokaze.Error):
            await Client().websocket(f"ws://127.0.0.1:{handle.port}/")
    assert len(seen) == 1 and seen[0].is_websocket()

async def test_a_function_handler_accepts_no_websocket():
    seen: List[Request] = []

    async def plain(request: Request) -> Response:
        seen.append(request)
        return PlainTextResponse("no").with_status_code(400)

    handle, _ = await serve(plain)
    async with handle:
        with pytest.raises(soyokaze.Error):
            await Client().websocket(f"ws://127.0.0.1:{handle.port}/")
    assert len(seen) == 1 and seen[0].is_websocket()

async def test_accept_websocket_is_where_the_origin_is_checked():
    """RFC 6455 §10.2: the server checks Origin to turn cross-site handshakes away."""

    class Guarded(Echo):
        def accept_websocket(self, request: Request) -> bool:
            return Handshake.origin_allowed(request, ["https://app.example"], False)

    handler = Guarded()
    handle, _ = await serve(handler)
    async with handle:
        with pytest.raises(soyokaze.Error):
            await Client().websocket(f"ws://127.0.0.1:{handle.port}/echo")
    assert len(handler.requests) == 1 and handler.upgrades == []

async def test_an_accept_websocket_that_raises_refuses_the_upgrade(capsys: pytest.CaptureFixture):
    class Raising(Echo):
        def accept_websocket(self, request: Request) -> bool:
            raise RuntimeError("deliberate")

    handler = Raising()
    handle, _ = await serve(handler)
    async with handle:
        with pytest.raises(soyokaze.Error):
            await Client().websocket(f"ws://127.0.0.1:{handle.port}/echo")
    assert handler.upgrades == [] and len(handler.requests) == 1
    assert "deliberate" in capsys.readouterr().err

async def test_an_ordinary_on_websocket_runs_and_the_socket_is_closed_after_it():
    seen: List[str] = []

    class Brief(Handler):
        def on_request(self, request: Request) -> Response:
            return Response(404)

        def accept_websocket(self, request: Request) -> bool:
            return True

        def on_websocket(self, websocket: WebSocketConnection, request: Request) -> None:
            seen.append(request.path())

    handle, _ = await serve(Brief())
    async with handle:
        socket = await Client().websocket(f"ws://127.0.0.1:{handle.port}/brief")
        assert await asyncio.wait_for(socket.read(), PATIENCE) is None, "the socket closes once on_websocket returns"
    assert seen == ["/brief"]

async def test_an_accepted_websocket_with_no_on_websocket_is_closed_as_an_internal_error():
    """RFC 6455 §7.4.1: 1011 is an unexpected condition on the server."""

    class Forgetful(Handler):
        def on_request(self, request: Request) -> Response:
            return Response(404)

        def accept_websocket(self, request: Request) -> bool:
            return True

    handle, _ = await serve(Forgetful())
    async with handle:
        socket = await Client().websocket(f"ws://127.0.0.1:{handle.port}/")
        opcode, payload = await asyncio.wait_for(socket.receive_message(), PATIENCE)
        assert opcode == Opcode.CLOSE
        assert payload[:2] == int(CloseCode.INTERNAL_ERROR).to_bytes(2, "big") == (1011).to_bytes(2, "big")
