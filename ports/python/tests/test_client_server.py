"""A client and a server, talking to each other through the bindings.

Everything runs over a kernel-chosen plaintext TCP port, so the tests name
none and need no certificates. Every exchange is awaited, so each test is a
coroutine and the event loop is the one thing all of them share.
"""

import asyncio
import os
import pathlib
import socket
import stat
import sys
import tempfile

import pytest

import soyokaze
from typing import Any, Callable, Dict, List, Optional, Tuple

from soyokaze import Client, ClientConfig, Compression, Handler, Limits, Message, Method, PlainTextResponse, Port, Request, Response, Server, ServerConfig, ServerHandle, ServerLimits, URL, Version

async def echo(request: Request) -> Response:
    """Answers with the request's own target, so the round trip proves the
    request reached the handler intact."""
    response = PlainTextResponse(request.target).with_header("x-answered-by", "python")
    probe = request.headers.get("x-probe")
    if probe is not None:
        response.headers.set("x-probe-echo", probe)
    return response

async def serve(handler: Any = echo, config: Optional[ServerConfig] = None) -> Tuple[Server, ServerHandle, str]:
    """A server on a kernel-chosen port, and the origin to reach it by."""
    server = Server(config)
    handle = await server.serve(handler, [Port.TCP(0)])
    assert handle.port != 0, "a port of zero must report the one the kernel chose"
    return server, handle, f"http://127.0.0.1:{handle.port}"

async def test_a_request_crosses_to_the_handler_and_its_answer_crosses_back():
    server, handle, origin = await serve()
    async with handle:
        client = Client()
        response = await client.send(Request(Method.GET, f"{origin}/hello", headers=[("x-probe", "sent")]))

        assert response.status_code == 200
        assert response.headers.get("x-answered-by") == "python"
        assert response.headers.get("x-probe-echo") == "sent"
        assert await response.bytes() == b"/hello"

async def test_an_obs_text_value_crosses_the_client_and_server_octet_for_octet():
    # RFC 9110 §5.5: obs-text is opaque, so the octets sent are the octets read,
    # in both directions.
    seen: List[Optional[bytes]] = []

    async def reflect(request: Request) -> Response:
        value = request.headers.get_bytes("x-opaque")
        seen.append(value)
        response = PlainTextResponse("ok")
        response.headers.set("x-opaque", value if value is not None else b"")
        return response

    server, handle, origin = await serve(reflect)
    async with handle:
        client = Client()
        for value in (b"caf\xe9", b"caf\xe8", b"\x80\xff \xfe\t\xa0"):
            response = await client.send(Request(Method.GET, f"{origin}/", headers=[("x-opaque", value)]))
            assert response.status_code == 200
            assert response.headers.get_bytes("x-opaque") == value
            assert response.headers.get("x-opaque") is None
    assert seen == [b"caf\xe9", b"caf\xe8", b"\x80\xff \xfe\t\xa0"]

async def test_every_shorthand_reaches_the_server():
    seen = []

    async def record(request: Request) -> Response:
        seen.append((request.method, await request.bytes()))
        return PlainTextResponse("ok")

    server, handle, origin = await serve(record)
    try:
        client = Client()
        answers = [
            await client.get(f"{origin}/"),
            await client.head(f"{origin}/"),
            await client.post(f"{origin}/", b"data"),
            await client.put(f"{origin}/", "text"),
            await client.patch(f"{origin}/", b"patch"),
            await client.delete(f"{origin}/"),
            await client.options(f"{origin}/"),
        ]

        assert [method for method, body in seen] == [Method.GET, Method.HEAD, Method.POST, Method.PUT, Method.PATCH, Method.DELETE, Method.OPTIONS]
        assert seen[2][1] == b"data"
        assert seen[3][1] == b"text", "a str body goes out as its UTF-8 octets"
        assert seen[4][1] == b"patch"
        assert all(isinstance(answer, Response) and answer.status_code == 200 for answer in answers), "every shorthand returns a Response"
        assert await answers[0].text() == "ok"
        # RFC 9110 §9.3.2: the response to HEAD carries no content.
        assert await answers[1].bytes() == b""
    finally:
        await handle.close(5)

async def test_a_plain_handler_is_served_without_ever_reaching_the_loop():
    """A handler that waits for nothing need not be a coroutine function."""

    def synchronous(request: Request) -> Response:
        return PlainTextResponse("plain")

    server, handle, origin = await serve(synchronous)
    try:
        assert await (await Client().get(f"{origin}/")).bytes() == b"plain"
    finally:
        await handle.close(5)

async def test_a_handler_that_raises_answers_with_a_bare_500(capsys):
    async def broken(request: Request) -> Response:
        raise ValueError("deliberate")

    server, handle, origin = await serve(broken)
    try:
        response = await Client().get(f"{origin}/")
        # RFC 9110 §15.6.1: an unexpected condition the server could not get past.
        assert response.status_code == 500
        assert b"deliberate" not in await response.bytes(), "the error text must not reach the peer"
        assert "deliberate" in capsys.readouterr().err, "the traceback must not vanish"
    finally:
        await handle.close(5)

async def test_several_messages_go_over_one_connection():
    server, handle, origin = await serve()
    try:
        client = Client(ClientConfig(secure=False))
        async with await client.connect("127.0.0.1", Port.TCP(handle.port)) as connection:
            assert connection.version == Version.V1_1
            assert connection.role == soyokaze.Role.USER_AGENT
            assert connection.role.is_client(), "a connection the client opened sends requests"

            for index in range(3):
                response = await client.request(connection, Message.request(Method.GET, f"/turn/{index}", soyokaze.Version.V1_1))
                assert await response.body() == f"/turn/{index}".encode()
                assert Response.from_message(response).status_code == 200
                assert connection.reusable()
    finally:
        await handle.close(5)

async def test_requests_awaited_together_do_not_wait_for_one_another():
    """The point of the migration: the loop is free while a request is in flight."""
    started = asyncio.Event()

    async def slow(request: Request) -> Response:
        if request.path() == "/slow":
            started.set()
            await asyncio.sleep(0.2)
        return PlainTextResponse(request.target)

    server, handle, origin = await serve(slow)
    try:
        client = Client()
        slow_request = asyncio.create_task(client.get(f"{origin}/slow"))
        await asyncio.wait_for(started.wait(), 5)

        quick = await asyncio.wait_for(client.get(f"{origin}/quick"), 5)
        assert await quick.bytes() == b"/quick", "a second request must not queue behind the first"

        assert await (await slow_request).bytes() == b"/slow"
    finally:
        await handle.close(5)

async def test_send_and_receive_expose_the_raw_exchange():
    server, handle, origin = await serve()
    try:
        client = Client(ClientConfig(secure=False))
        async with await client.open(URL(origin)) as connection:
            await connection.send(Message.request(Method.GET, "/raw", soyokaze.Version.V1_1))
            response = await connection.receive()
            assert response.status_code == 200
            assert await response.body() == b"/raw"
            assert response.client is None, "a response names no access source"
    finally:
        await handle.close(5)

async def test_a_pinned_version_and_ceilinged_limits_still_serve():
    limits = ServerLimits(message=Limits(max_header_count=32), max_connections=16)
    config = ServerConfig(versions=[Version.V1_1], limits=limits)

    server, handle, origin = await serve(config=config)
    try:
        client = Client(ClientConfig(versions=[Version.V1_1]))
        assert (await client.get(f"{origin}/pinned")).status_code == 200
    finally:
        await handle.close(5)

async def test_the_cluster_spreads_the_same_server_across_workers():
    server = Server()
    async with await server.run(echo, [Port.TCP(0)], workers=2) as cluster:
        # Windows has no SO_REUSEPORT, so a cluster there is one worker.
        assert cluster.workers() == (1 if sys.platform == "win32" else 2)
        assert cluster.port != 0

        response = await Client().get(f"http://127.0.0.1:{cluster.port}/clustered")
        assert await response.bytes() == b"/clustered"

async def test_the_websocket_callback_runs_the_socket_both_ways():
    received = []

    class Upper(Handler):
        async def on_request(self, request: Request) -> Response:
            return Response(404)

        def accept_websocket(self, request: Request) -> bool:
            return True

        async def on_websocket(self, socket: soyokaze.WebSocketConnection, request: Request) -> None:
            opcode, payload = await socket.receive_message()
            received.append((opcode, payload))
            await socket.send_message(opcode, payload.decode().upper())
            await socket.close(soyokaze.CloseCode.NORMAL, "done")

    server, handle, origin = await serve(Upper())
    try:
        client = Client()
        socket = await client.websocket(f"ws://127.0.0.1:{handle.port}/chat")

        await socket.send_message(soyokaze.Opcode.TEXT, "hello")
        opcode, payload = await socket.receive_message()
        assert (opcode, payload) == (soyokaze.Opcode.TEXT, b"HELLO"), "receive_message hands back what send_message takes, in that order"

        opcode, payload = await socket.receive_message()
        assert opcode == soyokaze.Opcode.CLOSE, "the server's close reaches the client"

        assert received == [(soyokaze.Opcode.TEXT, b"hello")]
    finally:
        await handle.close(5)

async def test_the_client_keeps_cookies_across_requests():
    async def set_then_expect(request: Request) -> Response:
        response = PlainTextResponse("ok")
        if request.path() == "/set":
            response.set_cookie(soyokaze.SetCookie("sid", "abc"))
        else:
            response.headers.set("x-got-cookie", request.headers.get("cookie") or "none")
        return response

    server, handle, origin = await serve(set_then_expect)
    try:
        client = Client()
        await client.get(f"{origin}/set")
        response = await client.get(f"{origin}/again")
        assert response.headers.get("x-got-cookie") == "sid=abc"

        stateless = Client(ClientConfig(cookies=False))
        await stateless.get(f"{origin}/set")
        response = await stateless.get(f"{origin}/again")
        assert response.headers.get("x-got-cookie") == "none"
    finally:
        await handle.close(5)

async def test_dialling_nothing_raises_rather_than_hanging():
    client = Client()
    with pytest.raises(soyokaze.Error):
        await client.get("http://127.0.0.1:1/")

async def test_a_served_response_is_compressed_when_the_request_accepts_it():
    """The whole path: the client advertises what it decodes, the server codes
    the answer in one of those, and the client hands it back decoded."""

    body = "a" * 8192
    seen = {}

    async def compressing(request: Request) -> Response:
        seen["accept"] = request.headers.get("accept-encoding")
        seen["client"] = request.client
        return PlainTextResponse(body).with_compression(Compression.AUTO)

    server, handle, origin = await serve(compressing)
    async with handle:
        client = Client()
        response = await client.get(f"{origin}/")

        # RFC 9110 §12.5.3: the client says what it decodes without being asked.
        assert seen["accept"] == Compression.accepted_field()

        # The answer comes back decoded, with the field that named the coding
        # gone and the coding it arrived in still reported.
        assert response.compression is Compression.ZSTD
        assert not Compression.encoded(response.headers)
        assert response.headers.get("content-encoding") is None
        # RFC 9110 §12.5.5: a response chosen by Accept-Encoding says it varies on it.
        assert response.headers.get("vary") == "Accept-Encoding"
        assert await response.text() == body

async def test_a_request_that_accepts_nothing_is_answered_uncoded():
    async def compressing(request: Request) -> Response:
        return PlainTextResponse("a" * 8192).with_compression(Compression.AUTO)

    server, handle, origin = await serve(compressing)
    async with handle:
        client = Client()
        response = await client.send(Request(Method.GET, f"{origin}/").with_header("accept-encoding", "identity"))

        # RFC 9110 §12.5.3: "identity" alone accepts no content coding.
        assert response.compression is None, "a peer that accepts nothing gets the body as it stands"
        assert not Compression.encoded(response.headers)
        assert response.headers.get("content-length") == "8192"

async def test_the_handler_sees_the_address_the_request_came_from():
    seen = {}

    async def record(request: Request) -> Response:
        seen["client"] = request.client
        return PlainTextResponse("ok")

    server, handle, origin = await serve(record)
    async with handle:
        client = Client()
        await client.get(f"{origin}/")

    address = seen["client"]
    assert address is not None, "a handler must be told where the request came from"
    assert address.rsplit(":", 1)[-1].isdigit(), f"{address!r} must carry the port the peer dialled from"

async def serve_uds(name, config=None):
    """A server on a Unix socket of its own, and the path it listens at."""
    path = pathlib.Path(tempfile.gettempdir(), f"soyokaze-{name}-{os.getpid()}.sock")
    path.unlink(missing_ok=True)

    server = Server(config)
    handle = await server.serve(echo, [Port.UDS(path)])
    return server, handle, path

async def test_a_unix_socket_is_bound_at_the_default_mode():
    server, handle, path = await serve_uds("default")
    try:
        assert server.uds_mode == 0o660, "a server must report the mode it binds a unix socket at"
        assert stat.S_IMODE(path.stat().st_mode) == 0o660, "connecting asks for write permission, which only the owner and its group get by default"

        reader, writer = await asyncio.open_unix_connection(str(path))
        writer.write(b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        await writer.drain()

        response = await asyncio.wait_for(reader.read(), 5)
        writer.close()

        assert response.startswith(b"HTTP/1.1 200"), f"the socket must serve the request it was dialled with: {response[:32]!r}"
        assert response.endswith(b"/hello")
    finally:
        await handle.close(None)
        path.unlink(missing_ok=True)

async def test_a_unix_socket_is_bound_at_the_configured_mode():
    server, handle, path = await serve_uds("configured", ServerConfig(uds_mode=0o600))
    try:
        assert server.uds_mode == 0o600
        assert stat.S_IMODE(path.stat().st_mode) == 0o600, "a unix socket must be bound at the mode it was configured with"
    finally:
        await handle.close(None)
        path.unlink(missing_ok=True)

async def test_a_unix_socket_mode_of_zero_leaves_the_umask_its_say():
    bare = pathlib.Path(tempfile.gettempdir(), f"soyokaze-bare-{os.getpid()}.sock")
    bare.unlink(missing_ok=True)

    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(bare))

    server, handle, path = await serve_uds("umask", ServerConfig(uds_mode=0))
    try:
        assert server.uds_mode == 0
        assert stat.S_IMODE(path.stat().st_mode) == stat.S_IMODE(bare.stat().st_mode), "a mode of zero must leave the socket as the umask made it"
    finally:
        await handle.close(None)
        listener.close()
        path.unlink(missing_ok=True)
        bare.unlink(missing_ok=True)

async def test_a_redirect_is_followed_only_when_asked_for():
    """RFC 9110 §15.4: a client may follow a redirect; this one does so only
    when ``max_redirects`` allows it, and returns it as it came otherwise."""
    async def redirecting(request: Request) -> Response:
        if request.path() == "/old":
            return Response(302, headers=soyokaze.Headers([("location", "/new")]))
        return PlainTextResponse(request.target)

    server, handle, origin = await serve(redirecting)
    try:
        response = await Client().get(f"{origin}/old")
        assert response.status_code == 302
        assert response.headers.get("location") == "/new"

        following = Client(ClientConfig(max_redirects=3))
        response = await following.get(f"{origin}/old")
        assert response.status_code == 200
        assert await response.bytes() == b"/new"
    finally:
        await handle.close(5)

async def test_pool_settings_are_checked_and_accepted():
    for config in (ClientConfig(pool_idle_per_origin=0), ClientConfig(pool_idle_per_origin=2, pool_idle_total=4, pool_idle_timeout=0.5), ClientConfig(pool_idle_timeout=0)):
        Client(config)

    assert ClientConfig(pool_idle_total=0).build().disable_pool, "a total of zero keeps nothing, as it does in the crate"

    for bad in (dict(max_redirects=-1), dict(pool_idle_per_origin=-1), dict(pool_idle_total=-1), dict(pool_idle_timeout=-1.0)):
        with pytest.raises(soyokaze.InvalidError):
            ClientConfig(**bad).build()

async def test_requests_in_turn_still_succeed_with_and_without_a_pool():
    server, handle, origin = await serve()
    try:
        for client in (Client(), Client(ClientConfig(pool_idle_per_origin=0))):
            for index in range(3):
                response = await client.get(f"{origin}/turn/{index}")
                assert await response.bytes() == f"/turn/{index}".encode()
    finally:
        await handle.close(5)

def test_the_acknowledgement_hold_crosses_with_the_crates_meaning():
    """Zero sends at once, as in the crate; the ABI says that with a negative
    value, since its own zero takes the default."""
    assert Limits().quic_ack_hold == 0.001
    assert Limits(quic_ack_hold=0).build().quic_ack_hold < 0
    assert Limits(quic_ack_hold=0.004).build().quic_ack_hold == 0.004

def test_the_body_rate_floor_crosses_with_the_crates_meaning():
    """A server holds bodies to a floor by default and a client does not;
    zero turns the floor (or its grace) off, as in the crate, and the ABI
    says that with a negative value, since its own zero takes the default."""
    assert Limits().min_body_rate == 500
    assert Limits().body_rate_grace == 20.0
    assert soyokaze.ServerLimits().message.min_body_rate == 500
    assert soyokaze.ClientLimits().message.min_body_rate == 0
    assert Limits(min_body_rate=0).build().min_body_rate < 0
    assert Limits(body_rate_grace=0).build().body_rate_grace < 0
    assert Limits(min_body_rate=1000, body_rate_grace=5.0).build().min_body_rate == 1000
    assert Limits(min_body_rate=1000, body_rate_grace=5.0).build().body_rate_grace == 5.0
    assert Limits.taken(Limits(min_body_rate=0).build()).min_body_rate == 0

async def test_the_verbs_add_fields_and_parameters_to_the_request():
    """``RequestBuilder::header`` and ``params``, as keyword arguments: the
    parameters go after the query the URL already has, encoded as
    application/x-www-form-urlencoded (WHATWG URL §5.2)."""
    seen: List[Tuple[str, Optional[str], bytes]] = []

    async def record(request: Request) -> Response:
        seen.append((request.target, request.headers.get("x-probe"), await request.bytes()))
        return PlainTextResponse("ok")

    server, handle, origin = await serve(record)
    async with handle:
        client = Client()
        await client.get(f"{origin}/search?page=2", headers={"x-probe": "sent"}, params=[("q", "a b&c")])
        await client.post(f"{origin}/form", b"payload", params={"k": "v"})

    assert seen[0] == ("/search?page=2&q=a+b%26c", "sent", b"")
    assert seen[1] == ("/form?k=v", None, b"payload")

async def test_a_request_timeout_overrides_the_clients():
    async def slow(request: Request) -> Response:
        await asyncio.sleep(5)
        return PlainTextResponse("late")

    server, handle, origin = await serve(slow)
    try:
        client = Client(ClientConfig(request_timeout=60.0))
        with pytest.raises(soyokaze.TimeoutError):
            await asyncio.wait_for(client.get(f"{origin}/", timeout=0.3), 10)
    finally:
        await handle.close(0.5)

async def test_the_total_timeout_covers_the_body():
    """The total timeout runs to the last octet of the body: a body still
    arriving when it passes fails to read."""

    async def trickle() -> Any:
        yield b"a" * 100_000
        await asyncio.sleep(5)
        yield b"b"

    async def handler(request: Request) -> Response:
        return Response(200, body=soyokaze.BodyStream(trickle(), None, soyokaze.BodyStream.CAPACITY))

    server, handle, origin = await serve(handler)
    try:
        response = await Client().get(f"{origin}/", total_timeout=0.5)
        with pytest.raises(soyokaze.TimeoutError):
            await asyncio.wait_for(response.bytes(), 10)

        response = await Client(ClientConfig(total_timeout=0.5)).get(f"{origin}/")
        with pytest.raises(soyokaze.TimeoutError):
            await asyncio.wait_for(response.bytes(), 10)
    finally:
        await handle.close(0.5)

async def test_chunk_reads_a_body_in_order_to_its_end():
    large = b"0123456789" * 40_000

    async def handler(request: Request) -> Response:
        return Response(200, body=large)

    server, handle, origin = await serve(handler)
    async with handle:
        response = await Client().get(f"{origin}/")
        read = b""
        while (piece := await response.chunk()) is not None:
            read += piece
        assert read == large
        assert await response.chunk() is None

    # A body held in memory comes whole, as one piece, and an empty one gives none.
    assert await Response(200, body="hi").chunk() == b"hi"
    assert await Response(200, body=b"").chunk() is None

async def test_the_default_address_is_loopback():
    server, handle, origin = await serve()
    async with handle:
        assert all(address.startswith("127.0.0.1:") for address in handle.addresses()), handle.addresses()

async def test_the_shutdown_signal_is_raised_by_close_and_outlives_the_handle():
    server, handle, origin = await serve()
    signal = handle.signal()
    assert not signal.signalled()
    await handle.close(None)
    assert signal.signalled()

async def test_an_open_websocket_is_closed_with_1001_when_the_server_closes(capsys):
    """RFC 6455 §7.4.1: 1001 is "a server going down". A handler that never
    returns is aborted once ``shutdown_timeout`` passes, and its cancellation
    is not reported as a failure."""

    class Idle(Handler):
        async def on_request(self, request: Request) -> Response:
            return Response(404)

        def accept_websocket(self, request: Request) -> bool:
            return True

        async def on_websocket(self, socket: soyokaze.WebSocketConnection, request: Request) -> None:
            await asyncio.sleep(3600)

    server, handle, origin = await serve(Idle(), ServerConfig(shutdown_timeout=1.0))
    socket = await Client().websocket(f"ws://127.0.0.1:{handle.port}/chat")
    closing = asyncio.create_task(handle.close(None))

    opcode, payload = await asyncio.wait_for(socket.receive_message(), 10)
    assert opcode == soyokaze.Opcode.CLOSE
    assert int.from_bytes(payload[:2], "big") == 1001

    await asyncio.wait_for(closing, 10)
    assert "CancelledError" not in capsys.readouterr().err


# ------------------------------------------------ extension methods and codings

async def test_an_extension_method_reaches_the_handler_with_its_body():
    """RFC 9110 §9.1: any token is a method; the client sends it as written
    and the handler is handed it, content and all."""
    seen: Dict[str, Any] = {}

    async def reflect(request: Request) -> Response:
        seen["method"] = request.method
        seen["body"] = await request.bytes()
        return PlainTextResponse("ok")

    server, handle, origin = await serve(reflect)
    async with handle:
        response = await Client().fetch("PROPFIND", f"{origin}/dav/", body=b"<propfind/>")
        assert response.status_code == 200

    assert isinstance(seen["method"], soyokaze.ExtensionMethod) and seen["method"] == "PROPFIND"
    assert seen["body"] == b"<propfind/>"

async def test_a_message_holds_an_extension_method():
    message = Message.request("PROPFIND", "/", Version.V1_1)
    assert message.method == "PROPFIND" and isinstance(message.method, soyokaze.ExtensionMethod)
    message.method = Method.GET
    assert message.method is Method.GET
    message.method = soyokaze.ExtensionMethod("REPORT")
    assert message.method == "REPORT"
    with pytest.raises(soyokaze.InvalidError):
        message.method = "NOT A TOKEN"
    assert message.method == "REPORT", "a refused name changes nothing"

async def test_a_client_that_negotiates_no_codings_neither_asks_nor_decodes():
    """``Limits.content_codings`` off: no Accept-Encoding is added, one the
    caller wrote is left alone, and the response arrives as it was coded."""
    seen: List[Optional[str]] = []

    async def coded(request: Request) -> Response:
        seen.append(request.headers.get("accept-encoding"))
        return PlainTextResponse("a" * 8192).with_compression(Compression.GZIP)

    server, handle, origin = await serve(coded)
    async with handle:
        client = Client(ClientConfig(limits=soyokaze.ClientLimits(Limits(content_codings=False))))
        response = await client.get(f"{origin}/")
        assert seen[-1] is None, "no Accept-Encoding goes out"
        assert response.headers.get("content-encoding") == "gzip"
        body = await response.bytes()
        assert body != b"a" * 8192 and Compression.GZIP.decode(body, 1 << 20) == b"a" * 8192, "the body arrives coded"

        response = await client.get(f"{origin}/", headers={"accept-encoding": "gzip"})
        assert seen[-1] == "gzip", "the caller's Accept-Encoding is left alone"
        assert response.headers.get("content-encoding") == "gzip"
        body = await response.bytes()
        assert body != b"a" * 8192 and Compression.GZIP.decode(body, 1 << 20) == b"a" * 8192, "the body arrives coded"

def test_content_codings_cross_with_the_crates_sense():
    """``disable_content_codings`` in C is ``content_codings`` inverted, as
    ``disable_grease`` is ``grease``."""
    assert Limits().content_codings is True
    off = Limits(content_codings=False)
    assert off.build().disable_content_codings is True
    assert Limits.taken(off.build()).content_codings is False
    assert Limits().build().disable_content_codings is False
