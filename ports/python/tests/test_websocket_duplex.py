"""A WebSocket driven from two tasks at once: one receiving, one sending.

RFC 6455 is full duplex — either end may send at any time (§1.1, §5) — so a
send must not wait for a receive that is waiting on the peer. Every wait here
is bounded, so a send serialised behind a receive fails the test instead of
hanging it.
"""

import asyncio

from typing import Awaitable, Callable, List, Tuple

import pytest

import soyokaze
from soyokaze import Client, Handler, Headers, Message, Port, Request, Response, Server, Version
from soyokaze.api.server import ServerHandle
from soyokaze.websocket import CloseCode, Frame, Handshake, Opcode, Upgrade, WebSocketConnection

PATIENCE: float = 5.0
"""How long, in seconds, a step that should be prompt may take."""

async def echo(socket: WebSocketConnection) -> None:
    """Sends every message straight back, until the peer closes."""
    while True:
        opcode, payload = await socket.receive_message()
        if opcode == Opcode.CLOSE:
            return
        await socket.send_message(opcode, payload)

class Upgrading(Handler):
    """Accepts every upgrade and runs it with ``run``; these tests only upgrade."""

    def __init__(self, run: Callable[[WebSocketConnection], Awaitable[None]]) -> None:
        self.run: Callable[[WebSocketConnection], Awaitable[None]] = run

    async def on_request(self, request: Request) -> Response:
        return Response(404)

    def accept_websocket(self, request: Request) -> bool:
        return True

    async def on_websocket(self, websocket: WebSocketConnection, request: Request) -> None:
        await self.run(websocket)

async def serve(on_websocket: Callable[[WebSocketConnection], Awaitable[None]] = echo) -> Tuple[Server, ServerHandle, str]:
    """A server on a kernel-chosen port, and the WebSocket URL to reach it by."""
    server = Server()
    handle = await server.serve(Upgrading(on_websocket), [Port.TCP(0)])
    return server, handle, f"ws://127.0.0.1:{handle.port}/chat"

async def test_a_send_goes_out_while_another_task_waits_to_receive():
    server, handle, url = await serve()
    try:
        socket = await Client().websocket(url)

        receiving = asyncio.ensure_future(socket.receive_message())
        await asyncio.sleep(0.1)
        assert not receiving.done(), "nothing has been sent yet, so the receive is waiting"

        await asyncio.wait_for(socket.send_message(Opcode.TEXT, "hello"), PATIENCE)
        assert await asyncio.wait_for(receiving, PATIENCE) == (Opcode.TEXT, b"hello")

        await asyncio.wait_for(socket.close(CloseCode.NORMAL, ""), PATIENCE)
    finally:
        await handle.close(5)

async def test_sends_and_receives_interleave_in_order():
    server, handle, url = await serve()
    try:
        socket = await Client().websocket(url)
        messages: List[str] = [f"message {index}" for index in range(20)]

        async def receive_all() -> List[bytes]:
            received: List[bytes] = []
            for _ in messages:
                opcode, payload = await socket.receive_message()
                assert opcode == Opcode.TEXT
                received.append(payload)
            return received

        async def send_all() -> None:
            for message in messages:
                await socket.send_message(Opcode.TEXT, message)

        receiving = asyncio.ensure_future(receive_all())
        await asyncio.wait_for(send_all(), PATIENCE)

        received = await asyncio.wait_for(receiving, PATIENCE)
        assert received == [message.encode() for message in messages], "same-direction calls keep the order they were asked in"

        await asyncio.wait_for(socket.close(CloseCode.NORMAL, ""), PATIENCE)
    finally:
        await handle.close(5)

async def test_concurrent_sends_never_interleave_frames():
    server, handle, url = await serve()
    try:
        socket = await Client().websocket(url)
        payloads: List[bytes] = [bytes([index]) * (64 * 1024) for index in range(8)]

        receiving = asyncio.ensure_future(asyncio.gather(*(socket.receive_message() for _ in payloads)))
        await asyncio.wait_for(asyncio.gather(*(socket.send_message(Opcode.BINARY, payload) for payload in payloads)), PATIENCE)

        received = await asyncio.wait_for(receiving, PATIENCE)
        assert [payload for _, payload in received] == payloads, "each message arrives whole, in the order the sends were asked for"

        await asyncio.wait_for(socket.close(CloseCode.NORMAL, ""), PATIENCE)
    finally:
        await handle.close(5)

async def test_a_close_is_answered_through_the_waiting_receive():
    server, handle, url = await serve()
    try:
        socket = await Client().websocket(url)

        receiving = asyncio.ensure_future(socket.receive_message())
        await asyncio.sleep(0.1)

        await asyncio.wait_for(socket.close(CloseCode.GOING_AWAY, "bye"), PATIENCE)
        assert socket.closing()

        opcode, payload = await asyncio.wait_for(receiving, PATIENCE)
        assert opcode == Opcode.CLOSE, "RFC 6455 §5.5.1: the peer's answer to the close reaches the waiting receive"
        assert payload[:2] == int(CloseCode.GOING_AWAY).to_bytes(2, "big"), "the echo carries the code that was sent"

        with pytest.raises(soyokaze.Error):
            await asyncio.wait_for(socket.send_message(Opcode.TEXT, "late"), PATIENCE)
    finally:
        await handle.close(5)

async def test_a_cancelled_receive_leaves_sending_working():
    heard: List[Tuple[Opcode, bytes]] = []
    arrived = asyncio.Event()

    async def record(socket: WebSocketConnection) -> None:
        while True:
            opcode, payload = await socket.receive_message()
            if opcode == Opcode.CLOSE:
                return
            heard.append((opcode, payload))
            arrived.set()

    server, handle, url = await serve(record)
    try:
        socket = await Client().websocket(url)

        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(socket.receive_message(), 0.2)

        await asyncio.wait_for(socket.send_message(Opcode.TEXT, "after"), PATIENCE)
        await asyncio.wait_for(arrived.wait(), PATIENCE)
        assert heard == [(Opcode.TEXT, b"after")]

        with pytest.raises(soyokaze.Error):
            await asyncio.wait_for(socket.receive_message(), PATIENCE)

        await asyncio.wait_for(socket.close(CloseCode.NORMAL, ""), PATIENCE)
    finally:
        await handle.close(5)

async def test_the_server_side_runs_full_duplex_too():
    pushed = asyncio.Event()

    async def push_while_listening(socket: WebSocketConnection) -> None:
        listening = asyncio.ensure_future(socket.receive_message())
        await asyncio.sleep(0.1)
        await socket.send_message(Opcode.TEXT, "pushed")
        pushed.set()
        opcode, payload = await listening
        await socket.send_message(Opcode.TEXT, b"got " + payload)
        await socket.receive_message()

    server, handle, url = await serve(push_while_listening)
    try:
        socket = await Client().websocket(url)

        assert await asyncio.wait_for(socket.receive_message(), PATIENCE) == (Opcode.TEXT, b"pushed")
        await asyncio.wait_for(pushed.wait(), PATIENCE)

        await socket.send_message(Opcode.TEXT, "reply")
        assert await asyncio.wait_for(socket.receive_message(), PATIENCE) == (Opcode.TEXT, b"got reply")

        await asyncio.wait_for(socket.close(CloseCode.NORMAL, ""), PATIENCE)
    finally:
        await handle.close(5)

async def test_a_frame_the_protocol_forbids_is_refused_and_the_socket_keeps_working():
    server, handle, url = await serve()
    try:
        socket = await Client().websocket(url)

        # RFC 6455 §5.5: a control frame carries at most 125 octets; §7.4.1:
        # 1005 is never sent; §5.6: a whole text message is UTF-8.
        for frame in [Frame(Opcode.PING, b"x" * 200), Frame(Opcode.CLOSE, (1005).to_bytes(2, "big")), Frame(Opcode.TEXT, b"\xff")]:
            with pytest.raises(soyokaze.errors.ProtocolError):
                await asyncio.wait_for(socket.send(frame), PATIENCE)
        assert not socket.closing()

        await asyncio.wait_for(socket.send_message(Opcode.TEXT, "fine"), PATIENCE)
        assert await asyncio.wait_for(socket.receive_message(), PATIENCE) == (Opcode.TEXT, b"fine")
        await asyncio.wait_for(socket.close(CloseCode.NORMAL, ""), PATIENCE)
    finally:
        await handle.close(5)

async def test_leaving_the_context_after_the_peer_closed_finishes_the_handshake():
    server, handle, url = await serve()
    try:
        async with await Client().websocket(url) as socket:
            await socket.send(Frame(Opcode.CLOSE, int(CloseCode.NORMAL).to_bytes(2, "big")))
            opcode, _ = await asyncio.wait_for(socket.receive_message(), PATIENCE)
            assert opcode == Opcode.CLOSE
        # Closing again after the handshake is done does nothing.
        await asyncio.wait_for(socket.close(CloseCode.NORMAL, ""), PATIENCE)
    finally:
        await handle.close(5)

def handshake_from(*origins: str) -> Message:
    """An upgrade request carrying ``origins`` as its ``Origin`` fields."""
    request = Upgrade.request("example.test", "/chat", Upgrade.nonce(), Version.V1_1)
    for origin in origins:
        request.append_header("origin", origin)
    return request

def test_an_origin_is_matched_against_the_allowed_list():
    allowed = ["https://app.example"]

    assert Handshake.origin_allowed(handshake_from("https://app.example"), allowed, True)
    assert Handshake.origin_allowed(handshake_from("HTTPS://App.Example"), allowed, True), "RFC 6454: scheme and host compare without case"
    assert not Handshake.origin_allowed(handshake_from("https://evil.example"), allowed, True)
    assert not Handshake.origin_allowed(handshake_from("https://app.example:8443"), allowed, True), "a different port is a different origin"
    assert not Handshake.origin_allowed(handshake_from("https://app.example", "https://evil.example"), allowed, True), "RFC 6454 §7.3: only one Origin"

def test_a_missing_origin_follows_the_policy():
    assert Handshake.origin_allowed(handshake_from(), ["https://app.example"], True)
    assert not Handshake.origin_allowed(handshake_from(), ["https://app.example"], False)

def test_a_forbidden_origin_is_answered_with_403():
    request = handshake_from("https://evil.example")
    response = Handshake.forbidden(request, Version.V1_1)
    assert response.status_code == 403, "RFC 6455 §4.2.2"
    assert response.version == Version.V1_1

def handshake_to(host: str, origin: str) -> Headers:
    """The field section of an upgrade request to ``host`` from ``origin``."""
    request = Upgrade.request(host, "/chat", Upgrade.nonce(), Version.V1_1)
    request.append_header("origin", origin)
    return request.headers

def test_the_same_origin_is_the_host_and_port_the_request_was_sent_to():
    # Handshake::same_origin(headers, secure), RFC 6454 §4 and §6.2.
    assert Handshake.same_origin(handshake_to("example.test", "https://example.test"), True)
    assert Handshake.same_origin(handshake_to("example.test:443", "https://example.test"), True), "RFC 6454 §6.2 omits the default port"
    assert Handshake.same_origin(handshake_to("example.test", "https://example.test"), False), "a TLS-terminating proxy hands an https page's request on as plaintext"
    assert Handshake.same_origin(handshake_to("example.test", "http://example.test"), False)
    assert not Handshake.same_origin(handshake_to("example.test", "http://example.test"), True), "over TLS the page must be https"
    assert not Handshake.same_origin(handshake_to("example.test", "https://evil.example"), True)
    assert not Handshake.same_origin(handshake_to("example.test", "https://example.test:8443"), True), "a different port is a different origin"
    assert not Handshake.same_origin(handshake_to("example.test", "null"), True)
    assert not Handshake.same_origin(Headers([("host", "example.test")]), True), "no Origin is never the same origin"
    assert not Handshake.same_origin(Headers([("host", "example.test"), ("origin", "https://example.test"), ("origin", "https://example.test")]), True), "a repeated Origin is never the same origin"
    assert not Handshake.same_origin(Headers([("origin", "https://example.test")]), True), "no Host is never the same origin"

async def upgrade_status(port: int, origin: str) -> bytes:
    """The status line a server answers a raw HTTP/1.1 upgrade from ``origin`` with."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(
            f"GET /chat HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nOrigin: {origin}\r\n\r\n".encode()
        )
        await writer.drain()
        return await asyncio.wait_for(reader.readline(), PATIENCE)
    finally:
        writer.close()

class AnyOrigin(Upgrading):
    websocket_any_origin = True

async def test_a_server_refuses_a_foreign_origin_by_default():
    server = Server()
    handle = await server.serve(Upgrading(echo), [Port.TCP(0)])
    try:
        assert (await upgrade_status(handle.port, "https://evil.example")).startswith(b"HTTP/1.1 403"), "RFC 6455 §10.2: refused without configuration"
        assert (await upgrade_status(handle.port, f"http://127.0.0.1:{handle.port}")).startswith(b"HTTP/1.1 101"), "the same origin is accepted"
    finally:
        await handle.close(5)

async def test_a_handler_may_leave_the_origin_to_itself():
    server = Server()
    handle = await server.serve(AnyOrigin(echo), [Port.TCP(0)])
    try:
        assert (await upgrade_status(handle.port, "https://evil.example")).startswith(b"HTTP/1.1 101"), "websocket_any_origin hands the decision to accept_websocket"
    finally:
        await handle.close(5)
