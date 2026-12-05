"""Serving sockets opened elsewhere: ``Server.open``, ``RawSocket.from_descriptor``
and ``Server.adopt``, the crate's ``open``, ``RawSocket::from_descriptor`` and
``Server::adopt``.

A socket is opened, its descriptor handed over as a child process would
inherit it, and the server that takes it up must answer as one that bound the
port itself.
"""

import asyncio
import os
import socket
import tempfile

import pytest

import soyokaze
from soyokaze import Client, PlainTextResponse, Port, Request, Response, Server, ServerConfig, TransportKind
from soyokaze.api.server import RawSocket

async def answer(request: Request) -> Response:
    return PlainTextResponse("adopted " + request.path())

async def test_a_tcp_socket_handed_over_by_descriptor_is_served():
    opened = Server(ServerConfig()).open(Port.TCP(0))
    adopted = RawSocket.from_descriptor(TransportKind.STREAM, opened.descriptor)
    # The descriptor was duplicated: the opener's socket may go.
    del opened

    handle = await Server().adopt(answer, [adopted])
    try:
        assert handle.port != 0
        response = await Client().get(f"http://127.0.0.1:{handle.port}/here")
        assert response.status_code == 200
        assert await response.text() == "adopted /here"
    finally:
        await handle.close(None)

async def test_a_unix_socket_handed_over_by_descriptor_is_served():
    with tempfile.TemporaryDirectory(prefix="sz", dir="/tmp") as directory:
        path = os.path.join(directory, "app.sock")
        opened = Server(ServerConfig()).open(Port.UDS(path))
        adopted = RawSocket.from_descriptor(TransportKind.STREAM, opened.descriptor)

        handle = await Server().adopt(answer, [adopted])
        try:
            # Asynchronously: the handler runs on this event loop.
            reader, writer = await asyncio.open_unix_connection(path)
            writer.write(b"GET /unix HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            received = await asyncio.wait_for(reader.read(), 5)
            writer.close()
            assert received.startswith(b"HTTP/1.1 200")
            assert received.endswith(b"adopted /unix")
        finally:
            await handle.close(None)

def test_a_descriptor_that_does_not_fit_the_transport_is_refused():
    with open(__file__, "rb") as file:
        with pytest.raises(soyokaze.InvalidError):
            RawSocket.from_descriptor(TransportKind.STREAM, file.fileno())

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        with pytest.raises(soyokaze.InvalidError):
            RawSocket.from_descriptor(TransportKind.STREAM, udp.fileno())
        assert RawSocket.from_descriptor(TransportKind.QUIC, udp.fileno()).port == udp.getsockname()[1]

    with socket.socket() as tcp:
        tcp.bind(("127.0.0.1", 0))
        tcp.listen()
        with pytest.raises(soyokaze.InvalidError):
            RawSocket.from_descriptor(TransportKind.QUIC, tcp.fileno())

def test_a_descriptor_that_is_not_one_is_refused_before_the_library_sees_it():
    with pytest.raises(TypeError):
        RawSocket.from_descriptor(TransportKind.STREAM, "3")  # type: ignore[arg-type]
    with pytest.raises(soyokaze.InvalidError):
        RawSocket.from_descriptor(TransportKind.STREAM, -1)

async def test_adopting_no_socket_is_refused():
    with pytest.raises(soyokaze.InvalidError):
        await Server().adopt(answer, [])
