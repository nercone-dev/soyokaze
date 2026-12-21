"""What a client acting for others needs, through the bindings: interim
responses as they arrive (RFC 9110 §15.2, RFC 8297), a trailer section at
the end of a streamed body (RFC 9110 §6.5), and connections that act as a
proxy rather than a user agent (RFC 9110 §7.7).

Every server runs on a kernel-chosen loopback port.
"""

import asyncio
import threading

from typing import Any, List, Optional, Tuple

import pytest

import soyokaze
from soyokaze import BodyStream, Client, ClientConfig, Compression, Headers, InvalidError, Request, Response, Role, Server, ServerHandle
from soyokaze.errors import ClosedError

async def serve(handler: Any) -> Tuple[Server, ServerHandle]:
    """A server on this machine."""
    server = Server()
    handle = await server.serve(handler, [soyokaze.Port.TCP(0)])
    return server, handle

def plaintext(**options: Any) -> Client:
    return Client(ClientConfig(secure=False, versions=[soyokaze.Version.V1_1], request_timeout=5.0, **options))

# ------------------------------------------------------------ interim responses

async def test_an_interim_response_is_delivered_before_the_final_one():
    """RFC 8297 §2: a hint is of use only if it arrives before the final response.

    The server holds its final response back until the client has been
    told of the 103, and answers 504 if it never is.
    """
    told = threading.Event()

    async def answer(request: Request) -> Response:
        await request.send_interim(Response(103, headers=[("link", "</style.css>; rel=preload; as=style")]))
        for _ in range(100):
            if told.is_set():
                return Response(200, body="final")
            await asyncio.sleep(0.05)
        return Response(504)

    seen: List[Response] = []

    def hint(response: Response) -> None:
        seen.append(response)
        told.set()

    server, handle = await serve(answer)
    try:
        request = Request("GET", f"http://127.0.0.1:{handle.port}/")
        request.interim = hint
        response = await plaintext().send(request)
        assert response.status_code == 200, "the hint did not arrive before the final response"
        assert [interim.status_code for interim in seen] == [103]
        assert seen[0].headers.get("link") == "</style.css>; rel=preload; as=style"
        assert [interim.status_code for interim in response.informational] == [103]
    finally:
        await handle.close(5)

# ------------------------------------------------------------------- trailers

async def test_a_streamed_body_ends_with_the_trailer_section_it_was_given():
    """RFC 9112 §7.1.2: a chunked body ends with its trailer section."""
    async def answer(request: Request) -> Response:
        body = await request.bytes()
        trailers = request.trailers or Headers()
        return Response(200, body=body + b"|" + (trailers.get("x-checksum") or "").encode())

    async def pieces() -> Any:
        yield b"hello, "
        yield b"world"

    server, handle = await serve(answer)
    try:
        stream = BodyStream(pieces(), None, BodyStream.CAPACITY)
        stream.trailers = Headers([("x-checksum", "abc123")])
        response = await plaintext().send(Request("POST", f"http://127.0.0.1:{handle.port}/", body=stream))
        assert await response.bytes() == b"hello, world|abc123"
    finally:
        await handle.close(5)

def test_a_trailer_field_that_may_not_trail_is_refused():
    """RFC 9110 §6.5.1: framing and routing fields may not be trailers."""
    message = soyokaze.Message.response(200, soyokaze.Version.V1_1)
    stream = BodyStream(iter([b"x"]), None, 1)
    stream.trailers = Headers([("content-length", "1")])
    with pytest.raises(InvalidError):
        message.set_body(stream)

def test_a_stream_takes_only_headers_as_its_trailers():
    message = soyokaze.Message.response(200, soyokaze.Version.V1_1)
    stream = BodyStream(iter([b"x"]), None, 1)
    stream.trailers = {"x-a": "1"}  # type: ignore[assignment]
    with pytest.raises(TypeError):
        message.set_body(stream)

# ---------------------------------------------------------------------- roles

async def test_a_client_acting_as_a_proxy_neither_asks_for_nor_decodes_a_coding():
    """RFC 9110 §7.7: a proxy does not transform content it forwards."""
    accepted: List[Optional[str]] = []
    coded = Compression.GZIP.encode(b"plain text")

    async def answer(request: Request) -> Response:
        accepted.append(request.headers.get("accept-encoding"))
        return Response(200, headers=[("content-encoding", "gzip")], body=coded)

    server, handle = await serve(answer)
    try:
        url = f"http://127.0.0.1:{handle.port}/"
        proxied = await plaintext(role=Role.PROXY).get(url)
        assert accepted.pop() is None
        assert proxied.headers.get("content-encoding") == "gzip"
        assert await proxied.bytes() == coded

        decoded = await plaintext().get(url)
        assert "gzip" in (accepted.pop() or "")
        assert await decoded.bytes() == b"plain text"
    finally:
        await handle.close(5)

async def test_a_client_refuses_a_role_that_sends_no_requests():
    async def answer(request: Request) -> Response:
        return Response(200)

    server, handle = await serve(answer)
    try:
        with pytest.raises(InvalidError):
            await plaintext(role=Role.ORIGIN).get(f"http://127.0.0.1:{handle.port}/")
    finally:
        await handle.close(5)
