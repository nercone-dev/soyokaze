"""Bodies read a piece at a time while they are sent, through the bindings.

The same contract as the crate's ``tests/streaming.rs``: a body fed from an
asynchronous generator, an iterable or a file object arrives whole; one whose
source fails never looks complete; and :meth:`FileResponse.serve` answers
ranges and preconditions as RFC 9110 §13 and §14 require.
"""

import asyncio
import io
import os
import pathlib
import tempfile

import pytest

from typing import Any, AsyncIterator, Iterator, List, Optional, Tuple

from soyokaze import BodyStream, Client, ClientConfig, ClosedError, Error, FileResponse, Method, NativeBody, Port, Request, Response, Server, ServerConfig, ServerHandle, Version

PIECES = [b"first piece|", b"second piece|", b"third piece|", b"last piece"]
JOINED = b"".join(PIECES)

async def produced() -> AsyncIterator[bytes]:
    for piece in PIECES:
        await asyncio.sleep(0)
        yield piece

def listed() -> Iterator[bytes]:
    yield from PIECES

async def serve(handler: Any, version: Version) -> Tuple[Server, ServerHandle, str]:
    server = Server(ServerConfig(versions=[version]))
    handle = await server.serve(handler, [Port.TCP(0)])
    return server, handle, f"http://127.0.0.1:{handle.port}"

def client(version: Version) -> Client:
    return Client(ClientConfig(versions=[version], secure=False))

VERSIONS = [Version.V1_1, Version.V2_0]

@pytest.mark.parametrize("version", VERSIONS)
async def test_every_kind_of_source_arrives_whole(version: Version) -> None:
    async def handler(request: Request) -> Response:
        source: Any = {
            "/async": lambda: produced(),
            "/iterable": lambda: listed(),
            "/file": lambda: io.BytesIO(JOINED),
        }[request.path()]()
        return Response(200, body=BodyStream(source, None, BodyStream.CAPACITY))

    server, handle, origin = await serve(handler, version)
    async with handle:
        for path in ["/async", "/iterable", "/file"]:
            response = await client(version).get(f"{origin}{path}")
            assert response.status_code == 200, path
            assert await response.bytes() == JOINED, path
            # Nothing knew the length, so nothing may claim one.
            assert "content-length" not in response.headers, path

@pytest.mark.parametrize("version", VERSIONS)
async def test_a_stream_with_a_length_is_framed_with_it(version: Version) -> None:
    async def handler(request: Request) -> Response:
        return Response(200, body=BodyStream(produced(), len(JOINED), BodyStream.CAPACITY))

    server, handle, origin = await serve(handler, version)
    async with handle:
        response = await client(version).get(f"{origin}/")
        assert response.headers.get("content-length") == str(len(JOINED))
        assert await response.bytes() == JOINED

@pytest.mark.parametrize("version", VERSIONS)
async def test_a_source_that_fails_never_looks_complete(version: Version) -> None:
    async def failing() -> AsyncIterator[bytes]:
        yield b"partial"
        raise ValueError("the source broke")

    async def handler(request: Request) -> Response:
        return Response(200, body=BodyStream(failing(), None, BodyStream.CAPACITY))

    async def fetch() -> None:
        response = await client(version).get(f"{origin}/")
        # The head arrives first; that the body broke shows when it is read.
        await response.bytes()

    server, handle, origin = await serve(handler, version)
    async with handle:
        with pytest.raises(Error):
            await asyncio.wait_for(fetch(), 20)

@pytest.mark.parametrize("version", VERSIONS)
async def test_a_streamed_request_body_reaches_the_server(version: Version) -> None:
    async def handler(request: Request) -> Response:
        return Response(200, body=await request.bytes())

    server, handle, origin = await serve(handler, version)
    async with handle:
        request = Request(Method.POST, f"{origin}/", body=BodyStream(produced(), None, BodyStream.CAPACITY))
        response = await client(version).send(request)
        assert await response.bytes() == JOINED

@pytest.mark.parametrize("version", VERSIONS)
async def test_a_request_body_still_arriving_is_read_a_piece_at_a_time(version: Version) -> None:
    # A body larger than any one piece, sent while the handler reads it: the
    # handler sees it as it arrives, in order, without holding it whole.
    large = bytes(index % 251 for index in range(512 * 1024))

    async def upload() -> AsyncIterator[bytes]:
        for start in range(0, len(large), 16 * 1024):
            yield large[start:start + 16 * 1024]
            await asyncio.sleep(0)

    async def handler(request: Request) -> Response:
        assert isinstance(request.body, NativeBody), "a body still arriving is read as it comes"
        pieces = [piece async for piece in request.body]
        received = b"".join(pieces)
        return Response(200, body=f"{len(pieces) > 1} {received == large}")

    server, handle, origin = await serve(handler, version)
    async with handle:
        request = Request(Method.POST, f"{origin}/", body=BodyStream(upload(), None, BodyStream.CAPACITY))
        response = await asyncio.wait_for(client(version).send(request), 20)
        assert await response.text() == "True True"

async def test_a_response_that_needs_no_request_body_arrives_while_the_body_is_still_open() -> None:
    # RFC 9113 §8.1: a server may send a complete response before the request
    # has all been sent, and the client hands it over as soon as it arrives
    # rather than waiting for a request body that has not ended. HTTP/1.1
    # sends a request before it reads, so it is left out.
    finished = asyncio.Event()

    async def unending() -> AsyncIterator[bytes]:
        yield b"the first piece"
        await finished.wait()

    async def handler(request: Request) -> Response:
        return Response(200, body="early")

    server, handle, origin = await serve(handler, Version.V2_0)
    async with handle:
        request = Request(Method.POST, f"{origin}/", body=BodyStream(unending(), None, BodyStream.CAPACITY))
        try:
            response = await asyncio.wait_for(client(Version.V2_0).send(request), 5)
            assert response.status_code == 200
            assert await response.text() == "early"
        finally:
            finished.set()

def test_a_stream_is_sent_once() -> None:
    stream = BodyStream(listed(), None, BodyStream.CAPACITY)
    stream.claim()
    with pytest.raises(Error):
        stream.claim()

async def test_collecting_a_stream_reads_its_source() -> None:
    assert await Response(200, body=BodyStream(produced(), None, BodyStream.CAPACITY)).bytes() == JOINED
    assert await Response(200, body=BodyStream(io.BytesIO(JOINED), None, BodyStream.CAPACITY)).bytes() == JOINED

@pytest.mark.parametrize("version", VERSIONS)
async def test_the_file_server_answers_ranges_and_preconditions(version: Version) -> None:
    content = bytes((index * 7) % 256 for index in range(10_000))
    with tempfile.NamedTemporaryFile(delete=False) as file:
        file.write(content)
        path = file.name

    async def handler(request: Request) -> Response:
        return await FileResponse.serve(request, path)

    try:
        server, handle, origin = await serve(handler, version)
        async with handle:
            reach = client(version)

            whole = await reach.get(f"{origin}/")
            assert whole.status_code == 200
            assert whole.headers.get("content-length") == "10000"
            assert await whole.bytes() == content
            tag = whole.headers.get("etag")
            assert tag is not None

            part = await reach.send(Request(Method.GET, f"{origin}/", headers=[("range", "bytes=10-19")]))
            assert part.status_code == 206
            assert part.headers.get("content-range") == "bytes 10-19/10000"
            assert await part.bytes() == content[10:20]

            beyond = await reach.send(Request(Method.GET, f"{origin}/", headers=[("range", "bytes=10000-")]))
            assert beyond.status_code == 416

            cached = await reach.send(Request(Method.GET, f"{origin}/", headers=[("if-none-match", tag)]))
            assert cached.status_code == 304

            refused = await reach.send(Request(Method.GET, f"{origin}/", headers=[("if-match", '"other"')]))
            assert refused.status_code == 412
    finally:
        os.unlink(path)

async def test_a_served_file_is_a_native_body_read_once() -> None:
    with tempfile.NamedTemporaryFile(delete=False) as file:
        file.write(b"0123456789")
        path = file.name

    try:
        response = await FileResponse.serve(Request(Method.GET, "/", headers=[("range", "bytes=2-4")]), path)
        assert response.status_code == 206
        native = response.body
        assert isinstance(native, NativeBody)
        assert await response.bytes() == b"234"
        # What was read is kept, so it can be asked for again; the native
        # body itself was used up reading it.
        assert await response.bytes() == b"234"
        with pytest.raises(Error):
            await native.collect()

        missing = await FileResponse.serve(Request(Method.GET, "/"), path + ".missing")
        assert missing.status_code == 404
    finally:
        os.unlink(path)

def test_a_stream_needs_room_for_a_piece_and_a_length_that_is_not_negative() -> None:
    # A capacity of zero or less would reach the library as a huge size.
    with pytest.raises(Error):
        BodyStream(listed(), None, 0)
    with pytest.raises(Error):
        BodyStream(listed(), None, -1)
    with pytest.raises(Error):
        BodyStream(listed(), -1, BodyStream.CAPACITY)

def test_ending_while_a_send_is_running_waits_for_it() -> None:
    # End and abort may come from another thread while a send blocks; the
    # handle must be freed after that send returns, never under it.
    import threading

    from soyokaze import BodySender, Message

    message = Message.response(200, Version.V1_1)
    stream = BodyStream(listed(), None, 1)
    stream.claim()
    import soyokaze.ffi

    pointer = soyokaze.ffi.library.soyokaze_message_set_body_channel(message.handle, 1, -1)
    sender = BodySender(pointer)

    sender.blocking_send(b"fills the channel")
    refused: List[BaseException] = []

    def waits() -> None:
        try:
            sender.blocking_send(b"waits for room")
        except BaseException as error:
            refused.append(error)

    blocked = threading.Thread(target=waits)
    blocked.start()
    while sender.busy == 0:
        pass
    sender.abort("cancelled")
    assert sender.pointer is not None, "the handle was freed under a running send"
    message.clear_body()  # nothing reads now; the blocked send returns
    blocked.join(5)
    assert not blocked.is_alive()
    assert sender.pointer is None, "the handle was never freed"
    # BodySender::send returns Error::Closed once the stream is gone.
    assert len(refused) == 1 and isinstance(refused[0], ClosedError)
