"""What the bindings promise about native handles, checked against that promise.

The C ABI frees a handle the moment it is asked to, lets one call at a time
change a handle, and calls back into code that must still exist. The
bindings are what keep a Python program from ever breaking those rules,
whatever it does with its objects and its tasks: these tests do the things a
program is allowed to do — cancel, drop, close from another task, let a
handle go — and check that each one ends in an exception or a result, never
in freed memory.
"""

import asyncio
import gc
import socket
import threading

from typing import List, Tuple

import pytest

import soyokaze
from soyokaze import Client, ClientConfig, InvalidError, Limits, Message, Method, PlainTextResponse, Port, Request, Response, Server, Version
from soyokaze.api.cluster import Callbacks
from soyokaze.codecs import qpack
from soyokaze.helpers.text import Text
from soyokaze.types import Headers
from soyokaze.versions import h2, h3, quic

class Silent:
    """A TCP peer that accepts one connection and says nothing until told to."""

    def __init__(self) -> None:
        self.listener: socket.socket = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port: int = self.listener.getsockname()[1]
        self.accepted: List[socket.socket] = []
        self.thread: threading.Thread = threading.Thread(target=self.accept, daemon=True)
        self.thread.start()

    def accept(self) -> None:
        peer, _ = self.listener.accept()
        self.accepted.append(peer)

    def close(self) -> None:
        for peer in self.accepted:
            peer.close()
        self.listener.close()

async def connected(peer: Silent) -> Tuple[Client, soyokaze.Connection]:
    client = Client(ClientConfig(versions=[Version.V1_1], secure=False))
    connection = await client.connect("127.0.0.1", Port.TCP(peer.port))
    return client, connection

async def test_a_cancelled_receive_gives_up_and_the_connection_can_then_be_dropped():
    peer = Silent()
    try:
        client, connection = await connected(peer)

        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(connection.receive(), 0.2)

        # The receive was interrupted rather than left waiting, so the
        # connection is fit only to be closed: every later call says so.
        with pytest.raises(soyokaze.ClosedError):
            await asyncio.wait_for(connection.receive(), 5)

        del connection
        gc.collect()

        # Octets arriving for the dropped connection must reach nothing.
        peer.accepted[0].sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        await asyncio.sleep(0.1)
    finally:
        peer.close()

async def test_dropping_a_connection_with_a_receive_in_flight_waits_for_the_receive():
    peer = Silent()
    try:
        client, connection = await connected(peer)
        # RFC 9112 §9.3: a response answers a request, so one goes out first.
        await connection.send(Message.request(Method.GET, "/", soyokaze.Version.V1_1))
        receiving = asyncio.ensure_future(connection.receive())
        await asyncio.sleep(0.1)

        # The task holds the coroutine, and the coroutine the connection, but
        # what is checked is that the native handle survives even once the
        # last Python reference other than the call's own is gone.
        del connection
        gc.collect()

        peer.accepted[0].sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        response = await asyncio.wait_for(receiving, 5)
        assert response.status_code == 200
        assert await response.body() == b"ok"
    finally:
        peer.close()

async def test_closing_a_connection_makes_a_waiting_receive_give_up():
    peer = Silent()
    try:
        client, connection = await connected(peer)
        receiving = asyncio.ensure_future(connection.receive())
        await asyncio.sleep(0.1)

        await asyncio.wait_for(connection.close(), 5)

        with pytest.raises(soyokaze.ClosedError):
            await asyncio.wait_for(receiving, 5)
    finally:
        peer.close()

async def test_calls_on_one_connection_awaited_together_go_one_after_another():
    async def answer(request: Request) -> Response:
        return PlainTextResponse(request.target)

    server = Server()
    handle = await server.serve(answer, [Port.TCP(0)])
    try:
        client = Client(ClientConfig(versions=[Version.V1_1], secure=False))
        connection = await client.connect("127.0.0.1", Port.TCP(handle.port))

        first, second = Message.request(Method.GET, "/one", soyokaze.Version.V1_1), Message.request(Method.GET, "/two", soyokaze.Version.V1_1)
        first.set_header("host", "127.0.0.1")
        second.set_header("host", "127.0.0.1")

        # Both sends and both receives are in flight at once. The library
        # lets one call at a time change a connection, so these must be
        # lined up rather than raced — in the order they were asked for.
        sent = await asyncio.gather(connection.send(first), connection.send(second), connection.receive(), connection.receive())
        assert [await sent[2].body(), await sent[3].body()] == [b"/one", b"/two"]
        await connection.close()
    finally:
        await handle.close(5)

async def test_a_dropped_server_handle_keeps_answering():
    async def answer(request: Request) -> Response:
        return PlainTextResponse("still here")

    server = Server()
    handle = await server.serve(answer, [Port.TCP(0)])
    port = handle.port

    # The documented way to leave a server running. Its callbacks must stay
    # where the library can reach them, or the next request jumps into
    # freed memory.
    del handle
    gc.collect()

    client = Client(ClientConfig(secure=False))
    response = await client.get(f"http://127.0.0.1:{port}/")
    assert await response.bytes() == b"still here"

async def test_a_closed_server_lets_its_callbacks_go():
    async def answer(request: Request) -> Response:
        return PlainTextResponse("ok")

    held = Callbacks.held()
    server = Server()
    handle = await server.serve(answer, [Port.TCP(0)])
    assert Callbacks.held() == held + 1

    client = Client(ClientConfig(secure=False))
    await client.get(f"http://127.0.0.1:{handle.port}/")
    await handle.close(5)

    # Let go once no callback of any server can be running, which the
    # library reports; other servers in this process may still be busy.
    for _ in range(100):
        Callbacks.prune()
        if Callbacks.held() <= held:
            break
        await asyncio.sleep(0.05)
    assert Callbacks.held() <= held

async def test_a_websocket_over_a_connection_takes_limits_without_losing_the_connection():
    async def answer(request: Request) -> Response:
        return PlainTextResponse("not a websocket")

    server = Server()
    handle = await server.serve(answer, [Port.TCP(0)])
    try:
        client = Client(ClientConfig(versions=[Version.V1_1], secure=False))
        connection = await client.connect("127.0.0.1", Port.TCP(handle.port))

        # The limits are built before the connection is handed over; a
        # refused handshake is the library's to report, not a TypeError
        # raised after the connection was already let go of.
        with pytest.raises(soyokaze.Error):
            await connection.open_websocket(f"127.0.0.1:{handle.port}", "/chat", Limits(max_header_count=32))

        with pytest.raises(InvalidError):
            await connection.receive()
    finally:
        await handle.close(5)

def test_a_header_copy_survives_its_message_being_consumed():
    message = Message.request(Method.GET, "/", soyokaze.Version.V1_1)
    message.append_header("x-one", "1")
    headers = message.headers

    message.take()
    assert headers.get("x-one") == "1", "a copy owns its fields and reads on after the message is gone"
    with pytest.raises(InvalidError):
        message.headers
    with pytest.raises(InvalidError):
        message.trailers

def test_a_built_native_section_is_freed_once_however_often_it_is_released():
    headers = Headers([("x-one", "1"), ("X-Two", "2")])
    native = headers.build()
    try:
        assert Headers.read(native.peek()) == Headers([("x-one", "1"), ("x-two", "2")]), "a section crosses into the library and back unchanged"
    finally:
        native.release()
    native.release()

    assert headers.get("x-one") == "1", "building leaves the Python section its own"

def test_reading_a_null_native_section_reads_an_empty_one():
    assert Headers.read(0).is_empty()

def test_a_queue_with_a_consumed_instruction_consumes_nothing():
    encoder = qpack.Encoder()
    kept = qpack.EncoderInstruction.Duplicate(0)
    spent = qpack.EncoderInstruction.Duplicate(1)
    spent.release()

    with pytest.raises(InvalidError):
        encoder.queue([kept, spent])
    assert kept.encode(), "an instruction the queue refused must still be its owner's"

    with pytest.raises(InvalidError):
        encoder.queue([kept, kept])
    assert kept.encode()

    encoder.queue([kept])
    assert kept.handle is None

def test_an_http2_frame_too_long_for_its_length_field_is_refused():
    # RFC 9113 §4.1: the length is a 24-bit unsigned integer.
    maximum = (1 << 24) - 1
    assert h2.Frame.Data(1, False, bytes(maximum)).encode()[:3] == b"\xff\xff\xff"
    with pytest.raises(InvalidError):
        h2.Frame.Data(1, False, bytes(maximum + 1))
    with pytest.raises(InvalidError):
        h2.FrameHeader(maximum + 1, h2.FrameType.DATA, 0, 1).encode()

def test_a_number_past_a_variable_length_integer_is_refused():
    # RFC 9000 §16: at most 2^62-1.
    assert quic.Varint.encode(quic.Varint.MAXIMUM) == b"\xff" * 8
    with pytest.raises(InvalidError):
        quic.Varint.encode(quic.Varint.MAXIMUM + 1)
    with pytest.raises(InvalidError):
        h3.Frame.GoAway(quic.Varint.MAXIMUM + 1)

def test_text_that_is_not_utf8_is_replaced_rather_than_trusted():
    assert Text.from_ascii_lowercase(b"\xff").as_str() == "\ufffd"
    assert Text.from_ascii_lowercase("CAFÉ").as_str() == "cafÉ"

async def test_a_runtime_closed_on_the_event_loop_does_not_wait_there():
    runtime = soyokaze.Runtime(1)
    runtime.close()
    runtime.close()
    assert runtime.handle is None

    client = Client(ClientConfig(secure=False), runtime=runtime)
    with pytest.raises(InvalidError):
        await client.get("http://127.0.0.1:9/")

async def test_a_closed_server_lets_its_callbacks_go_while_another_server_is_busy() -> None:
    """One server's callbacks go once *its* callbacks are done, whatever another server is doing."""
    release = threading.Event()

    def stuck(request: Request) -> Response:
        release.wait(10)
        return PlainTextResponse("late")

    def answer(request: Request) -> Response:
        return PlainTextResponse("ok")

    busy = await Server().serve(stuck, [Port.TCP(0)])
    quiet = await Server().serve(answer, [Port.TCP(0)])

    def ask(port: int) -> None:
        with socket.create_connection(("127.0.0.1", port)) as stream:
            stream.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            stream.recv(1024)

    waiting = threading.Thread(target=ask, args=(busy.port,), daemon=True)
    waiting.start()
    try:
        client = Client(ClientConfig(secure=False))
        await client.get(f"http://127.0.0.1:{quiet.port}/")

        held = Callbacks.held()
        await quiet.close(5)
        for _ in range(100):
            Callbacks.prune()
            if Callbacks.held() < held:
                break
            await asyncio.sleep(0.05)
        assert Callbacks.held() < held, "the quiet server's callbacks must go while the busy one is still in a callback"
    finally:
        release.set()
        waiting.join(10)
        await busy.close(5)

def test_new_configuration_fields_reach_the_library() -> None:
    from soyokaze.api.server import ServerConfig
    from soyokaze.tls import TLSConfig, TLSVersion

    struct = ServerConfig(address="127.0.0.1", ipv6_prefix=48, accept_backoff=(0.5, 2.0), ticket_rotation=60.0).build()
    assert struct.ipv6_prefix == 48
    assert (struct.accept_backoff_initial, struct.accept_backoff_maximum) == (0.5, 2.0)
    assert struct.ticket_rotation == 60.0
    assert not struct.disable_quic_retry, "QUIC address validation is on unless asked off"
    assert ServerConfig(quic_retry=False).build().disable_quic_retry
    Server(ServerConfig(address="127.0.0.1"))

    with pytest.raises(InvalidError):
        Server(ServerConfig(address="nowhere"))
    with pytest.raises(InvalidError):
        ServerConfig(ipv6_prefix=129).build()

    client = ClientConfig(max_informational_responses=3, request_timeout=2.5, connection_attempt_delay=0.1).build()
    assert (client.max_informational_responses, client.request_timeout, client.connection_attempt_delay) == (3, 2.5, 0.1)
    assert ClientConfig().build().connection_attempt_delay == 0.25

    assert TLSConfig().build().minimum_version == 0x0303
    assert TLSConfig(minimum_version=TLSVersion(0x0304)).build().minimum_version == 0x0304

async def test_a_server_bound_to_an_address_serves_on_it() -> None:
    from soyokaze.api.server import ServerConfig

    def answer(request: Request) -> Response:
        return PlainTextResponse("here")

    handle = await Server(ServerConfig(address="127.0.0.1")).serve(answer, [Port.TCP(0)])
    try:
        assert handle.addresses()[0].startswith("127.0.0.1:")
        response = await Client(ClientConfig(secure=False)).get(f"http://127.0.0.1:{handle.port}/")
        assert await response.bytes() == b"here"
    finally:
        await handle.close(5)

def test_an_empty_slice_is_not_an_absent_one():
    # A null pointer is what absent means at the C ABI, so an empty value
    # must point somewhere.
    empty = soyokaze.ffi.Slice.of(b"")
    assert empty.data, "an empty value must not read as absent"
    assert empty.len == 0
    assert empty.bytes() == b""

    absent = soyokaze.ffi.Slice.of(None)
    assert not absent.data
    assert absent.bytes() is None

    assert soyokaze.ffi.Slice.of(b"ab").bytes() == b"ab"

class Delayed:
    """A library call that runs, records what it wrote through ``out``, and then lingers.

    Wraps one ``soyokaze_`` function so that it returns only after a pause,
    which leaves time to cancel the task awaiting it while the result is
    already made: the moment a result could be lost.
    """

    def __init__(self, function, out_index: int, pause: float = 0.3) -> None:
        self.function = function
        self.out_index: int = out_index
        self.pause: float = pause
        self.produced: List[int] = []
        self.returned = threading.Event()

    def __call__(self, *arguments):
        status = self.function(*arguments)
        out = arguments[self.out_index]._obj.value
        if status == 0 and out:
            self.produced.append(out)
        threading.Event().wait(self.pause)
        self.returned.set()
        return status

class Freed:
    """A ``_free`` function that records each pointer it is handed."""

    def __init__(self, function) -> None:
        self.function = function
        self.pointers: List[int] = []

    def __call__(self, pointer: int) -> None:
        self.pointers.append(pointer)
        self.function(pointer)

async def settle(delayed: Delayed) -> None:
    """Waits until the lingering call has returned and its result has been let go."""
    while not delayed.returned.is_set():
        await asyncio.sleep(0.01)
    for _ in range(20):
        await asyncio.sleep(0.02)
        gc.collect()

async def test_a_response_that_arrives_after_its_send_was_cancelled_is_freed(monkeypatch):
    server = Server()
    handle = await server.serve(lambda request: PlainTextResponse("late"), [Port.TCP(0)])
    library = soyokaze.ffi.library
    delayed = Delayed(library.soyokaze_client_send_with, 4)
    freed = Freed(library.soyokaze_message_free)
    monkeypatch.setattr(library, "soyokaze_client_send_with", delayed)
    monkeypatch.setattr(library, "soyokaze_message_free", freed)
    try:
        task = asyncio.create_task(Client().get(f"http://127.0.0.1:{handle.port}/"))
        while not delayed.produced:
            await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await settle(delayed)
        assert delayed.produced[0] in freed.pointers, "the response nobody received was never freed"
    finally:
        monkeypatch.undo()
        await handle.close(None)

async def test_a_connection_opened_after_its_connect_was_cancelled_is_freed(monkeypatch):
    server = Server()
    handle = await server.serve(lambda request: PlainTextResponse("unused"), [Port.TCP(0)])
    library = soyokaze.ffi.library
    delayed = Delayed(library.soyokaze_client_connect, 5)
    freed = Freed(library.soyokaze_connection_free)
    monkeypatch.setattr(library, "soyokaze_client_connect", delayed)
    monkeypatch.setattr(library, "soyokaze_connection_free", freed)
    try:
        task = asyncio.create_task(Client(ClientConfig(secure=False)).connect("127.0.0.1", Port.TCP(handle.port)))
        while not delayed.produced:
            await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await settle(delayed)
        assert delayed.produced[0] in freed.pointers, "the connection nobody received was never freed"
    finally:
        monkeypatch.undo()
        await handle.close(None)

async def test_a_server_started_after_its_serve_was_cancelled_is_closed(monkeypatch):
    library = soyokaze.ffi.library
    held = Callbacks.held()
    delayed = Delayed(library.soyokaze_server_serve, 5)
    monkeypatch.setattr(library, "soyokaze_server_serve", delayed)
    try:
        task = asyncio.create_task(Server().serve(lambda request: PlainTextResponse("orphan"), [Port.TCP(0)]))
        while not delayed.produced:
            await asyncio.sleep(0.01)
        port = library.soyokaze_server_handle_port(delayed.produced[0])
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await settle(delayed)
        for _ in range(100):
            if Callbacks.held() <= held:
                break
            await asyncio.sleep(0.05)
        assert Callbacks.held() <= held, "the orphaned server's callbacks were never released"
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
    finally:
        monkeypatch.undo()

def test_a_default_server_and_client_are_bounded():
    from soyokaze import ClientConfig
    from soyokaze.api.server import ServerLimits

    limits = ServerLimits()
    assert limits.max_connections > 0, "a default server must not take connections without bound"
    assert 0 < limits.max_connections_per_ip < limits.max_connections, "one address must leave room for others"

    assert ClientConfig().build().request_timeout > 0, "a default client must not wait on one request forever"
