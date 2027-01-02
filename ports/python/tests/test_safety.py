"""What the bindings promise about native handles, checked against that promise.

The C ABI frees a handle the moment it is asked to, lets one call at a time
change a handle, and calls back into code that must still exist. The
bindings are what keep a Python program from ever breaking those rules,
whatever it does with its objects and its tasks: these tests do the things a
program is allowed to do — cancel, drop, close from another task, let a
handle go — and check that each one ends in an exception or a result, never
in freed memory.
"""

import array
import asyncio
import gc
import pathlib
import socket
import subprocess
import sys
import threading
import time
import weakref

from typing import Callable, List, Tuple

import pytest

import soyokaze
from soyokaze import BodyStream, Client, ClientConfig, InvalidError, Limits, Message, Method, PlainTextResponse, Port, Request, Response, Server, Version
from soyokaze.altsvc import AltService, AltSvc
from soyokaze.api.cluster import Callbacks
from soyokaze.auth import Challenge
from soyokaze.connectudp import Capsule
from soyokaze.runtime import Handle
from soyokaze.websocket import Frame, Opcode
from soyokaze.codecs import hpack, qpack
from soyokaze.helpers.text import Text
from soyokaze.types import Headers, InterimHooks
from soyokaze.versions import h2, h3, quic

def run_python(program: str) -> str:
    """What ``program`` prints in an interpreter of its own, for what would
    otherwise hang or crash this one, or change what the whole process shares."""
    finished = subprocess.run([sys.executable, "-c", program], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, text=True)
    assert finished.returncode == 0, finished.stderr
    return finished.stdout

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

# ---------------------------------------------------------- closing a server

class Told(soyokaze.Handler):
    """Answers at once, noting each request it was called for."""

    def __init__(self) -> None:
        self.called: List[float] = []

    def on_request(self, request: Request) -> Response:
        self.called.append(time.monotonic())
        return PlainTextResponse("ok")

async def test_a_close_given_up_on_while_every_worker_waits_still_closes_the_server():
    program = """
import asyncio, socket
import soyokaze
from soyokaze import Client, ClientConfig, PlainTextResponse, Port, Server, Version
from soyokaze.api.cluster import Callbacks
from soyokaze.runtime import Threads

async def main():
    Threads.configure(1)
    server = await Server().serve(lambda request: PlainTextResponse("ok"), [Port.TCP(0)])
    port = server.port
    silent = socket.socket(); silent.bind(("127.0.0.1", 0)); silent.listen()
    client = Client(ClientConfig(versions=[Version.V1_1], secure=False))
    connection = await client.connect("127.0.0.1", Port.TCP(silent.getsockname()[1]))
    waiting = asyncio.ensure_future(connection.receive())
    await asyncio.sleep(0.1)
    closing = asyncio.ensure_future(server.close(1.0))
    await asyncio.sleep(0)
    closing.cancel()
    await asyncio.sleep(1.5)
    waiting.cancel()
    assert Callbacks.held() == 0, "the callbacks of a closed server are let go"
    try:
        socket.create_connection(("127.0.0.1", port), 1).close()
    except OSError:
        print("closed")

asyncio.run(asyncio.wait_for(main(), 15))
"""
    assert run_python(program).strip() == "closed"

@pytest.mark.parametrize("version", [Version.V1_1, Version.V2_0])
async def test_nothing_is_called_once_a_close_has_returned(version: Version):
    # The observer holds the connection's step up past the deadline, so the
    # close returns with a request about to be handed to the handler.
    entered, leave = threading.Event(), threading.Event()
    events: List[float] = []

    def observer(event: soyokaze.ServerEvent) -> None:
        events.append(time.monotonic())
        if event.kind == soyokaze.EventKind.REQUEST_STARTED:
            entered.set()
            leave.wait(10)

    handler = Told()
    held = Callbacks.held()
    server = await Server(soyokaze.ServerConfig(observer=observer)).serve(handler, [Port.TCP(0)])
    client = Client(ClientConfig(versions=[version], secure=False))
    asking = asyncio.ensure_future(client.get(f"http://127.0.0.1:{server.port}/"))
    assert await soyokaze.Threads.offload(entered.wait, 5)

    began = time.monotonic()
    await server.close(0.1)
    closed = time.monotonic()
    assert closed - began < 5, "a callback that does not return must not hold the close past its deadline"
    assert Callbacks.held() == held + 1, "the observer is still being called, and its code must be kept"

    leave.set()
    await asyncio.sleep(0.3)
    assert not [at for at in handler.called + events if at > closed], "called after the close returned"
    try:
        assert (await asking).status_code == 500, "no handler answered"
    except soyokaze.Error:
        pass

    for _ in range(100):
        Callbacks.prune()
        if Callbacks.held() == held:
            break
        await asyncio.sleep(0.05)
    assert Callbacks.held() == held

async def test_a_clusters_close_keeps_its_deadline_while_a_handler_is_stuck():
    leave = threading.Event()
    entered = threading.Event()
    held = Callbacks.held()

    def stuck(request: Request) -> Response:
        entered.set()
        leave.wait(20)
        return PlainTextResponse("late")

    cluster = await Server().run(stuck, [Port.TCP(0)], 2)
    asking = asyncio.ensure_future(Client(ClientConfig(versions=[Version.V1_1], secure=False)).get(f"http://127.0.0.1:{cluster.port}/"))
    assert await soyokaze.Threads.offload(entered.wait, 5)

    began = time.monotonic()
    await cluster.close(0.2)
    assert time.monotonic() - began < 5
    assert Callbacks.held() == held + 1, "the handler still runs, so its code must be kept"
    leave.set()
    with pytest.raises(soyokaze.Error):
        await asking

async def test_handlers_waiting_for_a_thread_leave_some_for_files(tmp_path: pathlib.Path):
    page = tmp_path / "page.txt"
    page.write_text("from a file")
    leave = asyncio.Event()
    busy = 0

    async def handler(request: Request) -> Response:
        nonlocal busy
        if request.path() == "/file":
            return soyokaze.FileResponse(page)
        busy += 1
        await leave.wait()
        return PlainTextResponse("ok")

    # Four threads: one kept back, so three calls at once.
    runtime = soyokaze.Runtime(2, blocking_threads=4)
    server = await Server().serve(handler, [Port.TCP(0)], runtime)
    client = Client(ClientConfig(versions=[Version.V2_0], secure=False))
    base = f"http://127.0.0.1:{server.port}"
    first = await client.get(f"{base}/file")
    assert await first.text() == "from a file"

    asking = [asyncio.ensure_future(client.get(f"{base}/{index}")) for index in range(5)]
    for _ in range(100):
        if busy == 3:
            break
        await asyncio.sleep(0.02)
    await asyncio.sleep(0.1)
    assert busy == 3

    message = Message.from_response(soyokaze.FileResponse(page))
    assert await asyncio.wait_for(message.body(runtime), 5) == b"from a file", "a file is read while every slot is taken"

    leave.set()
    assert [response.status_code for response in await asyncio.gather(*asking)] == [200] * 5, "the rest waited their turn"
    await server.close(5)

# --------------------------------------------------------- giving up, sharing

async def test_a_cancelled_handshake_gives_up():
    peer = Silent()
    try:
        client, connection = await connected(peer)
        opening = asyncio.ensure_future(connection.open_websocket("x", "/", Limits(read_timeout=30.0, receive_timeout=30.0)))
        await asyncio.sleep(0.2)
        assert peer.accepted[0].recv(4096).startswith(b"GET / HTTP/1.1")
        opening.cancel()
        with pytest.raises(asyncio.CancelledError):
            await opening
        # The peer sees the connection go, long before any timeout.
        peer.accepted[0].settimeout(5)
        assert await soyokaze.Threads.offload(peer.accepted[0].recv, 1) == b""
    finally:
        peer.close()

def test_a_view_of_a_table_keeps_what_it_is_part_of():
    for codec in (hpack, qpack):
        for owner in (codec.Encoder, codec.Decoder):
            made = owner()
            gone = weakref.ref(made)
            table = made.dynamic_table()
            del made
            gc.collect()
            assert gone() is not None and table.len() == 0
            del table
            gc.collect()
            assert gone() is None

def test_objects_shared_between_threads_are_used_by_one_at_a_time():
    program = """
import threading
from soyokaze.codecs import hpack
from soyokaze.codecs.fields import HeaderField
from soyokaze.helpers.sha256 import SHA256
from soyokaze.versions.common import Buffer

encoder, digest, buffer = hpack.Encoder(), SHA256(), Buffer()
fields = [HeaderField(f"x-{index}", "v" * 50) for index in range(40)]

def use():
    for _ in range(600):
        encoder.encode(fields)
        digest.update(b"x" * 1000)
        buffer.extend(b"y" * 100)
        buffer.take(100)

threads = [threading.Thread(target=use) for _ in range(4)]
[thread.start() for thread in threads]
[thread.join() for thread in threads]
assert digest.finish() == SHA256.digest(b"x" * 1000 * 600 * 4)
print("whole", len(buffer))
"""
    assert run_python(program).strip() == "whole 0"

def test_a_hook_that_holds_another_request_can_be_let_go():
    program = """
from soyokaze import Message, Method, Request
from soyokaze.types import InterimHooks

def nested():
    first = Request(Method.GET, "http://a/")
    first.interim = lambda response: None
    Message.from_request(first)
    second = Request(Method.GET, "http://b/")
    second.interim = (lambda held: lambda response: held)(first)
    Message.from_request(second)
    second.interim = None
    return second

second = nested()
del second
print(len(InterimHooks.requests))
"""
    assert run_python(program).strip() == "0"

def test_a_hook_that_refers_to_its_own_request_keeps_neither():
    before = len(InterimHooks.requests)
    request = Request(Method.GET, "http://a/")
    request.interim = (lambda held: lambda response: print(held))(request)
    message = Message.from_request(request)
    gone = weakref.ref(request)
    del request
    gc.collect()
    assert gone() is None, "the library's number for a request must not keep it"
    assert len(InterimHooks.requests) == before
    del message

def test_a_request_collected_while_another_is_sent_does_not_stop_it():
    # A collector that runs every few allocations, over requests in reference
    # cycles: some are collected while a hook is being listed or let go.
    program = """
import faulthandler, gc, threading
from soyokaze import Message, Request
from soyokaze.types import InterimHooks
faulthandler.dump_traceback_later(20, exit=True)
gc.set_threshold(3, 1, 1)
def send():
    for _ in range(1500):
        request = Request("GET", "/")
        request.interim = lambda response: None
        request.itself = request
        Message.from_request(request)
threads = [threading.Thread(target=send) for _ in range(4)]
[thread.start() for thread in threads]
[thread.join() for thread in threads]
gc.collect()
print(len(InterimHooks.requests))
"""
    assert run_python(program).strip() == "0"

EXITING = """
import asyncio, threading, time
from soyokaze import PlainTextResponse, Port, Server
from soyokaze.ffi import library

inside = threading.Event()
def handler(request):
    inside.set()
    time.sleep(DELAY)
    print("returned", flush=True)
    return PlainTextResponse("ok")

async def main():
    global server
    server = await CALL

asyncio.run(main())
import socket
peers = []
def ask():
    peer = socket.create_connection(("127.0.0.1", server.port))
    peer.sendall(b"GET / HTTP/1.1\\r\\nHost: a\\r\\n\\r\\n")
    peers.append(peer)
ask()
assert inside.wait(10)
"""
"""Leaves a server running, with one request in its handler, when it ends."""

@pytest.mark.parametrize("call", ["Server().serve(handler, [Port.TCP(0)])", "Server().run(handler, [Port.TCP(0)], 2)"])
def test_the_interpreters_exit_waits_for_a_callback_still_running(call: str):
    program = EXITING.replace("CALL", call).replace("DELAY", "0.3")
    # Asked for before the package registers its own, so run after it.
    program = """
import atexit
@atexit.register
def last():
    print("running", library.soyokaze_server_callbacks_in_flight(), flush=True)
    ask()
    time.sleep(0.3)
    print("started", library.soyokaze_server_callbacks_in_flight(), flush=True)
""" + program
    assert run_python(program).split("\n")[:3] == ["returned", "running 0", "started 0"], "no callback runs, and none starts, once the bindings let the interpreter go"

def test_the_interpreters_exit_gives_up_on_a_callback_that_stays():
    program = EXITING.replace("CALL", "Server().serve(handler, [Port.TCP(0)])").replace("DELAY", "60")
    program += "from soyokaze.api.cluster import Callbacks\nCallbacks.patience = 0.1\n"
    began = time.monotonic()
    assert run_python(program) == ""
    assert time.monotonic() - began < 30

def test_a_forked_child_starts_over_and_refuses_what_it_inherited():
    program = """
import asyncio, os, warnings
import soyokaze
from soyokaze import Client, ClientConfig, InvalidError, PlainTextResponse, Port, Server, Version

warnings.simplefilter("ignore")
config = ClientConfig(versions=[Version.V1_1], secure=False)

async def exchange():
    server = await Server().serve(lambda request: PlainTextResponse("ok"), [Port.TCP(0)])
    response = await Client(config).get(f"http://127.0.0.1:{server.port}/")
    await server.close(1)
    return response.status_code

async def refused(call):
    try:
        await call
    except InvalidError as failure:
        assert "forked" in str(failure), failure
        return True
    return False

async def child():
    assert await refused(client.get("http://127.0.0.1:1/")), "an inherited client"
    assert await refused(server.close(1)), "an inherited server"
    return await exchange()

async def parent():
    global client, server
    client = Client(config)
    server = await Server().serve(lambda request: PlainTextResponse("ok"), [Port.TCP(0)])
    return await exchange()

assert asyncio.run(parent()) == 200
process = os.fork()
if process == 0:
    status = 1
    try:
        status = 0 if asyncio.run(asyncio.wait_for(child(), 10)) == 200 else 2
        client = server = None
    finally:
        os._exit(status)
print(os.waitstatus_to_exitcode(os.waitpid(process, 0)[1]))
asyncio.run(server.close(1))
"""
    assert run_python(program).strip() == "0"

# ------------------------------------------------------ integers out of range

@pytest.mark.parametrize("build", [
    lambda: soyokaze.ServerLimits(max_connections=2**32).build(),
    lambda: soyokaze.ServerLimits(max_connections_per_ip=-1).build(),
    lambda: soyokaze.ServerLimits(backlog=-1).build(),
    lambda: soyokaze.ServerLimits(max_connection_rate=[(1.0, 2**32)]).build(),
    lambda: soyokaze.ServerConfig(uds_mode=2**32).build(),
    lambda: ClientConfig(max_redirects=2**32).build(),
    lambda: ClientConfig(pool_idle_total=2**32).build(),
    lambda: ClientConfig(retry=soyokaze.RetryPolicy(statuses=[65736])).build(),
    lambda: soyokaze.Gate(2**32, 0, [], 0),
    lambda: soyokaze.Gate(0, 0, [], -1),
    lambda: soyokaze.UDPTemplate(soyokaze.UDPTemplate.default().as_str()).expand("example.com", 70000),
    lambda: Message.from_response(Response(65736)),
    lambda: hpack.Encoder().set_capacity_limit(-1),
    lambda: h2.Frame.WindowUpdate(1, 2**32),
], ids=str)
def test_an_integer_its_c_type_cannot_hold_is_refused(build: Callable[[], object]):
    # Taken modulo the type's width, 2**32 connections would be none at all,
    # which means no limit, and status 65736 would be 200.
    with pytest.raises(InvalidError, match="out of range"):
        build()

async def test_a_close_refused_for_its_timeout_leaves_the_server_to_be_closed():
    for start in (lambda: Server().serve(lambda request: PlainTextResponse("ok"), [Port.TCP(0)]), lambda: Server().run(lambda request: PlainTextResponse("ok"), [Port.TCP(0)], workers=1)):
        server = await start()
        with pytest.raises(TypeError):
            await server.close("soon")
        assert server.handle is not None
        await server.close(1.0)
        assert server.handle is None

async def test_closes_awaited_together_all_return():
    # Each call is made by a worker, which may end one close between another's
    # look at the handle and its claim on it.
    interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        for _ in range(40):
            server = await Server().serve(lambda request: PlainTextResponse("ok"), [Port.TCP(0)])
            await asyncio.gather(*[server.close(1.0) for _ in range(4)])
    finally:
        sys.setswitchinterval(interval)

async def test_a_close_that_loses_the_handle_as_it_claims_it_has_nothing_to_do(monkeypatch: pytest.MonkeyPatch):
    """The same race, decided: the handle goes right before it is claimed."""
    client_config = ClientConfig(versions=[Version.V1_1], secure=False)
    server = await Server().serve(lambda request: PlainTextResponse("ok"), [Port.TCP(0)])
    cluster = await Server().run(lambda request: PlainTextResponse("ok"), [Port.TCP(0)], 1)
    connection = await Client(client_config).connect("127.0.0.1", Port.TCP(server.port))

    offload = Handle.offload
    for closing, close in ((connection, connection.close), (server, lambda: server.close(1.0)), (cluster, lambda: cluster.close(1.0))):
        taken = closing.native.pointer

        async def late(call: Callable[[], object], exclusive: Handle, **options: object) -> object:
            exclusive.pointer = None
            return await offload(call, exclusive=exclusive, **options)

        monkeypatch.setattr(Handle, "offload", late)
        await close()
        monkeypatch.setattr(Handle, "offload", offload)
        closing.native.pointer = taken

    await connection.close()
    await cluster.close(1.0)
    await server.close(1.0)

@pytest.mark.parametrize("wrong", [3, 2.5, None, ["a"]])
def test_what_is_not_octets_is_refused_rather_than_made_into_them(wrong: object):
    message = Message.request(Method.POST, "/", Version.V1_1)
    for take in (message.set_body, lambda value: message.append_header("x", value), lambda value: Capsule(0, value), lambda value: Frame(Opcode.BINARY, value).encode()):
        if wrong is None and take == message.set_body:
            continue
        with pytest.raises(TypeError):
            take(wrong)

@pytest.mark.parametrize("source", [b"hello", "hello", bytearray(b"hello"), memoryview(b"hello")])
def test_a_body_in_hand_is_no_source_of_pieces(source: object):
    with pytest.raises(TypeError):
        BodyStream(source, 5, 4)

@pytest.mark.parametrize("asynchronous", [False, True])
async def test_a_piece_that_is_not_octets_ends_the_stream(asynchronous: bool):
    async def pieces():
        yield 5

    with pytest.raises(TypeError):
        await BodyStream(pieces() if asynchronous else [5], None, 4).collect()

def test_a_value_refused_part_way_frees_what_was_made_of_it(monkeypatch: pytest.MonkeyPatch):
    made: List[str] = []
    freed: List[str] = []

    class Counting:
        """The library, noting each of these handles as it comes and goes."""

        def __getattr__(self, name: str) -> object:
            function = getattr(soyokaze.ffi.library, name)
            kind = name.rsplit("_", 1)[0]
            if name.endswith(("_new", "_free")) and "error" not in name:
                def noted(*arguments: object) -> object:
                    (made if name.endswith("_new") else freed).append(kind)
                    return function(*arguments)
                return noted
            return function

    counting = Counting()
    for module in (soyokaze.types, soyokaze.auth, soyokaze.altsvc, soyokaze.connectudp, soyokaze.codecs.fields):
        monkeypatch.setattr(module, "library", counting)

    headers = Headers()
    headers.fields.append(("\ud800", b""))
    good, bad = AltService("h2", None, 443), AltService("h2", "\ud800", 443)
    policy = soyokaze.UDPProxyPolicy()
    policy.allow = ["\ud800"]
    attempts: List[Callable[[], object]] = [
        headers.build,
        lambda: soyokaze.codecs.fields.Fields.handle([("not a", "HeaderField")]),
        Challenge("Basic", None, [("realm", "\ud800")]).build,
        lambda: Challenge.preferred([Challenge("Basic"), Challenge("\ud800")]),
        AltSvc([good, bad]).build,
        lambda: good.same(bad),
        policy.build,
    ]
    for attempt in attempts:
        made.clear()
        freed.clear()
        with pytest.raises((UnicodeEncodeError, AttributeError)):
            attempt()
        assert made and sorted(made) == sorted(freed)

def test_any_buffer_is_octets():
    for data in (bytearray(b"\x01\x02"), memoryview(b"\x01\x02"), array.array("B", [1, 2]), soyokaze.Octets.from_slice(b"\x01\x02")):
        assert Capsule(0, data).value == b"\x01\x02"
