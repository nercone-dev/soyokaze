"""The WebSocket protocol, over all three versions of HTTP.

A :class:`WebSocketConnection` comes out of ``Client.websocket``,
``Connection.open_websocket``, or a server's ``on_websocket`` callback, and
is driven the same way whichever side produced it — the same symmetry the
crate's ``websocket`` module keeps.

Everything that goes to or comes from the peer is awaited; the framing and
the handshake below it — :class:`Frame`, :class:`Upgrade`, :class:`Connect`
— only ever look at octets already in hand, so they stay ordinary calls.
"""

import ctypes
import enum

from typing import Any, Callable, Optional, Sequence, Tuple, TypeVar, Union

from . import ffi
from .errors import Error, InvalidError, Status, TLSError
from .ffi import library
from .models import Limits, Message, Role, Version
from .runtime import Handle, Runtime

T = TypeVar("T")

GUID = library.soyokaze_websocket_guid().text()
"""The fixed string a ``Sec-WebSocket-Accept`` is derived with."""

VERSION = library.soyokaze_websocket_version().text()
"""The one protocol version this library speaks."""

PROTOCOL = library.soyokaze_websocket_protocol().text()
"""The token an upgrade names the protocol by."""

MAXIMUM_CONTROL_PAYLOAD = library.soyokaze_websocket_maximum_control_payload()
"""How large a control frame's payload may be."""

class Opcode(enum.IntEnum):
    """What a frame is, as its wire number."""

    CONTINUATION = 0x0
    TEXT = 0x1
    BINARY = 0x2
    CLOSE = 0x8
    PING = 0x9
    PONG = 0xA

    def code(self):
        """The wire number of this opcode."""
        return int(self)

    @classmethod
    def from_code(cls, code):
        """The opcode a wire number names, or ``None``."""
        return cls(code) if library.soyokaze_websocket_opcode_known(code) else None

    def control(self):
        """Whether this is a control frame, which must be short and unfragmented."""
        return library.soyokaze_websocket_opcode_control(int(self))

class CloseCode(enum.IntEnum):
    """Why a connection is being closed, as its wire number."""

    NORMAL = 1000
    GOING_AWAY = 1001
    PROTOCOL_ERROR = 1002
    UNSUPPORTED_DATA = 1003
    INVALID_PAYLOAD = 1007
    POLICY_VIOLATION = 1008
    MESSAGE_TOO_BIG = 1009
    MANDATORY_EXTENSION = 1010
    INTERNAL_ERROR = 1011

    def code(self):
        """The wire number of this close code."""
        return int(self)

    @classmethod
    def from_code(cls, code):
        """The close code a wire number names, or ``None``."""
        return cls(code) if library.soyokaze_websocket_close_code_known(code) else None

    @classmethod
    def permitted(cls, code):
        """Whether a close code may be sent on the wire.

        The codes reserved for local use are refused, as are codes outside the
        ranges the protocol sets aside.
        """
        return library.soyokaze_websocket_close_code_permitted(code)

class FrameHead:
    """The head of a frame, as it sits on the wire."""

    def __init__(self, fin, opcode, mask, start, length):
        self.fin = fin
        self.opcode = Opcode(opcode)
        self.mask = mask
        self.start = start
        self.length = length

    @classmethod
    def taken(cls, struct):
        """The :class:`FrameHead` a ``soyokaze_websocket_frame_head_t`` stands for."""
        return cls(struct.fin, struct.opcode, bytes(struct.mask) if struct.masked else None, struct.start, struct.length)

    @classmethod
    def decode(cls, data):
        """Reads the head of a frame, or ``None`` when more octets are needed."""
        data = ffi.Library.encoded(data)
        out, error = ffi.WebSocketFrameHead(), Error.out()
        status = library.soyokaze_websocket_frame_head(data, len(data), ctypes.byref(out), ctypes.byref(error))
        if Status(status) == Status.CLOSED:
            return None
        Error.raise_for(status, error)
        return cls.taken(out)

    def __repr__(self):
        return f"FrameHead({self.opcode.name}, {self.length} octets{'' if self.fin else ', continued'})"

class Frame:
    """One WebSocket frame, with its payload always unmasked.

    Masking is applied on the way out and undone on the way in, so nothing
    above the framing layer sees it.
    """

    def __init__(self, opcode, payload=b"", fin=True, mask=None):
        self.opcode = Opcode(opcode)
        self.payload = payload
        self.fin = fin
        self.mask = mask

    @classmethod
    def random(cls, count):
        """``count`` cryptographically secure random octets."""
        out = (ctypes.c_uint8 * count)()
        if not library.soyokaze_websocket_random(out, count):
            raise TLSError("no source of randomness is reachable")
        return bytes(out)

    @classmethod
    def masking_key(cls):
        """A fresh masking key: four unpredictable octets.

        It has to be unpredictable: masking exists so that a client cannot be
        tricked into putting attacker-chosen octets on the wire verbatim,
        which a guessable key would undo.
        """
        key = library.soyokaze_websocket_masking_key().taken()
        if key is None:
            raise TLSError("no source of randomness is reachable")
        return key

    @classmethod
    def apply_mask(cls, mask, payload):
        """Applies a masking key, which also removes one."""
        payload = (ctypes.c_uint8 * len(payload)).from_buffer_copy(ffi.Library.encoded(payload))
        library.soyokaze_websocket_apply_mask(ffi.Library.encoded(mask), payload, len(payload))
        return bytes(payload)

    @classmethod
    def decode(cls, data):
        """Reads one frame, or ``None`` when more octets are needed.

        Returns ``(read, frame)``.
        """
        data = ffi.Library.encoded(data)
        head, payload, read, error = ffi.WebSocketFrameHead(), ffi.Buffer(), ctypes.c_size_t(), Error.out()
        status = library.soyokaze_websocket_frame_decode(data, len(data), ctypes.byref(head), ctypes.byref(payload), ctypes.byref(read), ctypes.byref(error))
        if Status(status) == Status.CLOSED:
            return None
        Error.raise_for(status, error)
        return read.value, cls(head.opcode, payload.take(), head.fin, bytes(head.mask) if head.masked else None)

    def encode(self):
        """The frame as it sits on the wire."""
        payload = ffi.Library.encoded(self.payload)
        mask = None if self.mask is None else ffi.Library.encoded(self.mask)
        return library.soyokaze_websocket_frame_encode(self.fin, int(self.opcode), mask, payload, len(payload)).take()

    def __repr__(self):
        return f"Frame({self.opcode.name}, {len(self.payload)} octets{'' if self.fin else ', continued'})"

class WebSocketConnection:
    """A WebSocket connection.

    Work in messages with :meth:`receive_message`, which reassembles
    fragments and answers pings on its own, or in frames with
    :meth:`receive` where that control is wanted. Usable as an async context
    manager, which runs the closing handshake on the way out::

        async with await client.websocket(url) as socket:
            ...

    The socket is full duplex: a send runs while a receive is waiting, so one
    task can wait for messages while another sends them. Calls in the same
    direction — two sends, or two receives — are made one after another in
    the order they were asked for, and frames never interleave on the wire.

    Cancelling a waiting call makes it give up. A cancelled receive leaves
    sending working and a cancelled send leaves receiving working, but the
    direction given up on is then fit only for :meth:`close`.
    """

    def __init__(self, handle: Any, runtime: Optional[Runtime] = None) -> None:
        """Wraps a native socket handle, taking ownership of it.

        ``runtime`` is the runtime the socket's I/O runs on, held so that it
        outlives the socket; a socket a server handed over is held by the
        server instead, and passes none.
        """
        pointer = getattr(handle, "value", handle)
        self.native: Handle = Handle(pointer, library.soyokaze_websocket_free, "socket")
        """The socket itself, held by every call so it is never freed under one."""
        self.sending: Handle = Handle(pointer, None, "socket")
        """Orders the calls that send, one at a time; never frees anything."""
        self.receiving: Handle = Handle(pointer, None, "socket")
        """Orders the calls that receive, one at a time; never frees anything."""
        self.runtime: Optional[Runtime] = runtime

        # What never changes is read once, while nothing else can be using
        # the handle; whether the closing handshake has begun is noted after
        # every call.
        self.settled_role: Role = Role(library.soyokaze_websocket_role(pointer))
        self.settled_id: bytes = library.soyokaze_websocket_id(pointer).take()
        self.settled_limits: "WebSocketLimits" = WebSocketLimits.taken(library.soyokaze_websocket_limits(pointer))
        self.known_closing: bool = library.soyokaze_websocket_closing(pointer)

    def __del__(self) -> None:
        native = getattr(self, "native", None)
        if native is not None:
            native.release()

    @property
    def handle(self) -> Optional[int]:
        """The native pointer, or ``None`` once the socket is released."""
        return self.native.pointer

    async def __aenter__(self) -> "WebSocketConnection":
        return self

    async def __aexit__(self, kind: Any, value: Any, traceback: Any) -> bool:
        # Even when the closing handshake has begun: a close echo the socket
        # still owes the peer goes out here, and a socket already shut down
        # makes this a no-op.
        if self.native:
            await self.close()
        return False

    @property
    def role(self) -> Role:
        """Which end of the connection this is, which decides masking."""
        return self.settled_role

    def closing(self) -> bool:
        """Whether the closing handshake has begun, as of the last call that finished."""
        return self.known_closing

    def id(self) -> bytes:
        """The identifier of the connection this came from."""
        return self.settled_id

    def run(self, call: Callable[[int], T]) -> Callable[[], T]:
        """``call`` with the socket pointer, noting afterwards whether the socket is closing."""

        def run() -> T:
            result = call(self.native.current())
            self.known_closing = library.soyokaze_websocket_closing(self.native.current())
            return result

        return run

    def interrupt(self, call: Callable[[int], Any]) -> None:
        """Makes ``call`` — one of the ``_interrupt`` functions — on the socket, unless it is already freed."""
        self.native.interrupt(call)

    async def offload(self, call: Callable[[int], T], lane: Handle, interrupt: Callable[[int], Any]) -> T:
        """Awaits a call on a worker thread, after the calls queued before it in ``lane``.

        ``lane`` is :attr:`sending` or :attr:`receiving`, so calls in one
        direction wait for each other and never for the other direction. The
        socket itself is held, not had exclusively, so a call in each
        direction can run at once; the library allows that. A cancelled call
        is made to give up through ``interrupt``, which is reached through
        :attr:`native` so it is never made on a socket already freed.
        """
        shared = (self.native,) if self.runtime is None else (self.native, self.runtime.native)
        return await Handle.offload(self.run(call), exclusive=lane, shared=shared, interrupt=lambda _: self.interrupt(interrupt))

    async def send(self, frame: Frame) -> None:
        """Sends one frame. The mask is set from the role."""
        payload = ffi.Library.encoded(frame.payload)
        fin, opcode = frame.fin, int(frame.opcode)
        error = Error.out()
        status = await self.offload(lambda socket: library.soyokaze_websocket_send(socket, fin, opcode, payload, len(payload), ctypes.byref(error)), self.sending, library.soyokaze_websocket_interrupt_send)
        Error.raise_for(status, error)

    async def receive(self) -> Frame:
        """Receives one frame, without reassembling or answering anything."""
        fin = ctypes.c_bool()
        opcode = ctypes.c_uint8()
        out = ffi.Buffer()
        error = Error.out()
        status = await self.offload(lambda socket: library.soyokaze_websocket_receive(socket, ctypes.byref(fin), ctypes.byref(opcode), ctypes.byref(out), ctypes.byref(error)), self.receiving, library.soyokaze_websocket_interrupt_receive)
        Error.raise_for(status, error)
        return Frame(Opcode(opcode.value), out.take(), fin.value)

    async def send_message(self, opcode: Optional[Opcode], payload: Union[str, bytes]) -> None:
        """Sends a whole message as one unfragmented frame.

        The mirror of :meth:`receive_message`, which hands back the same pair
        in the same order, so what one returns the other takes. An ``opcode``
        of ``None`` takes it from the payload: ``str`` goes as text and
        ``bytes`` as binary.
        """
        if opcode is None:
            opcode = Opcode.TEXT if isinstance(payload, str) else Opcode.BINARY

        code = int(Opcode(opcode))
        encoded = ffi.Library.encoded(payload)
        error = Error.out()
        status = await self.offload(lambda socket: library.soyokaze_websocket_send_message(socket, code, encoded, len(encoded), ctypes.byref(error)), self.sending, library.soyokaze_websocket_interrupt_send)
        Error.raise_for(status, error)

    async def receive_message(self) -> Tuple[Opcode, bytes]:
        """Receives one whole message, reassembling fragments.

        A ping is answered with a pong along the way, and a close is echoed
        back — unless this end sent one first — and then returned as
        ``(Opcode.CLOSE, payload)`` so the caller knows the connection is
        finishing.
        """
        opcode = ctypes.c_uint8()
        out = ffi.Buffer()
        error = Error.out()
        status = await self.offload(lambda socket: library.soyokaze_websocket_receive_message(socket, ctypes.byref(opcode), ctypes.byref(out), ctypes.byref(error)), self.receiving, library.soyokaze_websocket_interrupt_receive)
        Error.raise_for(status, error)
        return Opcode(opcode.value), out.take()

    def limits(self) -> "WebSocketLimits":
        """The limits this connection is running under."""
        return self.settled_limits

    async def close(self, code: CloseCode = CloseCode.NORMAL, reason: str = "") -> None:
        """Closes the connection, running the closing handshake.

        The close frame goes out after the sends queued before it. A receive
        waiting meanwhile is left to take the peer's answer, which it returns
        as ``(Opcode.CLOSE, payload)``; one still waiting once the close is
        done — the peer never answered — is made to give up. A pong or close
        echo still owed the peer goes out first. Once the socket is shut down
        — closed before, or failed because the peer broke the protocol — this
        does nothing.
        """
        number = int(CloseCode(code))
        encoded = ffi.Library.encoded(reason)
        try:
            closed = await self.offload(lambda socket: library.soyokaze_websocket_close(socket, number, encoded, len(encoded)), self.sending, library.soyokaze_websocket_interrupt_send)
        finally:
            self.interrupt(library.soyokaze_websocket_interrupt_receive)
        if not closed:
            raise InvalidError("the close was refused")

    def finish(self) -> None:
        """Closes the socket without awaiting, from a thread that may block.

        For a server's WebSocket callback, which runs on one of the library's
        threads once the handler is done: a call still waiting is made to
        give up, the closing handshake is run — or finished, sending a close
        echo still owed — unless the socket is already shut down, and the
        socket is released.
        """
        if not self.native:
            return

        if self.sending.writers or self.receiving.writers:
            self.interrupt(library.soyokaze_websocket_interrupt)
        try:
            self.native.reserve(False)
        except InvalidError:
            return

        try:
            ticket = self.sending.reserve(True)
            try:
                with self.sending.turn(ticket):
                    pointer = self.native.current()
                    library.soyokaze_websocket_close(pointer, int(CloseCode.NORMAL), b"", 0)
                    self.known_closing = True
            finally:
                self.sending.settle(True)
        finally:
            self.native.settle(False)
            self.native.release()

class Upgrade:
    """The HTTP/1.1 ``Upgrade`` handshake.

    The client offers a nonce and the server answers with the accept key
    derived from it, which is what shows the peer read the request rather than
    having stumbled onto the port.
    """

    @classmethod
    def accept_key(cls, key):
        """The ``Sec-WebSocket-Accept`` value for a client's ``Sec-WebSocket-Key``.

        This is not a security mechanism — it only shows the peer read the
        request and is speaking WebSocket rather than something that stumbled
        onto the port.
        """
        key = ffi.Library.encoded(key)
        return library.soyokaze_websocket_accept_key(key, len(key)).take().decode()

    @classmethod
    def nonce(cls):
        """A fresh ``Sec-WebSocket-Key``: sixteen random octets, base64 encoded."""
        nonce = library.soyokaze_websocket_nonce().taken()
        if nonce is None:
            raise TLSError("no source of randomness is reachable")
        return nonce.decode()

    @classmethod
    def request(cls, host, target, key, version=Version.V1_1):
        """The upgrade request that opens a WebSocket."""
        host, target, key = ffi.Library.encoded(host), ffi.Library.encoded(target), ffi.Library.encoded(key)
        handle = library.soyokaze_websocket_upgrade_request(host, len(host), target, len(target), key, len(key), int(version))
        if not handle:
            raise InvalidError("the request was refused")
        return Message(handle=handle)

    @classmethod
    def response(cls, key, version=Version.V1_1):
        """The ``101 Switching Protocols`` that accepts an upgrade."""
        key = ffi.Library.encoded(key)
        handle = library.soyokaze_websocket_upgrade_response(key, len(key), int(version))
        if not handle:
            raise InvalidError("the key was refused")
        return Message(handle=handle)

    @classmethod
    def verify_request(cls, request):
        """Checks an upgrade request, handing back the key it carried."""
        key, error = ffi.Buffer(), Error.out()
        Error.raise_for(library.soyokaze_websocket_verify_upgrade_request(request.handle, ctypes.byref(key), ctypes.byref(error)), error)
        return key.take().decode()

    @classmethod
    def verify_response(cls, response, key):
        """Checks the response to an upgrade request against the key that was sent."""
        key, error = ffi.Library.encoded(key), Error.out()
        Error.raise_for(library.soyokaze_websocket_verify_upgrade_response(response.handle, key, len(key), ctypes.byref(error)), error)

class Connect:
    """The extended CONNECT handshake, which HTTP/2 and HTTP/3 use instead.

    There is no nonce and no accept key: the stream itself is the tunnel, so
    nothing has to prove the peer read the request.
    """

    @classmethod
    def request(cls, authority, target, version=Version.V2_0):
        """The extended CONNECT request that opens a WebSocket."""
        authority, target = ffi.Library.encoded(authority), ffi.Library.encoded(target)
        handle = library.soyokaze_websocket_connect_request(authority, len(authority), target, len(target), int(version))
        if not handle:
            raise InvalidError("the request was refused")
        return Message(handle=handle)

    @classmethod
    def response(cls, version=Version.V2_0):
        """The ``200 OK`` that accepts an extended CONNECT."""
        return Message(handle=library.soyokaze_websocket_connect_response(int(version)))

    @classmethod
    def verify_request(cls, request):
        """Checks an extended CONNECT request."""
        error = Error.out()
        Error.raise_for(library.soyokaze_websocket_verify_connect_request(request.handle, ctypes.byref(error)), error)

    @classmethod
    def verify_response(cls, response):
        """Checks the response to an extended CONNECT."""
        error = Error.out()
        Error.raise_for(library.soyokaze_websocket_verify_connect_response(response.handle, ctypes.byref(error)), error)

class Handshake:
    """Whichever shape the handshake takes, read as one thing.

    A server asks :meth:`requested` whether a request is opening a WebSocket
    at all, and :meth:`verify` whether it is one that may be accepted.
    """

    @classmethod
    def requested(cls, request):
        """Whether a request is asking to open a WebSocket at all."""
        return library.soyokaze_websocket_requested(request.handle)

    @classmethod
    def verify(cls, request):
        """Checks a handshake request, whichever shape it takes."""
        error = Error.out()
        Error.raise_for(library.soyokaze_websocket_verify(request.handle, ctypes.byref(error)), error)

    @classmethod
    def refusal(cls, request, version=None):
        """The response that turns a handshake away."""
        version = request.version if version is None else version
        return Message(handle=library.soyokaze_websocket_refusal(request.handle, int(version)))

    @classmethod
    def origin_allowed(cls, request: Message, allowed: Sequence[str], absent: bool = True) -> bool:
        """Whether a handshake's ``Origin`` is one of ``allowed``, compared ignoring ASCII case.

        ``absent`` decides a handshake that carries no ``Origin``, which a
        browser always sends (RFC 6455 §4.1), so one without comes from some
        other client; one that carries more than one is refused. A server
        answers a handshake this refuses with :meth:`forbidden`
        (RFC 6455 §4.2.2, §10.2).
        """
        encoded = [ffi.Library.encoded(origin) for origin in allowed]
        slices = [ffi.Slice.of(origin) for origin in encoded]
        array = (ffi.Slice * len(slices))(*slices)
        return library.soyokaze_websocket_origin_allowed(request.handle, array, len(slices), absent)

    @classmethod
    def forbidden(cls, request: Message, version: Optional[Version] = None) -> Message:
        """The ``403 Forbidden`` that turns away a handshake from an origin that is not allowed."""
        version = request.version if version is None else version
        return Message(handle=library.soyokaze_websocket_forbidden(request.handle, int(version)))

    @classmethod
    def token_present(cls, headers, name, token):
        """Whether a comma-separated field carries a token, matched case-insensitively."""
        name, token = ffi.Library.encoded(name), ffi.Library.encoded(token)
        return library.soyokaze_websocket_token_present(headers.handle, name, len(name), token, len(token))

class WebSocketLimits:
    """What one WebSocket connection may spend on the peer's behalf.

    Derived from a :class:`Limits <soyokaze.models.Limits>` when a connection
    is built, so a caller sets these through that rather than here.
    """

    FIELDS = [name for name, kind in ffi.WebSocketLimits._fields_]

    def __init__(self, **ceilings):
        defaults = library.soyokaze_websocket_limits_default()

        for name in self.FIELDS:
            setattr(self, name, getattr(defaults, name))

        for name, value in ceilings.items():
            if name not in self.FIELDS:
                raise TypeError(f"{name!r} is not a limit")
            setattr(self, name, value)

    @classmethod
    def taken(cls, struct):
        """The :class:`WebSocketLimits` a ``soyokaze_websocket_limits_t`` stands for."""
        return cls(**{name: getattr(struct, name) for name in cls.FIELDS})

    @classmethod
    def of(cls, limits):
        """The limits a :class:`Limits <soyokaze.models.Limits>` narrows a connection to."""
        struct = Limits.argument(limits)
        return cls.taken(library.soyokaze_websocket_limits_of(Limits.pointer(struct)))

    def __repr__(self):
        return f"WebSocketLimits(max_message_size={self.max_message_size})"
