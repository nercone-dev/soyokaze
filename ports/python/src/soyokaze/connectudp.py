"""Capsules and proxying UDP in HTTP (RFC 9297, RFC 9298).

A client opens a tunnel for UDP to a target with :meth:`Client.udp_proxy
<soyokaze.api.client.Client.udp_proxy>` and gets a :class:`UDPProxySession`;
a server takes such requests on with :meth:`Handler.accept_udp_proxy
<soyokaze.api.server.Handler.accept_udp_proxy>` and answers each in
:meth:`Handler.on_udp_proxy <soyokaze.api.server.Handler.on_udp_proxy>`,
where :class:`UDPForwarder` relays to the target within a
:class:`UDPProxyPolicy` — which, unless told otherwise, permits nothing.

The tunnel runs over whichever version the connection negotiated: an
HTTP/1.1 upgrade, or extended ``CONNECT`` over HTTP/2 and HTTP/3. Payloads go
in DATAGRAM capsules on the stream, and over HTTP/3 in QUIC DATAGRAM frames
when they fit, which may be lost as UDP is.
"""

import ctypes

from typing import Callable, ClassVar, List, Optional, Sequence, Tuple, TypeVar, Union

from . import ffi
from .errors import ClosedError, Error, InvalidError
from .ffi import library
from .runtime import Handle, Runtime
from .types import Headers, Message, Request

T = TypeVar("T")

class Capsule:
    """One capsule (RFC 9297 §3.2): a type and a value."""

    DATAGRAM: ClassVar[int] = 0
    """The DATAGRAM capsule, whose value is an HTTP Datagram's payload."""

    def __init__(self, kind: int, value: bytes) -> None:
        self.kind: int = kind
        self.value: bytes = ffi.Library.octets(value)

    @classmethod
    def datagram(cls, payload: bytes) -> "Capsule":
        """A DATAGRAM capsule carrying ``payload``."""
        return cls(cls.DATAGRAM, payload)

    def encode(self) -> bytes:
        """The capsule on the wire.

        Raises :class:`InvalidError` when the type or the length is past what
        a variable-length integer holds.
        """
        if not 0 <= self.kind < 2**64:
            raise InvalidError("a capsule type is from 0 to 2^62 - 1")
        encoded = library.soyokaze_capsule_encode(self.kind, self.value, len(self.value)).take()
        if not encoded:
            raise InvalidError("a capsule type or length is past 2^62 - 1")
        return encoded

    @classmethod
    def decode(cls, data: bytes, max_capsule_size: int) -> Optional[Tuple["Capsule", int]]:
        """The capsule at the start of ``data`` and how many octets it took,
        or ``None`` when no whole one has arrived yet.

        Raises :class:`LimitError <soyokaze.errors.LimitError>` for a capsule
        longer than ``max_capsule_size``, type and length included.
        """
        octets = ffi.Library.octets(data)
        kind, value, read, error = ctypes.c_uint64(), ffi.Slice(), ctypes.c_size_t(), Error.out()
        status = library.soyokaze_capsule_decode(octets, len(octets), max_capsule_size, ctypes.byref(kind), ctypes.byref(value), ctypes.byref(read), ctypes.byref(error))
        try:
            Error.raise_for(status, error)
        except ClosedError:
            return None
        start = read.value - value.len
        return cls(kind.value, octets[start : read.value]), read.value

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Capsule):
            return NotImplemented
        return (self.kind, self.value) == (other.kind, other.value)

    def __repr__(self) -> str:
        return f"Capsule(kind={self.kind}, value={self.value!r})"

class CapsuleProtocol:
    """The ``Capsule-Protocol`` header field (RFC 9297 §3.4)."""

    FIELD: ClassVar[str] = "capsule-protocol"
    VALUE: ClassVar[str] = "?1"

    @classmethod
    def present(cls, headers: Headers) -> bool:
        """Whether ``headers`` say the stream carries capsules: one field of
        the Boolean true. Anything else is ignored, as RFC 9297 §3.4 says."""
        native = headers.build()
        try:
            return library.soyokaze_capsule_protocol_present(native.peek())
        finally:
            native.release()

    @classmethod
    def announce(cls, headers: Headers) -> None:
        """Says in ``headers`` that the stream carries capsules."""
        headers.set(cls.FIELD, cls.VALUE)

class UDPTarget:
    """Where UDP is relayed: a host, as a name or an address, and a port."""

    def __init__(self, host: str, port: int) -> None:
        self.host: str = host
        self.port: int = port

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, UDPTarget):
            return NotImplemented
        return (self.host, self.port) == (other.host, other.port)

    def __repr__(self) -> str:
        return f"UDPTarget({self.host!r}, {self.port})"

class UDPTemplate:
    """The URI template a proxy is reached through (RFC 9298 §2), naming
    ``target_host`` and ``target_port``.

    A template is held to RFC 9298 §2, and one that breaks it raises
    :class:`InvalidError`: ASCII 0x21-0x7E only, ``{name,name}``,
    ``{?name,name}`` and ``{&name,name}`` expressions (no other operator, no
    ``:`` or ``*`` modifier), no fragment, and the two variables only in the
    path or query. Other variables are allowed and expand to nothing. A
    template may be a whole URI, as a client needs, or start at its path
    with ``/``, which is all a server compares a request against; a client
    refuses a path-only template.
    """

    def __init__(self, text: str) -> None:
        self.text: str = text
        # Expanding for a target that is always valid fails only for a
        # template that is not one.
        self.expand("a", 1)

    @classmethod
    def default(cls) -> "UDPTemplate":
        """``/.well-known/masque/udp/{target_host}/{target_port}/``, the path
        RFC 9298 §3 registers."""
        text = library.soyokaze_udp_template_default().text()
        return cls(text or "")

    def as_str(self) -> str:
        """The template as it was given."""
        return self.text

    def expand(self, host: str, port: int) -> str:
        """The template with ``host`` and ``port`` put in.

        Raises :class:`InvalidError` for a template that is not one, a port
        of 0, or a host that is neither an address nor a DNS name.
        """
        template, encoded = ffi.Library.encoded(self.text), ffi.Library.encoded(host)
        out, error = ffi.Buffer(), Error.out()
        Error.raise_for(library.soyokaze_udp_template_expand(template, len(template), encoded, len(encoded), port, ctypes.byref(out), ctypes.byref(error)), error)
        return out.take().decode()

    def matches(self, target: str) -> Optional[UDPTarget]:
        """The target a request's path and query name under this template,
        or ``None`` when it does not fit."""
        template, encoded = ffi.Library.encoded(self.text), ffi.Library.encoded(target)
        host, port = ffi.Buffer(), ctypes.c_uint16()
        if not library.soyokaze_udp_template_match(template, len(template), encoded, len(encoded), ctypes.byref(host), ctypes.byref(port)):
            return None
        return UDPTarget(host.take().decode(), port.value)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, UDPTemplate):
            return NotImplemented
        return self.text == other.text

    def __repr__(self) -> str:
        return f"UDPTemplate({self.text!r})"

class UDPProxySession:
    """An open UDP proxying tunnel, from either end: what one end sends, the
    other receives.

    One task may :meth:`receive` while another :meth:`send` s. A cancelled
    call gives up, and the direction it was in is then fit only for
    :meth:`close`; the other carries on. Each payload
    goes under Context ID 0 (RFC 9298 §5); a datagram under any other is
    dropped. Dropping the object closes the tunnel once no call is using it.
    """

    def __init__(self, handle: Union[int, ctypes.c_void_p], runtime: Optional[Runtime] = None) -> None:
        pointer = handle.value if isinstance(handle, ctypes.c_void_p) else handle
        self.native: Handle = Handle(pointer, library.soyokaze_udp_session_free, "session")
        self.sending: Handle = Handle(pointer, None, "session")
        self.receiving: Handle = Handle(pointer, None, "session")
        self.runtime: Optional[Runtime] = runtime
        self.settled_target: UDPTarget = UDPTarget(library.soyokaze_udp_session_host(pointer).text() or "", library.soyokaze_udp_session_port(pointer))
        self.settled_unreliable: bool = library.soyokaze_udp_session_unreliable(pointer)

    def __del__(self) -> None:
        native = getattr(self, "native", None)
        if native is not None:
            native.release()

    @property
    def target(self) -> UDPTarget:
        """Where the UDP is relayed."""
        return self.settled_target

    @property
    def unreliable(self) -> bool:
        """Whether payloads may travel in QUIC DATAGRAM frames: the tunnel
        runs over HTTP/3."""
        return self.settled_unreliable

    async def offload(self, call: Callable[[int], T], lane: Handle, interrupt: Callable[[int], object]) -> T:
        """Awaits ``call`` with the session pointer, after the calls queued
        before it in ``lane``; a cancelled call is made to give up through
        ``interrupt``, one of the ``_interrupt`` functions."""
        shared = (self.native,) if self.runtime is None else (self.native, self.runtime.native)
        return await Handle.offload(lambda: call(self.native.current()), exclusive=lane, shared=shared, interrupt=lambda _: self.native.interrupt(interrupt))

    async def send(self, payload: bytes) -> None:
        """Sends one UDP payload.

        Raises :class:`InvalidError` for one over 65,527 octets, the most a
        UDP datagram carries (RFC 9298 §5). :meth:`receive` raises
        :class:`ProtocolError <soyokaze.errors.ProtocolError>`, after
        aborting the stream, for one the peer sent over that. Raises
        :class:`ClosedError` after :meth:`close`, or once the stream has
        been reset: no datagram is sent for a stream whose send side is not
        open (RFC 9297 §2.1).
        """
        octets = ffi.Library.octets(payload)
        error = Error.out()
        status = await self.offload(lambda session: library.soyokaze_udp_session_send(session, octets, len(octets), ctypes.byref(error)), self.sending, library.soyokaze_udp_session_interrupt_send)
        Error.raise_for(status, error)

    async def receive(self, timeout: Optional[float] = None) -> Optional[bytes]:
        """The next UDP payload, or ``None`` once the tunnel has closed.

        With ``timeout``, raises :class:`TimeoutError
        <soyokaze.errors.TimeoutError>` when nothing came within that many
        seconds; nothing is lost.
        """
        seconds = 0.0 if timeout is None else float(timeout)
        if timeout is not None and not seconds > 0:
            raise InvalidError("a timeout is a positive number of seconds")

        def receive(session: int) -> Optional[bytes]:
            out, error = ffi.Buffer(), Error.out()
            try:
                Error.raise_for(library.soyokaze_udp_session_receive(session, seconds, ctypes.byref(out), ctypes.byref(error)), error)
            except ClosedError:
                return None
            return out.take()

        return await self.offload(receive, self.receiving, library.soyokaze_udp_session_interrupt_receive)

    async def close(self) -> None:
        """Closes the tunnel in this direction, whatever was cancelled before.

        A payload the peer has part of is finished first, which waits for it
        to read. Cancelled meanwhile, this ends the tunnel at once instead,
        in both directions.
        """
        error = Error.out()
        status = await self.offload(lambda session: library.soyokaze_udp_session_close(session, ctypes.byref(error)), self.sending, library.soyokaze_udp_session_interrupt)
        Error.raise_for(status, error)

class UDPProxyRequest:
    """A request to proxy UDP, as a server's handler is handed it.

    Answer it once: :meth:`accept`, :meth:`refuse`, or
    :meth:`UDPForwarder.serve`. One dropped unanswered is refused with
    ``500``.
    """

    def __init__(self, handle: Union[int, ctypes.c_void_p]) -> None:
        pointer = handle.value if isinstance(handle, ctypes.c_void_p) else handle
        self.native: Handle = Handle(pointer, library.soyokaze_udp_request_free, "request")
        self.settled_target: UDPTarget = UDPTarget(library.soyokaze_udp_request_host(pointer).text() or "", library.soyokaze_udp_request_port(pointer))
        # Borrowed from the request: read, and the handle left to it. The
        # body is left alone: over HTTP/2 and HTTP/3 it is the tunnel itself,
        # which Request.from_message would move off the message.
        borrowed = Message.adopt(library.soyokaze_udp_request_message(pointer))
        try:
            method = borrowed.method
            if method is None:
                raise InvalidError("the message is not a request")
            request = Request(method, borrowed.target or "/", version=borrowed.version, headers=borrowed.headers)
            request.connection_id = borrowed.connection_id
            request.client = borrowed.client
            request.security = borrowed.read_security()
            self.settled_request: Request = request
        finally:
            borrowed.take()

    def __del__(self) -> None:
        native = getattr(self, "native", None)
        if native is not None:
            native.release()

    @property
    def request(self) -> Request:
        """The request, for its fields and its client."""
        return self.settled_request

    @property
    def target(self) -> UDPTarget:
        """Where the client wants its UDP relayed."""
        return self.settled_target

    async def accept(self) -> UDPProxySession:
        """Accepts, and opens the tunnel."""

        def accept() -> UDPProxySession:
            out, error = ctypes.c_void_p(), Error.out()
            Error.raise_for(library.soyokaze_udp_request_accept(self.native.consume(), ctypes.byref(out), ctypes.byref(error)), error)
            return UDPProxySession(out)

        return await Handle.offload(accept, exclusive=self.native)

    async def refuse(self, status_code: int) -> None:
        """Refuses with ``status_code``, a 4xx or 5xx."""
        if not 400 <= status_code <= 599:
            raise InvalidError("a refusal takes a 4xx or 5xx status")

        def refuse() -> None:
            error = Error.out()
            Error.raise_for(library.soyokaze_udp_request_refuse(self.native.consume(), status_code, ctypes.byref(error)), error)

        await Handle.offload(refuse, exclusive=self.native)

class UDPProxyPolicy:
    """Where a :class:`UDPForwarder` may send.

    An address is permitted when no network in ``deny`` holds it and one in
    ``allow`` does; one in the internal ranges :meth:`internal` names —
    loopback, private, link-local and the like — only with
    ``allow_internal`` set as well. Networks are ``"address"`` or
    ``"address/prefix"``. The default permits nothing; :meth:`internet`
    everything outside the internal ranges.
    """

    def __init__(self, allow: Sequence[str] = (), deny: Sequence[str] = (), allow_internal: bool = False) -> None:
        self.allow: List[str] = list(allow)
        self.deny: List[str] = list(deny)
        self.allow_internal: bool = bool(allow_internal)
        self.build().release()

    @classmethod
    def internet(cls) -> "UDPProxyPolicy":
        """Every address outside the internal ranges."""
        return cls(allow=["0.0.0.0/0", "::/0"])

    @staticmethod
    def internal(address: str) -> bool:
        """Whether ``address`` is in one of the internal ranges a policy holds
        back. False for one that does not parse."""
        encoded = ffi.Library.encoded(address)
        return library.soyokaze_udp_address_internal(encoded, len(encoded))

    def build(self) -> Handle:
        """The ``soyokaze_udp_policy_t`` this describes, owned by the caller.

        Raises :class:`InvalidError` for a network that does not parse.
        """
        native = Handle(library.soyokaze_udp_policy_new(), library.soyokaze_udp_policy_free, "policy")
        try:
            for deny, networks in ((False, self.allow), (True, self.deny)):
                for network in networks:
                    encoded = ffi.Library.encoded(network)
                    if not library.soyokaze_udp_policy_add(native.peek(), deny, encoded, len(encoded)):
                        raise InvalidError(f"{network!r} is not a network")
        except BaseException:
            native.release()
            raise
        library.soyokaze_udp_policy_set_allow_internal(native.peek(), self.allow_internal)
        return native

    def permits(self, address: str) -> bool:
        """Whether the policy permits ``address``. False for one that does
        not parse."""
        native = self.build()
        try:
            encoded = ffi.Library.encoded(address)
            return library.soyokaze_udp_policy_permits(native.peek(), encoded, len(encoded))
        finally:
            native.release()

class UDPForwarder:
    """A relay between an accepted tunnel and the target it names.

    It is used only when a handler calls it: nothing forwards UDP on its
    own. ``idle_timeout`` is how many seconds a relay waits with nothing to
    relay before it closes the tunnel; ``None`` or ``math.inf`` waits for
    ever.
    """

    IDLE_TIMEOUT: ClassVar[float] = 120.0
    """The idle timeout unless given another."""

    def __init__(self, policy: Optional[UDPProxyPolicy] = None, idle_timeout: Optional[float] = IDLE_TIMEOUT) -> None:
        self.policy: UDPProxyPolicy = policy if policy is not None else UDPProxyPolicy()
        if idle_timeout is not None and not idle_timeout > 0:
            raise InvalidError("an idle timeout is a positive number of seconds, or None")
        self.idle_timeout: Optional[float] = idle_timeout
        policy_native = self.policy.build()
        try:
            pointer = library.soyokaze_udp_forwarder_new(policy_native.peek(), -1.0 if idle_timeout is None else idle_timeout)
        finally:
            policy_native.release()
        if not pointer:
            raise InvalidError("the forwarder was refused")
        self.native: Handle = Handle(pointer, library.soyokaze_udp_forwarder_free, "forwarder")

    def __del__(self) -> None:
        native = getattr(self, "native", None)
        if native is not None:
            native.release()

    async def serve(self, request: UDPProxyRequest) -> None:
        """Answers ``request``: resolves its target before replying and
        refuses with a ``Proxy-Status`` field (RFC 9209) saying why: ``502``
        with ``error=dns_error`` when it does not resolve, ``502`` with
        ``error=destination_ip_prohibited`` when the policy permits no
        address, and ``500`` with ``error=proxy_internal_error`` when no
        socket opens. Otherwise it accepts and relays, unfragmented (DF set
        where the system allows), until either side ends, the relay goes
        idle, or the socket becomes unusable, which raises an I/O error. A
        datagram the system will not send (too big for the path, say) is
        dropped, as a router would."""

        def serve() -> None:
            error = Error.out()
            Error.raise_for(library.soyokaze_udp_forwarder_serve(self.native.current(), request.native.consume(), ctypes.byref(error)), error)

        await Handle.offload(serve, exclusive=request.native, shared=(self.native,))
