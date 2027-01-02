"""Binding ports, accepting connections and dispatching to a handler.

:class:`Server` holds a :class:`ServerConfig`; :meth:`Server.serve` binds
ports and runs accept loops on a runtime, and :meth:`Server.run` runs one
runtime per worker thread instead, mirroring the crate's ``api::server``.

A :class:`Handler` answers each :class:`Request <soyokaze.types.Request>` with a
:class:`Response <soyokaze.types.Response>` in :meth:`Handler.on_request`, and opts
into WebSockets per request with :meth:`Handler.accept_websocket`; a
coroutine function taking a request is a handler too. The library calls a
handler on one of its own threads, and a coroutine is run on the event loop
:meth:`Server.serve` was awaited from, which is where the calls it awaits
belong. A method that waits for nothing may stay an ordinary function and is
then run on the library's thread without the event loop hearing of it.

Because a coroutine handler is run on the caller's loop, that loop has to
keep running for as long as the server does — which is what awaiting
:meth:`ServerHandle.close` at the end of the program amounts to.
"""

import asyncio
import concurrent.futures
import ctypes
import enum
import inspect
import traceback

from types import TracebackType
from typing import Any, Awaitable, Callable, List, Optional, Sequence, Tuple, Type, Union

from .. import ffi
from ..errors import Error, InvalidError, Status
from ..ffi import library
from ..hsts import HSTSPolicy
from ..tls import ECHKeys, Identity, TLSConfig
from ..proxyprotocol import ProxyProtocol
from ..types import ExtensionMethod, Limits, Message, Method, Port, Request, Response, TransportKind, Version
from ..runtime import Handle, Runtime, Threads
from ..websocket import CloseCode, WebSocketConnection
from ..connectudp import UDPProxyRequest, UDPTemplate
from .client import Connection
from .cluster import Callbacks, Cluster
from .gate import Gate

class ServerLimits:
    """The limits a server applies on top of the per-message :class:`Limits`.

    By default at most 4096 connections are open at once, and at most 256 from
    one address (an IPv6 address counting as its /64); zero lifts either
    limit. Rates are not limited until ``max_connection_rate`` is given. ``max_connection_rate`` is a list of
    ``(period_seconds, count)`` pairs, every one of which must be satisfied.
    ``max_pending_handshakes_per_ip`` is how many handshakes one address may
    have under way on one port, the rest waiting their turn; zero, the default,
    is a quarter of ``message.max_pending_handshakes`` while
    ``max_connections_per_ip`` is set, and unbounded otherwise.
    """

    def __init__(self, message: Optional[Limits] = None, backlog: Optional[int] = None, max_connections: Optional[int] = None, max_connections_per_ip: Optional[int] = None, max_connection_rate: Optional[Sequence[Tuple[float, int]]] = None, max_connection_history: Optional[int] = None, worker_stack_size: Optional[int] = None, max_pending_handshakes_per_ip: Optional[int] = None) -> None:
        defaults = library.soyokaze_server_limits_default()
        self.message: Limits = message if message is not None else Limits()
        self.backlog: int = backlog if backlog is not None else defaults.backlog
        self.max_connections: int = max_connections if max_connections is not None else defaults.max_connections
        self.max_connections_per_ip: int = max_connections_per_ip if max_connections_per_ip is not None else defaults.max_connections_per_ip
        self.max_connection_rate: Sequence[Tuple[float, int]] = max_connection_rate if max_connection_rate is not None else []
        self.max_connection_history: int = max_connection_history if max_connection_history is not None else defaults.max_connection_history
        self.worker_stack_size: int = worker_stack_size if worker_stack_size is not None else defaults.worker_stack_size
        self.max_pending_handshakes_per_ip: int = max_pending_handshakes_per_ip if max_pending_handshakes_per_ip is not None else defaults.max_pending_handshakes_per_ip

    @classmethod
    def compact(cls) -> "ServerLimits":
        """Server limits for small memory: the crate's ``ServerLimits::compact``.

        :meth:`Limits.compact <soyokaze.types.Limits.compact>` for each
        connection, and fewer connections held; ``docs/limits.md`` lists the
        values and why.
        """
        defaults = library.soyokaze_server_limits_compact()
        return cls(Limits.taken(defaults.message), defaults.backlog, defaults.max_connections, defaults.max_connections_per_ip, None, defaults.max_connection_history, defaults.worker_stack_size, defaults.max_pending_handshakes_per_ip)

    def gate(self) -> Gate:
        """The admission gate these limits describe.

        The same gate a server built from these limits would admit connections
        through.
        """
        struct = self.build()
        return Gate.adopt(library.soyokaze_server_limits_gate(ctypes.byref(struct)))

    def build(self) -> ffi.ServerLimits:
        """The ``soyokaze_server_limits_t`` this stands for.

        The struct keeps its rate array alive on itself.
        """
        struct = ffi.ServerLimits()
        struct.message = self.message.build()
        struct.backlog = self.backlog
        struct.max_connections = self.max_connections
        struct.max_connections_per_ip = self.max_connections_per_ip
        struct.max_connection_history = self.max_connection_history
        struct.worker_stack_size = self.worker_stack_size
        struct.max_pending_handshakes_per_ip = self.max_pending_handshakes_per_ip

        if self.max_connection_rate:
            rates = (ffi.Rate * len(self.max_connection_rate))(*[ffi.Rate(period, count) for period, count in self.max_connection_rate])
            struct.max_connection_rate = rates
            struct.rate_count = len(self.max_connection_rate)
            struct.keepalive = rates

        return struct

class EventKind(enum.IntEnum):
    """What a :class:`ServerEvent` tells of: the crate's ``EventKind``."""

    CONNECTION_OPENED = 1
    """A connection finished negotiating and was handed to the handler."""
    CONNECTION_CLOSED = 2
    """The handler let go of a connection."""
    REQUEST_STARTED = 3
    """A request arrived and is about to be handed to the handler."""
    REQUEST_FINISHED = 4
    """A request was answered, or failed to be."""

class ServerEvent:
    """One thing a server tells its observer: the crate's ``ServerEvent``.

    Fields that do not apply to the :class:`EventKind` are ``None`` or zero:
    a connection event carries no method, and only
    :attr:`EventKind.REQUEST_FINISHED` a status. ``client`` is the peer after
    any PROXY protocol header replaced it; ``status_code`` is ``None`` when
    no final status was sent, and for an exchange a WebSocket took over;
    ``response_bytes`` counts the body octets sent as coded, ``None`` when
    none was; ``duration`` is in seconds, how long a closed connection was
    open or a finished exchange took.
    """

    def __init__(self, kind: EventKind, connection_id: bytes, client: Optional[str], version: Version, stream_id: Optional[int] = None, method: Optional[Union[Method, ExtensionMethod]] = None, target: Optional[str] = None, status_code: Optional[int] = None, request_bytes: int = 0, response_bytes: Optional[int] = None, duration: float = 0.0, error: Optional[str] = None) -> None:
        self.kind: EventKind = kind
        self.connection_id: bytes = connection_id
        self.client: Optional[str] = client
        self.version: Version = version
        self.stream_id: Optional[int] = stream_id
        self.method: Optional[Union[Method, ExtensionMethod]] = method
        self.target: Optional[str] = target
        self.status_code: Optional[int] = status_code
        self.request_bytes: int = request_bytes
        self.response_bytes: Optional[int] = response_bytes
        self.duration: float = duration
        self.error: Optional[str] = error

    @classmethod
    def taken(cls, struct: ffi.ServerEvent) -> "ServerEvent":
        """The event a ``soyokaze_server_event_t`` lends, copied out of it."""
        return cls(
            EventKind(struct.kind),
            struct.connection_id.bytes() or b"",
            struct.client.text(),
            Version(struct.version),
            None if struct.stream_id < 0 else struct.stream_id,
            Method.of(struct.method, struct.method_name.text()),
            struct.target.text(),
            None if struct.status_code == 0 else struct.status_code,
            struct.request_bytes,
            None if struct.response_bytes < 0 else struct.response_bytes,
            struct.duration,
            None if struct.error.bytes() is None else (struct.error.bytes() or b"").decode("utf-8", "replace"),
        )

    def __repr__(self) -> str:
        return f"ServerEvent({self.kind.name}, client={self.client!r}, method={self.method!r}, target={self.target!r}, status_code={self.status_code!r})"

class ServerConfig:
    """How a :class:`Server` is configured.

    Every field has a working default: every supported version offered, at
    most 4096 connections open and 256 from one address, ``SO_REUSEPORT`` on, a Unix socket only its owner and
    group may connect to, and no identity, which leaves a TCP port in plaintext and a QUIC port
    unservable.

    ``uds_mode`` is the filesystem mode a Unix socket is bound at, ``0o660``
    by default: connecting to one asks for write permission on it, so this
    lets the owner and a reverse proxy in the same group in and nobody else. Zero leaves the
    socket the mode the process umask gave it.

    ``identity`` is an :class:`Identity`, ``tls`` a :class:`TLSConfig`,
    ``ech`` an :class:`ECHKeys`, and ``hsts`` an :class:`HSTSPolicy`;
    ``certificate`` and ``key`` are the blob shorthand for an identity of one
    chain entry; one without the other raises :class:`InvalidError`.

    ``address`` is the address TCP and QUIC ports bind to, as text
    (``"127.0.0.1"``, ``"::1"``); ``None`` takes ``127.0.0.1``, so a server
    is reachable from this machine alone until it is told otherwise. Name
    ``"::"`` to serve every interface over both IPv4 and IPv6, or
    ``"0.0.0.0"`` for every IPv4 one.
    ``ipv6_prefix`` is how many leading bits of an IPv6 address name one peer
    for the per-address limits (64 by default). ``accept_backoff`` is the
    ``(initial, maximum)`` pause in seconds after an accept fails for want of
    a resource (``(0.01, 1.0)`` by default). ``ticket_rotation`` is how long,
    in seconds, one session ticket key seals new tickets (48 hours by
    default); every worker of the server shares the keys. ``quic_retry``
    says whether a QUIC port validates each client's address with a Retry
    before it starts a handshake (on by default): it costs every new QUIC
    connection a round trip, and saves the server a handshake for every
    datagram from a spoofed address. ``shutdown_timeout`` is how long, in
    seconds, :meth:`ServerHandle.close` lets connections finish before it
    aborts them (30 by default; zero waits as long as they take).
    ``accept_backoff`` and ``shutdown_timeout`` read zero as the crate does:
    no pause, and no bound.

    ``client_auth_roots`` turns on mutual TLS: the server asks every client
    for a certificate and accepts one that chains to these (DER or PEM); the
    certificate a client presented is :attr:`Security.peer_certificate
    <soyokaze.tls.Security.peer_certificate>` on its requests.
    ``client_auth_required`` refuses a client that presents none, and needs
    roots to check against.

    ``server_names`` are ``(name, identity)`` pairs served by the name a
    client asks for (SNI): exactly, or as ``"*.example.com"`` any name one
    label longer. A client that names none of them is served ``identity``,
    or refused when there is none. :meth:`Server.reload` replaces both while
    the server runs.

    ``proxy_protocol`` reads a PROXY protocol header off every TCP and Unix
    socket connection (:class:`ProxyProtocol
    <soyokaze.proxyprotocol.ProxyProtocol>`), whose client address then
    stands in for the load balancer's.

    ``server_header`` says whether a response the handler gave no
    ``Server`` field is sent with ``Server: Soyokaze`` (on by default). Turn
    it off behind a reverse proxy that names itself, or to keep from saying
    what software the server runs; a ``Server`` the handler sets is sent
    either way.

    ``observer`` is called with a :class:`ServerEvent` as each connection
    opens and closes and each request starts and finishes. It is called on
    the library's own threads, holding up the connection it reports on, so
    it should hand the event on (to a queue, say) and return at once.

    :class:`Identity`: soyokaze.tls.Identity
    :class:`TLSConfig`: soyokaze.tls.TLSConfig
    :class:`ECHKeys`: soyokaze.tls.ECHKeys
    :class:`HSTSPolicy`: soyokaze.hsts.HSTSPolicy
    """

    def __init__(self, versions: Optional[Sequence[Union[Version, int]]] = None, limits: Optional[ServerLimits] = None, identity: Optional[Identity] = None, certificate: Optional[Union[str, bytes]] = None, key: Optional[Union[str, bytes]] = None, tls: Optional[TLSConfig] = None, ech: Optional[ECHKeys] = None, hsts: Optional[HSTSPolicy] = None, reuseport: bool = True, uds_mode: int = 0o660, address: Optional[str] = None, ipv6_prefix: Optional[int] = None, accept_backoff: Optional[Tuple[float, float]] = None, ticket_rotation: Optional[float] = None, quic_retry: bool = True, shutdown_timeout: Optional[float] = None, client_auth_roots: Optional[Sequence[Union[str, bytes]]] = None, client_auth_required: bool = False, server_names: Optional[Sequence[Tuple[str, Identity]]] = None, proxy_protocol: Optional[ProxyProtocol] = None, observer: Optional[Callable[[ServerEvent], None]] = None, server_header: bool = True) -> None:
        self.versions: Optional[Sequence[Union[Version, int]]] = versions
        self.limits: Optional[ServerLimits] = limits
        self.identity: Optional[Identity] = identity
        self.certificate: Optional[Union[str, bytes]] = certificate
        self.key: Optional[Union[str, bytes]] = key
        self.tls: Optional[TLSConfig] = tls
        self.ech: Optional[ECHKeys] = ech
        self.hsts: Optional[HSTSPolicy] = hsts
        self.reuseport: bool = reuseport
        self.uds_mode: int = uds_mode
        self.address: Optional[str] = address
        self.ipv6_prefix: Optional[int] = ipv6_prefix
        self.accept_backoff: Optional[Tuple[float, float]] = accept_backoff
        self.ticket_rotation: Optional[float] = ticket_rotation
        self.quic_retry: bool = quic_retry
        self.shutdown_timeout: Optional[float] = shutdown_timeout
        self.client_auth_roots: Optional[Sequence[Union[str, bytes]]] = client_auth_roots
        self.client_auth_required: bool = client_auth_required
        self.server_names: Sequence[Tuple[str, Identity]] = server_names if server_names is not None else []
        self.proxy_protocol: Optional[ProxyProtocol] = proxy_protocol
        self.observer: Optional[Callable[[ServerEvent], None]] = observer
        self.server_header: bool = server_header

    @classmethod
    def compact(cls) -> "ServerConfig":
        """A configuration for small memory: the defaults with :meth:`ServerLimits.compact`."""
        return cls(limits=ServerLimits.compact())

    def build(self) -> ffi.ServerConfig:
        """The ``soyokaze_server_config_t`` this stands for.

        The struct keeps everything it points at alive on itself; the
        identity and ECH handles are borrowed, so those objects must outlive
        the ``soyokaze_server_new`` call, which copies what it needs.
        """
        struct = library.soyokaze_server_config_default()
        keepalive: List[object] = []

        if self.address is not None:
            address = ffi.Slice.of(ffi.Library.encoded(self.address))
            keepalive.append(address)
            struct.address = address

        if self.ipv6_prefix is not None:
            if not 1 <= self.ipv6_prefix <= 128:
                raise InvalidError("ipv6_prefix must be between 1 and 128")
            struct.ipv6_prefix = self.ipv6_prefix

        if self.accept_backoff is not None:
            initial, maximum = self.accept_backoff
            struct.accept_backoff_initial, struct.accept_backoff_maximum = ffi.Double.build(initial), ffi.Double.build(maximum)

        if self.shutdown_timeout is not None:
            struct.shutdown_timeout = ffi.Double.build(self.shutdown_timeout)

        if self.ticket_rotation is not None:
            struct.ticket_rotation = self.ticket_rotation

        struct.disable_quic_retry = not self.quic_retry
        struct.omit_server_header = not self.server_header

        if self.client_auth_roots is not None:
            roots = [ffi.Slice.of(ffi.Library.encoded(root)) for root in self.client_auth_roots]
            array = (ffi.Slice * max(len(roots), 1))(*roots)
            keepalive.extend((roots, array))
            struct.client_auth_roots = array
            struct.client_auth_root_count = len(roots)
        elif self.client_auth_required:
            raise InvalidError("client_auth_required needs client_auth_roots to check certificates against")
        struct.client_auth_required = self.client_auth_required

        if self.versions is not None:
            versions = (ctypes.c_int32 * len(self.versions))(*[int(Version(version)) for version in self.versions])
            keepalive.append(versions)
            struct.versions = versions
            struct.version_count = len(self.versions)

        if self.limits is not None:
            limits = self.limits.build()
            keepalive.append(limits)
            struct.limits = ctypes.pointer(limits)

        if self.identity is not None:
            struct.identity = self.identity.handle

        # Taken as no identity at all, half of one would serve plaintext.
        if self.identity is None and (self.certificate is None) != (self.key is None):
            raise InvalidError("certificate and key are given together, or neither is")

        if self.certificate is not None:
            certificate = ffi.Slice.of(ffi.Library.encoded(self.certificate))
            keepalive.append(certificate)
            struct.certificate = certificate

        if self.key is not None:
            key = ffi.Slice.of(ffi.Library.encoded(self.key))
            keepalive.append(key)
            struct.key = key

        if self.tls is not None:
            tls = self.tls.build()
            keepalive.append(tls)
            struct.tls = ctypes.pointer(tls)

        if self.ech is not None:
            struct.ech = self.ech.handle

        if self.hsts is not None:
            hsts = ffi.HSTSPolicy(self.hsts.max_age, self.hsts.include_subdomains, self.hsts.preload)
            keepalive.append(hsts)
            struct.hsts = ctypes.pointer(hsts)

        if self.server_names:
            names = ServerConfig.named(self.server_names)
            keepalive.append(names)
            struct.server_names = names
            struct.server_name_count = len(self.server_names)

        if self.proxy_protocol is not None:
            proxy_protocol = self.proxy_protocol.build()
            keepalive.extend((proxy_protocol, self.proxy_protocol.sources))
            struct.proxy_protocol = ctypes.pointer(proxy_protocol)

        struct.observer_callback = None
        if self.observer is not None:
            callback = ServerConfig.observing(self.observer)
            struct.observer = ffi.Observer(None, callback)
            struct.observer_callback = callback

        struct.reuseport = self.reuseport
        struct.uds_mode = self.uds_mode
        struct.keepalive = keepalive
        return struct

    @classmethod
    def named(cls, server_names: Sequence[Tuple[str, Identity]]) -> Any:
        """The ``soyokaze_named_identity_t`` array for ``(name, identity)``
        pairs, keeping the names alive on itself; the identities are
        borrowed. Typed ``Any``: a ctypes array type is made at run time."""
        entries = []
        names = []
        for name, identity in server_names:
            encoded = ffi.Slice.of(ffi.Library.encoded(name))
            names.append(encoded)
            entries.append(ffi.NamedIdentity(encoded, identity.handle))
        array: Any = (ffi.NamedIdentity * max(len(entries), 1))(*entries)
        array.keepalive = (names, list(server_names))
        return array

    @classmethod
    def observing(cls, observer: Callable[[ServerEvent], None]) -> Any:
        """The ``soyokaze_on_event_t`` that hands each event to ``observer``.

        Typed ``Any``: a ``CFUNCTYPE`` instance. An observer that raises has
        its traceback printed to stderr; the server carries on.
        """

        def on_event(context: Optional[int], pointer: Any) -> None:
            try:
                observer(ServerEvent.taken(pointer.contents))
            except BaseException:
                traceback.print_exc()

        return ffi.ON_EVENT(on_event)

class Shutdown:
    """The signal a server gives its connections when it starts closing: the
    crate's ``Shutdown``, as :meth:`ServerHandle.signal` and
    :meth:`Cluster.signal <soyokaze.api.cluster.Cluster.signal>` hand it out.

    A handle of its own, so it stays readable after the server is gone.
    """

    def __init__(self, handle: Union[int, ctypes.c_void_p, None]) -> None:
        pointer = handle.value if isinstance(handle, ctypes.c_void_p) else handle
        if not pointer:
            raise InvalidError("there is no server to watch")
        self.handle: Optional[int] = pointer

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_shutdown_free(self.handle)
            self.handle = None

    def signalled(self) -> bool:
        """Whether the server has started closing."""
        return library.soyokaze_shutdown_signalled(self.handle)

    def __repr__(self) -> str:
        return f"Shutdown(signalled={self.signalled()})"

class ServerHandle:
    """A running server, as :meth:`Server.serve` returns it.

    Everything runs on the runtime the server was served on. Dropping this
    leaves the server running; await :meth:`close` to wind it down. The
    callbacks and the runtime are held on the server's behalf in
    :class:`Callbacks` until it can no longer reach them, so letting the
    handle go is safe, if wasteful; as the interpreter exits, such a server
    stops calling its handler. Usable as an async context manager, which
    closes it on the way out::

        async with await server.serve(handler, [Port.TCP(8080)]) as handle:
            ...
    """

    def __init__(self, handle: Optional[int], runtime: Runtime, callbacks: Tuple[Any, ...], token: Optional[int] = None) -> None:
        self.native: Handle = Handle(handle, None, "server handle")
        """The server, which only :meth:`stop` lets go of; never freed otherwise."""
        self.runtime: Runtime = runtime
        self.callbacks: Tuple[Any, ...] = callbacks
        self.token: Optional[int] = token

    @property
    def handle(self) -> Optional[int]:
        """The native pointer, or ``None`` once a :meth:`close` was asked for."""
        return None if self.native.writers else self.native.pointer

    async def __aenter__(self) -> "ServerHandle":
        return self

    async def __aexit__(self, kind: Optional[Type[BaseException]], value: Optional[BaseException], traceback: Optional[TracebackType]) -> bool:
        await self.close(None)
        return False

    @property
    def port(self) -> int:
        """The port the first listener actually bound.

        This is how to find a port the kernel chose, when zero was asked for.
        """
        return library.soyokaze_server_handle_port(self.handle)

    def ports(self) -> List[int]:
        """The port of every bound address."""
        count = library.soyokaze_server_handle_address_count(self.handle)
        return [library.soyokaze_server_handle_port_at(self.handle, index) for index in range(count)]

    def addresses(self) -> List[str]:
        """Every address the server bound, as text."""
        count = library.soyokaze_server_handle_address_count(self.handle)
        return [library.soyokaze_server_handle_address_at(self.handle, index).take().decode() for index in range(count)]

    def signal(self) -> "Shutdown":
        """The signal the server gives its connections when it starts closing.

        It outlives this handle, so a handler can keep it and poll
        :meth:`Shutdown.signalled` — say, a long-running WebSocket handler
        that does not read.
        """
        return Shutdown(library.soyokaze_server_handle_signal(self.handle))

    async def close(self, timeout: Optional[float]) -> None:
        """Stops accepting and waits for connections to finish.

        Every connection is told the server is closing: the request in
        progress is answered (over HTTP/1.x with ``Connection: close``) and
        the connection closes, and every WebSocket is closed with ``1001``
        Going Away. ``timeout`` bounds the wait in seconds, after which what
        is still running is aborted. ``None`` takes the server's
        ``shutdown_timeout`` (30 seconds by default), and zero waits as long
        as it takes. Leaving an ``async with`` block closes with ``None``.

        The event loop keeps running throughout, which is what lets a
        coroutine handler still in flight finish rather than deadlock against
        the close waiting for it. The close is made on a thread of its own,
        so it does not wait for the calls that are waiting for it. Giving up
        on a close that has begun leaves it to finish by itself; one that has
        not is never made, and can be asked for again.
        """
        if not self.native:
            return

        closer = Threads.single()
        try:
            await Handle.offload(lambda: self.stop(timeout), exclusive=self.native, shared=(self.runtime.native,), threads=closer)
        except InvalidError:
            # A close already running takes the handle at any moment, after it
            # was looked at above too: this one then has nothing left to do.
            if self.native:
                raise
        finally:
            closer.shutdown(wait=False)

    def stop(self, timeout: Optional[float]) -> None:
        """Closes the server on the calling thread, then gives up its callbacks.

        Blocks until the close returns, so it is made on a worker thread,
        with the runtime held by the caller. The callbacks are given up only
        once the close has wholly returned, rather than when an awaiting task
        resumes — which a cancellation can make happen first, while the
        server is still answering requests through them. A close that is
        refused leaves the server as it was, to be closed again.
        """
        if not self.native:
            return

        # Whatever can refuse the arguments does so before the handle is taken.
        wait, runtime = ffi.Double.optional(timeout), self.runtime.native.current()
        pointer = self.native.consume()
        status = library.soyokaze_server_handle_close(runtime, pointer, wait)
        if status in (Status.INVALID, Status.RUNTIME):
            self.native.pointer = pointer
        Error.raise_for(status, Error.out())

        token, self.token = self.token, None
        Callbacks.retire(token)

    def discard(self) -> None:
        """Closes a server that nobody received, on the calling thread.

        What :meth:`Server.serve` hands :meth:`Handle.offload
        <soyokaze.runtime.Handle.offload>` as ``abandon``: when the task that
        awaited the serve is cancelled while the server was starting, the
        server is wound down here instead of being left running with no
        handle anybody holds. Blocks like :meth:`stop`, on a worker thread.
        """
        self.runtime.native.reserve(False)
        try:
            self.stop(None)
        finally:
            self.runtime.native.settle(False)

class RawSocket:
    """A bound socket that no runtime has adopted yet.

    Sockets are opened before worker threads start, so this is deliberately
    runtime-free. A caller that wants to bind its ports itself — to drop
    privileges after binding, or to hand a socket to another process — opens
    one with :meth:`Server.open` and reads the descriptor off it.

    The handle owns the descriptor: dropping it closes the socket.
    """

    def __init__(self, handle: Union[int, ctypes.c_void_p, None]) -> None:
        self.handle: Optional[int] = handle.value if isinstance(handle, ctypes.c_void_p) else handle

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_raw_socket_free(self.handle)
            self.handle = None

    def address(self) -> Optional[str]:
        """The address the socket is bound to, or ``None``.

        A Unix socket has none, so it always reads as ``None``.
        """
        address = library.soyokaze_raw_socket_address(self.handle).taken()
        return None if address is None else address.decode()

    @property
    def port(self) -> int:
        """The port the socket is bound to, or zero when it has none."""
        return library.soyokaze_raw_socket_port(self.handle)

    @property
    def descriptor(self) -> int:
        """The descriptor underneath, for a caller handing the socket elsewhere.

        The socket still owns it: dropping this object closes the descriptor,
        so a caller that passes it on must keep the object alive.
        """
        return library.soyokaze_raw_socket_descriptor(self.handle)

    @classmethod
    def from_descriptor(cls, transport: TransportKind, descriptor: int) -> "RawSocket":
        """Takes up a socket opened elsewhere and handed over by its descriptor:
        the crate's ``RawSocket::from_descriptor``.

        For a socket a parent process opened with :meth:`Server.open` and left
        to its children (``subprocess`` with ``pass_fds``), so that several
        processes accept from one Unix socket, which cannot be bound twice.
        ``transport`` is what the socket is to carry, and it is checked rather
        than trusted: a :attr:`TransportKind.STREAM` socket must be a listening
        TCP or Unix one, a :attr:`TransportKind.QUIC` one a UDP one; anything
        else raises :class:`InvalidError`.

        The descriptor is duplicated, so it stays the caller's to close; it
        turns non-blocking, as the duplicate shares its open file description.
        Unix only.
        """
        if isinstance(descriptor, bool) or not isinstance(descriptor, int):
            raise TypeError(f"a descriptor is an int, not {type(descriptor).__name__}")
        if not 0 <= descriptor <= 0x7FFFFFFF:
            raise InvalidError(f"{descriptor} is not a descriptor")
        out, error = ctypes.c_void_p(), Error.out()
        Error.raise_for(library.soyokaze_raw_socket_from_descriptor(int(TransportKind(transport)), descriptor, ctypes.byref(out), ctypes.byref(error)), error)
        return cls(out)

    def share(self) -> "RawSocket":
        """Duplicates the descriptor, so several workers may accept from one socket.

        This is the fallback when ``SO_REUSEPORT`` is off, and the only way for
        a Unix socket, which cannot be bound twice.
        """
        out, error = ctypes.c_void_p(), Error.out()
        Error.raise_for(library.soyokaze_raw_socket_share(self.handle, ctypes.byref(out), ctypes.byref(error)), error)
        return RawSocket(out)

    def __repr__(self) -> str:
        return f"RawSocket({self.address()!r})"

class Handler:
    """What a server does with the requests it receives.

    The Python form of the crate's ``Handler`` trait, with the same methods.
    :meth:`on_request` is the one to write; the connection loop around it —
    reading requests, framing each response in its request's version and
    stream, keeping the connection open while it is reusable, stopping when
    the server closes — is the library's::

        class Hello(Handler):
            async def on_request(self, request):
                return PlainTextResponse(f"Hello, {request.path()}!")

    A coroutine function taking a request is a handler too, when all it does
    is answer requests; :meth:`Server.serve` wraps it in one. Each method may
    be a coroutine or an ordinary function.

    ``websocket_any_origin`` is ``False`` by default: the library answers
    ``403 Forbidden`` to every WebSocket handshake whose ``Origin`` is not the
    host it was sent to, even one :meth:`accept_websocket` accepted. Set it to
    ``True`` on a handler that is reached from other origins, and check the
    origin in :meth:`accept_websocket` with
    :meth:`Handshake.origin_allowed <soyokaze.websocket.Handshake.origin_allowed>`
    and :meth:`Handshake.same_origin <soyokaze.websocket.Handshake.same_origin>`.
    """

    websocket_any_origin: bool = False

    def on_request(self, request: Request) -> Union[Response, Awaitable[Response]]:
        """Answers one request.

        A refused WebSocket upgrade arrives here like any other request —
        over HTTP/2 and HTTP/3 as a ``CONNECT``, which a ``2xx`` would turn
        into a tunnel, so answer one with a ``4xx``. Raising answers with a
        bare ``500``, and the traceback goes to stderr.
        """
        raise NotImplementedError("a Handler must implement on_request")

    def accept_websocket(self, request: Request) -> Union[bool, Awaitable[bool]]:
        """Whether to accept this WebSocket upgrade; ``False`` by default.

        An accepted one becomes a WebSocket handed to :meth:`on_websocket`,
        and a refused one goes to :meth:`on_request`. After this, the library
        answers ``403`` to a handshake from a page on another host, unless
        ``websocket_any_origin`` is set; a handler that sets it checks
        ``Origin`` here, since a browser lets any site open a WebSocket to any
        server, cookies included.
        """
        return False

    def on_websocket(self, websocket: WebSocketConnection, request: Request) -> Union[None, Awaitable[None]]:
        """Runs one accepted WebSocket to completion.

        ``request`` is the request that asked for it. The socket is closed
        when this returns, if it is not already. The default closes it with
        ``1011``, since a handler that accepted a WebSocket without
        implementing this has nothing to say over it.
        """
        return websocket.close(CloseCode.INTERNAL_ERROR, "WebSocket is not configured")

    def on_connection(self, connection: Connection) -> Union[None, Awaitable[None]]:
        """Runs one connection, in place of the library's own loop.

        Overriding this is what serves a protocol the default loop does not:
        a ``CONNECT`` tunnel (:meth:`Connection.tunnel
        <soyokaze.api.client.Connection.tunnel>`), say. Receive each request
        with :meth:`Connection.receive
        <soyokaze.api.client.Connection.receive>` and answer it with
        :meth:`Connection.send <soyokaze.api.client.Connection.send>`, on
        HTTP/2 and HTTP/3 with the request's ``stream_id`` set on the answer.
        The connection is closed when this returns. A handler that does not
        override it is served by the default loop, which calls
        :meth:`on_request`; that loop is also what sends ``100 Continue``
        when a body is read and tells an observer of each request, so a
        handler that runs its own loop does both itself.
        """
        raise NotImplementedError("the default connection loop is the library's")

    udp_proxy_template: Optional[str] = None
    """The URI template, from its path on, a request to proxy UDP is read
    against (RFC 9298 §2); ``None`` takes
    :meth:`UDPTemplate.default <soyokaze.connectudp.UDPTemplate.default>`.
    A request that does not fit it is answered ``400``."""

    def accept_udp_proxy(self, request: Request) -> Union[bool, Awaitable[bool]]:
        """Whether to take on this request to proxy UDP (RFC 9298);
        ``False`` by default.

        One taken on is handed to :meth:`on_udp_proxy`; one refused goes to
        :meth:`on_request` like any other.
        """
        return False

    def on_udp_proxy(self, proxy: UDPProxyRequest) -> Union[None, Awaitable[None]]:
        """Answers one request to proxy UDP that :meth:`accept_udp_proxy`
        took on, its target already read against :attr:`udp_proxy_template`.

        Accept it (:meth:`UDPProxyRequest.accept
        <soyokaze.connectudp.UDPProxyRequest.accept>`) and relay the session
        however you like, hand it to :meth:`UDPForwarder.serve
        <soyokaze.connectudp.UDPForwarder.serve>`, or refuse it. The default
        refuses with ``501``.
        """
        return proxy.refuse(501)

class FunctionHandler(Handler):
    """A :class:`Handler` that answers every request by calling a function.

    What :meth:`Server.serve` makes of a function passed in place of a
    handler; it accepts no WebSocket, as the crate's function handlers do.
    """

    def __init__(self, function: Callable[[Request], Union[Response, Awaitable[Response]]]) -> None:
        self.function: Callable[[Request], Union[Response, Awaitable[Response]]] = function

    def on_request(self, request: Request) -> Union[Response, Awaitable[Response]]:
        return self.function(request)

class Server:
    """An HTTP server.

    Holds the :class:`ServerConfig` a listener is built from.
    """

    CANCELLED: Tuple[Type[BaseException], ...] = (concurrent.futures.CancelledError, asyncio.CancelledError)
    """What a handler's coroutine raises in the library's thread when it was
    cancelled rather than failed."""

    def __init__(self, config: Optional[ServerConfig] = None) -> None:
        struct = config.build() if config is not None else None
        pointer = library.soyokaze_server_new(ctypes.byref(struct) if struct is not None else None)
        if not pointer:
            raise InvalidError("the configuration was refused")
        self.native: Handle = Handle(pointer, library.soyokaze_server_free, "server")
        self.observer: Any = getattr(struct, "observer_callback", None)
        """The observer's C callback, which the server calls for as long as
        it, or anything it served, runs. Typed ``Any``: a ``CFUNCTYPE``
        instance."""

    def __del__(self) -> None:
        native = getattr(self, "native", None)
        if native is not None:
            native.release()

    @property
    def handle(self) -> int:
        """The native pointer, for a call made on the caller's own thread."""
        return self.native.peek()

    def reload(self, identity: Optional[Identity] = None, server_names: Sequence[Tuple[str, Identity]] = ()) -> None:
        """Replaces the identities the server presents, on every port and
        worker it serves: the crate's ``Server::reload``.

        Handshakes that start afterwards see the new ones; connections
        already established keep theirs. For a renewed certificate, or a
        fresh OCSP response (:meth:`Identity.set_ocsp
        <soyokaze.tls.Identity.set_ocsp>`). Raises :class:`InvalidError` for
        a server configured without TLS, and nothing is replaced on any
        error.
        """
        names = ServerConfig.named(server_names)
        error = Error.out()
        Error.raise_for(library.soyokaze_server_reload(self.handle, None if identity is None else identity.handle, names, len(server_names), ctypes.byref(error)), error)

    @classmethod
    def handler_of(cls, handler: Union[Handler, Callable[[Request], Union[Response, Awaitable[Response]]]]) -> Handler:
        """``handler`` itself, or a :class:`FunctionHandler` around a function."""
        if isinstance(handler, Handler):
            return handler
        if callable(handler):
            return FunctionHandler(handler)
        raise InvalidError("a handler is a Handler or a function taking a request")

    @classmethod
    def callbacks(cls, handler: Handler, loop: asyncio.AbstractEventLoop, runtime: Runtime) -> Tuple[Any, Any, Any, Any, Any, Any]:
        """The C callbacks that hand requests and WebSockets to ``handler``.

        Typed ``Any``: they are ``CFUNCTYPE`` instances, whose classes ctypes
        makes at run time and does not expose to a type checker.

        Each runs on one of the library's threads. A method that hands back a
        coroutine has it run on ``loop`` and the thread waits for the answer,
        so the handler may await the rest of the bindings; one that answers
        outright never leaves the thread it was called on.

        A raising ``on_request`` answers with a bare ``500``, as a null
        response does, and a raising ``accept_websocket`` refuses the upgrade;
        the traceback goes to stderr rather than vanishing. A coroutine
        cancelled underneath the call — the event loop shutting down, say — is
        not a failure of the handler, so it is let go of without one.
        """

        def answer(context: Optional[int], pointer: int) -> Optional[int]:
            try:
                request = Request.from_message(Message.adopt(pointer))
                response = Runtime.resolved(handler.on_request(request), loop)
                if not isinstance(response, Response):
                    raise InvalidError(f"on_request returned {type(response).__name__}, not a Response")
                return Message.from_response(response).take()
            except Server.CANCELLED:
                return None
            except BaseException:
                traceback.print_exc()
                return None

        def accept(context: Optional[int], pointer: int) -> bool:
            try:
                # Borrowed for the call: read it, and leave the handle to the
                # library whatever happens, or collecting the wrapper would
                # free what the library still owns.
                borrowed = Message.adopt(pointer)
                try:
                    request = Request.from_message(borrowed)
                finally:
                    borrowed.take()
                return bool(Runtime.resolved(handler.accept_websocket(request), loop))
            except Server.CANCELLED:
                return False
            except BaseException:
                traceback.print_exc()
                return False

        def run(context: Optional[int], socket: int, pointer: int) -> None:
            connection = WebSocketConnection(socket)
            try:
                request = Request.from_message(Message.adopt(pointer))
                Runtime.resolved(handler.on_websocket(connection, request), loop)
            except Server.CANCELLED:
                pass
            except BaseException:
                traceback.print_exc()
            finally:
                connection.finish()

        def connect(context: Optional[int], pointer: int) -> None:
            connection = Connection(pointer, runtime)
            try:
                Runtime.resolved(handler.on_connection(connection), loop)
            except Server.CANCELLED:
                pass
            except BaseException:
                traceback.print_exc()
            finally:
                try:
                    Runtime.resolved(connection.close(), loop)
                except BaseException:
                    pass

        def accept_udp(context: Optional[int], pointer: int) -> bool:
            try:
                borrowed = Message.adopt(pointer)
                try:
                    request = Request.from_message(borrowed)
                finally:
                    borrowed.take()
                return bool(Runtime.resolved(handler.accept_udp_proxy(request), loop))
            except Server.CANCELLED:
                return False
            except BaseException:
                traceback.print_exc()
                return False

        def proxy_udp(context: Optional[int], pointer: int) -> None:
            proxy = UDPProxyRequest(pointer)
            try:
                Runtime.resolved(handler.on_udp_proxy(proxy), loop)
            except Server.CANCELLED:
                pass
            except BaseException:
                traceback.print_exc()
            finally:
                # One left unanswered is refused with 500 as it is freed.
                proxy.native.release()

        return (ffi.ON_REQUEST(answer), ffi.ACCEPT_WEBSOCKET(accept), ffi.ON_WEBSOCKET(run), ffi.ON_CONNECTION(connect), ffi.ACCEPT_UDP_PROXY(accept_udp), ffi.ON_UDP_PROXY(proxy_udp))

    @classmethod
    def struct(cls, handler: Handler, callbacks: Tuple[Any, Any, Any, Any, Any, Any]) -> ffi.HandlerCallbacks:
        """The ``soyokaze_handler_t`` the callbacks make.

        A handler that keeps the default :meth:`Handler.accept_websocket`
        accepts no upgrade, so its WebSocket callbacks are left null and the
        library refuses upgrades without a call into Python; one that keeps
        the default :meth:`Handler.on_connection` leaves that null too, and
        is served by the library's own loop. So, likewise, does one that
        keeps the default :meth:`Handler.accept_udp_proxy`. A
        :attr:`Handler.udp_proxy_template` that is not one raises
        :class:`InvalidError`.
        """
        any_origin = bool(getattr(handler, "websocket_any_origin", False))
        on_connection = ffi.ON_CONNECTION() if type(handler).on_connection is Handler.on_connection else callbacks[3]
        websocket = (ffi.ACCEPT_WEBSOCKET(), ffi.ON_WEBSOCKET()) if type(handler).accept_websocket is Handler.accept_websocket else (callbacks[1], callbacks[2])
        udp_proxy = (ffi.ACCEPT_UDP_PROXY(), ffi.ON_UDP_PROXY()) if type(handler).accept_udp_proxy is Handler.accept_udp_proxy else (callbacks[4], callbacks[5])

        text = handler.udp_proxy_template
        template = ffi.Slice.of(None) if text is None else ffi.Slice.of(UDPTemplate(text).as_str().encode())
        struct = ffi.HandlerCallbacks(None, callbacks[0], websocket[0], websocket[1], any_origin, on_connection, udp_proxy[0], udp_proxy[1], template)
        # The template's octets are copied when the server starts; until
        # then the struct points into this copy.
        struct.keepalive = template
        return struct

    def versions(self) -> List[Version]:
        """The versions this server accepts, in the order it accepts them."""
        count = library.soyokaze_server_version_count(self.handle)
        return [Version(library.soyokaze_server_version_at(self.handle, index)) for index in range(count)]

    @property
    def reuseport(self) -> bool:
        """Whether each worker's socket is bound with ``SO_REUSEPORT``."""
        return library.soyokaze_server_reuseport(self.handle)

    @property
    def uds_mode(self) -> int:
        """The mode a Unix socket is bound at, or zero for the umask's own."""
        return library.soyokaze_server_uds_mode(self.handle)

    def open(self, target: Port) -> RawSocket:
        """Binds one port without starting anything on it.

        The socket is bound and, for a stream port, listening, but nothing
        accepts from it until a server adopts it.
        """
        struct = target.build()
        out, error = ctypes.c_void_p(), Error.out()
        Error.raise_for(library.soyokaze_server_open(self.handle, ctypes.byref(struct), ctypes.byref(out), ctypes.byref(error)), error)
        return RawSocket(out)

    async def serve(self, handler: Union[Handler, Callable[[Request], Union[Response, Awaitable[Response]]]], ports: Sequence[Port], runtime: Optional[Runtime] = None) -> ServerHandle:
        """Binds every port and starts serving.

        Returns a :class:`ServerHandle` as soon as the ports are bound; the
        accept loops keep running on ``runtime``, which must outlive the
        handle. ``handler`` is a :class:`Handler`, or a function that takes a
        :class:`Request <soyokaze.types.Request>` and returns a
        :class:`Response <soyokaze.types.Response>`.

        The event loop this is awaited from is the one a coroutine handler is
        run on for as long as the server lives, so serve from the loop the
        program is going to keep running.

        Raises :class:`InvalidError` when ``ports`` is empty, as the crate's
        ``serve`` returns ``Error::Invalid``: a server that listens nowhere
        can never be reached.
        """
        runtime = runtime if runtime is not None else Runtime.default()
        loop = asyncio.get_running_loop()
        handler = self.handler_of(handler)
        callbacks = self.callbacks(handler, loop, runtime)
        struct = self.struct(handler, callbacks)
        array, structs = Port.array(ports)
        count = len(ports)

        # Registered before the server can call them, and kept — along with
        # the runtime they are called on — until the server can no longer:
        # ctypes frees a callback's code the moment its object is collected,
        # and a server calling one after that jumps into freed memory.
        token = Callbacks.register((callbacks, runtime, self.observer))

        def serve() -> ServerHandle:
            # The handle is wrapped here, on the worker, so a server that
            # started after the awaiting task was cancelled is still owned —
            # and closed by `ServerHandle.discard` rather than left running.
            out, error = ctypes.c_void_p(), Error.out()
            status = library.soyokaze_server_serve(runtime.native.current(), self.native.current(), ctypes.byref(struct), array, count, ctypes.byref(out), ctypes.byref(error))
            if status != 0:
                Callbacks.retire(token)
                Error.raise_for(status, error)
            Callbacks.track(token, library.soyokaze_server_handle_callbacks(out.value))
            return ServerHandle(out.value, runtime, callbacks, token)

        try:
            return await Handle.offload(serve, shared=(runtime.native, self.native), abandon=ServerHandle.discard, unstarted=lambda: Callbacks.retire(token))
        except InvalidError:
            Callbacks.retire(token)
            raise

    async def adopt(self, handler: Union[Handler, Callable[[Request], Union[Response, Awaitable[Response]]]], sockets: Sequence[RawSocket], runtime: Optional[Runtime] = None) -> ServerHandle:
        """Starts serving on sockets already open: the crate's ``Server::adopt``.

        The counterpart of :meth:`serve` for sockets from :meth:`open` or
        :meth:`RawSocket.from_descriptor`. Each socket serves the port it is
        bound to, so ``address``, ``reuseport`` and ``uds_mode``, which shape
        binding, do not apply. The sockets are duplicated, so the caller may
        drop its own once this returns. Raises :class:`InvalidError` when
        ``sockets`` is empty, as :meth:`serve` does for no ports.
        """
        runtime = runtime if runtime is not None else Runtime.default()
        loop = asyncio.get_running_loop()
        handler = self.handler_of(handler)
        callbacks = self.callbacks(handler, loop, runtime)
        struct = self.struct(handler, callbacks)
        held = list(sockets)
        for socket in held:
            if not isinstance(socket, RawSocket) or not socket.handle:
                raise TypeError("every socket is an open RawSocket")

        # As in serve: held until the server can no longer call them.
        token = Callbacks.register((callbacks, runtime, self.observer))

        def adopt() -> ServerHandle:
            # As in serve: wrapped on the worker, and closed by
            # `ServerHandle.discard` when nobody is left to receive it. The
            # array is built here so this closure holds `held`: a caller
            # cancelled while the call runs drops its own references, and
            # the sockets must outlive the call, which duplicates them.
            array = (ctypes.c_void_p * len(held))(*[socket.handle for socket in held])
            out, error = ctypes.c_void_p(), Error.out()
            status = library.soyokaze_server_adopt(runtime.native.current(), self.native.current(), ctypes.byref(struct), array, len(held), ctypes.byref(out), ctypes.byref(error))
            if status != 0:
                Callbacks.retire(token)
                Error.raise_for(status, error)
            Callbacks.track(token, library.soyokaze_server_handle_callbacks(out.value))
            return ServerHandle(out.value, runtime, callbacks, token)

        try:
            return await Handle.offload(adopt, shared=(runtime.native, self.native), abandon=ServerHandle.discard, unstarted=lambda: Callbacks.retire(token))
        except InvalidError:
            Callbacks.retire(token)
            raise

    async def run(self, handler: Union[Handler, Callable[[Request], Union[Response, Awaitable[Response]]]], ports: Sequence[Port], workers: int = 0, blocking_threads: int = 0) -> Cluster:
        """Runs the server across several threads, each with its own runtime.

        The multi-worker counterpart of :meth:`serve`; a ``workers`` of zero
        takes one per core. Returns a :class:`Cluster` once every worker is
        ready, so a bind failure surfaces here. Every worker's callbacks reach
        the one event loop this was awaited from, as in :meth:`serve`, and an
        empty ``ports`` raises :class:`InvalidError` as it does there.
        ``blocking_threads`` is for each worker what it is for a
        :class:`Runtime <soyokaze.runtime.Runtime>`.
        """
        loop = asyncio.get_running_loop()
        handler = self.handler_of(handler)
        # A connection handed to `Handler.on_connection` is driven from the
        # default runtime: each worker's own is not reachable from here.
        runtime = Runtime.default()
        callbacks = self.callbacks(handler, loop, runtime)
        struct = self.struct(handler, callbacks)
        array, structs = Port.array(ports)
        count = len(ports)

        # As in serve: held until the workers can no longer call them.
        token = Callbacks.register((callbacks, runtime, self.observer))

        def run() -> Cluster:
            # As in serve: wrapped on the worker, and closed by
            # `Cluster.discard` when nobody is left to receive it.
            out, error = ctypes.c_void_p(), Error.out()
            status = library.soyokaze_server_run_with(self.native.current(), ctypes.byref(struct), array, count, workers, blocking_threads, ctypes.byref(out), ctypes.byref(error))
            if status != 0:
                Callbacks.retire(token)
                Error.raise_for(status, error)
            Callbacks.track(token, library.soyokaze_cluster_callbacks(out.value))
            return Cluster(out.value, callbacks, token)

        try:
            return await Handle.offload(run, shared=(self.native,), abandon=Cluster.discard, unstarted=lambda: Callbacks.retire(token))
        except InvalidError:
            Callbacks.retire(token)
            raise
