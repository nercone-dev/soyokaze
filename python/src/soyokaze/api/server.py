"""Binding ports, accepting connections and dispatching to a handler.

:class:`Server` holds a :class:`ServerConfig`; :meth:`Server.serve` binds
ports and runs accept loops on a runtime, and :meth:`Server.run` runs one
runtime per worker thread instead, mirroring the crate's ``api::server``.

A handler takes a :class:`Message` request and returns a :class:`Message`
response; a WebSocket handler takes a :class:`WebSocketConnection` and drives
it until it is done. Either may be a coroutine function, and normally is: the
library calls a handler on one of its own threads, and a coroutine is run on
the event loop :meth:`Server.serve` was awaited from, which is where the
connection and WebSocket calls it awaits belong. A handler that waits for
nothing may stay an ordinary callable and is then run on the library's thread
without the event loop hearing of it at all.

Because a coroutine handler is run on the caller's loop, that loop has to
keep running for as long as the server does — which is what awaiting
:meth:`ServerHandle.close` at the end of the program amounts to.
"""

import asyncio
import ctypes
import traceback

from typing import Any, Optional, Tuple

from .. import ffi
from ..errors import Error, InvalidError
from ..ffi import library
from ..models import Limits, Message, Port, Version
from ..runtime import Handle, Runtime, resolved
from ..websocket import WebSocketConnection
from .cluster import Callbacks, Cluster
from .gate import Gate

class ServerLimits:
    """The limits a server applies on top of the per-message :class:`Limits`.

    The defaults leave admission unbounded, so a server limits nothing it
    was not asked to. ``max_connection_rate`` is a list of
    ``(period_seconds, count)`` pairs, every one of which must be satisfied.
    """

    def __init__(self, message=None, backlog=None, max_connections=None, max_connections_per_ip=None, max_connection_rate=None, max_connection_history=None, worker_stack_size=None):
        defaults = library.soyokaze_server_limits_default()
        self.message = message if message is not None else Limits()
        self.backlog = backlog if backlog is not None else defaults.backlog
        self.max_connections = max_connections if max_connections is not None else defaults.max_connections
        self.max_connections_per_ip = max_connections_per_ip if max_connections_per_ip is not None else defaults.max_connections_per_ip
        self.max_connection_rate = max_connection_rate if max_connection_rate is not None else []
        self.max_connection_history = max_connection_history if max_connection_history is not None else defaults.max_connection_history
        self.worker_stack_size = worker_stack_size if worker_stack_size is not None else defaults.worker_stack_size

    def gate(self):
        """The admission gate these limits describe.

        The same gate a server built from these limits would admit connections
        through.
        """
        struct = self.build()
        return Gate(handle=library.soyokaze_server_limits_gate(ctypes.byref(struct)))

    def build(self):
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

        if self.max_connection_rate:
            rates = (ffi.Rate * len(self.max_connection_rate))(*[ffi.Rate(period, count) for period, count in self.max_connection_rate])
            struct.max_connection_rate = rates
            struct.rate_count = len(self.max_connection_rate)
            struct.keepalive = rates

        return struct

class ServerConfig:
    """How a :class:`Server` is configured.

    Every field has a working default: every supported version offered, no
    admission limits, ``SO_REUSEPORT`` on, a Unix socket only its owner and
    group may connect to, and no identity, which leaves a TCP port in plaintext and a QUIC port
    unservable.

    ``uds_mode`` is the filesystem mode a Unix socket is bound at, ``0o660``
    by default: connecting to one asks for write permission on it, so this
    lets the owner and a reverse proxy in the same group in and nobody else. Zero leaves the
    socket the mode the process umask gave it.

    ``identity`` is an :class:`Identity`, ``tls`` a :class:`TLSConfig`,
    ``ech`` an :class:`ECHKeys`, and ``hsts`` an :class:`HSTSPolicy`;
    ``certificate`` and ``key`` are the blob shorthand for an identity of one
    chain entry.

    ``address`` is the address TCP and QUIC ports bind to, as text
    (``"127.0.0.1"``, ``"::1"``); ``None`` binds every interface, dual stack.
    ``ipv6_prefix`` is how many leading bits of an IPv6 address name one peer
    for the per-address limits (64 by default). ``accept_backoff`` is the
    ``(initial, maximum)`` pause in seconds after an accept fails for want of
    a resource (``(0.01, 1.0)`` by default). ``ticket_rotation`` is how long,
    in seconds, one session ticket key seals new tickets (48 hours by
    default); every worker of the server shares the keys.

    :class:`Identity`: soyokaze.tls.Identity
    :class:`TLSConfig`: soyokaze.tls.TLSConfig
    :class:`ECHKeys`: soyokaze.tls.ECHKeys
    :class:`HSTSPolicy`: soyokaze.hsts.HSTSPolicy
    """

    def __init__(self, versions=None, limits=None, identity=None, certificate=None, key=None, tls=None, ech=None, hsts=None, reuseport=True, uds_mode=0o660, address: Optional[str] = None, ipv6_prefix: Optional[int] = None, accept_backoff: Optional[Tuple[float, float]] = None, ticket_rotation: Optional[float] = None) -> None:
        self.versions = versions
        self.limits = limits
        self.identity = identity
        self.certificate = certificate
        self.key = key
        self.tls = tls
        self.ech = ech
        self.hsts = hsts
        self.reuseport = reuseport
        self.uds_mode = uds_mode
        self.address: Optional[str] = address
        self.ipv6_prefix: Optional[int] = ipv6_prefix
        self.accept_backoff: Optional[Tuple[float, float]] = accept_backoff
        self.ticket_rotation: Optional[float] = ticket_rotation

    def build(self):
        """The ``soyokaze_server_config_t`` this stands for.

        The struct keeps everything it points at alive on itself; the
        identity and ECH handles are borrowed, so those objects must outlive
        the ``soyokaze_server_new`` call, which copies what it needs.
        """
        struct = library.soyokaze_server_config_default()
        keepalive = []

        if self.address is not None:
            address = ffi.Slice.of(ffi.Library.encoded(self.address))
            keepalive.append(address)
            struct.address = address

        if self.ipv6_prefix is not None:
            if not 1 <= self.ipv6_prefix <= 128:
                raise InvalidError("ipv6_prefix must be between 1 and 128")
            struct.ipv6_prefix = self.ipv6_prefix

        if self.accept_backoff is not None:
            struct.accept_backoff_initial, struct.accept_backoff_maximum = self.accept_backoff

        if self.ticket_rotation is not None:
            struct.ticket_rotation = self.ticket_rotation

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

        struct.reuseport = self.reuseport
        struct.uds_mode = self.uds_mode
        struct.keepalive = keepalive
        return struct

class ServerHandle:
    """A running server, as :meth:`Server.serve` returns it.

    Everything runs on the runtime the server was served on. Dropping this
    leaves the server running; await :meth:`close` to wind it down. The
    callbacks and the runtime are held on the server's behalf in
    :class:`Callbacks` until it can no longer reach them, so letting the
    handle go is safe, if wasteful. Usable as an async context manager, which
    closes it on the way out::

        async with await server.serve(handler, [Port.TCP(8080)]) as handle:
            ...
    """

    def __init__(self, handle: Optional[int], runtime: Runtime, callbacks: Tuple[Any, ...], token: Optional[int] = None) -> None:
        self.handle: Optional[int] = handle
        self.runtime: Runtime = runtime
        self.callbacks: Tuple[Any, ...] = callbacks
        self.token: Optional[int] = token

    async def __aenter__(self):
        return self

    async def __aexit__(self, kind, value, traceback):
        await self.close()
        return False

    @property
    def port(self):
        """The port the first listener actually bound.

        This is how to find a port the kernel chose, when zero was asked for.
        """
        return library.soyokaze_server_handle_port(self.handle)

    def ports(self):
        """The port of every bound address."""
        count = library.soyokaze_server_handle_address_count(self.handle)
        return [library.soyokaze_server_handle_port_at(self.handle, index) for index in range(count)]

    def addresses(self):
        """Every address the server bound, as text."""
        count = library.soyokaze_server_handle_address_count(self.handle)
        return [library.soyokaze_server_handle_address_at(self.handle, index).take().decode() for index in range(count)]

    async def close(self, timeout=None):
        """Stops accepting and waits for connections to finish.

        ``timeout`` bounds the wait in seconds; connections still running
        when it passes are aborted. ``None`` waits as long as it takes.

        The event loop keeps running throughout, which is what lets a
        coroutine handler still in flight finish rather than deadlock against
        the close waiting for it.
        """
        if not self.handle:
            return

        handle, self.handle = self.handle, None
        token, self.token = self.token, None
        timeout = -1.0 if timeout is None else timeout

        def close() -> None:
            # The callbacks are given up only once the close has wholly
            # returned, here on the worker, rather than when the awaiting
            # task resumes — which a cancellation can make happen first,
            # while the server is still answering requests through them.
            try:
                library.soyokaze_server_handle_close(self.runtime.native.current(), handle, timeout)
            finally:
                Callbacks.retire(token)

        await Handle.offload(close, shared=(self.runtime.native,))

class RawSocket:
    """A bound socket that no runtime has adopted yet.

    Sockets are opened before worker threads start, so this is deliberately
    runtime-free. A caller that wants to bind its ports itself — to drop
    privileges after binding, or to hand a socket to another process — opens
    one with :meth:`Server.open` and reads the descriptor off it.

    The handle owns the descriptor: dropping it closes the socket.
    """

    def __init__(self, handle):
        self.handle = handle

    def __del__(self):
        if getattr(self, "handle", None):
            library.soyokaze_raw_socket_free(self.handle)
            self.handle = None

    def address(self):
        """The address the socket is bound to, or ``None``.

        A Unix socket has none, so it always reads as ``None``.
        """
        address = library.soyokaze_raw_socket_address(self.handle).taken()
        return None if address is None else address.decode()

    @property
    def port(self):
        """The port the socket is bound to, or zero when it has none."""
        return library.soyokaze_raw_socket_port(self.handle)

    @property
    def descriptor(self):
        """The descriptor underneath, for a caller handing the socket elsewhere.

        The socket still owns it: dropping this object closes the descriptor,
        so a caller that passes it on must keep the object alive.
        """
        return library.soyokaze_raw_socket_descriptor(self.handle)

    def share(self):
        """Duplicates the descriptor, so several workers may accept from one socket.

        This is the fallback when ``SO_REUSEPORT`` is off, and the only way for
        a Unix socket, which cannot be bound twice.
        """
        out, error = ctypes.c_void_p(), Error.out()
        Error.raise_for(library.soyokaze_raw_socket_share(self.handle, ctypes.byref(out), ctypes.byref(error)), error)
        return RawSocket(out)

    def __repr__(self):
        return f"RawSocket({self.address()!r})"

class Server:
    """An HTTP server.

    Holds the :class:`ServerConfig` a listener is built from.
    """

    def __init__(self, config: Optional[ServerConfig] = None) -> None:
        struct = config.build() if config is not None else None
        pointer = library.soyokaze_server_new(ctypes.byref(struct) if struct is not None else None)
        if not pointer:
            raise InvalidError("the configuration was refused")
        self.native: Handle = Handle(pointer, library.soyokaze_server_free, "server")

    def __del__(self) -> None:
        native = getattr(self, "native", None)
        if native is not None:
            native.release()

    @property
    def handle(self) -> int:
        """The native pointer, for a call made on the caller's own thread."""
        return self.native.peek()

    @classmethod
    def request_callback(cls, handler, loop):
        """The C callback that hands each request to ``handler``.

        The callback itself runs on one of the library's threads. A handler
        that hands back a coroutine has it run on ``loop`` and this thread
        waits for the response, so the handler may await the rest of the
        bindings; one that hands back a response outright never leaves the
        thread it was called on.

        A handler that raises answers with a bare ``500``, the way a null
        response does, and the traceback goes to stderr rather than vanishing.
        """

        def answer(context, request):
            try:
                response = resolved(handler(Message(handle=request)), loop)
                return response.take()
            except BaseException:
                traceback.print_exc()
                return None

        return ffi.ON_REQUEST(answer)

    @classmethod
    def websocket_callback(cls, handler, loop):
        """The C callback that hands each accepted WebSocket to ``handler``.

        As :meth:`request_callback`, for a socket rather than a request: the
        library gives the callback a thread of its own, and a coroutine
        handler is run on ``loop`` and waited for here.

        The socket is closed and freed when the handler returns without having
        done so itself, so a handler may simply return when it is done. That
        last close is made straight through the library rather than awaited,
        since this thread is the library's to block and the loop may already
        have stopped by the time a server is winding down.
        """
        if handler is None:
            return ffi.ON_WEBSOCKET()

        def run(context, socket):
            connection = WebSocketConnection(socket)
            try:
                resolved(handler(connection), loop)
            except BaseException:
                traceback.print_exc()
            finally:
                connection.finish()

        return ffi.ON_WEBSOCKET(run)

    def versions(self):
        """The versions this server accepts, in the order it accepts them."""
        count = library.soyokaze_server_version_count(self.handle)
        return [Version(library.soyokaze_server_version_at(self.handle, index)) for index in range(count)]

    @property
    def reuseport(self):
        """Whether each worker's socket is bound with ``SO_REUSEPORT``."""
        return library.soyokaze_server_reuseport(self.handle)

    @property
    def uds_mode(self):
        """The mode a Unix socket is bound at, or zero for the umask's own."""
        return library.soyokaze_server_uds_mode(self.handle)

    def open(self, target):
        """Binds one port without starting anything on it.

        The socket is bound and, for a stream port, listening, but nothing
        accepts from it until a server adopts it.
        """
        struct = target.build()
        out, error = ctypes.c_void_p(), Error.out()
        Error.raise_for(library.soyokaze_server_open(self.handle, ctypes.byref(struct), ctypes.byref(out), ctypes.byref(error)), error)
        return RawSocket(out)

    async def serve(self, handler, ports, on_websocket=None, runtime=None):
        """Binds every port and starts serving.

        Returns a :class:`ServerHandle` as soon as the ports are bound; the
        accept loops keep running on ``runtime``, which must outlive the
        handle. ``handler`` answers each request; ``on_websocket``, when
        given, runs each accepted WebSocket, and upgrade requests are
        otherwise handed to ``handler`` like any other.

        The event loop this is awaited from is the one a coroutine handler is
        run on for as long as the server lives, so serve from the loop the
        program is going to keep running.
        """
        runtime = runtime if runtime is not None else Runtime.default()
        loop = asyncio.get_running_loop()
        callbacks = (self.request_callback(handler, loop), self.websocket_callback(on_websocket, loop))
        array, structs = Port.array(ports)
        count = len(ports)

        # Registered before the server can call them, and kept — along with
        # the runtime they are called on — until the server can no longer:
        # ctypes frees a callback's code the moment its object is collected,
        # and a server calling one after that jumps into freed memory.
        token = Callbacks.register((callbacks, runtime))

        out = ctypes.c_void_p()
        error = Error.out()

        def serve() -> int:
            status = library.soyokaze_server_serve(runtime.native.current(), self.native.current(), callbacks[0], callbacks[1], None, array, count, ctypes.byref(out), ctypes.byref(error))
            if status != 0:
                Callbacks.retire(token)
            else:
                Callbacks.track(token, library.soyokaze_server_handle_callbacks(out.value))
            return status

        try:
            status = await Handle.offload(serve, shared=(runtime.native, self.native))
        except InvalidError:
            Callbacks.retire(token)
            raise
        Error.raise_for(status, error)
        return ServerHandle(out.value, runtime, callbacks, token)

    async def run(self, handler, ports, workers=0, on_websocket=None):
        """Runs the server across several threads, each with its own runtime.

        The multi-worker counterpart of :meth:`serve`; a ``workers`` of zero
        takes one per core. Returns a :class:`Cluster` once every worker is
        ready, so a bind failure surfaces here. Every worker's callbacks reach
        the one event loop this was awaited from, as in :meth:`serve`.
        """
        loop = asyncio.get_running_loop()
        callbacks = (self.request_callback(handler, loop), self.websocket_callback(on_websocket, loop))
        array, structs = Port.array(ports)
        count = len(ports)

        # As in serve: held until the workers can no longer call them.
        token = Callbacks.register((callbacks,))

        out = ctypes.c_void_p()
        error = Error.out()

        def run() -> int:
            status = library.soyokaze_server_run(self.native.current(), callbacks[0], callbacks[1], None, array, count, workers, ctypes.byref(out), ctypes.byref(error))
            if status != 0:
                Callbacks.retire(token)
            else:
                Callbacks.track(token, library.soyokaze_cluster_callbacks(out.value))
            return status

        try:
            status = await Handle.offload(run, shared=(self.native,))
        except InvalidError:
            Callbacks.retire(token)
            raise
        Error.raise_for(status, error)
        return Cluster(out.value, callbacks, token)
