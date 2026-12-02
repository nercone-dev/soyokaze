"""Dialling an origin and issuing requests.

:class:`Client` is the entry point. Build one from a :class:`ClientConfig` —
or with no arguments to take every default — then await :meth:`Client.get`
and friends for one-off requests, :meth:`Client.send` for a
:class:`Request <soyokaze.types.Request>` built by hand, or :meth:`Client.connect` when the
connection itself is wanted, mirroring the crate's ``api::client`` module.

Every call that waits is a coroutine: the exchange runs on a worker thread
and the event loop is handed back until it finishes, so requests may be
awaited alongside each other with :func:`asyncio.gather` and anything else
the loop is running keeps running. What only reads what the client already
knows — :meth:`Client.authority`, :meth:`Client.versions` — waits for
nothing and stays an ordinary call.
"""

import ctypes
import math

from types import TracebackType
from typing import Callable, List, Mapping, Optional, Sequence, Type, TypeVar, Union

from .. import ffi
from ..errors import Error, InvalidError
from ..ffi import library
from ..cookies import CookieJar
from ..finalizer import RequestFinalizer
from ..hsts import HSTSStore
from ..tls import TLSConfig
from ..types import URL, Body, Limits, Message, Method, Port, Request, Response, Role, Version
from ..runtime import Handle, Runtime
from ..websocket import WebSocketConnection

T = TypeVar("T")

class ClientLimits:
    """The limits a client applies on top of the per-message :class:`Limits`."""

    def __init__(self, message: Optional[Limits] = None, connection_timeout: Optional[float] = None) -> None:
        defaults = library.soyokaze_client_limits_default()
        self.message: Limits = message if message is not None else Limits()
        self.connection_timeout: float = connection_timeout if connection_timeout is not None else defaults.connection_timeout

    def build(self) -> ffi.ClientLimits:
        """The ``soyokaze_client_limits_t`` this stands for."""
        return ffi.ClientLimits(self.message.build(), self.connection_timeout)

class ClientConfig:
    """How a :class:`Client` is configured.

    Every field has a working default: every supported version offered, TLS
    on, cookies kept, HSTS remembered, and the platform trust store.

    ``max_informational_responses`` bounds the 1xx responses a request reads
    past (8 by default); ``request_timeout`` bounds a whole request in
    seconds (300 by default; zero waits forever); ``connection_attempt_delay`` is
    how long, in seconds, a dial waits on one address before also trying the
    next, as RFC 8305 describes (0.25 by default).

    ``max_redirects`` is how many redirects :meth:`Client.send` follows (0 by
    default: every response comes back as it came). Idle connections are kept
    for reuse: up to ``pool_idle_per_origin`` per origin (8 by default; 0
    turns reuse off), ``pool_idle_total`` in all (64; 0 turns it off too), each for
    ``pool_idle_timeout`` seconds (30; 0 keeps it until the caps or the
    server close it).
    """

    def __init__(self, versions: Optional[Sequence[Union[Version, int]]] = None, limits: Optional[ClientLimits] = None, secure: bool = True, roots: Optional[Sequence[Union[str, bytes]]] = None, tls: Optional[TLSConfig] = None, ech: Optional[Mapping[str, Union[str, bytes]]] = None, cookies: bool = True, hsts: bool = True, max_informational_responses: Optional[int] = None, request_timeout: Optional[float] = None, connection_attempt_delay: Optional[float] = None, max_redirects: int = 0, pool_idle_per_origin: Optional[int] = None, pool_idle_total: Optional[int] = None, pool_idle_timeout: Optional[float] = None) -> None:
        self.versions: Optional[Sequence[Union[Version, int]]] = versions
        self.limits: Optional[ClientLimits] = limits
        self.secure: bool = secure
        self.roots: Optional[Sequence[Union[str, bytes]]] = roots
        self.tls: Optional[TLSConfig] = tls
        self.ech: Optional[Mapping[str, Union[str, bytes]]] = ech
        self.cookies: bool = cookies
        self.hsts: bool = hsts
        self.max_informational_responses: Optional[int] = max_informational_responses
        self.request_timeout: Optional[float] = request_timeout
        self.connection_attempt_delay: Optional[float] = connection_attempt_delay
        self.max_redirects: int = max_redirects
        self.pool_idle_per_origin: Optional[int] = pool_idle_per_origin
        self.pool_idle_total: Optional[int] = pool_idle_total
        self.pool_idle_timeout: Optional[float] = pool_idle_timeout

    def build(self) -> ffi.ClientConfig:
        """The ``soyokaze_client_config_t`` this stands for.

        The struct keeps everything it points at alive on itself.
        """
        struct = library.soyokaze_client_config_default()
        keepalive: List[object] = []

        if self.max_informational_responses is not None:
            if self.max_informational_responses < 1:
                raise InvalidError("max_informational_responses must be at least 1")
            struct.max_informational_responses = self.max_informational_responses
        if self.request_timeout is not None:
            struct.request_timeout = self.request_timeout
        if self.connection_attempt_delay is not None:
            struct.connection_attempt_delay = self.connection_attempt_delay

        if self.max_redirects < 0:
            raise InvalidError("max_redirects cannot be negative")
        struct.max_redirects = self.max_redirects

        if self.pool_idle_per_origin is not None:
            if self.pool_idle_per_origin < 0:
                raise InvalidError("pool_idle_per_origin cannot be negative")
            struct.disable_pool = self.pool_idle_per_origin == 0
            struct.pool_idle_per_origin = self.pool_idle_per_origin
        if self.pool_idle_total is not None:
            if self.pool_idle_total < 0:
                raise InvalidError("pool_idle_total cannot be negative")
            # Zero keeps nothing, as it does in the crate; the ABI's own zero
            # means the default, so it is said with `disable_pool`.
            if self.pool_idle_total == 0:
                struct.disable_pool = True
            struct.pool_idle_total = self.pool_idle_total
        if self.pool_idle_timeout is not None:
            if self.pool_idle_timeout < 0:
                raise InvalidError("pool_idle_timeout cannot be negative")
            # The ABI reads zero as the default and infinity as "keep"; the
            # crate's zero means "keep", which is what this mirrors.
            struct.pool_idle_timeout = math.inf if self.pool_idle_timeout == 0 else self.pool_idle_timeout

        if self.versions is not None:
            versions = (ctypes.c_int32 * len(self.versions))(*[int(Version(version)) for version in self.versions])
            keepalive.append(versions)
            struct.versions = versions
            struct.version_count = len(self.versions)

        if self.limits is not None:
            limits = self.limits.build()
            keepalive.append(limits)
            struct.limits = ctypes.pointer(limits)

        struct.secure = self.secure
        struct.cookies = self.cookies
        struct.hsts = self.hsts

        if self.roots is not None:
            slices = [ffi.Slice.of(ffi.Library.encoded(root)) for root in self.roots]
            array = (ffi.Slice * len(slices))(*slices)
            keepalive.extend((slices, array))
            struct.roots = array
            struct.root_count = len(slices)

        if self.tls is not None:
            tls = self.tls.build()
            keepalive.append(tls)
            struct.tls = ctypes.pointer(tls)

        if self.ech is not None:
            entries: List[ffi.ECHEntry] = []
            for host, config_list in self.ech.items():
                entry = ffi.ECHEntry(ffi.Slice.of(ffi.Library.encoded(host)), ffi.Slice.of(ffi.Library.encoded(config_list)))
                entries.append(entry)
            array = (ffi.ECHEntry * len(entries))(*entries)
            keepalive.extend((entries, array))
            struct.ech = array
            struct.ech_count = len(entries)

        struct.keepalive = keepalive
        return struct

class Connection:
    """A connection of whichever version was negotiated.

    What :meth:`Client.open` and :meth:`Client.connect` hand back; several
    messages may go over one. Usable as an async context manager, which
    closes it on the way out::

        async with await client.open(url) as connection:
            ...

    A connection carries one call at a time: calls awaited alongside each
    other are made one after another, in the order they were asked for.
    :meth:`close` is the exception — it makes a call that is waiting give up
    first — and so is cancelling the task that awaits a call, which makes
    that call give up and leaves the connection fit only to be closed.
    """

    def __init__(self, handle: Union[int, ctypes.c_void_p], runtime: Runtime) -> None:
        pointer = getattr(handle, "value", handle)
        self.native: Handle = Handle(pointer, library.soyokaze_connection_free, "connection")
        self.runtime: Runtime = runtime

        # What never changes is read once, here, while nothing else can be
        # using the handle, so that reading it later never has to wait for a
        # call in flight.
        self.settled_version: Version = Version(library.soyokaze_connection_version(pointer))
        self.settled_role: Role = Role(library.soyokaze_connection_role(pointer))
        self.settled_id: bytes = library.soyokaze_connection_id(pointer).take()
        client = library.soyokaze_connection_client(pointer).take()
        self.settled_client: Optional[str] = None if not client else client.decode()
        self.known_reusable: bool = library.soyokaze_connection_reusable(pointer)

    def __del__(self) -> None:
        native = getattr(self, "native", None)
        if native is not None:
            native.release()

    @property
    def handle(self) -> Optional[int]:
        """The native pointer, or ``None`` once the connection is consumed."""
        return self.native.pointer

    async def __aenter__(self) -> "Connection":
        return self

    async def __aexit__(self, kind: Optional[Type[BaseException]], value: Optional[BaseException], traceback: Optional[TracebackType]) -> bool:
        await self.close()
        return False

    @property
    def version(self) -> Version:
        """The version the connection settled on."""
        return self.settled_version

    @property
    def role(self) -> Role:
        """Which end of the connection this is."""
        return self.settled_role

    def id(self) -> bytes:
        """The connection's identifier."""
        return self.settled_id

    def client(self) -> Optional[str]:
        """The address the peer connected from, and its port, as text.

        ``None`` on a client connection, and over a Unix socket, whose accepted
        address names nothing. This is what every request the connection
        receives is stamped with.
        """
        return self.settled_client

    def reusable(self) -> bool:
        """Whether another message may go over the connection.

        As it stood when the last call on the connection finished.
        """
        return self.known_reusable

    def exchange(self, call: Callable[[int, int], T], consume: bool = False) -> Callable[[], T]:
        """``call`` with the runtime and connection pointers, as a call for :meth:`Handle.offload`.

        Notes afterwards whether the connection may still be reused, while
        the call still has the connection to itself — unless ``consume``
        hands the connection to a call that consumes it, after which there is
        nothing left to ask.
        """

        def run() -> T:
            pointer = self.native.consume() if consume else self.native.current()
            try:
                return call(self.runtime.native.current(), pointer)
            finally:
                if not consume:
                    self.known_reusable = library.soyokaze_connection_reusable(pointer)

        return run

    async def offload(self, call: Callable[[int, int], T], owned: Sequence[Handle] = (), consume: bool = False) -> T:
        """Awaits ``call`` with the runtime and connection pointers, having the connection to itself.

        The same shape as :meth:`Client.offload` and
        :meth:`Message.offload <soyokaze.types.Message.offload>`: ``call`` is
        handed the runtime pointer first and this object's second. A
        cancelled call is made to give up through
        ``soyokaze_connection_interrupt``.
        """
        return await Handle.offload(self.exchange(call, consume), exclusive=self.native, shared=(self.runtime.native,), owned=owned, interrupt=library.soyokaze_connection_interrupt)

    async def send(self, message: Message) -> None:
        """Sends one message, without waiting for anything back.

        The raw half of :meth:`Client.request`, for pipelining requests or
        streaming responses by hand. ``message`` is consumed. Waiting for
        nothing back is not the same as not waiting: the octets still have to
        reach the peer, so this is awaited like anything else.
        """
        owned = Handle(message.take(), library.soyokaze_message_free, "message")
        error = Error.out()
        status = await self.offload(lambda runtime, connection: library.soyokaze_connection_send(runtime, connection, owned.consume(), ctypes.byref(error)), owned=(owned,))
        Error.raise_for(status, error)

    async def receive(self) -> Message:
        """Receives the next message.

        Unlike :meth:`Client.request`, informational (1xx) responses are
        handed over rather than read past.
        """

        def receive(runtime: int, connection: int) -> Message:
            out, error = ctypes.c_void_p(), Error.out()
            Error.raise_for(library.soyokaze_connection_receive(runtime, connection, ctypes.byref(out), ctypes.byref(error)), error)
            return Message.adopt(out)

        return await self.offload(receive)

    async def open_websocket(self, authority: str, target: str, limits: Optional[Limits] = None) -> WebSocketConnection:
        """Opens a WebSocket and takes the connection over.

        The connection is consumed whether the handshake succeeds or not.
        """
        # Everything the call needs is built before the connection is handed
        # over, so an argument that will not build leaves the connection with
        # its owner rather than lost.
        struct = Limits.argument(limits)
        authority, target = ffi.Library.encoded(authority), ffi.Library.encoded(target)

        def open(runtime: int, connection: int) -> WebSocketConnection:
            out, error = ctypes.c_void_p(), Error.out()
            Error.raise_for(library.soyokaze_connection_open_websocket(runtime, connection, authority, len(authority), target, len(target), Limits.pointer(struct), ctypes.byref(out), ctypes.byref(error)), error)
            return WebSocketConnection(out, self.runtime)

        return await self.offload(open, consume=True)

    async def close(self) -> None:
        """Closes the connection, leaving the object to be dropped.

        A call still waiting on the connection is made to give up first, and
        fails with :class:`ClosedError <soyokaze.errors.ClosedError>`.
        """
        if not self.native:
            return

        if self.native.writers:
            self.native.interrupt(library.soyokaze_connection_interrupt)
        await Handle.offload(lambda: library.soyokaze_connection_close(self.runtime.native.current(), self.native.current()), exclusive=self.native, shared=(self.runtime.native,))

class Client:
    """An HTTP client.

    Holds the configuration a connection is made with, the cookie and HSTS
    state that outlives one request, and a pool of idle connections that
    :meth:`send` reuses (see the ``pool_idle_*`` fields of
    :class:`ClientConfig`).
    """

    def __init__(self, config: Optional[ClientConfig] = None, runtime: Optional[Runtime] = None) -> None:
        self.runtime: Runtime = runtime if runtime is not None else Runtime.default()

        struct = config.build() if config is not None else None
        pointer = library.soyokaze_client_new(ctypes.byref(struct) if struct is not None else None)
        if not pointer:
            raise InvalidError("the configuration was refused")
        self.native: Handle = Handle(pointer, library.soyokaze_client_free, "client")

    def __del__(self) -> None:
        native = getattr(self, "native", None)
        if native is not None:
            native.release()

    @property
    def handle(self) -> int:
        """The native pointer, for a call made on the caller's own thread."""
        return self.native.peek()

    async def offload(self, call: Callable[[int, int], T], owned: Sequence[Handle] = ()) -> T:
        """Awaits ``call`` with the runtime and client pointers, on a worker thread.

        The client is only read by the calls that dial, so any number may be
        in flight at once; each holds the client and the runtime until it
        returns.

        Every call here that produces a handle wraps it on the worker, before
        returning, so a result whose awaiting task was cancelled meanwhile is
        freed with its wrapper instead of leaking.
        """
        return await Handle.offload(lambda: call(self.runtime.native.current(), self.native.current()), shared=(self.runtime.native, self.native), owned=owned)

    async def send(self, request: Request) -> Response:
        """Sends one request and returns the response.

        ``request.target`` is the absolute URL to fetch; it is sent on as the
        path and query the connection needs, in whichever version the
        connection negotiates. HSTS is applied first, ``Cookie`` is filled in
        from the jar unless the request carries one, and the response's
        cookies and HSTS policy are taken in.

        The connection comes from the client's pool when one to the same
        origin is idle there, and goes back to it once the exchange is over —
        for HTTP/1.x, once the response body has been read or let go of. A
        pooled connection the server closed meanwhile fails the request before
        any response arrives; the request is then sent again on a fresh
        connection, but only when its method is idempotent and its body can be
        sent again (not a stream).

        Redirects are followed up to :attr:`ClientConfig.max_redirects` times —
        none by default — rewriting the request as RFC 9110 §15.4 describes;
        past that, or for a redirect that cannot be followed, the redirect is
        returned as it came.
        """
        owned = Handle(Message.from_request(request).take(), library.soyokaze_message_free, "request")

        def send(runtime: int, client: int) -> Message:
            out, error = ctypes.c_void_p(), Error.out()
            Error.raise_for(library.soyokaze_client_send(runtime, client, owned.consume(), ctypes.byref(out), ctypes.byref(error)), error)
            return Message.adopt(out)

        return Response.from_message(await self.offload(send, owned=(owned,)))

    async def get(self, url: str) -> Response:
        """A ``GET`` of ``url``; see :meth:`send`."""
        return await self.send(Request(Method.GET, url))

    async def head(self, url: str) -> Response:
        """A ``HEAD`` of ``url``; see :meth:`send`."""
        return await self.send(Request(Method.HEAD, url))

    async def post(self, url: str, body: Body) -> Response:
        """A ``POST`` of ``body`` to ``url``; see :meth:`send`."""
        return await self.send(Request(Method.POST, url, body=body))

    async def put(self, url: str, body: Body) -> Response:
        """A ``PUT`` of ``body`` to ``url``; see :meth:`send`."""
        return await self.send(Request(Method.PUT, url, body=body))

    async def patch(self, url: str, body: Body) -> Response:
        """A ``PATCH`` of ``body`` to ``url``; see :meth:`send`."""
        return await self.send(Request(Method.PATCH, url, body=body))

    async def delete(self, url: str) -> Response:
        """A ``DELETE`` of ``url``; see :meth:`send`."""
        return await self.send(Request(Method.DELETE, url))

    async def options(self, url: str) -> Response:
        """An ``OPTIONS`` of ``url``; see :meth:`send`."""
        return await self.send(Request(Method.OPTIONS, url))

    async def open(self, url: URL) -> Connection:
        """Opens a connection for a :class:`URL`, taking the transport from its scheme."""

        def open(runtime: int, client: int) -> Connection:
            out, error = ctypes.c_void_p(), Error.out()
            Error.raise_for(library.soyokaze_client_open(runtime, client, url.handle, ctypes.byref(out), ctypes.byref(error)), error)
            return Connection(out, self.runtime)

        return await self.offload(open)

    async def connect(self, host: Union[str, bytes], port: Port) -> Connection:
        """Opens a connection to a host on a given :class:`Port`.

        The port decides the transport, and so which versions are available.
        """
        encoded = ffi.Library.encoded(host)
        struct = port.build()

        def connect(runtime: int, client: int) -> Connection:
            out, error = ctypes.c_void_p(), Error.out()
            Error.raise_for(library.soyokaze_client_connect(runtime, client, encoded, len(encoded), ctypes.byref(struct), ctypes.byref(out), ctypes.byref(error)), error)
            return Connection(out, self.runtime)

        return await self.offload(connect)

    async def request(self, connection: Connection, request: Message) -> Message:
        """Sends a request over an open connection and waits for the response.

        Informational (1xx) responses are read past. ``request`` is consumed.
        """
        owned = Handle(request.take(), library.soyokaze_message_free, "request")

        def run(runtime: int, pointer: int) -> Message:
            out, error = ctypes.c_void_p(), Error.out()
            Error.raise_for(library.soyokaze_client_request(runtime, self.native.current(), pointer, owned.consume(), ctypes.byref(out), ctypes.byref(error)), error)
            return Message.adopt(out)

        return await Handle.offload(connection.exchange(run), exclusive=connection.native, shared=(connection.runtime.native, self.runtime.native, self.native), owned=(owned,), interrupt=library.soyokaze_connection_interrupt)

    async def websocket(self, url: Union[str, bytes]) -> WebSocketConnection:
        """Opens a WebSocket connection.

        The handshake follows whichever version is negotiated: an HTTP/1.1
        upgrade, or extended CONNECT over HTTP/2 and HTTP/3.
        """
        encoded = ffi.Library.encoded(url)

        def open(runtime: int, client: int) -> WebSocketConnection:
            out, error = ctypes.c_void_p(), Error.out()
            Error.raise_for(library.soyokaze_client_websocket(runtime, client, encoded, len(encoded), ctypes.byref(out), ctypes.byref(error)), error)
            return WebSocketConnection(out, self.runtime)

        return await self.offload(open)

    def id(self, host: Union[str, bytes], target: Port) -> bytes:
        """The connection identifier this client would give a connection.

        The same identifier every message on that connection carries, so a
        caller can key its own bookkeeping on what the library will use.
        """
        encoded, struct = ffi.Library.encoded(host), target.build()
        return library.soyokaze_client_id(self.handle, encoded, len(encoded), ctypes.byref(struct)).take()

    def authority(self, host: Union[str, bytes], target: Port) -> str:
        """The authority this client would send for a host and port.

        The port is left off when it is the scheme's default, which is what an
        origin expects to see in ``Host`` or ``:authority``.
        """
        encoded, struct = ffi.Library.encoded(host), target.build()
        return library.soyokaze_client_authority(self.handle, encoded, len(encoded), ctypes.byref(struct)).take().decode()

    def ech(self, host: Union[str, bytes]) -> Optional[bytes]:
        """The ECH configuration list this client would use for a host, or ``None``."""
        encoded = ffi.Library.encoded(host)
        return library.soyokaze_client_ech(self.handle, encoded, len(encoded)).bytes()

    def prior_version(self) -> Version:
        """The version this client would use without negotiating one.

        A plain connection has no ALPN to settle a version with, so the client
        must have been given exactly one version to offer.
        """
        out, error = ctypes.c_int32(), Error.out()
        Error.raise_for(library.soyokaze_client_prior_version(self.handle, ctypes.byref(out), ctypes.byref(error)), error)
        return Version(out.value)

    def only_quic(self) -> bool:
        """Whether every version this client offers runs over QUIC."""
        return library.soyokaze_client_only_quic(self.handle)

    def versions(self) -> List[Version]:
        """The versions this client offers, in the order it offers them."""
        count = library.soyokaze_client_version_count(self.handle)
        return [Version(library.soyokaze_client_version_at(self.handle, index)) for index in range(count)]

    @property
    def jar(self) -> Optional[CookieJar]:
        """This client's cookie jar, or ``None`` when it keeps none.

        Borrowed from the client and valid only for as long as it is.
        """
        handle = library.soyokaze_client_jar(self.handle)
        return None if not handle else CookieJar(handle=handle, owner=self)

    @property
    def store(self) -> Optional[HSTSStore]:
        """This client's HSTS store, or ``None`` when it keeps none.

        As :attr:`jar`, for the store.
        """
        handle = library.soyokaze_client_store(self.handle)
        return None if not handle else HSTSStore(handle=handle, owner=self)

    def apply_hsts(self, url: URL) -> bool:
        """Rewrites a URL to ``https`` when this client's store insists on it.

        Returns whether the URL was rewritten.
        """
        return library.soyokaze_client_apply_hsts(self.handle, url.handle)

    def request_finalizer(self, authority: Union[str, bytes]) -> RequestFinalizer:
        """The request finalizer this client would use for an authority."""
        encoded = ffi.Library.encoded(authority)
        return RequestFinalizer.adopt(library.soyokaze_client_request_finalizer(self.handle, encoded, len(encoded)))
