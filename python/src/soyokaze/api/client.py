"""Dialling an origin and issuing requests.

:class:`Client` is the entry point. Build one from a :class:`ClientConfig` —
or with no arguments to take every default — then await :meth:`Client.get`
and friends for one-off requests, or :meth:`Client.connect` when the
connection itself is wanted, mirroring the crate's ``api::client`` module.

Every call that waits is a coroutine: the exchange runs on a worker thread
and the event loop is handed back until it finishes, so requests may be
awaited alongside each other with :func:`asyncio.gather` and anything else
the loop is running keeps running. What only reads what the client already
knows — :meth:`Client.authority`, :meth:`Client.versions` — waits for
nothing and stays an ordinary call.
"""

import ctypes

from typing import Any, Callable, Optional, TypeVar

from .. import ffi
from ..errors import Error, InvalidError
from ..ffi import library
from ..cookies import CookieJar
from ..finalizer import RequestFinalizer
from ..hsts import HSTSStore
from ..models import Limits, Message, Method, Role, Version
from ..runtime import Handle, Runtime
from ..websocket import WebSocketConnection

T = TypeVar("T")

class ClientLimits:
    """The limits a client applies on top of the per-message :class:`Limits`."""

    def __init__(self, message=None, connection_timeout=None):
        defaults = library.soyokaze_client_limits_default()
        self.message = message if message is not None else Limits()
        self.connection_timeout = connection_timeout if connection_timeout is not None else defaults.connection_timeout

    def build(self):
        """The ``soyokaze_client_limits_t`` this stands for."""
        return ffi.ClientLimits(self.message.build(), self.connection_timeout)

class ClientConfig:
    """How a :class:`Client` is configured.

    Every field has a working default: every supported version offered, TLS
    on, cookies kept, HSTS remembered, and the platform trust store.

    ``max_informational_responses`` bounds the 1xx responses a request reads
    past (8 by default); ``request_timeout`` bounds a whole request in
    seconds (``None`` or zero waits forever); ``connection_attempt_delay`` is
    how long, in seconds, a dial waits on one address before also trying the
    next, as RFC 8305 describes (0.25 by default).
    """

    def __init__(self, versions=None, limits=None, secure=True, roots=None, tls=None, ech=None, cookies=True, hsts=True, max_informational_responses: Optional[int] = None, request_timeout: Optional[float] = None, connection_attempt_delay: Optional[float] = None) -> None:
        self.versions = versions
        self.limits = limits
        self.secure = secure
        self.roots = roots
        self.tls = tls
        self.ech = ech
        self.cookies = cookies
        self.hsts = hsts
        self.max_informational_responses: Optional[int] = max_informational_responses
        self.request_timeout: Optional[float] = request_timeout
        self.connection_attempt_delay: Optional[float] = connection_attempt_delay

    def build(self):
        """The ``soyokaze_client_config_t`` this stands for.

        The struct keeps everything it points at alive on itself.
        """
        struct = library.soyokaze_client_config_default()
        keepalive = []

        if self.max_informational_responses is not None:
            if self.max_informational_responses < 1:
                raise InvalidError("max_informational_responses must be at least 1")
            struct.max_informational_responses = self.max_informational_responses
        if self.request_timeout is not None:
            struct.request_timeout = self.request_timeout
        if self.connection_attempt_delay is not None:
            struct.connection_attempt_delay = self.connection_attempt_delay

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
            entries = []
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

    def __init__(self, handle: Any, runtime: Runtime) -> None:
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

    async def __aexit__(self, kind: Any, value: Any, traceback: Any) -> bool:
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

    def exchange(self, call: Callable[[int, int], T]) -> Callable[[], T]:
        """``call`` with the runtime and connection pointers, as a call for :meth:`Handle.offload`.

        Notes afterwards whether the connection may still be reused, while
        the call still has the connection to itself.
        """

        def run() -> T:
            result = call(self.runtime.native.current(), self.native.current())
            self.known_reusable = library.soyokaze_connection_reusable(self.native.current())
            return result

        return run

    async def offload(self, call: Callable[[], T], owned: Any = ()) -> T:
        """Awaits a call that has the connection to itself, on a worker thread."""
        return await Handle.offload(call, exclusive=self.native, shared=(self.runtime.native,), owned=owned, interrupt=library.soyokaze_connection_interrupt)

    async def send(self, message: Message) -> None:
        """Sends one message, without waiting for anything back.

        The raw half of :meth:`Client.request`, for pipelining requests or
        streaming responses by hand. ``message`` is consumed. Waiting for
        nothing back is not the same as not waiting: the octets still have to
        reach the peer, so this is awaited like anything else.
        """
        owned = Handle(message.take(), library.soyokaze_message_free, "message")
        error = Error.out()
        status = await self.offload(self.exchange(lambda runtime, connection: library.soyokaze_connection_send(runtime, connection, owned.consume(), ctypes.byref(error))), owned=(owned,))
        Error.raise_for(status, error)

    async def receive(self) -> Message:
        """Receives the next message.

        Unlike :meth:`Client.request`, informational (1xx) responses are
        handed over rather than read past.
        """
        out = ctypes.c_void_p()
        error = Error.out()
        status = await self.offload(self.exchange(lambda runtime, connection: library.soyokaze_connection_receive(runtime, connection, ctypes.byref(out), ctypes.byref(error))))
        Error.raise_for(status, error)
        return Message(handle=out)

    async def open_websocket(self, authority: str, target: str, limits: Optional[Limits] = None) -> WebSocketConnection:
        """Opens a WebSocket and takes the connection over.

        The connection is consumed whether the handshake succeeds or not.
        """
        # Everything the call needs is built before the connection is handed
        # over, so an argument that will not build leaves the connection with
        # its owner rather than lost.
        struct = Limits.argument(limits)
        authority, target = ffi.Library.encoded(authority), ffi.Library.encoded(target)

        out = ctypes.c_void_p()
        error = Error.out()

        def run() -> int:
            return library.soyokaze_connection_open_websocket(self.runtime.native.current(), self.native.consume(), authority, len(authority), target, len(target), Limits.pointer(struct), ctypes.byref(out), ctypes.byref(error))

        status = await self.offload(run)
        Error.raise_for(status, error)
        return WebSocketConnection(out, self.runtime)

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

    Holds the configuration a connection is made with, and the cookie and
    HSTS state that outlives one request. It does not pool connections: each
    :meth:`fetch` dials, exchanges, and closes.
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

    async def offload(self, call: Callable[[int, int], T], owned: Any = ()) -> T:
        """Awaits ``call`` with the runtime and client pointers, on a worker thread.

        The client is only read by the calls that dial, so any number may be
        in flight at once; each holds the client and the runtime until it
        returns.
        """
        return await Handle.offload(lambda: call(self.runtime.native.current(), self.native.current()), shared=(self.runtime.native, self.native), owned=owned)

    async def fetch(self, method, url, headers=None, body=None):
        """Makes one request and returns the response.

        Dials, exchanges, and closes the connection. ``Host`` and ``Cookie``
        are filled in unless ``headers`` carries them, and redirects are not
        followed — the response is returned as it came.

        ``headers`` is an iterable of name and value pairs, and ``body`` is
        whatever :meth:`Message.set_body` accepts.
        """
        owned = Handle(Message.argument(headers, body, Version.V1_1), library.soyokaze_message_free, "request")
        method = int(Method(method))

        out = ctypes.c_void_p()
        error = Error.out()
        encoded = ffi.Library.encoded(url)
        status = await self.offload(lambda runtime, client: library.soyokaze_client_fetch(runtime, client, method, encoded, len(encoded), owned.consume() if owned else None, ctypes.byref(out), ctypes.byref(error)), owned=(owned,))
        Error.raise_for(status, error)
        return Message(handle=out)

    async def get(self, url):
        """A ``GET``; see :meth:`fetch`."""
        return await self.fetch(Method.GET, url)

    async def head(self, url):
        """A ``HEAD``; see :meth:`fetch`."""
        return await self.fetch(Method.HEAD, url)

    async def post(self, url, body):
        """A ``POST``; see :meth:`fetch`."""
        return await self.fetch(Method.POST, url, body=body)

    async def put(self, url, body):
        """A ``PUT``; see :meth:`fetch`."""
        return await self.fetch(Method.PUT, url, body=body)

    async def delete(self, url):
        """A ``DELETE``; see :meth:`fetch`."""
        return await self.fetch(Method.DELETE, url)

    async def open(self, url):
        """Opens a connection for a :class:`URL`, taking the transport from its scheme."""
        out = ctypes.c_void_p()
        error = Error.out()
        status = await self.offload(lambda runtime, client: library.soyokaze_client_open(runtime, client, url.handle, ctypes.byref(out), ctypes.byref(error)))
        Error.raise_for(status, error)
        return Connection(out, self.runtime)

    async def connect(self, host, port):
        """Opens a connection to a host on a given :class:`Port`.

        The port decides the transport, and so which versions are available.
        """
        out = ctypes.c_void_p()
        error = Error.out()
        encoded = ffi.Library.encoded(host)
        struct = port.build()
        status = await self.offload(lambda runtime, client: library.soyokaze_client_connect(runtime, client, encoded, len(encoded), ctypes.byref(struct), ctypes.byref(out), ctypes.byref(error)))
        Error.raise_for(status, error)
        return Connection(out, self.runtime)

    async def request(self, connection, request):
        """Sends a request over an open connection and waits for the response.

        Informational (1xx) responses are read past. ``request`` is consumed.
        """
        owned = Handle(request.take(), library.soyokaze_message_free, "request")
        out = ctypes.c_void_p()
        error = Error.out()

        def run(runtime: int, pointer: int) -> int:
            return library.soyokaze_client_request(runtime, self.native.current(), pointer, owned.consume(), ctypes.byref(out), ctypes.byref(error))

        status = await Handle.offload(connection.exchange(run), exclusive=connection.native, shared=(connection.runtime.native, self.runtime.native, self.native), owned=(owned,), interrupt=library.soyokaze_connection_interrupt)
        Error.raise_for(status, error)
        return Message(handle=out)

    async def websocket(self, url):
        """Opens a WebSocket connection.

        The handshake follows whichever version is negotiated: an HTTP/1.1
        upgrade, or extended CONNECT over HTTP/2 and HTTP/3.
        """
        out = ctypes.c_void_p()
        error = Error.out()
        encoded = ffi.Library.encoded(url)
        status = await self.offload(lambda runtime, client: library.soyokaze_client_websocket(runtime, client, encoded, len(encoded), ctypes.byref(out), ctypes.byref(error)))
        Error.raise_for(status, error)
        return WebSocketConnection(out, self.runtime)

    def id(self, host, target):
        """The connection identifier this client would give a connection.

        The same identifier every message on that connection carries, so a
        caller can key its own bookkeeping on what the library will use.
        """
        encoded, struct = ffi.Library.encoded(host), target.build()
        return library.soyokaze_client_id(self.handle, encoded, len(encoded), ctypes.byref(struct)).take()

    def authority(self, host, target):
        """The authority this client would send for a host and port.

        The port is left off when it is the scheme's default, which is what an
        origin expects to see in ``Host`` or ``:authority``.
        """
        encoded, struct = ffi.Library.encoded(host), target.build()
        return library.soyokaze_client_authority(self.handle, encoded, len(encoded), ctypes.byref(struct)).take().decode()

    def ech(self, host):
        """The ECH configuration list this client would use for a host, or ``None``."""
        encoded = ffi.Library.encoded(host)
        return library.soyokaze_client_ech(self.handle, encoded, len(encoded)).bytes()

    def prior_version(self):
        """The version this client would use without negotiating one.

        A plain connection has no ALPN to settle a version with, so the client
        must have been given exactly one version to offer.
        """
        out, error = ctypes.c_int32(), Error.out()
        Error.raise_for(library.soyokaze_client_prior_version(self.handle, ctypes.byref(out), ctypes.byref(error)), error)
        return Version(out.value)

    def only_quic(self):
        """Whether every version this client offers runs over QUIC."""
        return library.soyokaze_client_only_quic(self.handle)

    def versions(self):
        """The versions this client offers, in the order it offers them."""
        count = library.soyokaze_client_version_count(self.handle)
        return [Version(library.soyokaze_client_version_at(self.handle, index)) for index in range(count)]

    @property
    def jar(self):
        """This client's cookie jar, or ``None`` when it keeps none.

        Borrowed from the client and valid only for as long as it is.
        """
        handle = library.soyokaze_client_jar(self.handle)
        return None if not handle else CookieJar(handle=handle, owner=self)

    @property
    def store(self):
        """This client's HSTS store, or ``None`` when it keeps none.

        As :attr:`jar`, for the store.
        """
        handle = library.soyokaze_client_store(self.handle)
        return None if not handle else HSTSStore(handle=handle, owner=self)

    def apply_hsts(self, url):
        """Rewrites a URL to ``https`` when this client's store insists on it.

        Returns whether the URL was rewritten.
        """
        return library.soyokaze_client_apply_hsts(self.handle, url.handle)

    def request_finalizer(self, authority):
        """The request finalizer this client would use for an authority."""
        encoded = ffi.Library.encoded(authority)
        return RequestFinalizer(handle=library.soyokaze_client_request_finalizer(self.handle, encoded, len(encoded)))
