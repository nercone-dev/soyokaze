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
import os
import threading

from types import TracebackType
from typing import Callable, ClassVar, Iterable, List, Mapping, Optional, Sequence, Tuple, Type, TypeAlias, TypeVar, Union

from .. import ffi
from ..errors import Error, InvalidError
from ..ffi import library
from ..cookies import CookieJar
from ..finalizer import RequestFinalizer
from ..hsts import HSTSStore
from ..auth import Credentials
from ..tls import Identity, TLSConfig
from ..types import URL, Body, ExtensionMethod, Headers, Limits, Message, Method, Port, Request, Response, Role, Version
from ..runtime import Handle, Runtime
from ..websocket import WebSocketConnection
from ..priority import Priority
from ..connectudp import UDPProxySession

T = TypeVar("T")

HeadersArgument: TypeAlias = Optional[Union[Headers, Mapping[str, Union[str, bytes]], Iterable[Tuple[str, Union[str, bytes]]]]]
"""What a request verb takes as ``headers``."""

ParamsArgument: TypeAlias = Optional[Union[Mapping[str, str], Iterable[Tuple[str, str]]]]
"""What a request verb takes as ``params``: query parameters to add."""

class Redirect:
    """A redirect the client is about to follow, as a redirect policy sees it.

    The crate's ``Redirect``: the URL that answered with the redirect
    (``origin``) and the one it points to (``target``), both absolute, with
    the redirect's status, the method of the request that was redirected,
    and ``hop``, which redirect of the request this is, counting from 1.
    ``method`` is ``None`` for an extension method: the C callback is told
    only ``SOYOKAZE_METHOD_OTHER``, not the name, which is the request's own
    (only a 303 changes an extension method, to ``GET``).
    """

    def __init__(self, origin: str, target: str, status: int, method: Optional[Method], hop: int) -> None:
        self.origin: str = origin
        self.target: str = target
        self.status: int = status
        self.method: Optional[Method] = method
        self.hop: int = hop

    @classmethod
    def text(cls, url: int) -> str:
        """The absolute URL a borrowed ``soyokaze_url_t`` stands for."""
        scheme = library.soyokaze_url_scheme(url).text() or ""
        authority = library.soyokaze_url_authority(url).take().decode()
        target = library.soyokaze_url_target(url).text() or "/"
        return f"{scheme}://{authority}{target}"

    def __repr__(self) -> str:
        return f"Redirect({self.status} {self.origin!r} -> {self.target!r}, hop={self.hop})"

Resolver: TypeAlias = Callable[[str, int], Sequence[str]]
"""What resolves host names for a client: takes the host and port and returns
IP address literals. Called on a worker thread, from several threads at once;
raising, or returning nothing, fails the request."""

RedirectPolicy: TypeAlias = Callable[[Redirect], bool]
"""Asked before each redirect is followed: ``True`` follows it, ``False``
hands the redirect back as the response. Called from the client's own
threads; it must not block or await."""

class RetryPolicy:
    """When a failed request is sent again: the crate's ``RetryPolicy``.

    ``max_retries`` is how many times (0 by default: never). Only idempotent
    methods are retried unless ``idempotent_only`` is false. A request is
    retried after an I/O error, a closed connection or a timeout, and after a
    response whose status is in ``statuses`` (429 and 503 by default). The
    wait before retry ``n`` is drawn from ``backoff * 2**n`` up to
    ``max_backoff`` seconds, half of it at random; a ``Retry-After`` longer
    than ``max_retry_after`` seconds hands the response back instead of
    waiting.
    """

    def __init__(self, max_retries: int = 0, idempotent_only: bool = True, statuses: Optional[Sequence[int]] = None, backoff: Optional[float] = None, max_backoff: Optional[float] = None, max_retry_after: Optional[float] = None) -> None:
        self.max_retries: int = max_retries
        self.idempotent_only: bool = idempotent_only
        self.statuses: Optional[Sequence[int]] = statuses
        self.backoff: Optional[float] = backoff
        self.max_backoff: Optional[float] = max_backoff
        self.max_retry_after: Optional[float] = max_retry_after

    def apply(self, struct: ffi.ClientConfig, keepalive: List[object]) -> None:
        """Writes this policy into a ``soyokaze_client_config_t``."""
        if self.max_retries < 0:
            raise InvalidError("max_retries cannot be negative")
        struct.max_retries = self.max_retries
        struct.retry_non_idempotent = not self.idempotent_only
        if self.statuses is not None:
            for status in self.statuses:
                ffi.Integer.check(ctypes.c_uint16, status, "a retried status")
            statuses = (ctypes.c_uint16 * max(len(self.statuses), 1))(*self.statuses)
            keepalive.append(statuses)
            struct.retry_statuses = statuses
            struct.retry_status_count = len(self.statuses)
        for name in ("backoff", "max_backoff", "max_retry_after"):
            value: Optional[float] = getattr(self, name)
            if value is not None:
                if value < 0:
                    raise InvalidError(f"{name} cannot be negative")
                setattr(struct, f"retry_{name}", ffi.Double.build(value))

class ClientLimits:
    """The limits a client applies on top of the per-message :class:`Limits`."""

    def __init__(self, message: Optional[Limits] = None, connection_timeout: Optional[float] = None) -> None:
        defaults = library.soyokaze_client_limits_default()
        # The client's own defaults, which differ from Limits() in having no
        # floor on how fast a body arrives (see ClientLimits in the crate).
        self.message: Limits = message if message is not None else Limits.taken(defaults.message)
        self.connection_timeout: float = connection_timeout if connection_timeout is not None else ffi.Double.load(defaults.connection_timeout)

    @classmethod
    def compact(cls) -> "ClientLimits":
        """Client limits for small memory: the crate's ``ClientLimits::compact``."""
        defaults = library.soyokaze_client_limits_compact()
        return cls(Limits.taken(defaults.message), ffi.Double.load(defaults.connection_timeout))

    def build(self) -> ffi.ClientLimits:
        """The ``soyokaze_client_limits_t`` this stands for."""
        return ffi.ClientLimits(self.message.build(), ffi.Double.build(self.connection_timeout))

class ClientConfig:
    """How a :class:`Client` is configured.

    Every field has a working default: every supported version offered, TLS
    on, cookies kept, HSTS remembered, and the platform trust store.

    ``max_informational_responses`` bounds the 1xx responses a request reads
    past (8 by default); ``request_timeout`` bounds each exchange up to the
    response head, in seconds (300 by default; zero waits forever);
    ``total_timeout`` bounds a request up to the last octet of its body,
    redirects included (zero, the default, sets no bound beyond
    ``request_timeout``; a body still arriving when it passes fails with
    :class:`TimeoutError <soyokaze.errors.TimeoutError>`);
    ``connection_attempt_delay`` is how long, in seconds, a dial waits on one
    address before also trying the next, as RFC 8305 describes (0.25 by
    default; zero tries every address at once).

    ``max_redirects`` is how many redirects :meth:`Client.send` follows (0 by
    default: every response comes back as it came). Idle connections are kept
    for reuse: up to ``pool_idle_per_origin`` per origin (8 by default; 0
    turns reuse off), ``pool_idle_total`` in all (64; 0 turns it off too), each for
    ``pool_idle_timeout`` seconds (30; 0 keeps it until the caps or the
    server close it).

    ``identity`` is the :class:`Identity <soyokaze.tls.Identity>` presented
    when a server asks for a client certificate (mutual TLS).
    ``unix_sockets`` maps origins (``"http://api.local"``) to the Unix socket
    paths that reach them; the URL, ``Host``, cookies and TLS stay those of
    the origin. ``proxy`` is a proxy URL (``http://``, ``https://``,
    ``socks5://``, ``socks5h://``, credentials in the userinfo) every request
    tunnels through, ``no_proxy`` the hosts it skips; ``proxy_from_environment``
    reads ``http_proxy``, ``https_proxy``, ``all_proxy`` and ``no_proxy``
    instead (off by default). ``resolver`` replaces the platform's resolver.

    ``tls_resumption`` keeps up to ``max_tls_sessions`` (64) TLS sessions to
    resume later handshakes with; 0-RTT is never used. ``alt_svc`` follows
    ``Alt-Svc`` to HTTP/3, racing it against the connection it already knows
    (on by default). ``retry`` is a :class:`RetryPolicy`. ``credentials``
    maps origins to the :class:`Credentials <soyokaze.auth.Credentials>`
    that answer their ``401`` challenges (Basic, or Digest), Basic only over
    HTTPS unless ``basic_over_plaintext``. ``expect_timeout`` is how long a
    request carrying ``Expect: 100-continue`` waits for the interim response
    before sending its content anyway (1 second). ``redirect_policy`` is
    asked before each redirect is followed.

    ``role`` is what the client's connections act as: :attr:`Role.USER_AGENT`
    (the default) adds ``Accept-Encoding`` and decodes coded responses;
    :attr:`Role.PROXY` does neither, which is what a gateway or reverse proxy
    forwarding its clients' requests wants (RFC 9110 §7.7). A role that does
    not send requests fails each connection with :class:`InvalidError`.
    """

    def __init__(self, versions: Optional[Sequence[Union[Version, int]]] = None, limits: Optional[ClientLimits] = None, secure: bool = True, roots: Optional[Sequence[Union[str, bytes]]] = None, tls: Optional[TLSConfig] = None, ech: Optional[Mapping[str, Union[str, bytes]]] = None, cookies: bool = True, hsts: bool = True, max_informational_responses: Optional[int] = None, request_timeout: Optional[float] = None, connection_attempt_delay: Optional[float] = None, max_redirects: int = 0, pool_idle_per_origin: Optional[int] = None, pool_idle_total: Optional[int] = None, pool_idle_timeout: Optional[float] = None, total_timeout: Optional[float] = None, identity: Optional[Identity] = None, unix_sockets: Optional[Mapping[str, str]] = None, proxy: Optional[str] = None, no_proxy: Optional[str] = None, proxy_from_environment: bool = False, resolver: Optional[Resolver] = None, tls_resumption: bool = True, max_tls_sessions: Optional[int] = None, alt_svc: bool = True, retry: Optional[RetryPolicy] = None, credentials: Optional[Mapping[str, Credentials]] = None, basic_over_plaintext: bool = False, expect_timeout: Optional[float] = None, redirect_policy: Optional[RedirectPolicy] = None, role: Union[Role, int] = Role.USER_AGENT) -> None:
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
        self.total_timeout: Optional[float] = total_timeout
        self.identity: Optional[Identity] = identity
        self.unix_sockets: Optional[Mapping[str, str]] = unix_sockets
        self.proxy: Optional[str] = proxy
        self.no_proxy: Optional[str] = no_proxy
        self.proxy_from_environment: bool = proxy_from_environment
        self.resolver: Optional[Resolver] = resolver
        self.tls_resumption: bool = tls_resumption
        self.max_tls_sessions: Optional[int] = max_tls_sessions
        self.alt_svc: bool = alt_svc
        self.retry: Optional[RetryPolicy] = retry
        self.credentials: Optional[Mapping[str, Credentials]] = credentials
        self.basic_over_plaintext: bool = basic_over_plaintext
        self.expect_timeout: Optional[float] = expect_timeout
        self.redirect_policy: Optional[RedirectPolicy] = redirect_policy
        self.role: Role = Role(role)

    POOL_COMPACT: ClassVar[Tuple[int, int]] = (2, 8)
    """The idle connections per origin and in all the crate's ``PoolLimits::compact`` keeps."""

    @classmethod
    def compact(cls) -> "ClientConfig":
        """A configuration for small memory: the crate's ``ClientConfig::compact``.

        :meth:`ClientLimits.compact`, and at most 2 idle connections per
        origin and 8 in all.
        """
        per_origin, total = cls.POOL_COMPACT
        return cls(limits=ClientLimits.compact(), pool_idle_per_origin=per_origin, pool_idle_total=total)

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
        # Each number keeps the crate's meaning, zero included; the ABI's own
        # zero takes the default, so ffi.Double says the crate's zero there.
        if self.request_timeout is not None:
            struct.request_timeout = ffi.Double.build(self.request_timeout)
        if self.total_timeout is not None:
            struct.total_timeout = ffi.Double.build(self.total_timeout)
        if self.connection_attempt_delay is not None:
            struct.connection_attempt_delay = ffi.Double.build(self.connection_attempt_delay)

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
            struct.pool_idle_timeout = ffi.Double.build(self.pool_idle_timeout)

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
            table = (ffi.ECHEntry * len(entries))(*entries)
            keepalive.extend((entries, table))
            struct.ech = table
            struct.ech_count = len(entries)

        self.build_features(struct, keepalive)
        struct.keepalive = keepalive
        return struct

    @classmethod
    def slice(cls, text: Union[str, bytes], keepalive: List[object]) -> ffi.Slice:
        """A slice over ``text``, kept alive in ``keepalive``."""
        encoded = ffi.Library.encoded(text)
        keepalive.append(encoded)
        return ffi.Slice.of(encoded)

    @classmethod
    def resolve_callback(cls, resolver: Resolver) -> object:
        """A ``soyokaze_resolve_t`` calling ``resolver``."""

        def resolve(context: Optional[int], host: "ctypes._Pointer[ctypes.c_uint8]", host_len: int, port: int, out: "ctypes._Pointer[ctypes.c_uint8]", capacity: int) -> int:
            try:
                name = ctypes.string_at(host, host_len).decode()
                text = "\n".join(resolver(name, port)).encode()
            except Exception:
                # An exception cannot cross into C; the name fails to resolve.
                return -1
            if not text or len(text) > capacity:
                return -1
            ctypes.memmove(out, text, len(text))
            return len(text)

        return ffi.RESOLVE(resolve)

    @classmethod
    def redirect_callback(cls, policy: RedirectPolicy) -> object:
        """A ``soyokaze_redirect_policy_t`` calling ``policy``."""

        def decide(context: Optional[int], origin: int, target: int, status: int, method: int, hop: int) -> bool:
            try:
                return bool(policy(Redirect(Redirect.text(origin), Redirect.text(target), status, None if method == ExtensionMethod.CODE else Method(method), hop)))
            except Exception:
                # An exception cannot cross into C; the redirect is not followed.
                return False

        return ffi.REDIRECT_POLICY(decide)

    def build_features(self, struct: ffi.ClientConfig, keepalive: List[object]) -> None:
        """Writes the identity, transport, retry and authentication fields."""
        if self.identity is not None:
            keepalive.append(self.identity)
            struct.identity = self.identity.handle

        if self.unix_sockets is not None:
            sockets = [ffi.OriginPath(self.slice(origin, keepalive), self.slice(path, keepalive)) for origin, path in self.unix_sockets.items()]
            paths = (ffi.OriginPath * max(len(sockets), 1))(*sockets)
            keepalive.append(paths)
            struct.unix_sockets = paths
            struct.unix_socket_count = len(sockets)

        if self.proxy is not None:
            struct.proxy = self.slice(self.proxy, keepalive)
        if self.no_proxy is not None:
            struct.no_proxy = self.slice(self.no_proxy, keepalive)
        struct.proxy_from_environment = self.proxy_from_environment

        if self.resolver is not None:
            callback = self.resolve_callback(self.resolver)
            keepalive.append(callback)
            struct.resolver = callback

        if self.max_tls_sessions is not None:
            if self.max_tls_sessions < 0:
                raise InvalidError("max_tls_sessions cannot be negative")
            struct.max_tls_sessions = self.max_tls_sessions
        struct.disable_tls_resumption = not self.tls_resumption or self.max_tls_sessions == 0
        struct.disable_alt_svc = not self.alt_svc

        if self.retry is not None:
            self.retry.apply(struct, keepalive)

        if self.credentials is not None:
            entries = [ffi.OriginCredentials(self.slice(origin, keepalive), self.slice(found.username, keepalive), self.slice(found.password, keepalive)) for origin, found in self.credentials.items()]
            array = (ffi.OriginCredentials * max(len(entries), 1))(*entries)
            keepalive.append(array)
            struct.credentials = array
            struct.credential_count = len(entries)
        struct.basic_over_plaintext = self.basic_over_plaintext

        if self.expect_timeout is not None:
            struct.expect_timeout = ffi.Double.build(self.expect_timeout)

        if self.redirect_policy is not None:
            callback = self.redirect_callback(self.redirect_policy)
            keepalive.append(callback)
            struct.redirect_policy = callback

        struct.role = int(self.role)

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
        pointer = handle.value if isinstance(handle, ctypes.c_void_p) else handle
        self.native: Handle = Handle(pointer, library.soyokaze_connection_free, "connection")
        self.flag: Handle = Handle(library.soyokaze_connection_interrupter(pointer), library.soyokaze_interrupter_free, "interrupter")
        """What makes a call waiting on the connection give up, a call that
        consumed it included."""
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
        for held in (getattr(self, "native", None), getattr(self, "flag", None)):
            if held is not None:
                held.release()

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
        cancelled call is made to give up through :attr:`flag`.
        """
        return await Handle.offload(self.exchange(call, consume), exclusive=self.native, shared=(self.runtime.native,), owned=owned, interrupt=library.soyokaze_interrupter_raise, flag=self.flag)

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
        host, path = ffi.Library.encoded(authority), ffi.Library.encoded(target)

        def open(runtime: int, connection: int) -> WebSocketConnection:
            out, error = ctypes.c_void_p(), Error.out()
            Error.raise_for(library.soyokaze_connection_open_websocket(runtime, connection, host, len(host), path, len(path), Limits.pointer(struct), ctypes.byref(out), ctypes.byref(error)), error)
            return WebSocketConnection(out, self.runtime)

        return await self.offload(open, consume=True)

    async def tunnel(self, message: Message) -> "Tunnel":
        """Takes over the exchange ``message`` opened, as a byte stream: for a
        ``CONNECT`` tunnel, or another protocol that takes an exchange over.

        ``message`` is the request on a server — send a ``2xx`` answer to it
        first — or the response on a client; its body is taken, and is where
        the tunnel's first inbound octets come from. HTTP/2 and HTTP/3 give
        up that stream alone, and this connection carries on with its other
        streams; HTTP/1.x gives up the whole connection, which is consumed
        here whether this succeeds or not.
        """
        consume = self.version in (Version.V1_0, Version.V1_1)

        def take(runtime: int, connection: int) -> "Tunnel":
            out, error = ctypes.c_void_p(), Error.out()
            Error.raise_for(library.soyokaze_connection_tunnel(connection, message.native.current(), ctypes.byref(out), ctypes.byref(error)), error)
            return Tunnel(out, self.runtime)

        # The body is taken out of ``message``, so the call has it to itself.
        return await Handle.offload(self.exchange(take, consume), exclusive=self.native, shared=(self.runtime.native,), changed=(message.native,))

    async def prioritize(self, stream_id: int, priority: Priority) -> bool:
        """Reprioritizes the response on ``stream_id`` (RFC 9218).

        On a client this sends PRIORITY_UPDATE, unless the server said it
        does not use these signals; on a server it changes the order
        responses are sent in. Whether anything took effect is returned.
        Raises :class:`VersionError <soyokaze.errors.VersionError>` over
        HTTP/1.x, which has no streams.
        """
        struct = priority.build()

        def prioritize(runtime: int, connection: int) -> bool:
            sent, error = ctypes.c_bool(), Error.out()
            Error.raise_for(library.soyokaze_connection_prioritize(runtime, connection, stream_id, struct, ctypes.byref(sent), ctypes.byref(error)), error)
            return sent.value

        return await self.offload(prioritize)

    async def close(self) -> None:
        """Closes the connection, leaving the object to be dropped.

        A call still waiting on the connection is made to give up first, and
        fails with :class:`ClosedError <soyokaze.errors.ClosedError>`. That
        includes the handshake of :meth:`open_websocket`, which has consumed
        the connection, so there is nothing more to close.
        """
        if self.native.writers:
            self.flag.interrupt(library.soyokaze_interrupter_raise)
        if not self.native:
            return
        try:
            await Handle.offload(lambda: library.soyokaze_connection_close(self.runtime.native.current(), self.native.current()), exclusive=self.native, shared=(self.runtime.native,))
        except InvalidError:
            # A call already running may consume the connection at any moment,
            # after it was looked at above too: there is nothing to close then.
            if self.native:
                raise

class Tunnel:
    """The byte stream under one exchange, as :meth:`Connection.tunnel`
    hands it back.

    One task may :meth:`read` while another :meth:`write` s. Dropping the
    object closes the tunnel once no call is using it.
    """

    READ_SIZE: ClassVar[int] = 64 * 1024
    """How much :meth:`read` takes at most by default."""

    def __init__(self, handle: Union[int, ctypes.c_void_p], runtime: Runtime) -> None:
        pointer = handle.value if isinstance(handle, ctypes.c_void_p) else handle
        self.native: Handle = Handle(pointer, library.soyokaze_tunnel_free, "tunnel")
        self.runtime: Runtime = runtime

    def __del__(self) -> None:
        native = getattr(self, "native", None)
        if native is not None:
            native.release()

    async def read(self, size: int = READ_SIZE) -> bytes:
        """What the tunnel carries next, up to ``size`` octets; empty once
        the far end has finished sending."""
        if size <= 0:
            raise InvalidError("size must be positive")

        def read() -> bytes:
            into = ctypes.create_string_buffer(size)
            got, error = ctypes.c_size_t(0), Error.out()
            Error.raise_for(library.soyokaze_tunnel_read(self.runtime.native.current(), self.native.current(), into, size, ctypes.byref(got), ctypes.byref(error)), error)
            return into.raw[: got.value]

        return await Handle.offload(read, shared=(self.runtime.native, self.native))

    async def write(self, data: bytes) -> None:
        """Writes all of ``data`` into the tunnel and flushes it."""
        octets = ffi.Library.octets(data)

        def write() -> None:
            error = Error.out()
            Error.raise_for(library.soyokaze_tunnel_write(self.runtime.native.current(), self.native.current(), octets, len(octets), ctypes.byref(error)), error)

        await Handle.offload(write, shared=(self.runtime.native, self.native))

    async def shutdown(self) -> None:
        """Finishes sending: the far end reads the end of the stream, and
        may still send."""

        def shutdown() -> None:
            error = Error.out()
            Error.raise_for(library.soyokaze_tunnel_shutdown(self.runtime.native.current(), self.native.current(), ctypes.byref(error)), error)

        await Handle.offload(shutdown, shared=(self.runtime.native, self.native))

    def close(self) -> None:
        """Lets go of the tunnel; it is closed once no call is using it."""
        self.native.release()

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
        # The callbacks the client calls back into live as long as the native
        # client does, and after, as long as a resolver call may still reach
        # them: they are retired only once the client is freed, which waits
        # for every call still using it, a cancelled one included.
        keepalive: List[object] = [] if struct is None else list(struct.keepalive)

        def free(pointer: int) -> None:
            library.soyokaze_client_free(pointer)
            Client.retire(keepalive)

        self.native: Handle = Handle(pointer, free, "client")
        Client.prune()

    # Callbacks of clients already freed, kept while a resolver call may
    # still run: a resolve cannot be cancelled, so it can outlive the request
    # that made it and the client itself, and ctypes frees a callback's code
    # the moment the callback object is collected. Let go of once the library
    # reports no resolver call queued or running. Reentrant, since letting go
    # of a callback may collect another client, whose free retires again.
    retired_guard: ClassVar[threading.RLock] = threading.RLock()
    retired: ClassVar[List[List[object]]] = []

    @classmethod
    def retire(cls, keepalive: List[object]) -> None:
        """Keeps the callbacks of a freed client until no resolver call can reach them."""
        if keepalive:
            with cls.retired_guard:
                cls.retired.append(keepalive)
        cls.prune()

    @classmethod
    def renew(cls) -> None:
        """Gives a forked child a lock no thread of its parent holds."""
        cls.retired_guard = threading.RLock()

    @classmethod
    def prune(cls) -> None:
        """Lets go of retired callbacks once no resolver call can reach them."""
        with cls.retired_guard:
            if cls.retired and library.soyokaze_client_callbacks_in_flight() == 0:
                cls.retired.clear()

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

    async def send(self, request: Request, *, timeout: Optional[float] = None, total_timeout: Optional[float] = None) -> Response:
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

        ``timeout`` and ``total_timeout`` override :attr:`ClientConfig.request_timeout`
        and :attr:`ClientConfig.total_timeout` for this one request, in
        seconds; ``None`` takes the client's, and zero sets no bound. The
        total timeout covers the body too: one still arriving when it passes
        fails to read with :class:`TimeoutError <soyokaze.errors.TimeoutError>`.
        """
        if not isinstance(request, Request):
            raise TypeError(f"send takes a Request, not {type(request).__name__}")
        options = ffi.RequestOptions(ffi.Double.optional(timeout), ffi.Double.optional(total_timeout))
        owned = Handle(Message.from_request(request).take(), library.soyokaze_message_free, "request")

        def send(runtime: int, client: int) -> Message:
            out, error = ctypes.c_void_p(), Error.out()
            Error.raise_for(library.soyokaze_client_send_with(runtime, client, owned.consume(), ctypes.byref(options), ctypes.byref(out), ctypes.byref(error)), error)
            return Message.adopt(out)

        return Response.from_message(await self.offload(send, owned=(owned,)))

    async def fetch(self, method: Union[Method, ExtensionMethod, str], url: str, body: Body = None, headers: HeadersArgument = None, params: ParamsArgument = None, timeout: Optional[float] = None, total_timeout: Optional[float] = None, priority: Optional[Priority] = None) -> Response:
        """Builds a request from the verbs' arguments and sends it; see :meth:`send`.

        What :meth:`get` and the other verbs do: the Python form of the
        crate's ``RequestBuilder``, whose ``header``, ``params``, ``body``,
        ``timeout`` and ``total_timeout`` are keyword arguments here.
        ``params`` are added to the query of ``url`` as
        ``application/x-www-form-urlencoded`` pairs, after any it already has.
        ``priority`` asks for the response to be sent at that priority
        (RFC 9218 §5), in the ``Priority`` field, replacing any ``headers``
        set; one at the defaults leaves the field out, which means the same.
        """
        request = Request(method, url, headers=headers, body=body)
        if params is not None:
            request.add_params(params)
        if priority is not None:
            request.headers.remove(Priority.FIELD)
            value = priority.to_field()
            if value:
                request.headers.append(Priority.FIELD, value)
        return await self.send(request, timeout=timeout, total_timeout=total_timeout)

    async def get(self, url: str, *, headers: HeadersArgument = None, params: ParamsArgument = None, timeout: Optional[float] = None, total_timeout: Optional[float] = None, priority: Optional[Priority] = None) -> Response:
        """A ``GET`` of ``url``; see :meth:`fetch`."""
        return await self.fetch(Method.GET, url, None, headers, params, timeout, total_timeout, priority)

    async def head(self, url: str, *, headers: HeadersArgument = None, params: ParamsArgument = None, timeout: Optional[float] = None, total_timeout: Optional[float] = None, priority: Optional[Priority] = None) -> Response:
        """A ``HEAD`` of ``url``; see :meth:`fetch`."""
        return await self.fetch(Method.HEAD, url, None, headers, params, timeout, total_timeout, priority)

    async def post(self, url: str, body: Body, *, headers: HeadersArgument = None, params: ParamsArgument = None, timeout: Optional[float] = None, total_timeout: Optional[float] = None, priority: Optional[Priority] = None) -> Response:
        """A ``POST`` of ``body`` to ``url``; see :meth:`fetch`."""
        return await self.fetch(Method.POST, url, body, headers, params, timeout, total_timeout, priority)

    async def put(self, url: str, body: Body, *, headers: HeadersArgument = None, params: ParamsArgument = None, timeout: Optional[float] = None, total_timeout: Optional[float] = None, priority: Optional[Priority] = None) -> Response:
        """A ``PUT`` of ``body`` to ``url``; see :meth:`fetch`."""
        return await self.fetch(Method.PUT, url, body, headers, params, timeout, total_timeout, priority)

    async def patch(self, url: str, body: Body, *, headers: HeadersArgument = None, params: ParamsArgument = None, timeout: Optional[float] = None, total_timeout: Optional[float] = None, priority: Optional[Priority] = None) -> Response:
        """A ``PATCH`` of ``body`` to ``url``; see :meth:`fetch`."""
        return await self.fetch(Method.PATCH, url, body, headers, params, timeout, total_timeout, priority)

    async def delete(self, url: str, *, headers: HeadersArgument = None, params: ParamsArgument = None, timeout: Optional[float] = None, total_timeout: Optional[float] = None, priority: Optional[Priority] = None) -> Response:
        """A ``DELETE`` of ``url``; see :meth:`fetch`."""
        return await self.fetch(Method.DELETE, url, None, headers, params, timeout, total_timeout, priority)

    async def options(self, url: str, *, headers: HeadersArgument = None, params: ParamsArgument = None, timeout: Optional[float] = None, total_timeout: Optional[float] = None, priority: Optional[Priority] = None) -> Response:
        """An ``OPTIONS`` of ``url``; see :meth:`fetch`."""
        return await self.fetch(Method.OPTIONS, url, None, headers, params, timeout, total_timeout, priority)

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

    async def websocket(self, url: Union[str, bytes], *, headers: HeadersArgument = None, protocols: Sequence[str] = ()) -> WebSocketConnection:
        """Opens a WebSocket connection.

        The handshake follows whichever version is negotiated: an HTTP/1.1
        upgrade, or extended CONNECT over HTTP/2 and HTTP/3. It carries the
        client's cookies and credentials as any request does, ``headers`` on
        top (the handshake's own fields are refused), and offers
        ``protocols`` as ``Sec-WebSocket-Protocol``, most preferred first; the
        one the server chose is :attr:`WebSocketConnection.subprotocol`.
        """
        encoded = ffi.Library.encoded(url)
        if headers is None and not protocols:

            def open(runtime: int, client: int) -> WebSocketConnection:
                out, error = ctypes.c_void_p(), Error.out()
                Error.raise_for(library.soyokaze_client_websocket(runtime, client, encoded, len(encoded), ctypes.byref(out), ctypes.byref(error)), error)
                return WebSocketConnection(out, self.runtime)

            return await self.offload(open)

        blobs = [ffi.Library.encoded(protocol) for protocol in protocols]
        slices = (ffi.Slice * max(len(blobs), 1))(*[ffi.Slice.of(blob) for blob in blobs])
        # Last, since nothing but the call below frees it.
        fields = None if headers is None else (headers if isinstance(headers, Headers) else Headers(headers)).build()

        def open_with(runtime: int, client: int) -> WebSocketConnection:
            out, error = ctypes.c_void_p(), Error.out()
            Error.raise_for(library.soyokaze_client_websocket_with(runtime, client, encoded, len(encoded), None if fields is None else fields.current(), slices, len(blobs), ctypes.byref(out), ctypes.byref(error)), error)
            return WebSocketConnection(out, self.runtime)

        # The section is the call's alone, released once it is over.
        return await self.offload(open_with, owned=() if fields is None else (fields,))

    async def udp_proxy(self, template: str, host: str, port: int) -> UDPProxySession:
        """Opens a tunnel for UDP to ``host`` and ``port`` through the proxy
        the URI template ``template`` names (RFC 9298).

        ``template`` is a whole URI naming ``target_host`` and
        ``target_port``. The request goes as an HTTP/1.1 upgrade or as
        extended ``CONNECT``, whichever the connection negotiates.
        """
        encoded_template, encoded_host = ffi.Library.encoded(template), ffi.Library.encoded(host)

        def open(runtime: int, client: int) -> UDPProxySession:
            out, error = ctypes.c_void_p(), Error.out()
            Error.raise_for(library.soyokaze_client_udp_proxy(runtime, client, encoded_template, len(encoded_template), encoded_host, len(encoded_host), port, ctypes.byref(out), ctypes.byref(error)), error)
            return UDPProxySession(out, self.runtime)

        return await self.offload(open)

    def alternative_count(self) -> int:
        """How many HTTP/3 alternatives this client has learnt from ``Alt-Svc``."""
        return library.soyokaze_client_alternative_count(self.handle)

    def clear_alternatives(self) -> None:
        """Forgets every alternative learnt from ``Alt-Svc``."""
        library.soyokaze_client_clear_alternatives(self.handle)

    def network_changed(self) -> None:
        """Forgets what was learnt on the old network.

        The ``Alt-Svc`` alternatives not marked ``persist`` (RFC 7838 §2.2)
        and the TLS sessions kept to resume with. Call it when the machine
        moves to another network.
        """
        library.soyokaze_client_network_changed(self.handle)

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

os.register_at_fork(after_in_child=Client.renew)
