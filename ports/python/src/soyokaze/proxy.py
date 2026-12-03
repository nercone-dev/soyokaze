"""Proxies on the client side: which proxy to use.

Mirrors the crate's ``proxy`` module. :class:`Proxy` is one proxy, read from
a URL such as ``http://proxy.example:3128``. :class:`ProxyEnvironment` reads
the ``http_proxy`` family of environment variables the way curl does and
picks the proxy for a target, with :class:`NoProxy` holding the hosts that go
direct. Nothing here dials or resolves names.

The crate's ``ProxyTunnel``, which runs the ``CONNECT`` or SOCKS5 handshake
over a transport already connected to the proxy, is not bound: its transport
is any Rust ``AsyncRead + AsyncWrite`` value, which the C ABI has no handle
for.

Credentials are never shown in a representation, and error messages never
repeat them.
"""

import ctypes
import ipaddress
import itertools

from typing import Any, Callable, List, Optional, Union

from . import ffi
from .errors import Error, InvalidError
from .ffi import library
from .helpers.text import Token

class ProxyScheme(Token):
    """How a client talks to a proxy, as the C ABI numbers it."""

    HTTP = 0
    HTTPS = 1
    SOCKS5 = 2
    SOCKS5H = 3

    def as_str(self) -> str:
        """The scheme's name in a URL, in lowercase."""
        return library.soyokaze_proxy_scheme_name(int(self)).text() or ""

    @classmethod
    def from_name(cls, name: Union[str, bytes]) -> Optional["ProxyScheme"]:
        """The scheme named ``name``, compared case-insensitively, or
        ``None``."""
        encoded = ffi.Library.encoded(name)
        scheme: int = library.soyokaze_proxy_scheme_from_name(encoded, len(encoded))
        return None if scheme < 0 else cls(scheme)

    def default_port(self) -> int:
        """The port used when a proxy URL names none: 80, 443, or 1080 for
        SOCKS5."""
        return int(library.soyokaze_proxy_scheme_default_port(int(self)))

    def resolves_remotely(self) -> bool:
        """Whether the proxy resolves the target's name; false only for
        :attr:`SOCKS5`."""
        return bool(library.soyokaze_proxy_scheme_resolves_remotely(int(self)))

class ProxyCredentials:
    """A user name and password for a proxy.

    The representation leaves the password out.
    """

    username: str
    password: str

    def __init__(self, username: str, password: str) -> None:
        if not isinstance(username, str) or not isinstance(password, str):
            raise TypeError("username and password must be str")
        self.username = username
        self.password = password

    @classmethod
    def adopt(cls, handle: int) -> "ProxyCredentials":
        """The value a ``soyokaze_proxy_credentials_t`` holds, freeing the
        handle."""
        try:
            return cls.read(handle)
        finally:
            library.soyokaze_proxy_credentials_free(handle)

    @classmethod
    def read(cls, handle: int) -> "ProxyCredentials":
        """The value a ``soyokaze_proxy_credentials_t`` holds, which is left
        as it is."""
        return cls(library.soyokaze_proxy_credentials_username(handle).text() or "", library.soyokaze_proxy_credentials_password(handle).text() or "")

    def build(self) -> int:
        """A ``soyokaze_proxy_credentials_t`` holding these, owned by the
        caller and freed with ``soyokaze_proxy_credentials_free``."""
        username, password = ffi.Library.encoded(self.username), ffi.Library.encoded(self.password)
        handle: Optional[int] = library.soyokaze_proxy_credentials_new(username, len(username), password, len(password))
        if not handle:
            raise InvalidError("the credentials were refused")
        return handle

    @classmethod
    def from_userinfo(cls, userinfo: Union[str, bytes]) -> "ProxyCredentials":
        """Reads the userinfo of a URL (``user[:password]``, RFC 3986
        §3.2.1): the first ``:`` separates the two, and each is
        percent-decoded."""
        encoded = ffi.Library.encoded(userinfo)
        handle = ctypes.c_void_p()
        error = Error.out()
        Error.raise_for(library.soyokaze_proxy_credentials_from_userinfo(encoded, len(encoded), ctypes.byref(handle), ctypes.byref(error)), error)
        return cls.adopt(handle.value or 0)

    def basic(self) -> str:
        """The ``Proxy-Authorization`` value for the Basic scheme
        (RFC 7617 §2). Raises :class:`InvalidError` for a user name with a
        ``:`` or a control character in either part."""
        handle = self.build()
        try:
            out = ffi.Buffer()
            error = Error.out()
            Error.raise_for(library.soyokaze_proxy_credentials_basic(handle, ctypes.byref(out), ctypes.byref(error)), error)
            return out.take().decode()
        finally:
            library.soyokaze_proxy_credentials_free(handle)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ProxyCredentials):
            return NotImplemented
        return (self.username, self.password) == (other.username, other.password)

    def __repr__(self) -> str:
        return f"ProxyCredentials(username={self.username!r}, password='<redacted>')"

class Proxy:
    """One proxy: how to talk to it, where it is, and what to log in with."""

    handle: Optional[int]

    def __init__(self, scheme: ProxyScheme, host: str, port: int, credentials: Optional[ProxyCredentials] = None) -> None:
        """A proxy from its parts, as the crate's struct literal: nothing is
        checked. :meth:`parse` reads one from a URL."""
        if not isinstance(scheme, ProxyScheme):
            raise TypeError(f"scheme must be ProxyScheme, not {type(scheme).__name__}")
        encoded = ffi.Library.encoded(host)
        built = None if credentials is None else credentials.build()
        try:
            handle: Optional[int] = library.soyokaze_proxy_new(int(scheme), encoded, len(encoded), port, built)
        finally:
            if built is not None:
                library.soyokaze_proxy_credentials_free(built)
        if not handle:
            raise InvalidError("the proxy was refused")
        self.handle = handle

    @classmethod
    def adopt(cls, handle: int) -> "Proxy":
        """A wrapper taking ownership of a ``soyokaze_proxy_t`` handle."""
        proxy = cls.__new__(cls)
        proxy.handle = handle
        return proxy

    @classmethod
    def copy(cls, handle: int) -> "Proxy":
        """A proxy of its own holding what a borrowed ``soyokaze_proxy_t``
        holds."""
        host = library.soyokaze_proxy_host(handle).bytes() or b""
        owned: Optional[int] = library.soyokaze_proxy_new(library.soyokaze_proxy_scheme(handle), host, len(host), library.soyokaze_proxy_port(handle), library.soyokaze_proxy_credentials(handle))
        if not owned:
            raise InvalidError("the proxy could not be copied")
        return cls.adopt(owned)

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_proxy_free(self.handle)
            self.handle = None

    @classmethod
    def parse(cls, url: Union[str, bytes]) -> "Proxy":
        """Reads a proxy URL: ``scheme://[user[:password]@]host[:port][/]``.

        A value with no scheme is read as ``http://``; a missing port is the
        scheme's :meth:`ProxyScheme.default_port`; the userinfo is
        percent-decoded; an IPv6 address is written in brackets and held
        without them. Raises :class:`InvalidError` for anything else, with a
        message that never repeats the credentials.
        """
        encoded = ffi.Library.encoded(url)
        handle = ctypes.c_void_p()
        error = Error.out()
        Error.raise_for(library.soyokaze_proxy_parse(encoded, len(encoded), ctypes.byref(handle), ctypes.byref(error)), error)
        return cls.adopt(handle.value or 0)

    @property
    def scheme(self) -> ProxyScheme:
        """How to talk to the proxy."""
        return ProxyScheme(library.soyokaze_proxy_scheme(self.handle))

    @property
    def host(self) -> str:
        """The proxy's host: a name, an IPv4 address, or an IPv6 address
        without brackets."""
        return library.soyokaze_proxy_host(self.handle).text() or ""

    @property
    def port(self) -> int:
        """The proxy's port."""
        return int(library.soyokaze_proxy_port(self.handle))

    @property
    def credentials(self) -> Optional[ProxyCredentials]:
        """What to log in with, if anything."""
        held: Optional[int] = library.soyokaze_proxy_credentials(self.handle)
        return None if not held else ProxyCredentials.read(held)

    def authorization(self) -> Optional[str]:
        """The ``Proxy-Authorization`` value for the credentials (Basic), or
        ``None`` when there are none or Basic cannot carry them."""
        octets: Optional[bytes] = library.soyokaze_proxy_authorization(self.handle).taken()
        return None if octets is None else octets.decode()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Proxy):
            return NotImplemented
        return (self.scheme, self.host, self.port, self.credentials) == (other.scheme, other.host, other.port, other.credentials)

    def __repr__(self) -> str:
        return f"Proxy({self.scheme.as_str()!r}, {self.host!r}, {self.port}, credentials={self.credentials!r})"

class ProxyTarget:
    """Where a tunnel leads: an IP address or a host name."""

    MAX_NAME: int = library.soyokaze_proxy_target_max_name()
    """The longest host name accepted, in octets."""

    handle: Optional[int]

    def __init__(self, host: Union[str, bytes]) -> None:
        """Reads a target host: an IPv4 address, an IPv6 address with or
        without brackets, or a host name of ASCII letters, digits, ``-``,
        ``.`` and ``_``. Raises :class:`InvalidError` for anything else."""
        encoded = ffi.Library.encoded(host)
        handle = ctypes.c_void_p()
        error = Error.out()
        Error.raise_for(library.soyokaze_proxy_target_parse(encoded, len(encoded), ctypes.byref(handle), ctypes.byref(error)), error)
        self.handle = handle.value

    @classmethod
    def parse(cls, host: Union[str, bytes]) -> "ProxyTarget":
        """As the constructor, under the crate's name."""
        return cls(host)

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_proxy_target_free(self.handle)
            self.handle = None

    @property
    def is_ip(self) -> bool:
        """Whether the target is an IP address rather than a host name."""
        return bool(library.soyokaze_proxy_target_is_ip(self.handle))

    @property
    def host(self) -> str:
        """The host name, or the address in text (IPv6 without brackets)."""
        return library.soyokaze_proxy_target_host(self.handle).take().decode()

    @property
    def ip(self) -> Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]:
        """The address, or ``None`` for a host name."""
        return ipaddress.ip_address(self.host) if self.is_ip else None

    @property
    def name(self) -> Optional[str]:
        """The host name, or ``None`` for an address."""
        return None if self.is_ip else self.host

    def authority(self, port: int) -> str:
        """The authority-form ``host:port`` a ``CONNECT`` names (RFC 9112
        §3.2.3), with an IPv6 address in brackets."""
        return library.soyokaze_proxy_target_authority(self.handle, port).take().decode()

    @classmethod
    def is_name(cls, host: Union[str, bytes]) -> bool:
        """Whether ``host`` is a non-empty run of ASCII letters, digits,
        ``-``, ``.`` and ``_``."""
        encoded = ffi.Library.encoded(host)
        return bool(library.soyokaze_proxy_target_is_name(encoded, len(encoded)))

    @classmethod
    def parse_port(cls, port: Union[str, bytes]) -> Optional[int]:
        """A decimal port from 1 to 65535 (at most five digits), or
        ``None``."""
        encoded = ffi.Library.encoded(port)
        out = ctypes.c_uint16()
        return out.value if library.soyokaze_proxy_target_parse_port(encoded, len(encoded), ctypes.byref(out)) else None

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ProxyTarget):
            return NotImplemented
        return (self.is_ip, self.host) == (other.is_ip, other.host)

    def __repr__(self) -> str:
        return f"ProxyTarget({self.host!r})"

class NoProxy:
    """The hosts that bypass the proxy: a ``no_proxy`` list."""

    MAX_ENTRIES: int = library.soyokaze_no_proxy_max_entries()
    """The most entries kept; entries past it are ignored."""

    handle: Optional[int]
    owner: Optional["ProxyEnvironment"]

    def __init__(self, list: Union[str, bytes] = "") -> None:
        """Reads a comma-separated list, skipping entries that are empty or
        malformed: ``*``; a host name (``example.com``, ``.example.com`` and
        ``*.example.com`` all cover its subdomains too); an IP address; a
        CIDR block; each but ``*`` optionally with ``:port``."""
        encoded = ffi.Library.encoded(list)
        handle: Optional[int] = library.soyokaze_no_proxy_parse(encoded, len(encoded))
        if not handle:
            raise InvalidError("the list is not UTF-8")
        self.handle = handle
        self.owner = None

    @classmethod
    def parse(cls, list: Union[str, bytes]) -> "NoProxy":
        """As the constructor, under the crate's name."""
        return cls(list)

    @classmethod
    def borrow(cls, handle: int, owner: "ProxyEnvironment") -> "NoProxy":
        """A view of a list ``owner`` holds, kept alive with it."""
        view = cls.__new__(cls)
        view.handle = handle
        view.owner = owner
        return view

    def __del__(self) -> None:
        if getattr(self, "owner", None) is None and getattr(self, "handle", None):
            library.soyokaze_no_proxy_free(self.handle)
        self.handle = None

    def __len__(self) -> int:
        return int(library.soyokaze_no_proxy_count(self.handle))

    def matches(self, host: Union[str, bytes], port: int) -> bool:
        """Whether ``host`` on ``port`` bypasses the proxy. ``host`` is a
        name, an IP address, or a bracketed IPv6 address; anything else
        matches nothing."""
        encoded = ffi.Library.encoded(host)
        return bool(library.soyokaze_no_proxy_matches(self.handle, encoded, len(encoded), port))

    def __repr__(self) -> str:
        return f"NoProxy(<{len(self)} entries>)"

class ProxyEnvironment:
    """The proxies the environment names, read as curl reads them."""

    # Each list is read from the library until it answers absent, so the
    # names are the crate's own rather than copied here.
    HTTP: List[str] = [str(name) for name in itertools.takewhile(lambda name: name is not None, (library.soyokaze_proxy_environment_variable(0, index).text() for index in itertools.count()))]
    """The variables :attr:`http` is read from: ``http_proxy`` only, never
    ``HTTP_PROXY`` ("httpoxy", CVE-2016-5385)."""

    HTTPS: List[str] = [str(name) for name in itertools.takewhile(lambda name: name is not None, (library.soyokaze_proxy_environment_variable(1, index).text() for index in itertools.count()))]
    """The variables :attr:`https` is read from, the first set one winning."""

    ALL: List[str] = [str(name) for name in itertools.takewhile(lambda name: name is not None, (library.soyokaze_proxy_environment_variable(2, index).text() for index in itertools.count()))]
    """The variables :attr:`all` is read from."""

    NO_PROXY: List[str] = [str(name) for name in itertools.takewhile(lambda name: name is not None, (library.soyokaze_proxy_environment_variable(3, index).text() for index in itertools.count()))]
    """The variables :attr:`no_proxy` is read from."""

    handle: Optional[int]

    def __init__(self, http: Optional[Proxy] = None, https: Optional[Proxy] = None, all: Optional[Proxy] = None, no_proxy: Optional[NoProxy] = None) -> None:
        """An environment from its parts, each copied."""
        def handle_of(proxy: Optional[Proxy]) -> Optional[int]:
            return None if proxy is None else proxy.handle
        self.handle = library.soyokaze_proxy_environment_new(handle_of(http), handle_of(https), handle_of(all), None if no_proxy is None else no_proxy.handle)

    @classmethod
    def adopt(cls, handle: int) -> "ProxyEnvironment":
        """A wrapper taking ownership of a ``soyokaze_proxy_environment_t``."""
        environment = cls.__new__(cls)
        environment.handle = handle
        return environment

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_proxy_environment_free(self.handle)
            self.handle = None

    @classmethod
    def read(cls) -> "ProxyEnvironment":
        """Reads the process environment. A value that is not UTF-8 is read
        with U+FFFD in place of what does not decode, so it fails to parse
        instead of being taken as unset.

        The library reads the environment of the process itself, which is
        what :data:`os.environ` was copied from at start-up; a change made
        through :data:`os.environ` since is seen only where the platform
        passes it on (CPython calls ``putenv``). :meth:`from_lookup` over
        ``os.environ.get`` reads exactly what Python sees.
        """
        handle = ctypes.c_void_p()
        error = Error.out()
        Error.raise_for(library.soyokaze_proxy_environment_read(ctypes.byref(handle), ctypes.byref(error)), error)
        return cls.adopt(handle.value or 0)

    @classmethod
    def from_lookup(cls, lookup: Callable[[str], Optional[str]]) -> "ProxyEnvironment":
        """Reads the proxies from ``lookup``, which returns a variable's
        value or ``None``.

        For each setting the names in :attr:`HTTP`, :attr:`HTTPS`,
        :attr:`ALL` and :attr:`NO_PROXY` are tried in order; a value that is
        empty or only whitespace counts as unset. Raises
        :class:`InvalidError`, naming the variable, when a proxy variable
        does not hold a URL :meth:`Proxy.parse` reads; a malformed
        ``no_proxy`` entry is skipped. An exception ``lookup`` raises is
        raised from here.
        """
        kept: List[ffi.Slice] = []
        failures: List[BaseException] = []

        def answer(context: Optional[int], name: Any, name_len: int, value: Any) -> bool:
            # Any: ctypes hands a callback its pointers as ctypes objects
            # whose types are built at run time.
            if failures:
                return False
            try:
                found = lookup(ctypes.string_at(name, name_len).decode())
            except BaseException as failure:
                failures.append(failure)
                return False
            if found is None:
                return False
            view = ffi.Slice.of(ffi.Library.encoded(found))
            kept.append(view)
            value[0] = view
            return True

        callback = ffi.PROXY_LOOKUP(answer)
        handle = ctypes.c_void_p()
        error = Error.out()
        status: int = library.soyokaze_proxy_environment_from_lookup(callback, None, ctypes.byref(handle), ctypes.byref(error))
        if failures:
            if handle.value:
                library.soyokaze_proxy_environment_free(handle.value)
            if error.value:
                library.soyokaze_error_free(error)
            raise failures[0]
        Error.raise_for(status, error)
        return cls.adopt(handle.value or 0)

    def proxy(self, held: Optional[int]) -> Optional[Proxy]:
        """A copy of a proxy this environment holds, or ``None``."""
        return None if not held else Proxy.copy(held)

    @property
    def http(self) -> Optional[Proxy]:
        """The proxy for ``http`` and ``ws`` targets."""
        return self.proxy(library.soyokaze_proxy_environment_http(self.handle))

    @property
    def https(self) -> Optional[Proxy]:
        """The proxy for ``https`` and ``wss`` targets."""
        return self.proxy(library.soyokaze_proxy_environment_https(self.handle))

    @property
    def all(self) -> Optional[Proxy]:
        """The proxy for targets the other two leave out."""
        return self.proxy(library.soyokaze_proxy_environment_all(self.handle))

    @property
    def no_proxy(self) -> NoProxy:
        """The hosts that go direct."""
        return NoProxy.borrow(library.soyokaze_proxy_environment_no_proxy(self.handle), self)

    def select(self, scheme: str, host: str, port: int) -> Optional[Proxy]:
        """The proxy for a request to ``scheme://host:port``, or ``None`` to
        go direct.

        ``http`` and ``ws`` use :attr:`http`, ``https`` and ``wss`` use
        :attr:`https`, each falling back to :attr:`all`. A host
        :attr:`no_proxy` matches goes direct, and so does any other scheme.
        """
        encoded_scheme, encoded_host = ffi.Library.encoded(scheme), ffi.Library.encoded(host)
        return self.proxy(library.soyokaze_proxy_environment_select(self.handle, encoded_scheme, len(encoded_scheme), encoded_host, len(encoded_host), port))

    def __repr__(self) -> str:
        return f"ProxyEnvironment(http={self.http!r}, https={self.https!r}, all={self.all!r})"
