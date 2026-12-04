"""Who a request came from, behind proxies that are trusted: the crate's
``forwarded`` module.

A request that passed through a reverse proxy arrives from the proxy, which
says who it came from in ``Forwarded`` (RFC 7239) or the older
``X-Forwarded-For``, ``X-Forwarded-Proto`` and ``X-Forwarded-Host``. Anyone
can write those fields, so they mean something only when the peer that
wrote them is a proxy the server runs behind: :class:`TrustedProxies` names
those, and :meth:`TrustedProxies.resolve` reads the fields only as far back
as the chain of trusted proxies goes.
"""

import ctypes
import enum

from typing import List, Optional, Sequence

from . import ffi
from .errors import Error, InvalidError
from .ffi import library
from .types import Request

class ForwardedClient:
    """Who sent a request, as :meth:`TrustedProxies.resolve` worked it out:
    the crate's ``ForwardedClient``.

    ``address`` and ``port`` are the client's, or the peer's own when no
    trusted proxy forwarded the request; ``None`` where it is not known (a
    Unix socket peer, an obfuscated node, a client beyond the hops read, or
    a trusted proxy's fields that do not parse). ``proto`` and ``host`` are what
    the nearest trusted proxy reported, and ``None`` when none did. ``hops``
    is how many trusted proxies the request passed through.
    """

    def __init__(self, address: Optional[str], port: Optional[int], proto: Optional[str], host: Optional[str], hops: int) -> None:
        self.address: Optional[str] = address
        self.port: Optional[int] = port
        self.proto: Optional[str] = proto
        self.host: Optional[str] = host
        self.hops: int = hops

    @classmethod
    def adopt(cls, handle: int) -> "ForwardedClient":
        """The values a ``soyokaze_forwarded_client_t`` holds; the handle is freed."""
        try:
            address = library.soyokaze_forwarded_client_address(handle).take()
            port = library.soyokaze_forwarded_client_port(handle)
            proto = library.soyokaze_forwarded_client_proto(handle).text()
            host = library.soyokaze_forwarded_client_host(handle).text()
            hops = library.soyokaze_forwarded_client_hops(handle)
            return cls(address.decode() if address else None, None if port < 0 else port, proto, host, hops)
        finally:
            library.soyokaze_forwarded_client_free(handle)

    def __repr__(self) -> str:
        return f"ForwardedClient(address={self.address!r}, port={self.port!r}, proto={self.proto!r}, host={self.host!r}, hops={self.hops})"

class ForwardingFields(enum.IntEnum):
    """Which forwarding fields the trusted proxies write, and so the only
    ones :meth:`TrustedProxies.resolve` reads: the crate's
    ``ForwardingFields``.

    A proxy passes every other field through as the client wrote it, so
    reading any but the one it writes believes the client.
    """

    X_FORWARDED = 0
    """``X-Forwarded-For``, ``-Proto`` and ``-Host``; the default."""
    FORWARDED = 1
    """``Forwarded`` (RFC 7239)."""

class TrustedProxies:
    """The proxies whose forwarding fields are believed: the crate's
    ``TrustedProxies``.

    ``networks`` are addresses or address/prefix pairs (``"10.0.0.0/8"``,
    ``"::1"``); ``unix`` trusts a peer on a Unix socket as well.
    ``max_hops`` bounds how many forwarding entries are read from one
    request, counted from the nearest hop (32 by default). ``fields`` names
    the fields the proxies write, and the only ones read
    (:attr:`ForwardingFields.X_FORWARDED` by default).
    """

    def __init__(self, networks: Sequence[str] = (), unix: bool = False, max_hops: Optional[int] = None, fields: ForwardingFields = ForwardingFields.X_FORWARDED) -> None:
        if max_hops is not None and max_hops <= 0:
            raise InvalidError("max_hops must be positive")
        slices = [ffi.Slice.of(ffi.Library.encoded(network)) for network in networks]
        array = (ffi.Slice * max(len(slices), 1))(*slices)
        out, error = ctypes.c_void_p(), Error.out()
        Error.raise_for(library.soyokaze_trusted_proxies_new(array, len(slices), unix, ctypes.byref(out), ctypes.byref(error)), error)
        self.handle: Optional[int] = out.value
        self.networks: List[str] = list(networks)
        self.unix: bool = unix
        if max_hops is not None:
            library.soyokaze_trusted_proxies_set_max_hops(self.handle, max_hops)
        self.fields: ForwardingFields = ForwardingFields(fields)
        library.soyokaze_trusted_proxies_set_fields(self.handle, int(self.fields))

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_trusted_proxies_free(self.handle)
            self.handle = None

    def trusts(self, address: Optional[str]) -> bool:
        """Whether a peer at ``address`` is trusted; ``None`` is a peer on a
        Unix socket. An address that is not an IP address is not trusted."""
        if address is None:
            return library.soyokaze_trusted_proxies_trusts(self.handle, None, 0)
        encoded = ffi.Library.encoded(address)
        return library.soyokaze_trusted_proxies_trusts(self.handle, encoded, len(encoded))

    def resolve(self, request: Request) -> ForwardedClient:
        """Who sent ``request``, a request a server received.

        Raises :class:`InvalidError <soyokaze.errors.InvalidError>` for a
        request built here, which names no peer to start from.

        Its peer and fields are read as the crate's
        ``TrustedProxies::origin`` reads them: forwarding fields count only
        from a trusted peer, and only as far back as each entry was added by
        a trusted proxy.
        """
        message = request.message
        if message is None or message.consumed():
            raise InvalidError("only a request a server received says which peer sent it")
        handle = library.soyokaze_trusted_proxies_resolve(self.handle, message.handle)
        if not handle:
            raise InvalidError("the request could not be read")
        return ForwardedClient.adopt(handle)

    def __repr__(self) -> str:
        return f"TrustedProxies({self.networks!r}, unix={self.unix})"

class ForwardedElement:
    """One element of a ``Forwarded`` field (RFC 7239 §4): the crate's
    ``ForwardedElement``. Each parameter is ``None`` when the element does
    not carry it."""

    def __init__(self, forwarded_by: Optional[str], forwarded_for: Optional[str], host: Optional[str], proto: Optional[str]) -> None:
        self.forwarded_by: Optional[str] = forwarded_by
        self.forwarded_for: Optional[str] = forwarded_for
        self.host: Optional[str] = host
        self.proto: Optional[str] = proto

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ForwardedElement):
            return NotImplemented
        return (self.forwarded_by, self.forwarded_for, self.host, self.proto) == (other.forwarded_by, other.forwarded_for, other.host, other.proto)

    def __repr__(self) -> str:
        return f"ForwardedElement(by={self.forwarded_by!r}, for={self.forwarded_for!r}, host={self.host!r}, proto={self.proto!r})"

class Forwarded:
    """The ``Forwarded`` field (RFC 7239): the crate's ``Forwarded``."""

    MAX_ELEMENTS: int = 32
    """How many elements are read from one request by default."""

    @classmethod
    def parse(cls, value: str, max: int = MAX_ELEMENTS) -> List[ForwardedElement]:
        """The elements of one ``Forwarded`` field value, nearest the client
        first. Raises :class:`ProtocolError <soyokaze.errors.ProtocolError>`
        for a value that does not parse, and :class:`LimitError
        <soyokaze.errors.LimitError>` for more than ``max`` elements."""
        if max <= 0:
            raise InvalidError("max must be positive")
        encoded = ffi.Library.encoded(value)
        out, error = ctypes.c_void_p(), Error.out()
        Error.raise_for(library.soyokaze_forwarded_parse(encoded, len(encoded), max, ctypes.byref(out), ctypes.byref(error)), error)
        handle = out.value
        try:
            return [ForwardedElement(*[library.soyokaze_forwarded_parameter(handle, index, parameter).text() for parameter in range(4)]) for index in range(library.soyokaze_forwarded_count(handle))]
        finally:
            library.soyokaze_forwarded_free(handle)
