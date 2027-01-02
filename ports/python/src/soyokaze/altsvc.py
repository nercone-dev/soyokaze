"""HTTP Alternative Services (RFC 7838).

Mirrors the crate's ``altsvc`` module. :class:`AltSvc` is the ``Alt-Svc``
field a server sends to say the same origin can also be reached at another
protocol, host or port; :class:`AltService` is one alternative it names.
:class:`AltSvcCache` is a client's bounded memory of those alternatives, per
origin, which it consults before it dials.

Choosing between the origin and an alternative is the caller's decision.
Learn only from a field that arrived over a connection trusted for the origin
(RFC 7838 §9.2), and join several ``Alt-Svc`` field lines with ``", "``
before parsing.
"""

import ctypes

from typing import Any, List, Optional, Sequence, Union

from . import ffi
from .errors import Error, InvalidError
from .ffi import library

class AltService:
    """One alternative service, as one ``alt-value`` names it (RFC 7838 §3).

    A plain value, as the crate's is a struct of public fields.
    """

    MAX_AGE: int = library.soyokaze_alt_service_default_max_age()
    """The freshness, in seconds, an alternative without ``ma`` gets: 24
    hours (RFC 7838 §3.1)."""

    protocol: str
    host: Optional[str]
    port: int
    max_age: int
    persist: bool

    def __init__(self, protocol: str, host: Optional[str], port: int, max_age: Optional[int] = None, persist: bool = False) -> None:
        """An alternative of ``protocol`` (an ALPN id) at ``host`` and
        ``port``; a ``host`` of ``None`` is the origin's own."""
        if not isinstance(protocol, str):
            raise TypeError(f"protocol must be str, not {type(protocol).__name__}")
        self.protocol = protocol
        self.host = host
        self.port = port
        self.max_age = self.MAX_AGE if max_age is None else max_age
        self.persist = persist

    @classmethod
    def read(cls, handle: int) -> "AltService":
        """The value a ``soyokaze_alt_service_t`` holds, which is left as it
        is."""
        return cls(
            library.soyokaze_alt_service_protocol(handle).text() or "",
            library.soyokaze_alt_service_host(handle).text(),
            int(library.soyokaze_alt_service_port(handle)),
            int(library.soyokaze_alt_service_max_age(handle)),
            bool(library.soyokaze_alt_service_persist(handle)),
        )

    @classmethod
    def adopt(cls, handle: int) -> "AltService":
        """The value a ``soyokaze_alt_service_t`` holds, freeing the handle."""
        try:
            return cls.read(handle)
        finally:
            library.soyokaze_alt_service_free(handle)

    def build(self) -> int:
        """A ``soyokaze_alt_service_t`` holding this value, owned by the
        caller and freed with ``soyokaze_alt_service_free``."""
        if not 0 <= self.port <= 0xFFFF or not 0 <= self.max_age <= 0xFFFFFFFFFFFFFFFF:
            raise InvalidError("the port or max_age is out of range")
        protocol = ffi.Library.encoded(self.protocol)
        host = None if self.host is None else ffi.Library.encoded(self.host)
        handle: Optional[int] = library.soyokaze_alt_service_new(protocol, len(protocol), host, 0 if host is None else len(host), self.port, self.max_age, self.persist)
        if not handle:
            raise InvalidError("the alternative was refused")
        return handle

    @classmethod
    def parse(cls, member: Union[str, bytes]) -> Optional["AltService"]:
        """Reads one ``alt-value``, which must make up all of ``member``.

        ``None`` when it is not one, or names an alternative a client could
        not use. Unknown parameters are ignored, a ``persist`` other than
        ``1`` is ignored, and when a parameter is given twice the last one
        counts.
        """
        encoded = ffi.Library.encoded(member)
        handle: Optional[int] = library.soyokaze_alt_service_parse(encoded, len(encoded))
        return None if not handle else cls.adopt(handle)

    def same(self, other: "AltService") -> bool:
        """Whether ``other`` is the same alternative: the same protocol, host
        and port, whatever its freshness and ``persist``."""
        mine = self.build()
        try:
            theirs = other.build()
            try:
                return bool(library.soyokaze_alt_service_same(mine, theirs))
            finally:
                library.soyokaze_alt_service_free(theirs)
        finally:
            library.soyokaze_alt_service_free(mine)

    def alt_used(self, origin_host: str) -> str:
        """The ``Alt-Used`` value (RFC 7838 §5) naming this alternative, for
        a request made over it to an origin whose host is ``origin_host``:
        ``uri-host ":" port``, the host being ``origin_host`` when the
        alternative left its own empty."""
        handle = self.build()
        try:
            encoded = ffi.Library.encoded(origin_host)
            return library.soyokaze_alt_service_alt_used(handle, encoded, len(encoded)).take().decode()
        finally:
            library.soyokaze_alt_service_free(handle)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, AltService):
            return NotImplemented
        return (self.protocol, self.host, self.port, self.max_age, self.persist) == (other.protocol, other.host, other.port, other.max_age, other.persist)

    def __repr__(self) -> str:
        return f"AltService({self.protocol!r}, {self.host!r}, {self.port}, max_age={self.max_age}, persist={self.persist})"

class AltSvc:
    """An ``Alt-Svc`` field value (RFC 7838 §3): either ``clear``, which
    withdraws every alternative of the origin, or the alternatives it names
    in the server's order of preference (never none)."""

    MAX_ALTERNATIVES: int = library.soyokaze_altsvc_max_alternatives()
    """The most alternatives read from one field."""

    is_clear: bool
    services: List[AltService]

    def __init__(self, services: Optional[Sequence[AltService]] = None) -> None:
        """The field naming ``services``, or ``clear`` for ``None``.

        An empty sequence is refused with :class:`InvalidError`: the field
        names at least one alternative.
        """
        if services is not None and len(services) == 0:
            raise InvalidError("an Alt-Svc field names at least one alternative")
        self.is_clear = services is None
        self.services = [] if services is None else list(services)

    @classmethod
    def clear(cls) -> "AltSvc":
        """The field ``clear``."""
        return cls(None)

    @classmethod
    def parse(cls, value: Union[str, bytes]) -> "AltSvc":
        """Reads an ``Alt-Svc`` field value.

        ``clear`` is matched case-sensitively. A member that is not a usable
        alternative is skipped and the rest are still read; at most
        :attr:`MAX_ALTERNATIVES` are kept. Raises
        :class:`ProtocolError <soyokaze.errors.ProtocolError>` when ``clear``
        appears alongside other members, and when no member is usable.
        """
        encoded = ffi.Library.encoded(value)
        handle = ctypes.c_void_p()
        error = Error.out()
        Error.raise_for(library.soyokaze_altsvc_parse(encoded, len(encoded), ctypes.byref(handle), ctypes.byref(error)), error)
        return cls.adopt(handle.value or 0)

    @classmethod
    def adopt(cls, handle: int) -> "AltSvc":
        """The value a ``soyokaze_altsvc_t`` holds, freeing the handle."""
        try:
            if library.soyokaze_altsvc_is_clear(handle):
                return cls(None)
            count: int = library.soyokaze_altsvc_count(handle)
            return cls([AltService.read(library.soyokaze_altsvc_get(handle, index)) for index in range(count)])
        finally:
            library.soyokaze_altsvc_free(handle)

    def aged(self, age: int) -> "AltSvc":
        """The field as it stands ``age`` seconds after it was generated (the
        response's ``Age``, say): each alternative has that much less
        freshness left, down to none (RFC 7838 §3.1)."""
        built = self.build()
        try:
            library.soyokaze_altsvc_aged(built, age)
        except BaseException:
            library.soyokaze_altsvc_free(built)
            raise
        return AltSvc.adopt(built)

    def build(self) -> int:
        """A ``soyokaze_altsvc_t`` holding this value, owned by the caller
        and freed with ``soyokaze_altsvc_free``."""
        if self.is_clear:
            return int(library.soyokaze_altsvc_new_clear())

        handles: List[int] = []
        try:
            for service in self.services:
                handles.append(service.build())
            # Any: a ctypes array type is built at run time.
            array: Any = (ctypes.c_void_p * max(len(handles), 1))(*handles)
            handle: Optional[int] = library.soyokaze_altsvc_new_services(array, len(handles))
        finally:
            for built in handles:
                library.soyokaze_alt_service_free(built)
        if not handle:
            raise InvalidError("an Alt-Svc field names at least one alternative")
        return handle

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, AltSvc):
            return NotImplemented
        return (self.is_clear, self.services) == (other.is_clear, other.services)

    def __repr__(self) -> str:
        return "AltSvc.clear()" if self.is_clear else f"AltSvc({self.services!r})"

class AltSvcLimits:
    """The ceilings an :class:`AltSvcCache` keeps itself under. Each count
    means what the crate's does, zero included."""

    MAX_ORIGINS: int = int(library.soyokaze_altsvc_limits_default().max_origins)
    """The default for :attr:`max_origins`."""

    MAX_PER_ORIGIN: int = int(library.soyokaze_altsvc_limits_default().max_per_origin)
    """The default for :attr:`max_per_origin`."""

    max_origins: int
    max_per_origin: int

    def __init__(self, max_origins: Optional[int] = None, max_per_origin: Optional[int] = None) -> None:
        self.max_origins = self.MAX_ORIGINS if max_origins is None else max_origins
        self.max_per_origin = self.MAX_PER_ORIGIN if max_per_origin is None else max_per_origin

    def build(self) -> ffi.AltSvcLimits:
        """The C struct, ``soyokaze_altsvc_limits_t``."""
        if self.max_origins < 0 or self.max_per_origin < 0:
            raise InvalidError("a count cannot be negative")
        return ffi.AltSvcLimits(self.max_origins, self.max_per_origin)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, AltSvcLimits):
            return NotImplemented
        return (self.max_origins, self.max_per_origin) == (other.max_origins, other.max_per_origin)

    def __repr__(self) -> str:
        return f"AltSvcLimits({self.max_origins}, {self.max_per_origin})"

class AltSvcCache:
    """A client-side record of the alternative services each origin offers.

    Origins are keyed by the string passed, which should be the origin's
    serialization with the port always given (``https://example.com:443``).
    The cache reads the clock itself, is internally locked, and holds at most
    :attr:`AltSvcLimits.max_origins` origins, evicting whichever expires
    soonest to make room.
    """

    MAX_AGE: int = library.soyokaze_altsvc_cache_max_age()
    """The longest an alternative is kept, in seconds; a larger ``ma`` is
    shortened to it."""

    handle: Optional[int]

    def __init__(self, limits: Optional[AltSvcLimits] = None) -> None:
        """An empty cache bounded by ``limits``, or by the defaults."""
        struct = None if limits is None else ctypes.byref(limits.build())
        self.handle = library.soyokaze_altsvc_cache_new(struct)

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_altsvc_cache_free(self.handle)
            self.handle = None

    @property
    def limits(self) -> AltSvcLimits:
        """The ceilings the cache keeps itself under."""
        struct = library.soyokaze_altsvc_cache_limits(self.handle)
        return AltSvcLimits(int(struct.max_origins), int(struct.max_per_origin))

    def learn(self, origin: str, field: AltSvc) -> None:
        """Takes in the ``Alt-Svc`` field a response from ``origin`` carried.

        The field replaces every alternative held for the origin; ``clear``
        removes them all. Alternatives with an ``ma`` of zero are not stored,
        and only the first :attr:`AltSvcLimits.max_per_origin` are kept.
        """
        encoded = ffi.Library.encoded(origin)
        built = field.build()
        try:
            if not library.soyokaze_altsvc_cache_learn(self.handle, encoded, len(encoded), built):
                raise InvalidError("the origin was refused")
        finally:
            library.soyokaze_altsvc_free(built)

    def lookup(self, origin: str, protocol: str) -> Optional[AltService]:
        """The alternative to try for ``origin`` with the ALPN protocol id
        ``protocol``: the first fresh one in the server's order, or ``None``.
        Expired alternatives of the origin are dropped as they are found."""
        encoded_origin, encoded_protocol = ffi.Library.encoded(origin), ffi.Library.encoded(protocol)
        handle: Optional[int] = library.soyokaze_altsvc_cache_lookup(self.handle, encoded_origin, len(encoded_origin), encoded_protocol, len(encoded_protocol))
        return None if not handle else AltService.adopt(handle)

    def forget(self, origin: str, service: AltService) -> None:
        """Removes one alternative of ``origin``, matched by protocol, host
        and port: what a client does with one that failed it (RFC 7838
        §2.4)."""
        encoded = ffi.Library.encoded(origin)
        built = service.build()
        try:
            if not library.soyokaze_altsvc_cache_forget(self.handle, encoded, len(encoded), built):
                raise InvalidError("the origin was refused")
        finally:
            library.soyokaze_alt_service_free(built)

    def network_changed(self) -> None:
        """Removes every alternative not marked ``persist=1``: what a client
        does when its network configuration changes (RFC 7838 §3.1)."""
        library.soyokaze_altsvc_cache_network_changed(self.handle)

    def prune(self) -> None:
        """Drops every alternative that has expired, and every origin left
        with none."""
        library.soyokaze_altsvc_cache_prune(self.handle)

    def clear(self) -> None:
        """Removes everything."""
        library.soyokaze_altsvc_cache_clear(self.handle)

    def __len__(self) -> int:
        """The number of origins with alternatives held, expired ones
        included until :meth:`prune` or a lookup drops them."""
        return int(library.soyokaze_altsvc_cache_len(self.handle))

    def is_empty(self) -> bool:
        """Whether no origin has alternatives held."""
        return len(self) == 0
