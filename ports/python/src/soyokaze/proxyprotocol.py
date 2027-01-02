"""The PROXY protocol, versions 1 and 2: the crate's ``proxyprotocol``
module.

A load balancer that passes TCP through (HAProxy, a cloud network load
balancer) can put a PROXY header ahead of a connection's octets to say which
client it relays. :class:`ProxyProtocol` tells a server to read one off
every stream connection, through ``ServerConfig(proxy_protocol=...)``, and
:class:`ProxyHeader` reads and writes one by hand.
"""

import ctypes

from typing import List, Optional, Tuple

from . import ffi
from .errors import Error, InvalidError
from .ffi import library
from .forwarded import TrustedProxies
from .runtime import Serialized

class ProxyHeader(Serialized):
    """One PROXY protocol header: the crate's ``ProxyHeader``.

    ``relayed`` is ``False`` for a header that relays no client (a ``LOCAL``
    command, or ``PROXY UNKNOWN``); ``source`` and ``destination`` are
    ``"address:port"`` text, and ``None`` then.
    """

    MAX_SIZE: int = 4096
    """The longest version 2 header read by default."""

    def __init__(self, handle: Optional[int]) -> None:
        if not handle:
            raise InvalidError("there is no PROXY header")
        self.handle: Optional[int] = handle

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_proxy_header_free(self.handle)
            self.handle = None

    @classmethod
    def new(cls, source: Optional[str], destination: Optional[str]) -> "ProxyHeader":
        """A header relaying a connection from ``source`` to ``destination``,
        each ``"address:port"`` (``"[2001:db8::1]:443"`` for IPv6); with
        either ``None``, a header that relays nothing."""
        encoded_source = None if source is None else ffi.Library.encoded(source)
        encoded_destination = None if destination is None else ffi.Library.encoded(destination)
        out, error = ctypes.c_void_p(), Error.out()
        Error.raise_for(library.soyokaze_proxy_header_new(encoded_source, 0 if encoded_source is None else len(encoded_source), encoded_destination, 0 if encoded_destination is None else len(encoded_destination), ctypes.byref(out), ctypes.byref(error)), error)
        return cls(out.value)

    @classmethod
    def parse(cls, data: bytes, max: int = MAX_SIZE) -> Optional[Tuple["ProxyHeader", int]]:
        """Reads a header from the start of ``data``: the header and how many
        octets it took, or ``None`` while ``data`` is the start of a header
        still arriving. Raises :class:`ProtocolError
        <soyokaze.errors.ProtocolError>` for one that is not a PROXY header,
        and :class:`LimitError <soyokaze.errors.LimitError>` for a version 2
        header longer than ``max``."""
        if max <= 0:
            raise InvalidError("max must be positive")
        octets = ffi.Library.octets(data)
        out, used, error = ctypes.c_void_p(), ctypes.c_size_t(), Error.out()
        Error.raise_for(library.soyokaze_proxy_header_parse(octets, len(octets), max, ctypes.byref(out), ctypes.byref(used), ctypes.byref(error)), error)
        if not out.value:
            return None
        return cls(out.value), used.value

    @property
    def version(self) -> int:
        """1 for the text form, 2 for the binary one."""
        return library.soyokaze_proxy_header_version(self.handle)

    @property
    def relayed(self) -> bool:
        """Whether the header relays a client's connection."""
        return library.soyokaze_proxy_header_relayed(self.handle)

    @property
    def source(self) -> Optional[str]:
        """The client's address and port, or ``None`` when none is relayed."""
        source = library.soyokaze_proxy_header_source(self.handle).take()
        return source.decode() if source else None

    @property
    def destination(self) -> Optional[str]:
        """The address and port the client connected to, or ``None``."""
        destination = library.soyokaze_proxy_header_destination(self.handle).take()
        return destination.decode() if destination else None

    def tlvs(self) -> List[Tuple[int, bytes]]:
        """The type-length-value records a version 2 header carries, in order."""
        count = library.soyokaze_proxy_header_tlv_count(self.handle)
        return [(library.soyokaze_proxy_header_tlv_type(self.handle, index), library.soyokaze_proxy_header_tlv_value(self.handle, index).bytes() or b"") for index in range(count)]

    def add_tlv(self, kind: int, value: bytes) -> None:
        """Adds a record of type ``kind`` to the end, for version 2."""
        if not 0 <= kind <= 255:
            raise InvalidError("a record type is one octet")
        octets = ffi.Library.octets(value)
        if library.soyokaze_proxy_header_add_tlv(self.handle, kind, octets, len(octets)) != 0:
            raise InvalidError("the record was refused")

    def encode(self, version: int) -> bytes:
        """The header written in ``version``, 1 or 2."""
        out, error = ffi.Buffer(), Error.out()
        Error.raise_for(library.soyokaze_proxy_header_encode(self.handle, version, ctypes.byref(out), ctypes.byref(error)), error)
        return out.take()

    def __repr__(self) -> str:
        return f"ProxyHeader(v{self.version}, {self.source!r} -> {self.destination!r})"

class ProxyProtocol:
    """How a server reads a PROXY header off every stream connection: the
    crate's ``ProxyProtocol``.

    ``sources`` are the load balancers believed; ``None`` believes any peer,
    which is safe only on a port nothing else can reach. Every connection
    must then begin with a header: one from a peer that is not a source is
    closed before anything is read. A connection has ``timeout`` seconds to deliver its header
    (5 by default; zero bounds it only by the handshake timeout) and a
    version 2 header is held to ``max_size`` octets (4096). ``v1`` and ``v2``
    say which forms are taken. Only TCP and Unix ports read one: QUIC has no
    stream to put it on.
    """

    def __init__(self, sources: Optional[TrustedProxies] = None, timeout: Optional[float] = None, max_size: Optional[int] = None, v1: bool = True, v2: bool = True) -> None:
        if max_size is not None and max_size <= 0:
            raise InvalidError("max_size must be positive")
        self.sources: Optional[TrustedProxies] = sources
        self.timeout: Optional[float] = timeout
        self.max_size: Optional[int] = max_size
        self.v1: bool = v1
        self.v2: bool = v2

    def build(self) -> ffi.ProxyProtocol:
        """The ``soyokaze_proxy_protocol_t`` this stands for.

        ``sources`` is borrowed: keep this object alive until the server
        that is built from the struct has been made.
        """
        struct = library.soyokaze_proxy_protocol_default()
        struct.sources = None if self.sources is None else self.sources.handle
        if self.timeout is not None:
            struct.timeout = ffi.Double.build(self.timeout)
        if self.max_size is not None:
            struct.max_size = self.max_size
        struct.disable_v1 = not self.v1
        struct.disable_v2 = not self.v2
        return struct

    def __repr__(self) -> str:
        return f"ProxyProtocol(sources={self.sources!r}, timeout={self.timeout!r}, max_size={self.max_size!r}, v1={self.v1}, v2={self.v2})"
