"""The types every HTTP version shares.

:class:`Request` and :class:`Response` are what a handler and a client work
with, carrying their :class:`Headers` and body; :class:`Message` is the type
every connection sends and receives, of which those two are the
application's view. :class:`URL`, :class:`Version`, :class:`Method` and
:class:`Port` are the pieces around them — the same vocabulary, under the same
names, as the crate's ``types`` module.

A body is ``None``, ``bytes``, ``str``, a :class:`pathlib.Path` or a
:class:`BodyStream`, which are the crate's ``Body::Data``, ``Body::Text``,
``Body::File`` and ``Body::Stream``; a :class:`NativeBody` is a body the
library holds and Python does not, such as the opened file a
:meth:`FileResponse.serve <responses.FileResponse.serve>` sends.
"""

import ctypes
import enum
import pathlib

import asyncio
import builtins
import json
import itertools
import struct
import threading
import traceback
import weakref

from typing import TYPE_CHECKING, Any, AsyncIterable, AsyncIterator, BinaryIO, Callable, ClassVar, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple, TypeAlias, TypeVar, Union, cast

from . import ffi
from .errors import ClosedError, Error, InvalidError, ProtocolError
from .ffi import library
from .codecs.compression import Compression, EncoderSettings
from .codecs.percent import Form
from .helpers.text import Token
from .runtime import Handle, Runtime, Threads

if TYPE_CHECKING:
    # These modules import this one, so they are imported for type checking only.
    from .cookies import Cookie, SetCookie
    from .multipart import Form as SubmittedForm, MultipartLimits
    from .finalizer import DateCache
    from .hsts import HSTSPolicy
    from .tls import Security

T = TypeVar("T")

class Version(Token):
    """An HTTP version."""

    V1_0 = 0
    V1_1 = 1
    V2_0 = 2
    V3_0 = 3

    def alpn(self) -> str:
        """The ALPN identifier this version is negotiated under."""
        return library.soyokaze_version_alpn(int(self)).text()

    @classmethod
    def from_alpn(cls, alpn: Union[str, bytes]) -> Optional["Version"]:
        """The version an ALPN identifier names, or ``None``."""
        alpn = ffi.Library.encoded(alpn)
        version = library.soyokaze_version_from_alpn(alpn, len(alpn))
        return None if version < 0 else cls(version)

    def major(self) -> int:
        """The major version number."""
        return library.soyokaze_version_major(int(self))

    def transport(self) -> "TransportKind":
        """What this version runs over."""
        return TransportKind(library.soyokaze_version_transport(int(self)))

    def as_str(self) -> str:
        """How the version is written out."""
        return library.soyokaze_version_name(int(self)).text()

    @classmethod
    def parse(cls, name: Union[str, bytes]) -> Optional["Version"]:
        """The version a name spells out, or ``None``."""
        name = ffi.Library.encoded(name)
        version = library.soyokaze_version_parse(name, len(name))
        return None if version < 0 else cls(version)

class Method(Token):
    """A request method: one of the nine the crate's ``Method`` has a
    variant of its own for.

    Any other token is a method too (RFC 9110 §9.1, §16.1), and is an
    :class:`ExtensionMethod`, the crate's ``Method::Other``: an enumeration
    member cannot hold a name of its own, so the two classes together are the
    crate's ``Method``. :meth:`parse` gives whichever a name spells.
    """

    GET = 0
    HEAD = 1
    POST = 2
    PUT = 3
    DELETE = 4
    CONNECT = 5
    OPTIONS = 6
    TRACE = 7
    PATCH = 8

    def as_str(self) -> str:
        """The method as it is written on the wire."""
        return library.soyokaze_method_name(int(self)).text()

    @classmethod
    def parse(cls, name: Union[str, bytes]) -> Optional[Union["Method", "ExtensionMethod"]]:
        """The method a name spells out, exactly as written (``"get"`` is not
        :attr:`GET`): a member for one of the nine, an
        :class:`ExtensionMethod` for any other token of at most
        :attr:`ExtensionMethod.CAPACITY` octets, or ``None``. The crate's
        ``Method::from_str``.
        """
        encoded = ffi.Library.encoded(name)
        method = library.soyokaze_method_parse(encoded, len(encoded))
        if method < 0:
            return None
        if method == ExtensionMethod.CODE:
            return ExtensionMethod(encoded.decode("ascii"))
        return cls(method)

    @classmethod
    def of(cls, code: int, name: Optional[str]) -> Optional[Union["Method", "ExtensionMethod"]]:
        """The method a ``soyokaze_method_t`` and the name beside it stand
        for: ``None`` for a negative code, an :class:`ExtensionMethod` named
        ``name`` for :attr:`ExtensionMethod.CODE`, a member otherwise."""
        if code < 0:
            return None
        if code == ExtensionMethod.CODE:
            return None if name is None else ExtensionMethod(name)
        return cls(code)

    @classmethod
    def code(cls, method: Union["Method", "ExtensionMethod", str]) -> int:
        """The ``soyokaze_method_t`` a method crosses as: a member's number,
        or :attr:`ExtensionMethod.CODE` for any other method. Raises
        :class:`InvalidError` for a name that is no method."""
        if isinstance(method, Method):
            return int(method)
        if isinstance(method, str):
            parsed = cls.parse(method)
            if parsed is None:
                raise InvalidError(f"{method!r} is not a method")
            return int(parsed) if isinstance(parsed, Method) else ExtensionMethod.CODE
        raise TypeError(f"a method is a Method or its name, not {type(method).__name__}")

    def is_safe(self) -> bool:
        """Whether the method is read-only, so that issuing it changes nothing."""
        return library.soyokaze_method_is_safe(int(self))

    def is_idempotent(self) -> bool:
        """Whether repeating the method has the same effect as issuing it once."""
        return library.soyokaze_method_is_idempotent(int(self))

class ExtensionMethod(str):
    """A method other than the nine :class:`Method` members: the crate's
    ``ExtensionMethod``, which ``Method::Other`` holds.

    A token (RFC 9110 §5.6.2) of at most :attr:`CAPACITY` octets, kept
    exactly as written, and a ``str`` that equals its name:
    ``ExtensionMethod("PROPFIND") == "PROPFIND"``. One of the nine names is
    refused, since each has one form only (the member). Neither safe nor
    idempotent: this end does not know what it does (RFC 9110 §9.2).
    """

    CAPACITY: ClassVar[int] = 32
    """The longest name held, in octets: the crate's ``ExtensionMethod::CAPACITY``."""

    CODE: ClassVar[int] = 9
    """The ``soyokaze_method_t`` every extension method crosses the ABI as (``SOYOKAZE_METHOD_OTHER``)."""

    def __new__(cls, name: str) -> "ExtensionMethod":
        if not isinstance(name, str):
            raise TypeError(f"a method name is a str, not {type(name).__name__}")
        encoded = name.encode("utf-8")
        if library.soyokaze_method_parse(encoded, len(encoded)) != cls.CODE:
            raise InvalidError(f"{name!r} is not a token of at most {cls.CAPACITY} octets other than the nine Method names")
        return super().__new__(cls, name)

    def as_str(self) -> str:
        """The method as it is written on the wire."""
        return str.__str__(self)

    def is_safe(self) -> bool:
        """Whether the method is read-only: never, for a method this end does not know."""
        return library.soyokaze_method_is_safe(self.CODE)

    def is_idempotent(self) -> bool:
        """Whether repeating the method has the same effect: never known, for a method this end does not know."""
        return library.soyokaze_method_is_idempotent(self.CODE)

    def __repr__(self) -> str:
        return f"ExtensionMethod({str.__repr__(self)})"

class Role(enum.IntEnum):
    """What one end of a connection is doing on it."""

    USER_AGENT = 0
    ORIGIN = 1
    PROXY = 2
    GATEWAY = 3
    TUNNEL = 4

    def is_client(self) -> bool:
        """Whether this role sends requests and reads responses."""
        return library.soyokaze_role_is_client(int(self))

    def is_server(self) -> bool:
        """Whether this role reads requests and sends responses."""
        return library.soyokaze_role_is_server(int(self))

class TransportKind(enum.IntEnum):
    """What a port or a version runs over.

    Nothing keys on a particular version number: a port carries exactly the
    versions whose transport matches its own, so a future version is routed by
    what it runs over rather than by name.
    """

    STREAM = 0
    QUIC = 1

class HeaderCase(enum.IntEnum):
    """How field names are cased on the way out.

    Names are always stored lowercase and re-cased as they are written.
    """

    TITLE = 0
    LOWER = 1

    @classmethod
    def from_version(cls, version: Version) -> "HeaderCase":
        """The casing a version expects: title case for HTTP/1.x, lowercase above."""
        return cls(library.soyokaze_header_case_from_version(int(version)))

    def apply(self, name: Union[str, bytes]) -> str:
        """The field name in this casing."""
        name = ffi.Library.encoded(name)
        return library.soyokaze_header_case_apply(int(self), name, len(name)).take().decode()

    def apply_in_place(self, name: Union[str, bytes]) -> bytes:
        """Re-cases a field name already written into a mutable buffer."""
        encoded = ffi.Library.encoded(name)
        buffer = (ctypes.c_uint8 * len(encoded)).from_buffer_copy(encoded)
        library.soyokaze_header_case_apply_in_place(int(self), buffer, len(buffer))
        return bytes(buffer)

class BodyKind(enum.IntEnum):
    """Which kind of body a message carries."""

    NONE = 0
    DATA = 1
    TEXT = 2
    FILE = 3
    STREAM = 4

class ALPN:
    """The protocol identifiers a TLS or QUIC handshake agrees a version on."""

    @classmethod
    def list(cls, versions: Iterable[Version]) -> List[str]:
        """The ALPN identifier for each version, in order."""
        return [Version(version).alpn() for version in versions]

    @classmethod
    def wire(cls, versions: Sequence[Version]) -> bytes:
        """The protocol list, each identifier preceded by its length."""
        array = (ctypes.c_int32 * len(versions))(*[int(version) for version in versions])
        return library.soyokaze_alpn_wire(array, len(versions)).take()

    @classmethod
    def select(cls, versions: Sequence[Version], client: Union[str, bytes]) -> Optional[bytes]:
        """The first identifier a client offered that these versions also offer."""
        array = (ctypes.c_int32 * len(versions))(*[int(version) for version in versions])
        client = ffi.Library.encoded(client)
        return library.soyokaze_alpn_select(array, len(versions), client, len(client)).bytes()

    @classmethod
    def negotiated(cls, alpn: Optional[Union[str, bytes]], versions: Sequence[Version]) -> Version:
        """The version an agreed identifier settles on.

        A ``None`` ``alpn`` stands for a handshake that agreed on nothing,
        which settles on HTTP/1.1 when it is offered and fails otherwise.
        """
        array = (ctypes.c_int32 * len(versions))(*[int(version) for version in versions])
        alpn = None if alpn is None else ffi.Library.encoded(alpn)
        out, error = ctypes.c_int32(), Error.out()
        Error.raise_for(
            library.soyokaze_alpn_negotiated(alpn, 0 if alpn is None else len(alpn), array, len(versions), ctypes.byref(out), ctypes.byref(error)),
            error,
        )
        return Version(out.value)

class PortKind(enum.IntEnum):
    """Which transport a port names."""

    UDS = 0
    TCP = 1
    QUIC = 2

class Port:
    """Somewhere a server listens or a client dials.

    The kind picks the transport, which in turn bounds the HTTP versions that
    can be negotiated: a QUIC port carries HTTP/3 and nothing else, while a
    TCP port or a Unix socket carries HTTP/1.x and HTTP/2.
    """

    def __init__(self, kind: int, number: int = 0, path: Optional[str] = None) -> None:
        self.kind: PortKind = PortKind(kind)
        self.number: int = number
        self.path: Optional[str] = path

    @classmethod
    def TCP(cls, number: int) -> "Port":
        """A TCP port."""
        return cls(PortKind.TCP, number=number)

    @classmethod
    def QUIC(cls, number: int) -> "Port":
        """A UDP port carrying QUIC."""
        return cls(PortKind.QUIC, number=number)

    @classmethod
    def UDS(cls, path: Union[str, pathlib.Path]) -> "Port":
        """A Unix domain socket at the given filesystem path."""
        return cls(PortKind.UDS, path=str(path))

    def build(self) -> ffi.Port:
        """The ``soyokaze_port_t`` this stands for.

        The returned struct keeps the encoded path alive on itself.
        """
        if not 0 <= self.number <= 65535:
            raise InvalidError(f"port {self.number} is not between 0 and 65535")

        struct = ffi.Port()
        struct.kind = int(self.kind)
        struct.number = self.number

        if self.path is not None:
            encoded = ffi.Library.encoded(self.path)
            struct.path = encoded
            struct.path_len = len(encoded)
            struct.keepalive = encoded
        else:
            struct.path = None
            struct.path_len = 0

        return struct

    def transport(self) -> TransportKind:
        """The transport family this port carries."""
        struct = self.build()
        return TransportKind(library.soyokaze_port_transport(ctypes.byref(struct)))

    def carries(self, version: Version) -> bool:
        """Whether this port can carry a version at all."""
        struct = self.build()
        return library.soyokaze_port_carries(ctypes.byref(struct), int(version))

    def offers(self, versions: Sequence[Version]) -> List[Version]:
        """Which of ``versions`` this port can carry, in the order given."""
        struct = self.build()
        array = (ctypes.c_int32 * len(versions))(*[int(version) for version in versions])
        out = (ctypes.c_int32 * len(versions))()
        count = library.soyokaze_port_offers(ctypes.byref(struct), array, len(versions), out)
        return [Version(out[index]) for index in range(min(count, len(versions)))]

    @classmethod
    def array(cls, ports: Sequence["Port"]) -> Tuple["ctypes.Array[ffi.Port]", List[ffi.Port]]:
        """A C array of ``soyokaze_port_t`` and the structs keeping it alive."""
        structs = [port.build() for port in ports]
        array = (ffi.Port * len(structs))(*structs)
        return array, structs

    def __repr__(self) -> str:
        if self.kind == PortKind.UDS:
            return f"Port.UDS({self.path!r})"
        return f"Port.{self.kind.name}({self.number})"

class URL:
    """An absolute URL, split into the parts a request needs."""

    @classmethod
    def default_port(cls, scheme: Union[str, bytes]) -> int:
        """The port a scheme is reached on when the URL does not say."""
        scheme = ffi.Library.encoded(scheme)
        return library.soyokaze_url_default_port(scheme, len(scheme))

    @classmethod
    def authority_of(cls, scheme: Union[str, bytes], host: Union[str, bytes], port: int) -> str:
        """The authority a scheme, host and port spell out.

        The port is left off when it is the scheme's default, which is what an
        origin expects to see in ``Host`` or ``:authority``.
        """
        scheme, host = ffi.Library.encoded(scheme), ffi.Library.encoded(host)
        return library.soyokaze_url_authority_of(scheme, len(scheme), host, len(host), port).take().decode()

    def __init__(self, url: Union[str, bytes]) -> None:
        """Parses an absolute URL, raising :class:`InvalidError` when it will not."""
        handle = ctypes.c_void_p()
        error = Error.out()
        text = ffi.Library.encoded(url)
        Error.raise_for(library.soyokaze_url_parse(text, len(text), ctypes.byref(handle), ctypes.byref(error)), error)
        self.handle: Optional[ctypes.c_void_p] = handle

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_url_free(self.handle)
            self.handle = None

    @property
    def scheme(self) -> str:
        """The scheme, lowercased."""
        return library.soyokaze_url_scheme(self.handle).text()

    @property
    def host(self) -> str:
        """The host, without the brackets an IPv6 literal wears in a URL."""
        return library.soyokaze_url_host(self.handle).text()

    @property
    def target(self) -> str:
        """The request target — path, query and fragment — beginning with ``/``."""
        return library.soyokaze_url_target(self.handle).text()

    @property
    def port(self) -> int:
        """The port, defaulted from the scheme when the URL omits one."""
        return library.soyokaze_url_port(self.handle)

    def is_secure(self) -> bool:
        """Whether the scheme asks for TLS."""
        return library.soyokaze_url_is_secure(self.handle)

    def authority(self) -> str:
        """The authority as it belongs in a ``Host`` field."""
        return library.soyokaze_url_authority(self.handle).take().decode()

    def __repr__(self) -> str:
        return f"URL({self.scheme}://{self.authority()}{self.target})"

class Headers:
    """A field section: an ordered list of name and value pairs.

    The Python form of the crate's ``Headers``, with the same methods —
    :meth:`get`, :meth:`get_bytes`, :meth:`get_all`, :meth:`get_all_bytes`,
    :meth:`set`, :meth:`append`, :meth:`remove`, :meth:`contains` — and the
    mapping operators on top. Order is preserved, and a name may repeat: HTTP
    allows several fields with the same name, and ``set-cookie`` in particular
    must never be folded together. Names are stored with ASCII letters
    lowercased and compared case-insensitively, as HTTP/2 and HTTP/3 require
    on the wire.

    Values are held as ``bytes``, exactly as given or received: RFC 9110 §5.5
    allows ``obs-text`` (0x80 to 0xFF) in a value and has a recipient treat it
    as opaque, so two values that differ on the wire stay different here. A
    value may be given as ``str``, which is encoded as UTF-8, or as ``bytes``.
    The ``str`` accessors (:meth:`get`, :meth:`get_all`, :meth:`iter`, and
    iteration) decode strictly as UTF-8, as the crate's ``&str`` views do: a
    value that is not UTF-8 has no ``str`` form, and reads as ``None`` from
    :meth:`get` and is passed over by :meth:`get_all` and :meth:`iter`. The
    ``_bytes`` accessors read every value as it is.

    A section is plain Python data. It crosses into the library only where a
    call needs it, through :meth:`build`, and comes back through
    :meth:`read`.
    """

    LOWERCASE: Dict[int, int] = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")

    def __init__(self, fields: Optional[Union[Mapping[str, Union[str, bytes]], Iterable[Tuple[str, Union[str, bytes]]]]] = None) -> None:
        """A section holding ``fields`` in order, as :meth:`append` adds them.

        ``fields`` is a mapping or an iterable of name and value pairs; none
        makes an empty section.
        """
        self.fields: List[Tuple[str, bytes]] = []
        if fields is not None:
            self.extend(fields)

    @classmethod
    def lowercase(cls, name: str) -> str:
        """``name`` with its ASCII letters lowercased, and nothing else touched."""
        return name.translate(cls.LOWERCASE)

    @classmethod
    def decoded(cls, value: bytes) -> Optional[str]:
        """``value`` decoded as UTF-8, or ``None`` when it is not UTF-8.

        Strict, as the crate's ``Octets::to_str``: nothing is replaced.
        """
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return None

    def len(self) -> int:
        """The number of fields, counting repeats separately."""
        return len(self.fields)

    def is_empty(self) -> bool:
        """Whether the section holds no fields at all."""
        return not self.fields

    def contains(self, name: str) -> bool:
        """Whether any field carries this name."""
        name = self.lowercase(name)
        return any(stored == name for stored, _ in self.fields)

    def get(self, name: str) -> Optional[str]:
        """The value of the first field with this name, as ``str``.

        ``None`` when no field carries the name, and also when the first
        one's value is not UTF-8 (:meth:`get_bytes` reads it); never a later
        field's value in its place.
        """
        value = self.get_bytes(name)
        return None if value is None else self.decoded(value)

    def get_bytes(self, name: str) -> Optional[bytes]:
        """The value of the first field with this name, exactly as held, or ``None``."""
        name = self.lowercase(name)
        return next((value for stored, value in self.fields if stored == name), None)

    def get_all(self, name: str) -> List[str]:
        """The values of every field with this name that is UTF-8, in order.

        A value that is not UTF-8 is passed over; code that must see every
        field reads :meth:`get_all_bytes`.
        """
        return [text for text in map(self.decoded, self.get_all_bytes(name)) if text is not None]

    def get_all_bytes(self, name: str) -> List[bytes]:
        """The values of every field with this name, exactly as held, in order."""
        name = self.lowercase(name)
        return [value for stored, value in self.fields if stored == name]

    def get_all_utf8(self, name: str) -> Optional[List[str]]:
        """The values of every field with this name as ``str``, or ``None``
        when any of them is not UTF-8."""
        values = [self.decoded(value) for value in self.get_all_bytes(name)]
        if any(value is None for value in values):
            return None
        return cast(List[str], values)

    def prepend(self, name: str, value: Union[str, bytes]) -> None:
        """:meth:`append`, putting the field before every other.

        For a field whose place matters: RFC 9110 §7.2 has a user agent send
        ``Host`` first.
        """
        self.fields.insert(0, (self.lowercase(self.checked(name, "name")), self.octets(value)))

    def append(self, name: str, value: Union[str, bytes]) -> None:
        """Adds a field, keeping any field that already carries this name.

        Raises :class:`TypeError` for a name that is not a ``str`` or a value
        that is neither ``str`` nor ``bytes``.
        """
        self.fields.append((self.lowercase(self.checked(name, "name")), self.octets(value)))

    @classmethod
    def checked(cls, text: object, what: str) -> str:
        """``text`` itself when it is a ``str``; :class:`TypeError` otherwise."""
        if not isinstance(text, str):
            raise TypeError(f"a field {what} is a str, not {type(text).__name__}")
        return text

    @classmethod
    def octets(cls, value: object) -> bytes:
        """A value as the octets it is held as: ``str`` encoded as UTF-8,
        ``bytes`` (or ``bytearray``) as they are; :class:`TypeError`
        otherwise."""
        if isinstance(value, str):
            return value.encode("utf-8")
        if isinstance(value, (bytes, bytearray)):
            return bytes(value)
        raise TypeError(f"a field value is a str or bytes, not {type(value).__name__}")

    def set(self, name: str, value: Union[str, bytes]) -> None:
        """Adds a field, dropping every field that already carries this name.

        The new field goes at the end.
        """
        name = self.lowercase(self.checked(name, "name"))
        octets = self.octets(value)
        self.fields = [(stored, kept) for stored, kept in self.fields if stored != name]
        self.fields.append((name, octets))

    def remove(self, name: str) -> bool:
        """Drops every field with this name, reporting whether any were there."""
        name = self.lowercase(name)
        kept = [(stored, value) for stored, value in self.fields if stored != name]
        removed = len(kept) != len(self.fields)
        self.fields = kept
        return removed

    def extend(self, fields: Union[Mapping[str, Union[str, bytes]], Iterable[Tuple[str, Union[str, bytes]]]]) -> None:
        """Appends these fields in order, as :meth:`append` does."""
        if isinstance(fields, (str, bytes)):
            raise TypeError("fields are a mapping or an iterable of (name, value) pairs, not text")
        if isinstance(fields, Headers):
            self.fields.extend(fields.fields)
            return
        pairs = fields.items() if isinstance(fields, Mapping) else fields
        for pair in pairs:
            if not (isinstance(pair, (tuple, list)) and len(pair) == 2):
                raise TypeError(f"a field is a (name, value) pair, not {pair!r}")
            self.append(pair[0], pair[1])

    def iter(self) -> Iterator[Tuple[str, str]]:
        """Every field whose value is UTF-8, in order, as name and value pairs.

        A field whose value is not UTF-8 is passed over, as :meth:`get_all`
        passes it over; :meth:`iter_bytes` yields every field.
        """
        return iter([(name, text) for name, text in ((name, self.decoded(value)) for name, value in self.fields) if text is not None])

    def iter_bytes(self) -> Iterator[Tuple[str, bytes]]:
        """Every field in order, with each value exactly as held."""
        return iter(list(self.fields))

    def copy(self) -> "Headers":
        """A section holding the same fields, which changes independently."""
        copied = Headers()
        copied.fields = list(self.fields)
        return copied

    def build(self) -> Handle:
        """The native section these fields make, for a call into the library.

        The caller owns the returned handle and lets go of it with
        :meth:`Handle.release <runtime.Handle.release>` once the call is
        made, which frees the section::

            native = headers.build()
            try:
                library.soyokaze_h1_field_size(native.peek())
            finally:
                native.release()
        """
        handle = Handle(library.soyokaze_headers_new(), library.soyokaze_headers_free, "headers")
        try:
            for name, value in self.fields:
                encoded_name = ffi.Library.encoded(name)
                if not library.soyokaze_headers_append(handle.peek(), encoded_name, len(encoded_name), value, len(value)):
                    raise InvalidError(f"the field {name!r} was refused")
        except BaseException:
            handle.release()
            raise
        return handle

    @classmethod
    def read(cls, pointer: int) -> "Headers":
        """The fields of a native section, copied out of it, values exactly as held.

        ``pointer`` is borrowed and left as it is; a null reads as an empty
        section.
        """
        headers = cls()
        if pointer:
            count = library.soyokaze_headers_len(pointer)
            headers.fields = [(library.soyokaze_headers_name(pointer, index).text() or "", library.soyokaze_headers_value(pointer, index).bytes() or b"") for index in range(count)]
        return headers

    CAPACITY: ClassVar[int] = 32
    """How many fields :meth:`listed` makes room for before it asks how many there are."""

    @classmethod
    def listed(cls, message: int, trailers: bool = False) -> "Headers":
        """The fields of a native message, or its trailer fields, copied out of
        it in one call, values exactly as held. ``message`` is borrowed."""
        capacity = cls.CAPACITY
        while True:
            entries = (ffi.Field * capacity)()
            count = library.soyokaze_message_fields(message, trailers, entries, capacity)
            if count <= capacity:
                break
            capacity = count

        # Read as the pointers and sizes an entry is made of, a name's and
        # then a value's: a quarter of the cost of going through the structs.
        words = iter(struct.unpack_from("PN" * (2 * count), entries))
        texts = [ctypes.string_at(pointer, size) for pointer, size in zip(words, words)]
        headers = cls()
        headers.fields = [(name.decode(), value) for name, value in zip(texts[::2], texts[1::2])]
        return headers

    def __iter__(self) -> Iterator[Tuple[str, str]]:
        return self.iter()

    def __len__(self) -> int:
        return self.len()

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and self.contains(name)

    def __getitem__(self, name: str) -> str:
        """The first value under ``name``, as :meth:`get` reads it.

        :class:`KeyError` when no field carries the name, and
        :class:`UnicodeDecodeError` when the first one's value is not UTF-8,
        so a value that is there is never mistaken for one that is not.
        """
        value = self.get_bytes(name)
        if value is None:
            raise KeyError(name)
        return value.decode("utf-8")

    def __setitem__(self, name: str, value: Union[str, bytes]) -> None:
        """:meth:`set`."""
        self.set(name, value)

    def __delitem__(self, name: str) -> None:
        """:meth:`remove`; :class:`KeyError` when nothing was there."""
        if not self.remove(name):
            raise KeyError(name)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Headers):
            return self.fields == other.fields
        return NotImplemented

    def __repr__(self) -> str:
        return f"Headers({self.fields!r})"

class Message:
    """One HTTP request or response, whichever version framed it.

    Wraps a native message handle and owns it until a call documented as
    consuming the message takes it over — sending it, most of all — after
    which the object is spent: every use raises :class:`InvalidError`.

    While :meth:`body` or :meth:`materialize` is in flight, the message is
    that call's alone, and every other use raises :class:`InvalidError`
    rather than racing it.
    """

    native: Handle

    def __init__(self, version: Version) -> None:
        """An empty message framed as ``version``: the crate's ``Message::new``."""
        self.native = Handle(library.soyokaze_message_new(int(Version(version))), library.soyokaze_message_free, "message")

    @classmethod
    def adopt(cls, handle: Union[int, ctypes.c_void_p]) -> "Message":
        """A wrapper taking ownership of an existing native message handle."""
        pointer = cast(Optional[int], getattr(handle, "value", handle))
        message = cls.__new__(cls)
        message.native = Handle(pointer, library.soyokaze_message_free, "message")
        return message

    def __del__(self) -> None:
        native = getattr(self, "native", None)
        if native is not None:
            native.release()

    @property
    def handle(self) -> int:
        """The native pointer, for a call made on the caller's own thread.

        Raises :class:`InvalidError` once the message is consumed, or while
        a call on it is in flight.
        """
        return self.native.peek()

    def consumed(self) -> bool:
        """Whether the message has been handed to a consuming call."""
        return not self.native

    def take(self) -> int:
        """Hands the native handle over to a consuming call."""
        return self.native.take()

    async def offload(self, call: Callable[[int, int], T], runtime: Optional[Runtime]) -> T:
        """Awaits ``call`` with the runtime and message pointers, having the message to itself.

        The same shape as :meth:`Client.offload <soyokaze.api.client.Client.offload>`
        and :meth:`Connection.offload <soyokaze.api.client.Connection.offload>`:
        ``call`` is handed the runtime pointer first and this object's second.
        """
        runtime = runtime if runtime is not None else Runtime.default()
        return await Handle.offload(lambda: call(runtime.native.current(), self.native.current()), exclusive=self.native, shared=(runtime.native,))

    @classmethod
    def request(cls, method: Union[Method, "ExtensionMethod", str], target: Union[str, bytes], version: Version) -> "Message":
        """A request for ``target``, framed as ``version``. ``method`` is any
        method, or its name."""
        code = Method.code(method)
        encoded = ffi.Library.encoded(target)
        handle = library.soyokaze_message_request(int(Method.GET) if code == ExtensionMethod.CODE else code, encoded, len(encoded), int(Version(version)))
        if not handle:
            raise InvalidError("the target was refused")
        message = cls.adopt(handle)
        if code == ExtensionMethod.CODE:
            message.method = method
        return message

    @classmethod
    def response(cls, status_code: int, version: Version) -> "Message":
        """A response carrying ``status_code``, framed as ``version``."""
        return cls.adopt(library.soyokaze_message_response(status_code, int(Version(version))))

    @classmethod
    def version_code(cls, version: Optional[Version]) -> int:
        """The wire number for a version, or the default when none was named."""
        return int(Version.V1_1 if version is None else Version(version))

    @property
    def version(self) -> Version:
        """The version that framed this message, or is about to."""
        return Version(library.soyokaze_message_version(self.handle))

    @version.setter
    def version(self, version: Version) -> None:
        library.soyokaze_message_set_version(self.handle, int(Version(version)))

    @property
    def method(self) -> Optional[Union[Method, "ExtensionMethod"]]:
        """The request method, or ``None`` on a response: a :class:`Method`
        member, or an :class:`ExtensionMethod` for any other."""
        return Method.of(library.soyokaze_message_method(self.handle), library.soyokaze_message_method_name(self.handle).text())

    @method.setter
    def method(self, method: Optional[Union[Method, "ExtensionMethod", str]]) -> None:
        if method is None:
            library.soyokaze_message_set_method(self.handle, -1)
            return
        code = Method.code(method)
        if code != ExtensionMethod.CODE:
            library.soyokaze_message_set_method(self.handle, code)
            return
        encoded = ffi.Library.encoded(str.__str__(cast(str, method)))
        if not library.soyokaze_message_set_method_name(self.handle, encoded, len(encoded)):
            raise InvalidError(f"{method!r} is not a method")

    @property
    def status_code(self) -> Optional[int]:
        """The status code, or ``None`` on a request."""
        status_code = library.soyokaze_message_status_code(self.handle)
        return None if status_code < 0 else status_code

    @status_code.setter
    def status_code(self, status_code: Optional[int]) -> None:
        library.soyokaze_message_set_status_code(self.handle, -1 if status_code is None else status_code)

    @property
    def target(self) -> Optional[str]:
        """The request target, or ``None`` on a response."""
        return library.soyokaze_message_target(self.handle).text()

    @target.setter
    def target(self, target: Optional[str]) -> None:
        encoded = None if target is None else ffi.Library.encoded(target)
        library.soyokaze_message_set_target(self.handle, encoded, 0 if encoded is None else len(encoded))

    def opens_tunnel(self, method: Optional[Union[Method, "ExtensionMethod"]] = None) -> bool:
        """Whether the message opens a tunnel rather than carrying a body.

        ``method`` is the request method a response is being read against, and
        is ignored on a request.
        """
        return library.soyokaze_message_opens_tunnel(self.handle, -1 if method is None else Method.code(method))

    def is_request(self) -> bool:
        """Whether this message is a request."""
        return library.soyokaze_message_is_request(self.handle)

    def is_response(self) -> bool:
        """Whether this message is a response."""
        return library.soyokaze_message_is_response(self.handle)

    def is_informational(self) -> bool:
        """Whether this is a 1xx response, which precedes the real one."""
        return library.soyokaze_message_is_informational(self.handle)

    @property
    def secure(self) -> bool:
        """Whether the message travelled over a secure transport."""
        return library.soyokaze_message_secure(self.handle)

    @secure.setter
    def secure(self, secure: bool) -> None:
        library.soyokaze_message_set_secure(self.handle, secure)

    @property
    def stream_id(self) -> Optional[int]:
        """The stream this message belongs to, for HTTP/2 and HTTP/3."""
        stream_id = library.soyokaze_message_stream_id(self.handle)
        return None if stream_id < 0 else stream_id

    @stream_id.setter
    def stream_id(self, stream_id: Optional[int]) -> None:
        library.soyokaze_message_set_stream_id(self.handle, -1 if stream_id is None else stream_id)

    @property
    def connection_id(self) -> Optional[bytes]:
        """The identifier of the connection the message arrived on, if any."""
        return library.soyokaze_message_connection_id(self.handle).bytes()

    @connection_id.setter
    def connection_id(self, connection_id: Optional[bytes]) -> None:
        encoded = None if connection_id is None else ffi.Library.encoded(connection_id)
        library.soyokaze_message_set_connection_id(self.handle, encoded, 0 if encoded is None else len(encoded))

    @property
    def client(self) -> Optional[str]:
        """The address the request was received from, and its port, as text.

        ``None`` on a response, on a message you built, and over a Unix socket,
        whose accepted address names nothing.
        """
        client = library.soyokaze_message_client(self.handle).take()
        return None if not client else client.decode()

    @property
    def compression(self) -> Optional[Compression]:
        """The content coding the body is to go out in, or ``None``.

        Set it before sending to have the body coded on the way out; on a
        message that was received it reads as the coding the connection took
        off the body. This is ``Content-Encoding`` and nothing else:
        ``Transfer-Encoding`` frames a body rather than codes it.
        """
        coding = library.soyokaze_message_compression(self.handle)
        return None if coding < 0 else Compression(coding)

    @compression.setter
    def compression(self, compression: Optional[Compression]) -> None:
        library.soyokaze_message_set_compression(self.handle, -1 if compression is None else int(compression))

    def is_compressed(self) -> bool:
        """Whether the body is currently carried compressed.

        Judged from ``Content-Encoding`` alone. A body the library decoded has
        had the field taken off it, so a message that still carries one is
        still coded — including in a coding the library does not implement.
        """
        return library.soyokaze_message_is_compressed(self.handle)

    def accepted(self) -> Optional[Compression]:
        """The best coding this message's ``Accept-Encoding`` permits."""
        coding = library.soyokaze_message_accepted(self.handle)
        return None if coding < 0 else Compression(coding)

    async def materialize(self, runtime: Optional[Runtime] = None) -> None:
        """Reads a body that is still a file into memory, so it can be coded.

        Every other body is left alone and nothing is read.
        """
        error = Error.out()
        status = await self.offload(lambda runtime, message: library.soyokaze_message_materialize(runtime, message, ctypes.byref(error)), runtime)
        Error.raise_for(status, error)

    def compress(self, accepted: Optional[Compression] = None, settings: Optional[EncoderSettings] = None) -> None:
        """Codes the body in :attr:`compression`, with ``settings`` (the defaults when ``None``).

        ``accepted`` is the coding the exchange permits, which is what
        :attr:`Compression.AUTO` settles on; ``None`` permits none, so an
        automatic coding sends the body as it stands. The body must already be
        in memory — see :meth:`materialize`.
        """
        error = Error.out()
        native = settings.build() if settings is not None else None
        status = library.soyokaze_message_compress_with(self.handle, -1 if accepted is None else int(accepted), ctypes.byref(native) if native is not None else None, ctypes.byref(error))
        Error.raise_for(status, error)

    def decompress(self, max: int) -> None:
        """Decodes a body that arrived coded, taking ``Content-Encoding`` off it.

        Raises :class:`LimitError` once the decoded body would pass ``max``.
        A body still arriving is decoded as it is read instead, and the read
        raises those errors; a client decodes responses this way on its own.
        """
        error = Error.out()
        status = library.soyokaze_message_decompress(self.handle, max, ctypes.byref(error))
        Error.raise_for(status, error)

    @property
    def early_data(self) -> bool:
        """Whether the request arrived in TLS early data, and so may be a replay."""
        return library.soyokaze_message_early_data(self.handle)

    @property
    def tls(self) -> bool:
        """Whether the transport underneath was TLS."""
        return library.soyokaze_message_tls(self.handle)

    @property
    def tls_version(self) -> Optional[int]:
        """The negotiated TLS version's wire code, or ``None``."""
        code = library.soyokaze_message_tls_version(self.handle)
        return None if code < 0 else code

    @property
    def tls_group(self) -> Optional[int]:
        """The negotiated TLS named group's wire code, or ``None``."""
        code = library.soyokaze_message_tls_group(self.handle)
        return None if code < 0 else code

    @property
    def tls_cipher(self) -> Optional[int]:
        """The negotiated TLS cipher suite's wire code, or ``None``."""
        code = library.soyokaze_message_tls_cipher(self.handle)
        return None if code < 0 else code

    @property
    def quic(self) -> bool:
        """Whether the transport underneath was QUIC."""
        return library.soyokaze_message_quic(self.handle)

    @property
    def quic_version(self) -> Optional[int]:
        """The negotiated QUIC version, or ``None``."""
        version = library.soyokaze_message_quic_version(self.handle)
        return None if version < 0 else version

    @property
    def peer_certificate(self) -> Optional[bytes]:
        """The certificate the peer presented, as DER, or ``None``.

        The server's on a response a client received; a client's on a
        request a server received, when the server asked for one (mutual TLS).
        """
        return library.soyokaze_message_peer_certificate(self.handle).bytes()

    def informational(self) -> List["Response"]:
        """The interim (1xx) responses that came before this final one, in order.

        :meth:`Client.send <soyokaze.api.client.Client.send>` keeps up to 16
        of them (``100 Continue``, ``103 Early Hints`` and the like) rather
        than throwing them away.
        """
        responses: List["Response"] = []
        for index in range(library.soyokaze_message_informational_count(self.handle)):
            pointer = library.soyokaze_message_informational_at(self.handle, index)
            if not pointer:
                break
            # Borrowed from this message for the length of the copy only, so
            # the view frees nothing.
            view = Message.__new__(Message)
            view.native = Handle(pointer, None, "message")
            responses.append(Response.from_message(view))
        return responses

    @property
    def headers(self) -> Headers:
        """A copy of the message's field section.

        Changing the copy leaves the message as it is; assign it back, or use
        :meth:`append_header`, :meth:`set_header` and :meth:`remove_header`,
        to change the message itself.
        """
        return Headers.listed(self.handle)

    @headers.setter
    def headers(self, headers: Headers) -> None:
        for name in {name for name, _ in self.headers.iter_bytes()}:
            self.remove_header(name)
        for name, value in headers.iter_bytes():
            self.append_header(name, value)

    def header(self, name: str) -> Optional[str]:
        """The first header value stored under ``name``, or ``None``.

        ``None`` too when that value is not UTF-8, as :meth:`Headers.get`;
        :meth:`header_bytes` reads it.
        """
        encoded = ffi.Library.encoded(name)
        return library.soyokaze_message_header(self.handle, encoded, len(encoded)).text()

    def header_bytes(self, name: str) -> Optional[bytes]:
        """The first header value stored under ``name``, exactly as held, or ``None``."""
        encoded = ffi.Library.encoded(name)
        return library.soyokaze_message_header_bytes(self.handle, encoded, len(encoded)).bytes()

    def append_header(self, name: Union[str, bytes], value: Union[str, bytes]) -> None:
        """Adds a header field, keeping any already stored under the same name."""
        name, value = ffi.Library.encoded(name), ffi.Library.encoded(value)
        if not library.soyokaze_message_append_header(self.handle, name, len(name), value, len(value)):
            raise InvalidError("the field was refused")

    def set_header(self, name: Union[str, bytes], value: Union[str, bytes]) -> None:
        """Adds a header field, dropping any already stored under the same name."""
        name, value = ffi.Library.encoded(name), ffi.Library.encoded(value)
        if not library.soyokaze_message_set_header(self.handle, name, len(name), value, len(value)):
            raise InvalidError("the field was refused")

    def remove_header(self, name: str) -> bool:
        """Drops every header field stored under ``name``, reporting whether any were there."""
        encoded = ffi.Library.encoded(name)
        return library.soyokaze_message_remove_header(self.handle, encoded, len(encoded))

    @property
    def trailers(self) -> Optional[Headers]:
        """A copy of the message's trailer section, or ``None`` when it has none.

        As :attr:`headers`, for the fields that follow the body.
        """
        return Headers.listed(self.handle, True) or None

    @trailers.setter
    def trailers(self, trailers: Optional[Headers]) -> None:
        for name in {name for name, _ in (self.trailers or Headers()).iter_bytes()}:
            self.remove_trailer(name)
        for name, value in (trailers or Headers()).iter_bytes():
            self.append_trailer(name, value)

    def trailer(self, name: str) -> Optional[str]:
        """The first trailer value stored under ``name``, or ``None``; ``None``
        too when it is not UTF-8, as :meth:`header`."""
        encoded = ffi.Library.encoded(name)
        return library.soyokaze_message_trailer(self.handle, encoded, len(encoded)).text()

    def trailer_bytes(self, name: str) -> Optional[bytes]:
        """The first trailer value stored under ``name``, exactly as held, or ``None``."""
        encoded = ffi.Library.encoded(name)
        return library.soyokaze_message_trailer_bytes(self.handle, encoded, len(encoded)).bytes()

    def append_trailer(self, name: Union[str, bytes], value: Union[str, bytes]) -> None:
        """Adds a trailer field, keeping any already stored under the same name."""
        name, value = ffi.Library.encoded(name), ffi.Library.encoded(value)
        if not library.soyokaze_message_append_trailer(self.handle, name, len(name), value, len(value)):
            raise InvalidError("the field was refused")

    def set_trailer(self, name: Union[str, bytes], value: Union[str, bytes]) -> None:
        """Adds a trailer field, dropping any already stored under the same name."""
        name, value = ffi.Library.encoded(name), ffi.Library.encoded(value)
        if not library.soyokaze_message_set_trailer(self.handle, name, len(name), value, len(value)):
            raise InvalidError("the field was refused")

    def remove_trailer(self, name: str) -> bool:
        """Drops every trailer field stored under ``name``, reporting whether any were there."""
        encoded = ffi.Library.encoded(name)
        return library.soyokaze_message_remove_trailer(self.handle, encoded, len(encoded))

    @classmethod
    def upgrade_required(cls, request: "Message", version: "Version", protocol: str) -> "Message":
        """The ``426 Upgrade Required`` sent when an upgrade does not check out.

        Tells the client which ``protocol`` is expected, so it can retry
        correctly; the ``Upgrade`` and ``Connection`` fields only go on
        HTTP/1.x, where they mean anything. ``request`` is read, not consumed.
        """
        encoded = ffi.Library.encoded(protocol)
        handle = library.soyokaze_response_upgrade_required(request.handle, int(Version(version)), encoded, len(encoded))
        if not handle:
            raise InvalidError("the protocol was refused")
        return cls.adopt(handle)

    def finalize_response(self, date: "DateCache", hsts: Optional["HSTSPolicy"]) -> None:
        """Stamps the fields a response is expected to carry onto this message.

        The ``Date`` field comes from ``date``; ``hsts`` stamps a
        ``Strict-Transport-Security`` on a message that went over a secure
        transport, and ``None`` stamps none.
        """
        policy = None if hsts is None else ffi.HSTSPolicy(hsts.max_age, hsts.include_subdomains, hsts.preload)
        library.soyokaze_message_finalize_response(self.handle, date.handle, None if policy is None else ctypes.byref(policy))

    def finalize_request(self, authority: Optional[str]) -> None:
        """Fills in the fields a request is expected to carry.

        Writes ``Host`` for HTTP/1.x and ``:authority`` above it, and
        ``Accept-Encoding``; whichever is already there is left alone.
        ``None`` leaves the authority out, for a caller that knows none.
        """
        encoded = None if authority is None else ffi.Library.encoded(authority)
        library.soyokaze_message_finalize_request(self.handle, encoded, 0 if encoded is None else len(encoded))

    @classmethod
    def from_request(cls, request: "Request") -> "Message":
        """The message a :class:`Request` makes: the crate's ``Message::from(request)``."""
        message = cls.request(request.method, request.target, request.version)
        message.fill(request.headers, request.body, request.trailers, request.compression)
        if request.connection_id is not None:
            message.connection_id = request.connection_id
        message.secure = request.security.secure
        if request.interim is not None:
            library.soyokaze_message_set_interim_callback(message.handle, InterimHooks.TRAMPOLINE, InterimHooks.register(request))
        return message

    @classmethod
    def from_response(cls, response: "Response") -> "Message":
        """The message a :class:`Response` makes: the crate's ``Message::from(response)``."""
        message = cls.response(response.status_code, response.version)
        message.fill(response.headers, response.body, response.trailers, response.compression)
        return message

    def fill(self, headers: Headers, body: "Body", trailers: Optional[Headers], compression: Optional[Compression]) -> None:
        """Sets the parts a request and a response have in common."""
        for name, value in headers.iter_bytes():
            self.append_header(name, value)
        if body is not None:
            self.set_body(body)
        for name, value in (trailers or Headers()).iter_bytes():
            self.append_trailer(name, value)
        self.compression = compression

    def read_body(self) -> "Body":
        """The body as the Python value that stands for it, without reading a file.

        ``None``, ``bytes`` for a data body, ``str`` for a text body, and a
        :class:`pathlib.Path` for a file body. A stream cannot be copied, so
        it is moved off this message into the :class:`NativeBody` returned,
        and the message is left without a body.
        """
        kind = self.body_kind()
        if kind == BodyKind.DATA:
            return self.body_inline() or b""
        if kind == BodyKind.TEXT:
            return (self.body_inline() or b"").decode()
        if kind == BodyKind.FILE:
            return pathlib.Path(self.body_path() or "")
        if kind == BodyKind.STREAM:
            # A stream can be neither copied nor read twice, so it is moved
            # onto a message of its own that the Python value holds.
            return NativeBody.adopt(self)
        return None

    def read_security(self) -> "Security":
        """What the transport the message crossed turned out to be, as a :class:`Security <tls.Security>`."""
        from .tls import Security

        return Security.of(self)

    def set_body(self, body: "Union[bytes, str, pathlib.Path, BodyStream, NativeBody]") -> None:
        """Sets the payload from whatever Python value stands for one.

        ``bytes`` become an in-memory data body, ``str`` an in-memory text
        body, :class:`pathlib.Path` a file read a piece at a time only when
        the body is sent, and :class:`BodyStream` a stream fed as it is sent
        — the four variants of the crate's ``Body``. A :class:`NativeBody` is
        moved onto this message.
        """
        if isinstance(body, BodyStream):
            body.attach(self)
            return
        if isinstance(body, NativeBody):
            body.move_to(self)
            return
        if isinstance(body, pathlib.Path):
            encoded = ffi.Library.encoded(str(body))
            accepted = library.soyokaze_message_set_body_file(self.handle, encoded, len(encoded))
        elif isinstance(body, str):
            encoded = body.encode()
            accepted = library.soyokaze_message_set_body_text(self.handle, encoded, len(encoded))
        else:
            encoded = ffi.Library.octets(body)
            accepted = library.soyokaze_message_set_body_data(self.handle, encoded, len(encoded))

        if not accepted:
            raise InvalidError("the body was refused")

    def clear_body(self) -> None:
        """Drops the payload."""
        library.soyokaze_message_clear_body(self.handle)

    def body_kind(self) -> BodyKind:
        """Which kind of body the message carries."""
        return BodyKind(library.soyokaze_message_body_kind(self.handle))

    def body_is_empty(self) -> bool:
        """Whether the body is known to be empty.

        A file that has not been read counts as non-empty, since its length is
        not known until it is.
        """
        return library.soyokaze_message_body_is_empty(self.handle)

    def body_inline(self) -> Optional[bytes]:
        """The body's octets when they are already in memory, or ``None``."""
        return library.soyokaze_message_body_inline(self.handle).bytes()

    def body_path(self) -> Optional[str]:
        """The path a file body names, or ``None``."""
        return library.soyokaze_message_body_path(self.handle).text()

    def body_len(self) -> Optional[int]:
        """How long the body is, or ``None`` when there is none or it is an unread file."""
        length = library.soyokaze_message_body_len(self.handle)
        return None if length < 0 else length

    async def body(self, runtime: Optional[Runtime] = None) -> bytes:
        """The body as octets, reading the file behind it if there is one.

        A body already in memory is handed back without waiting for anything,
        but a file body is read here, so this is awaited either way rather
        than being one call in one case and another in the other. Use
        :meth:`body_inline` where only what is already in hand will do.
        """

        def read(runtime: int, message: int) -> bytes:
            # Taken here, on the worker, so the buffer is released even when
            # the awaiting task was cancelled meanwhile.
            out = ffi.Buffer()
            error = Error.out()
            Error.raise_for(library.soyokaze_message_body(runtime, message, ctypes.byref(out), ctypes.byref(error)), error)
            return out.take()

        return await self.offload(read, runtime)

    async def next_body_piece(self, runtime: Optional[Runtime] = None) -> Optional[bytes]:
        """The next piece of the body, or ``None`` once there is no more.

        A body arriving from a peer comes a piece at a time, as it arrives;
        once it has ended, the trailer section it ended with is on
        :attr:`trailers` and the body is gone. Any other body comes whole, as
        one piece.
        """

        def read(runtime: int, message: int) -> Optional[bytes]:
            out = ffi.Buffer()
            ended = ctypes.c_bool(False)
            error = Error.out()
            Error.raise_for(library.soyokaze_message_next_body_piece(runtime, message, ctypes.byref(out), ctypes.byref(ended), ctypes.byref(error)), error)
            piece = out.take()
            return None if ended.value else piece

        return await self.offload(read, runtime)

    def __repr__(self) -> str:
        if self.is_request():
            return f"Message({self.method.as_str() if self.method is not None else '?'} {self.target} {self.version})"
        if self.is_response():
            return f"Message({self.status_code} {self.version})"
        return f"Message({self.version})"

class Limits:
    """What one connection is allowed to spend on the peer's behalf.

    Every attribute is a ceiling and mirrors its namesake in the crate;
    timeouts are in seconds and zero waits forever. Construct one with only
    the ceilings to change: ``Limits(max_header_count=32)``. ``grease`` and
    ``content_codings`` are the crate's names and sense; the ABI carries
    them inverted, as ``disable_grease`` and ``disable_content_codings``, so
    that zero keeps the default.
    """

    # The ABI's name for each switch it carries inverted, and the crate's.
    INVERTED: ClassVar[Dict[str, str]] = {"disable_grease": "grease", "disable_content_codings": "content_codings"}
    # The ABI's names with the inverted ones replaced (a comprehension in a
    # class body cannot see INVERTED, so map does the lookup).
    FIELDS: List[str] = [name for name, kind in ffi.Limits._fields_]
    FIELDS = list(map(INVERTED.get, FIELDS, FIELDS))

    max_message_size: int
    max_message_body_size: int
    max_decompressed_body_size: int
    max_start_line_size: int
    max_headers_size: int
    max_header_count: int
    max_chunk_header_size: int
    read_chunk_size: int
    stream_chunk_size: int
    idle_capacity: int
    max_pending_handshakes: int
    handshake_timeout: float
    read_timeout: float
    write_timeout: float
    receive_timeout: float
    send_timeout: float
    inline_body_size: int
    max_concurrent_streams: int
    max_connection_buffer_size: int
    max_premature_resets: int
    max_encoder_table_size: int
    max_idle_frames: int
    h2_progress_octets: int
    h2_linger_timeout: float
    output_high_water: int
    max_requests_per_connection: int
    qpack_block_timeout: float
    qpack_feedback_delay: float
    qpack_feedback_timeout: float
    max_peer_uni_streams: int
    max_outstanding_sections: int
    max_blocked_streams: int
    tunnel_backlog: int
    command_backlog: int
    websocket_linger_timeout: float
    websocket_max_fragments: int
    max_cookies: int
    max_cookies_per_domain: int
    max_hsts_entries: int
    quic_ack_hold: float
    min_body_rate: int
    body_rate_grace: float
    zstd_level: int
    brotli_quality: int
    brotli_window: int
    deflate_level: int
    keepalive_interval: float
    keepalive_timeout: float
    h2_fair_share: int
    max_queued_datagrams: int
    max_datagram_size: int
    max_capsule_size: int
    websocket_deflate: bool
    websocket_deflate_no_context_takeover: bool
    h2_initial_window_size: int
    h2_max_send_frame_size: int
    grease: bool
    content_codings: bool
    h1_linger_timeout: float

    def __init__(self, **ceilings: Union[int, float]) -> None:
        self.load(library.soyokaze_limits_default())

        for name, value in ceilings.items():
            if name not in self.FIELDS:
                raise TypeError(f"{name!r} is not a limit")
            setattr(self, name, value)

    def load(self, struct: ffi.Limits) -> None:
        """Takes every ceiling from a ``soyokaze_limits_t``.

        The ABI writes a number whose zero means something in the crate (no
        bound, at once, no floor) as a negative number, since its own zero
        takes the default; :class:`ffi.Double <soyokaze.ffi.Double>` reads it back.
        """
        for name, kind in ffi.Limits._fields_:
            value = getattr(struct, name)
            if name in self.INVERTED:
                setattr(self, self.INVERTED[name], not value)
                continue
            setattr(self, name, ffi.Double.load(value) if kind is ctypes.c_double else value)
        self.min_body_rate = int(self.min_body_rate)
        # The ABI's zero takes the default share, so the crate's zero (off)
        # crosses as a negative number.
        self.h2_fair_share = max(self.h2_fair_share, 0)
        for name in EncoderSettings.LEVELS:
            setattr(self, name, EncoderSettings.load_level(getattr(self, name)))

    @classmethod
    def compact(cls) -> "Limits":
        """Limits for small memory: the crate's ``Limits::compact``.

        ``docs/limits.md`` lists what each changes and why.
        """
        return cls.taken(library.soyokaze_limits_compact())

    def encoder(self) -> EncoderSettings:
        """How a body this end codes is encoded: the four coding settings together."""
        return EncoderSettings(self.zstd_level, self.brotli_quality, self.brotli_window, self.deflate_level)

    @classmethod
    def taken(cls, struct: ffi.Limits) -> "Limits":
        """The :class:`Limits` a ``soyokaze_limits_t`` stands for."""
        limits = cls.__new__(cls)
        limits.load(struct)
        return limits

    def build(self) -> ffi.Limits:
        """The ``soyokaze_limits_t`` this stands for."""
        struct = ffi.Limits()
        for name, kind in ffi.Limits._fields_:
            if name in self.INVERTED:
                setattr(struct, name, not getattr(self, self.INVERTED[name]))
                continue
            value = getattr(self, name)
            if name in EncoderSettings.LEVELS:
                value = EncoderSettings.build_level(value)
            if name == "h2_fair_share" and value == 0:
                value = -1
            if kind is ctypes.c_double:
                value = ffi.Double.build(value)
            elif not ffi.Integer.fits(kind, int(value)):
                raise InvalidError(f"{name} = {value} is out of range")
            setattr(struct, name, value)
        return struct

    @classmethod
    def argument(cls, limits: Optional["Limits"]) -> Optional[ffi.Limits]:
        """The ``soyokaze_limits_t`` for an optional :class:`Limits`, or ``None``.

        The struct is returned itself rather than by reference, so the caller
        can keep it alive for as long as the call needs it.
        """
        return limits.build() if limits is not None else None

    @classmethod
    def pointer(cls, struct: Optional[ffi.Limits]) -> Any:
        """A pointer to an optional struct from :meth:`argument`."""
        # Any: what ctypes.byref returns is a type ctypes does not expose.
        return ctypes.byref(struct) if struct is not None else None

class BodySender:
    """The feeding end of a native body stream: the crate's ``BodySender``.

    Used by :class:`BodyStream`. As in the crate, :meth:`send` is awaited
    and :meth:`blocking_send` blocks the calling thread, so the latter is
    called on a thread of its own, never on the event loop; :meth:`end` and
    :meth:`abort` never block. :meth:`end` is what dropping the crate's
    sender does.

    The native handle is freed by :meth:`end` or :meth:`abort`, which may be
    called from another thread while a send is still running — a feeding
    task cancelled while it waits does exactly that. The handle is then
    freed by that send as it returns, never under it.
    """

    def __init__(self, pointer: int) -> None:
        self.pointer: Optional[int] = pointer
        self.guard: threading.Lock = threading.Lock()
        self.busy: int = 0
        self.closing: Optional[Tuple[bool, str]] = None

    async def send(self, data: bytes) -> None:
        """Sends one piece, waiting while the stream is full.

        :meth:`blocking_send`, made on a worker thread so the event loop
        keeps running; it raises what that raises.
        """
        await Threads.offload(self.blocking_send, data)

    def blocking_send(self, data: bytes) -> None:
        """:meth:`send`, blocking the calling thread instead of awaiting.

        Raises :class:`ClosedError <soyokaze.errors.ClosedError>` once
        nothing will read the stream — the peer went away, the send failed,
        or the stream was ended or aborted — so the producer knows to stop,
        as the crate's ``send`` returns ``Error::Closed``. Raises
        :class:`LimitError <soyokaze.errors.LimitError>` for a piece that
        would take the body past the length the stream was given, as the
        crate's ``send`` returns ``Error::Limit``; the piece is not sent, so
        the body is never cut to fit without the producer knowing.
        """
        with self.guard:
            pointer = self.pointer
            if pointer is None or self.closing is not None:
                raise ClosedError()
            self.busy += 1
        try:
            error = Error.out()
            status = library.soyokaze_body_sender_send(pointer, data, len(data), ctypes.byref(error))
            Error.raise_for(status, error)
        finally:
            with self.guard:
                self.busy -= 1
                closing = self.closing if self.busy == 0 else None
            if closing is not None:
                self.close(*closing)

    def set_trailers(self, trailers: "Headers") -> None:
        """Sets the trailer section the body ends with: the crate's ``BodySender::set_trailers``.

        Sent after the last piece, as chunked trailers over HTTP/1.1 (none
        under ``Content-Length`` or to HTTP/1.0) and as a trailing HEADERS
        over HTTP/2 and HTTP/3, after the message's own
        :attr:`Message.trailers`. Set it before :meth:`end`, or, for a
        stream with a length, before its last piece is sent: such a stream
        ends as soon as that many octets have been read. Raises
        :class:`InvalidError` for a field a trailer section may not carry
        (RFC 9110 §6.5.1) and for a second section, and
        :class:`ClosedError <soyokaze.errors.ClosedError>` once nothing will
        read the stream. Never blocks.
        """
        if not isinstance(trailers, Headers):
            raise TypeError(f"trailers are Headers, not {type(trailers).__name__}")
        with self.guard:
            pointer = self.pointer
            if pointer is None or self.closing is not None:
                raise ClosedError()
            self.busy += 1
        try:
            native = trailers.build()
            try:
                error = Error.out()
                Error.raise_for(library.soyokaze_body_sender_set_trailers(pointer, native.peek(), ctypes.byref(error)), error)
            finally:
                native.release()
        finally:
            with self.guard:
                self.busy -= 1
                closing = self.closing if self.busy == 0 else None
            if closing is not None:
                self.close(*closing)

    def end(self) -> None:
        """Ends the body normally; does nothing once ended or aborted."""
        self.request(False, "")

    def abort(self, reason: str) -> None:
        """Cuts the body off so the peer sees it incomplete; does nothing once ended."""
        self.request(True, reason)

    def request(self, aborting: bool, reason: str) -> None:
        """Ends or aborts now, or as the last running :meth:`send` returns."""
        with self.guard:
            if self.pointer is None or self.closing is not None:
                return
            self.closing = (aborting, reason)
            if self.busy > 0:
                return
        self.close(aborting, reason)

    def close(self, aborting: bool, reason: str) -> None:
        """Frees the native handle, aborting the body first if asked; once only."""
        with self.guard:
            pointer, self.pointer = self.pointer, None
        if pointer is None:
            return
        if aborting:
            encoded = reason.encode()
            library.soyokaze_body_sender_abort(pointer, encoded, len(encoded))
        else:
            library.soyokaze_body_sender_free(pointer)

BodySource: TypeAlias = Union[AsyncIterable[bytes], Iterable[bytes], BinaryIO]
"""What a :class:`BodyStream` reads its pieces from."""

class BodyStream:
    """A body read a piece at a time while it is sent: the crate's ``BodyStream``.

    ``source`` is where the pieces come from, and is read only once the
    message is being sent, so the body is never held whole:

    - an asynchronous iterable of ``bytes`` (an ``async def`` generator, for
      a body produced over time such as Server-Sent Events), iterated on the
      event loop the stream was made on;
    - an iterable of ``bytes``, or a binary file object with ``read``, read on
      a thread of its own.

    ``length`` is the body's length in octets when it is known, and must then
    be delivered exactly; ``None`` frames the body as chunked over HTTP/1.1
    and ends it with the stream over HTTP/2 and HTTP/3. ``capacity`` is how
    many pieces may wait before the source is paused, which is what keeps a
    fast source from running ahead of a slow peer; :attr:`CAPACITY` is a
    sensible value.

    The crate's ``BodyStream::new(reader, length)`` and
    ``BodyStream::channel(capacity, length)`` in one: the source is Python
    code, so it is always fed through the crate's channel, whose capacity is
    given here.

    A source that raises cuts the body off, so the peer sees an incomplete
    message rather than one that looks complete; the traceback goes to stderr.
    So does a source that yields more than ``length``: the piece that would
    pass it is refused with :class:`LimitError` (the crate's
    ``BodySender::send`` returning ``Error::Limit``) and the body is cut off
    there.
    A stream can be sent once.

    The :attr:`trailers` attribute, when set, is the trailer section the body ends with
    (:meth:`BodySender.set_trailers`): given before the stream is sent it
    goes out whatever the length; set by the source as it runs (a digest of
    what it produced, say) it is taken once the source is done, which for a
    stream with a length may be after the body has ended, and then is not
    sent.
    """

    CAPACITY: ClassVar[int] = 4
    """A sensible ``capacity``: enough pieces to keep a peer busy, few enough to hold little."""
    PIECE: ClassVar[int] = 64 * 1024
    """How much is read from a file object at a time."""

    def __init__(self, source: "BodySource", length: Optional[int], capacity: int) -> None:
        if capacity < 1:
            raise InvalidError("a stream holds at least one piece")
        if length is not None and length < 0:
            raise InvalidError("a length is never negative")
        # Iterating these gives their elements, not pieces.
        if isinstance(source, (str, bytes, bytearray, memoryview)):
            raise TypeError(f"a source yields pieces of bytes, which {type(source).__name__} does not; a body already in hand is given as it is")
        self.source: BodySource = source
        self.length: Optional[int] = length
        self.capacity: int = capacity
        self.trailers: Optional[Headers] = None
        self.trailed: bool = False
        self.used: bool = False
        try:
            self.loop: Optional[asyncio.AbstractEventLoop] = asyncio.get_running_loop()
        except RuntimeError:
            self.loop = None

    def claim(self) -> None:
        """Marks the stream as used, refusing a second use."""
        if self.used:
            raise InvalidError("a stream can be sent only once")
        self.used = True

    def attach(self, message: "Message") -> None:
        """Makes this the body of ``message`` and starts feeding it."""
        self.claim()
        pointer = library.soyokaze_message_set_body_channel(message.handle, self.capacity, -1 if self.length is None else self.length)
        if not pointer:
            raise InvalidError("the stream was refused")
        sender = BodySender(pointer)

        if self.trailers is not None:
            try:
                self.trail(sender)
            except BaseException:
                sender.abort("the trailer section was refused")
                raise

        if hasattr(self.source, "__aiter__"):
            loop = self.loop
            if loop is None:
                sender.abort("an asynchronous source needs the event loop it was made on")
                raise InvalidError("an asynchronous source must be wrapped inside a running event loop")
            asyncio.run_coroutine_threadsafe(self.feed(sender), loop)
        else:
            threading.Thread(target=self.feed_blocking, args=(sender,), name="soyokaze-body", daemon=True).start()

    def trail(self, sender: BodySender) -> None:
        """Hands :attr:`trailers` to ``sender``, once, if they are set."""
        if self.trailers is None or self.trailed:
            return
        self.trailed = True
        if not isinstance(self.trailers, Headers):
            raise TypeError(f"trailers are Headers, not {type(self.trailers).__name__}")
        sender.set_trailers(self.trailers)

    def pieces(self) -> Iterator[bytes]:
        """The pieces of a source that is not asynchronous."""
        read = getattr(self.source, "read", None)
        if read is not None:
            while True:
                piece = read(self.PIECE)
                if not piece:
                    return
                yield ffi.Library.octets(piece)
        for piece in self.source:  # type: ignore[union-attr]
            yield ffi.Library.octets(piece)

    async def feed(self, sender: BodySender) -> None:
        """Feeds an asynchronous source through ``sender``.

        A source that raises, or a task cancelled part way, aborts the body.
        """
        try:
            async for piece in self.source:  # type: ignore[union-attr]
                await sender.send(ffi.Library.octets(piece))
            self.trail(sender)
        except ClosedError:
            # Nothing reads the stream any more: stop producing.
            return
        except BaseException as error:
            if isinstance(error, Exception):
                traceback.print_exc()
            sender.abort(f"the source failed: {error!r}")
            if not isinstance(error, Exception):
                raise
        finally:
            sender.end()

    def feed_blocking(self, sender: BodySender) -> None:
        """Feeds a source that is not asynchronous through ``sender``."""
        try:
            for piece in self.pieces():
                sender.blocking_send(piece)
            self.trail(sender)
        except ClosedError:
            # Nothing reads the stream any more: stop producing.
            return
        except BaseException as error:
            traceback.print_exc()
            sender.abort(f"the source failed: {error!r}")
        finally:
            sender.end()

    async def collect(self) -> bytes:
        """Reads the whole source into memory, using the stream up."""
        self.claim()
        if hasattr(self.source, "__aiter__"):
            return b"".join([ffi.Library.octets(piece) async for piece in self.source])
        return await Threads.offload(lambda: b"".join(self.pieces()))

class NativeBody:
    """A body the library holds and Python cannot: a stream it is reading.

    This is what a message whose body is the crate's ``Body::Stream`` reads
    as — the opened file :meth:`FileResponse.serve
    <responses.FileResponse.serve>` sends, for one. It is carried onto the
    message it is sent with without being read, and can be sent once.
    """

    def __init__(self, holder: "Message") -> None:
        self.holder: Optional["Message"] = holder
        self.trailers: Optional[Headers] = None

    @classmethod
    def adopt(cls, message: "Message") -> "NativeBody":
        """Moves ``message``'s body onto a message of the body's own."""
        holder = Message(message.version)
        library.soyokaze_message_move_body(holder.handle, message.handle)
        return cls(holder)

    def move_to(self, message: "Message") -> None:
        """Moves the body onto ``message``, using it up."""
        holder, self.holder = self.holder, None
        if holder is None:
            raise InvalidError("a native body can be sent only once")
        library.soyokaze_message_move_body(message.handle, holder.handle)

    async def collect(self) -> bytes:
        """Reads the whole body into memory, using it up.

        The trailer section it ended with, if one came, is then available
        from :attr:`trailers`.
        """
        holder = self.holder
        if holder is None:
            raise InvalidError("a native body can be read only once")
        await holder.materialize()
        self.holder = None
        self.trailers = holder.trailers
        return holder.body_inline() or b""

    async def read(self) -> Optional[bytes]:
        """The next piece of the body, waiting for it to arrive, or ``None``
        once the body has ended.

        A body arriving from a peer is read as it comes, so a reader that
        stops reading stops the peer. Once it has ended, the trailer section
        it ended with, if one came, is available from :attr:`trailers`.
        """
        holder = self.holder
        if holder is None:
            return None
        piece = await holder.next_body_piece()
        if piece is None:
            self.holder = None
            self.trailers = holder.trailers
        return piece

    def __aiter__(self) -> AsyncIterator[bytes]:
        """Reads the body a piece at a time; see :meth:`read`."""
        return self.pieces()

    async def pieces(self) -> AsyncIterator[bytes]:
        """Every piece of the body, in order, as it arrives."""
        while True:
            piece = await self.read()
            if piece is None:
                return
            yield piece

Body: TypeAlias = Union[None, bytes, str, pathlib.Path, BodyStream, NativeBody]
"""A payload: the crate's ``Option<Body>``.

``None`` is no body, ``bytes`` is ``Body::Data``, ``str`` is ``Body::Text``, a
:class:`pathlib.Path` is ``Body::File``, read a piece at a time only when it
is sent, and a :class:`BodyStream` is ``Body::Stream``. A
:class:`NativeBody` is a ``Body::Stream`` the library already holds.
"""

class Payload:
    """Reading a body, which a :class:`Request` and a :class:`Response` share."""

    body: Body
    trailers: Optional[Headers]

    @classmethod
    def checked(cls, body: object, version: object, trailers: object, compression: object) -> None:
        """Raises :class:`TypeError` for an argument a message cannot hold.

        What the crate's types refuse at compile time is refused here when
        the message is built, rather than when it is sent, far from the
        mistake: a ``dict`` body (serialize it, or use :class:`JSONResponse
        <soyokaze.responses.JSONResponse>`), a version that is not one, and
        trailers or a coding of the wrong kind.
        """
        if body is not None and not isinstance(body, (bytes, bytearray, memoryview, str, pathlib.Path, BodyStream, NativeBody)):
            raise TypeError(f"a body is bytes, str, a pathlib.Path, a BodyStream or None, not {type(body).__name__}")
        if version is not None and (isinstance(version, bool) or not isinstance(version, (Version, int))):
            raise TypeError(f"a version is a Version, not {type(version).__name__}")
        if trailers is not None and not isinstance(trailers, Headers):
            raise TypeError(f"trailers are Headers, not {type(trailers).__name__}")
        if compression is not None and not isinstance(compression, Compression):
            raise TypeError(f"a compression is a Compression, not {type(compression).__name__}")

    async def bytes(self) -> bytes:
        """The body as octets, empty when there is none, reading a file body.

        A body still arriving is read in first and kept, so it can be asked
        for again, and the trailer section it ended with is put in
        ``trailers``.
        """
        body = self.body
        if body is None:
            return b""
        if isinstance(body, str):
            return body.encode()
        if isinstance(body, pathlib.Path):
            return await asyncio.get_running_loop().run_in_executor(None, body.read_bytes)
        if isinstance(body, NativeBody):
            data = await body.collect()
            self.body = data
            if body.trailers is not None:
                self.trailers = body.trailers
            return data
        if isinstance(body, BodyStream):
            data = await body.collect()
            self.body = data
            return data
        return bytes(body)

    async def chunk(self) -> Optional[builtins.bytes]:
        """The next piece of the body, or ``None`` once there is no more.

        For reading a body as it arrives without holding all of it: a body
        arriving from the peer comes a piece at a time, and once it has ended
        the trailer section it ended with is put in ``trailers``. Any other
        body comes whole, as one piece, and an empty one gives no piece at
        all. The body is used up as it is read, so :meth:`bytes` and
        :meth:`text` find only what is left::

            while (piece := await response.chunk()) is not None:
                total += len(piece)
        """
        body = self.body
        if isinstance(body, NativeBody):
            piece = await body.read()
            if piece is None:
                self.body = None
                if body.trailers is not None:
                    self.trailers = body.trailers
            return piece

        self.body = None
        if body is None:
            return None
        if isinstance(body, str):
            data = body.encode()
        elif isinstance(body, pathlib.Path):
            data = await asyncio.get_running_loop().run_in_executor(None, body.read_bytes)
        elif isinstance(body, BodyStream):
            data = await body.collect()
        else:
            data = bytes(body)
        return data if data else None

    async def text(self) -> str:
        """The body as UTF-8 text, empty when there is none.

        Raises :class:`ProtocolError` when the octets are not UTF-8.
        """
        if isinstance(self.body, str):
            return self.body
        try:
            return (await self.bytes()).decode("utf-8")
        except UnicodeDecodeError:
            raise ProtocolError("the body is not UTF-8") from None

    async def json(self) -> Any:
        """The body read as JSON.

        Python only: the crate has no JSON parser, and a Rust program reads
        :meth:`text` with the one it already uses.
        """
        # Any: JSON decodes to whatever the document holds, nested arbitrarily.
        return json.loads(await self.text())

class InterimHooks:
    """The requests whose :attr:`Request.interim` is to be called, by the number the library is given in their place.

    A native request may be read on a library thread after the Python call
    that sent it has returned, so the library holds a number rather than a
    Python object; one static trampoline looks the number up. A number whose
    request is gone finds nothing, and the response is dropped.

    The requests are held weakly, and their functions only by them: a
    function may well refer to its own request, which would otherwise be kept
    for ever. There is no lock, since a request can be collected in the
    middle of any of this, on the same thread, and its entry goes then.
    """

    requests: ClassVar["weakref.WeakValueDictionary[int, Request]"] = weakref.WeakValueDictionary()
    numbers: ClassVar[Iterator[int]] = itertools.count(1)

    @classmethod
    def register(cls, request: "Request") -> int:
        """Lists ``request`` for as long as it lives, and returns the number it is known by."""
        key = next(cls.numbers)
        cls.requests[key] = request
        return key

    @classmethod
    def call(cls, context: Optional[int], pointer: Optional[int]) -> None:
        """The ``soyokaze_interim_callback_t``: copies the borrowed response out and calls the request's function."""
        request = cls.requests.get(context or 0)
        hook = None if request is None else request.interim
        if hook is None or not pointer:
            return
        try:
            # Borrowed for the call only, so the view frees nothing.
            view = Message.__new__(Message)
            view.native = Handle(pointer, None, "message")
            hook(Response.from_message(view))
        except Exception:
            # An exception cannot cross into C.
            traceback.print_exc()

    # Any: a CFUNCTYPE instance has no type to annotate with. Made once and
    # never freed, so no native request can call into a freed one; it
    # reaches `call` through the class, which is defined by then.
    TRAMPOLINE: ClassVar[Any] = ffi.INTERIM_CALLBACK(lambda context, pointer: InterimHooks.call(context, pointer))

class Request(Payload):
    """An HTTP request, as a handler receives it and a client sends it.

    The Python form of the crate's ``Request``, field for field::

        request = Request(Method.GET, "/search?q=soyokaze").with_header("accept", "text/html")
        request.path()          # "/search"
        request.param("q")      # "soyokaze"
        request.headers["Accept"]

    Plain Python data: it is turned into a :class:`Message` only where it
    crosses into the library (:meth:`Message.from_request`), and back with
    :meth:`from_message`.
    """

    def __init__(self, method: Union["Method", "ExtensionMethod", str], target: str, *, headers: Optional[Union[Headers, Mapping[str, Union[str, bytes]], Iterable[Tuple[str, Union[str, bytes]]]]] = None, body: Body = None, version: Optional["Version"] = None, trailers: Optional[Headers] = None, compression: Optional[Compression] = None) -> None:
        """A request for ``target``, framed as HTTP/1.1 until a connection says otherwise.

        ``method`` is a :class:`Method`, an :class:`ExtensionMethod`, or the
        name of either (any token, exactly as written: RFC 9110 §9.1); a name
        that spells out no method raises :class:`InvalidError`, since the
        crate's ``Request`` always holds one.
        """
        if not isinstance(target, str):
            raise TypeError(f"a target is a str, not {type(target).__name__}")
        if not isinstance(method, (Method, str)):
            raise TypeError(f"a method is a Method or its name, not {type(method).__name__}")
        Payload.checked(body, version, trailers, compression)
        if isinstance(method, str) and not isinstance(method, (Method, ExtensionMethod)):
            parsed = Method.parse(method)
            if parsed is None:
                raise InvalidError(f"{method!r} is not a method")
            method = parsed
        self.method: Union[Method, ExtensionMethod] = method
        self.target: str = target
        self.version: Version = Version.V1_1 if version is None else Version(version)
        self.headers: Headers = headers.copy() if isinstance(headers, Headers) else Headers(headers)
        self.body: Body = body
        self.trailers: Optional[Headers] = trailers
        self.compression: Optional[Compression] = compression
        self.connection_id: Optional[bytes] = None
        self.client: Optional[str] = None
        self.interim: Optional[Callable[["Response"], None]] = None
        """Called with each interim (1xx) response to this request as it
        arrives, ahead of the final one, when a client sends it: the crate's
        ``Request::interim`` holding an ``Interim::hook``. Called on one of
        the library's threads, in the order they arrive; it must not block,
        and an exception it raises is printed and dropped. At most 16 are
        delivered, the ones :meth:`Message.informational` lists too."""
        self.message: Optional[Message] = None
        """The message a server received this request as, when it was; what
        :meth:`send_interim` answers on and what
        :meth:`TrustedProxies.resolve <soyokaze.forwarded.TrustedProxies.resolve>`
        reads the peer from. ``None`` on a request built here."""
        from .tls import Security

        self.security: Security = Security()

    def with_header(self, name: str, value: str) -> "Request":
        """This request with a field added, keeping any already under the name."""
        self.headers.append(name, value)
        return self

    def with_body(self, body: Body) -> "Request":
        """This request with ``body`` as its payload."""
        self.body = body
        return self

    def path(self) -> str:
        """The path the target names, without its query.

        For an origin-form target (``/a/b?c``) this is ``/a/b``; for an
        absolute URL it is the path after the authority, or ``/`` when there
        is none; a ``*`` target answers ``*``; and an authority-form target (a
        ``CONNECT``) answers the empty string. Nothing is percent-decoded.
        """
        target = self.target.partition("#")[0].partition("?")[0]
        if target.startswith("/") or target == "*":
            return target
        scheme, separator, rest = target.partition("://")
        if not separator:
            return ""
        start = rest.find("/")
        return "/" if start < 0 else rest[start:]

    def query(self) -> Optional[str]:
        """The query the target carries, without its ``?``, or ``None``."""
        before, separator, query = self.target.partition("#")[0].partition("?")
        return query if separator else None

    def params(self) -> List[Tuple[str, str]]:
        """The name and value pairs in the query, decoded, in order.

        Read as ``application/x-www-form-urlencoded`` (WHATWG URL §5.1): ``+``
        is a space, ``%XX`` is decoded, a piece without ``=`` has an empty
        value, and every pair is kept; see :meth:`Form.parse
        <soyokaze.codecs.percent.Form.parse>`.
        """
        query = self.query()
        return Form.parse(query) if query else []

    def with_params(self, pairs: Union[Mapping[str, str], Iterable[Tuple[str, str]]]) -> "Request":
        """This request with ``pairs`` added to the query of its target; see :meth:`add_params`."""
        self.add_params(pairs)
        return self

    def add_params(self, pairs: Union[Mapping[str, str], Iterable[Tuple[str, str]]]) -> None:
        """Adds ``pairs`` to the end of the target's query, encoded as
        ``application/x-www-form-urlencoded``, keeping what the query already
        held; see :meth:`Form.extend <soyokaze.codecs.percent.Form.extend>`.
        :meth:`params` reads them back."""
        listed = Request.pairs(pairs)
        if listed:
            self.target = Form.extend(self.target, listed)

    @classmethod
    def pairs(cls, pairs: Union[Mapping[str, str], Iterable[Tuple[str, str]]]) -> List[Tuple[str, str]]:
        """``pairs`` as a list of name and value strings, raising
        :class:`TypeError` for anything else."""
        items = pairs.items() if isinstance(pairs, Mapping) else pairs
        listed: List[Tuple[str, str]] = []
        for item in items:
            if not (isinstance(item, (tuple, list)) and len(item) == 2 and isinstance(item[0], str) and isinstance(item[1], str)):
                raise TypeError(f"a query parameter is a (name, value) pair of strings, not {item!r}")
            listed.append((item[0], item[1]))
        return listed

    def param(self, name: str) -> Optional[str]:
        """The decoded value of the first query parameter called ``name``."""
        return next((value for key, value in self.params() if key == name), None)

    def cookies(self) -> "Cookie":
        """The cookies the request carries, as a :class:`Cookie <cookies.Cookie>`.

        Every ``Cookie`` field is read, in order, since HTTP/2 and HTTP/3
        allow the field to be split. A cookie that is not UTF-8 is left out,
        and the others are kept.
        """
        from .cookies import Cookie

        return Cookie.parse_bytes(b"; ".join(self.headers.get_all_bytes("cookie")))

    def is_websocket(self) -> bool:
        """Whether the request asks to be turned into a WebSocket.

        HTTP/1.1 asks with the RFC 6455 upgrade; HTTP/2 and HTTP/3 with the
        extended ``CONNECT`` of RFC 8441 and RFC 9220; HTTP/1.0 cannot.
        """
        def token(name: str, wanted: str) -> bool:
            return any(Headers.lowercase(part.strip(" \t")) == wanted for value in self.headers.get_all(name) for part in value.split(","))

        if self.version == Version.V1_1:
            return self.method == Method.GET and token("upgrade", "websocket") and token("connection", "upgrade")
        if self.version in (Version.V2_0, Version.V3_0):
            return self.method == Method.CONNECT and self.headers.get(":protocol") == "websocket"
        return False

    @classmethod
    def from_message(cls, message: Message) -> "Request":
        """The request a :class:`Message` carries: the crate's ``Request::try_from``.

        The message is read, not consumed. Raises :class:`InvalidError` when
        it is not a request.
        """
        method = message.method
        if not message.is_request() or method is None:
            raise InvalidError("the message is not a request")
        request = cls(method, message.target or "/", version=message.version, headers=message.headers, body=message.read_body(), trailers=message.trailers, compression=message.compression)
        request.connection_id = message.connection_id
        request.client = message.client
        request.security = message.read_security()
        request.message = message
        return request

    async def send_interim(self, response: "Response", runtime: Optional[Runtime] = None) -> bool:
        """Sends ``response``, an informational (1xx) response other than
        ``101``, ahead of the final one, and waits until it is written: the
        crate's ``Request::send_interim``.

        For ``103 Early Hints`` (RFC 8297) and the like. ``False`` when there
        is nowhere to send it: an HTTP/1.0 request, which cannot carry one
        (RFC 9110 §15.2), and a request that a server did not receive.
        A ``100 Continue`` is sent at most once, and without one the server
        sends it itself when the body is first read; a handler that answers
        without reading the body so never invites it (RFC 9110 §10.1.1).

        Raises :class:`InvalidError` for a status that is not 1xx, or is
        ``101``, and :class:`ClosedError` once the final response is on its
        way.
        """
        if not 100 <= response.status_code <= 199 or response.status_code == 101:
            raise InvalidError("an interim response is a 1xx other than 101")
        message = self.message
        if message is None or message.consumed():
            return False

        runtime = runtime if runtime is not None else Runtime.default()
        owned = Handle(Message.from_response(response).take(), library.soyokaze_message_free, "message")

        def send() -> bool:
            sent, error = ctypes.c_bool(False), Error.out()
            Error.raise_for(library.soyokaze_message_send_interim(runtime.native.current(), message.native.current(), owned.consume(), ctypes.byref(sent), ctypes.byref(error)), error)
            return sent.value

        return await Handle.offload(send, exclusive=message.native, shared=(runtime.native,), owned=(owned,))

    async def form(self, limits: Optional["MultipartLimits"] = None) -> "SubmittedForm":
        """Reads the form the request carries: the crate's ``Request::form``.

        An ``application/x-www-form-urlencoded`` body or a
        ``multipart/form-data`` one (RFC 7578), as ``Content-Type`` says. The
        body is used up. Raises :class:`ProtocolError` for a body that is
        neither or does not parse, and :class:`LimitError
        <soyokaze.errors.LimitError>` past ``limits``.
        """
        from .errors import LimitError
        from .multipart import Form as SubmittedForm, MultipartLimits, MultipartParser

        limits = limits if limits is not None else MultipartLimits()
        content_type = self.headers.get("content-type") or ""
        media = content_type.split(";", 1)[0].strip().lower()

        boundary = None
        if media != SubmittedForm.URLENCODED:
            boundary = MultipartParser.boundary(content_type, "form-data")
            if boundary is None:
                raise ProtocolError("the request body is not a form")

        collected = bytearray()
        while (piece := await self.chunk()) is not None:
            if len(collected) + len(piece) > limits.max_size:
                raise LimitError(f"a form is longer than {limits.max_size}")
            collected += piece

        if boundary is None:
            return SubmittedForm.urlencoded(bytes(collected), limits)
        return SubmittedForm.multipart(boundary, bytes(collected), limits)

    def __repr__(self) -> str:
        return f"Request({self.method.as_str()} {self.target} {self.version})"

class Response(Payload):
    """An HTTP response, as a handler returns it and a client receives it.

    The Python form of the crate's ``Response``, field for field. The
    ready-made responses in :mod:`responses` are subclasses that set the
    ``Content-Type``::

        return PlainTextResponse("not here").with_status_code(404)
        return Response(204)
    """

    def __init__(self, status_code: int, *, headers: Optional[Union[Headers, Mapping[str, Union[str, bytes]], Iterable[Tuple[str, Union[str, bytes]]]]] = None, body: Body = None, version: Optional["Version"] = None, trailers: Optional[Headers] = None, compression: Optional[Compression] = None) -> None:
        """A response with this status code.

        ``compression`` is ``None`` by default, which sends the body as it
        is; :attr:`Compression.AUTO` picks the best coding the request's
        ``Accept-Encoding`` allows.
        """
        if isinstance(status_code, bool) or not isinstance(status_code, int):
            raise TypeError(f"a status code is an int, not {type(status_code).__name__}")
        Payload.checked(body, version, trailers, compression)
        self.status_code: int = status_code
        self.version: Version = Version.V1_1 if version is None else Version(version)
        self.headers: Headers = headers.copy() if isinstance(headers, Headers) else Headers(headers)
        self.body: Body = body
        self.trailers: Optional[Headers] = trailers
        self.compression: Optional[Compression] = compression
        from .tls import Security

        self.security: Security = Security()
        self.informational: List["Response"] = []
        """The interim (1xx) responses received before this one; see :meth:`Message.informational`."""

    def with_status_code(self, status_code: int) -> "Response":
        """This response with another status code."""
        self.status_code = status_code
        return self

    def with_header(self, name: str, value: str) -> "Response":
        """This response with a field added, keeping any already under the name."""
        self.headers.append(name, value)
        return self

    def with_body(self, body: Body) -> "Response":
        """This response with ``body`` as its payload."""
        self.body = body
        return self

    def with_compression(self, compression: Compression) -> "Response":
        """This response with its body to be sent in ``compression``."""
        self.compression = compression
        return self

    def reason(self) -> str:
        """The reason phrase conventionally paired with the status code."""
        return library.soyokaze_status_reason(self.status_code).text() or "Unknown"

    def is_informational(self) -> bool:
        """Whether the status code is 1xx."""
        return 100 <= self.status_code < 200

    def is_success(self) -> bool:
        """Whether the status code is 2xx."""
        return 200 <= self.status_code < 300

    def is_redirection(self) -> bool:
        """Whether the status code is 3xx."""
        return 300 <= self.status_code < 400

    def is_client_error(self) -> bool:
        """Whether the status code is 4xx."""
        return 400 <= self.status_code < 500

    def is_server_error(self) -> bool:
        """Whether the status code is 5xx."""
        return 500 <= self.status_code < 600

    def set_cookie(self, cookie: "SetCookie") -> None:
        """Adds a ``Set-Cookie`` field for a :class:`SetCookie <cookies.SetCookie>`.

        Raises what :meth:`SetCookie.build <cookies.SetCookie.build>` raises
        for a cookie that cannot be written, and adds nothing then.
        """
        self.headers.append("set-cookie", cookie.build())

    def delete_cookie(self, cookie: "SetCookie") -> None:
        """Adds a ``Set-Cookie`` field telling the client to drop the cookie.

        See :meth:`SetCookie.expired <cookies.SetCookie.expired>`.
        """
        self.set_cookie(cookie.expired())

    @classmethod
    def from_message(cls, message: Message) -> "Response":
        """The response a :class:`Message` carries: the crate's ``Response::try_from``.

        The message is read, not consumed. Raises :class:`InvalidError` when
        it is not a response.
        """
        status_code = message.status_code
        if status_code is None:
            raise InvalidError("the message is not a response")
        response = cls(status_code, version=message.version, headers=message.headers, body=message.read_body(), trailers=message.trailers, compression=message.compression)
        response.security = message.read_security()
        response.informational = message.informational()
        return response

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.status_code} {self.version})"
