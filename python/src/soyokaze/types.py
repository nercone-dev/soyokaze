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
import urllib.parse

import asyncio
import json
import threading
import traceback

from typing import TYPE_CHECKING, Any, AsyncIterable, AsyncIterator, BinaryIO, Callable, ClassVar, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple, TypeAlias, TypeVar, Union, cast

from . import ffi
from .errors import ClosedError, Error, InvalidError, ProtocolError
from .ffi import library
from .codecs.compression import Compression
from .runtime import Handle, Runtime, offload

if TYPE_CHECKING:
    # These modules import this one, so they are imported for type checking only.
    from .cookies import Cookie, SetCookie
    from .finalizer import DateCache
    from .hsts import HSTSPolicy
    from .tls import Security

T = TypeVar("T")

class Version(enum.IntEnum):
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

    def __str__(self) -> str:
        return self.as_str()

class Method(enum.IntEnum):
    """A request method."""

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
    def parse(cls, name: Union[str, bytes]) -> Optional["Method"]:
        """The method a name spells out, or ``None``."""
        name = ffi.Library.encoded(name)
        method = library.soyokaze_method_parse(name, len(name))
        return None if method < 0 else cls(method)

    def is_safe(self) -> bool:
        """Whether the method is read-only, so that issuing it changes nothing."""
        return library.soyokaze_method_is_safe(int(self))

    def is_idempotent(self) -> bool:
        """Whether repeating the method has the same effect as issuing it once."""
        return library.soyokaze_method_is_idempotent(int(self))

    def __str__(self) -> str:
        return self.as_str()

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
        buffer = (ctypes.c_uint8 * len(name)).from_buffer_copy(ffi.Library.encoded(name))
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
    :meth:`get`, :meth:`get_all`, :meth:`set`, :meth:`append`,
    :meth:`remove`, :meth:`contains` — and the mapping operators on top.
    Order is preserved, and a name may repeat: HTTP allows several fields with
    the same name, and ``set-cookie`` in particular must never be folded
    together. Names are stored with ASCII letters lowercased and compared
    case-insensitively, as HTTP/2 and HTTP/3 require on the wire.

    A section is plain Python data. It crosses into the library only where a
    call needs it, through :meth:`build`, and comes back through
    :meth:`read`.
    """

    LOWERCASE: Dict[int, int] = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")

    def __init__(self, fields: Optional[Union[Mapping[str, str], Iterable[Tuple[str, str]]]] = None) -> None:
        """A section holding ``fields`` in order, as :meth:`append` adds them.

        ``fields`` is a mapping or an iterable of name and value pairs; none
        makes an empty section.
        """
        self.fields: List[Tuple[str, str]] = []
        if fields is not None:
            self.extend(fields)

    @classmethod
    def lowercase(cls, name: str) -> str:
        """``name`` with its ASCII letters lowercased, and nothing else touched."""
        return name.translate(cls.LOWERCASE)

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
        """The value of the first field with this name, or ``None``."""
        name = self.lowercase(name)
        return next((value for stored, value in self.fields if stored == name), None)

    def get_all(self, name: str) -> List[str]:
        """The values of every field with this name, in order."""
        name = self.lowercase(name)
        return [value for stored, value in self.fields if stored == name]

    def append(self, name: str, value: str) -> None:
        """Adds a field, keeping any field that already carries this name."""
        self.fields.append((self.lowercase(name), value))

    def set(self, name: str, value: str) -> None:
        """Adds a field, dropping every field that already carries this name.

        The new field goes at the end.
        """
        name = self.lowercase(name)
        self.fields = [(stored, kept) for stored, kept in self.fields if stored != name]
        self.fields.append((name, value))

    def remove(self, name: str) -> bool:
        """Drops every field with this name, reporting whether any were there."""
        name = self.lowercase(name)
        kept = [(stored, value) for stored, value in self.fields if stored != name]
        removed = len(kept) != len(self.fields)
        self.fields = kept
        return removed

    def extend(self, fields: Union[Mapping[str, str], Iterable[Tuple[str, str]]]) -> None:
        """Appends these fields in order, as :meth:`append` does."""
        pairs = fields.items() if isinstance(fields, Mapping) else fields
        for name, value in pairs:
            self.append(name, value)

    def iter(self) -> Iterator[Tuple[str, str]]:
        """Every field in order, as name and value pairs."""
        return iter(list(self.fields))

    def copy(self) -> "Headers":
        """A section holding the same fields, which changes independently."""
        return Headers(self.fields)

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
        for name, value in self.fields:
            encoded_name, encoded_value = ffi.Library.encoded(name), ffi.Library.encoded(value)
            if not library.soyokaze_headers_append(handle.peek(), encoded_name, len(encoded_name), encoded_value, len(encoded_value)):
                handle.release()
                raise InvalidError(f"the field {name!r} was refused")
        return handle

    @classmethod
    def read(cls, pointer: int) -> "Headers":
        """The fields of a native section, copied out of it.

        ``pointer`` is borrowed and left as it is; a null reads as an empty
        section.
        """
        headers = cls()
        if pointer:
            count = library.soyokaze_headers_len(pointer)
            headers.fields = [(library.soyokaze_headers_name(pointer, index).text() or "", library.soyokaze_headers_value(pointer, index).text() or "") for index in range(count)]
        return headers

    def __iter__(self) -> Iterator[Tuple[str, str]]:
        return self.iter()

    def __len__(self) -> int:
        return self.len()

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and self.contains(name)

    def __getitem__(self, name: str) -> str:
        """The first value under ``name``; :class:`KeyError` when there is none."""
        value = self.get(name)
        if value is None:
            raise KeyError(name)
        return value

    def __setitem__(self, name: str, value: str) -> None:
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
    def request(cls, method: Method, target: Union[str, bytes], version: Version) -> "Message":
        """A request for ``target``, framed as ``version``."""
        encoded = ffi.Library.encoded(target)
        handle = library.soyokaze_message_request(int(Method(method)), encoded, len(encoded), int(Version(version)))
        if not handle:
            raise InvalidError("the target was refused")
        return cls.adopt(handle)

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
    def method(self) -> Optional[Method]:
        """The request method, or ``None`` on a response."""
        method = library.soyokaze_message_method(self.handle)
        return None if method < 0 else Method(method)

    @method.setter
    def method(self, method: Optional[Method]) -> None:
        library.soyokaze_message_set_method(self.handle, -1 if method is None else int(Method(method)))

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

    def opens_tunnel(self, method: Optional[Method] = None) -> bool:
        """Whether the message opens a tunnel rather than carrying a body.

        ``method`` is the request method a response is being read against, and
        is ignored on a request.
        """
        return library.soyokaze_message_opens_tunnel(self.handle, -1 if method is None else int(Method(method)))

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

    def compress(self, accepted: Optional[Compression] = None) -> None:
        """Codes the body in :attr:`compression`.

        ``accepted`` is the coding the exchange permits, which is what
        :attr:`Compression.AUTO` settles on; ``None`` permits none, so an
        automatic coding sends the body as it stands. The body must already be
        in memory — see :meth:`materialize`.
        """
        error = Error.out()
        status = library.soyokaze_message_compress(self.handle, -1 if accepted is None else int(accepted), ctypes.byref(error))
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
    def headers(self) -> Headers:
        """A copy of the message's field section.

        Changing the copy leaves the message as it is; assign it back, or use
        :meth:`append_header`, :meth:`set_header` and :meth:`remove_header`,
        to change the message itself.
        """
        return Headers.read(library.soyokaze_message_headers(self.handle))

    @headers.setter
    def headers(self, headers: Headers) -> None:
        for name in {name for name, _ in self.headers}:
            self.remove_header(name)
        for name, value in headers:
            self.append_header(name, value)

    def header(self, name: str) -> Optional[str]:
        """The first header value stored under ``name``, or ``None``."""
        encoded = ffi.Library.encoded(name)
        return library.soyokaze_message_header(self.handle, encoded, len(encoded)).text()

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
        if library.soyokaze_message_trailer_count(self.handle) == 0:
            return None
        return Headers.read(library.soyokaze_message_trailers(self.handle))

    @trailers.setter
    def trailers(self, trailers: Optional[Headers]) -> None:
        for name in {name for name, _ in (self.trailers or Headers())}:
            self.remove_trailer(name)
        for name, value in trailers or Headers():
            self.append_trailer(name, value)

    def trailer(self, name: str) -> Optional[str]:
        """The first trailer value stored under ``name``, or ``None``."""
        encoded = ffi.Library.encoded(name)
        return library.soyokaze_message_trailer(self.handle, encoded, len(encoded)).text()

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
        return message

    @classmethod
    def from_response(cls, response: "Response") -> "Message":
        """The message a :class:`Response` makes: the crate's ``Message::from(response)``."""
        message = cls.response(response.status_code, response.version)
        message.fill(response.headers, response.body, response.trailers, response.compression)
        return message

    def fill(self, headers: Headers, body: "Body", trailers: Optional[Headers], compression: Optional[Compression]) -> None:
        """Sets the parts a request and a response have in common."""
        for name, value in headers:
            self.append_header(name, value)
        if body is not None:
            self.set_body(body)
        for name, value in trailers or Headers():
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
        from .tls import Security, TLSCipher, TLSGroup, TLSVersion

        return Security(
            secure=self.secure,
            early_data=self.early_data,
            tls=self.tls,
            tls_version=None if self.tls_version is None else TLSVersion(self.tls_version),
            tls_group=None if self.tls_group is None else TLSGroup(self.tls_group),
            tls_cipher=None if self.tls_cipher is None else TLSCipher(self.tls_cipher),
            quic=self.quic,
            quic_version=self.quic_version,
        )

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
            encoded = bytes(body)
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
            return f"Message({self.method.name} {self.target} {self.version})"
        if self.is_response():
            return f"Message({self.status_code} {self.version})"
        return f"Message({self.version})"

class Limits:
    """What one connection is allowed to spend on the peer's behalf.

    Every attribute is a ceiling and mirrors its namesake in the crate;
    timeouts are in seconds and zero waits forever. Construct one with only
    the ceilings to change: ``Limits(max_header_count=32)``.
    """

    FIELDS: List[str] = [name for name, kind in ffi.Limits._fields_]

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

    def __init__(self, **ceilings: Union[int, float]) -> None:
        defaults = library.soyokaze_limits_default()

        for name in self.FIELDS:
            setattr(self, name, getattr(defaults, name))

        for name, value in ceilings.items():
            if name not in self.FIELDS:
                raise TypeError(f"{name!r} is not a limit")
            setattr(self, name, value)

    def build(self) -> ffi.Limits:
        """The ``soyokaze_limits_t`` this stands for."""
        struct = ffi.Limits()
        for name in self.FIELDS:
            setattr(struct, name, getattr(self, name))
        # Zero means "send at once" here, as in the crate; the ABI reads its
        # own zero as the default, and a negative value as "at once".
        if self.quic_ack_hold <= 0:
            struct.quic_ack_hold = -1.0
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
        await offload(self.blocking_send, data)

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
        self.source: BodySource = source
        self.length: Optional[int] = length
        self.capacity: int = capacity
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

        if hasattr(self.source, "__aiter__"):
            loop = self.loop
            if loop is None:
                sender.abort("an asynchronous source needs the event loop it was made on")
                raise InvalidError("an asynchronous source must be wrapped inside a running event loop")
            asyncio.run_coroutine_threadsafe(self.feed(sender), loop)
        else:
            threading.Thread(target=self.feed_blocking, args=(sender,), name="soyokaze-body", daemon=True).start()

    def pieces(self) -> Iterator[bytes]:
        """The pieces of a source that is not asynchronous."""
        read = getattr(self.source, "read", None)
        if read is not None:
            while True:
                piece = read(self.PIECE)
                if not piece:
                    return
                yield bytes(piece)
        for piece in self.source:  # type: ignore[union-attr]
            yield bytes(piece)

    async def feed(self, sender: BodySender) -> None:
        """Feeds an asynchronous source through ``sender``.

        A source that raises, or a task cancelled part way, aborts the body.
        """
        try:
            async for piece in self.source:  # type: ignore[union-attr]
                await sender.send(bytes(piece))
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
            return b"".join([bytes(piece) async for piece in self.source])  # type: ignore[union-attr]
        return await offload(lambda: b"".join(self.pieces()))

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

    def __init__(self, method: Union["Method", str], target: str, *, headers: Optional[Union[Headers, Mapping[str, str], Iterable[Tuple[str, str]]]] = None, body: Body = None, version: Optional["Version"] = None, trailers: Optional[Headers] = None, compression: Optional[Compression] = None) -> None:
        """A request for ``target``, framed as HTTP/1.1 until a connection says otherwise.

        ``method`` is a :class:`Method` or its name; a name that spells out
        no method raises :class:`InvalidError`, since the crate's ``Request``
        always holds one.
        """
        if isinstance(method, str):
            parsed = Method.parse(method)
            if parsed is None:
                raise InvalidError(f"{method!r} is not a method")
            method = parsed
        self.method: Method = Method(method)
        self.target: str = target
        self.version: Version = Version.V1_1 if version is None else Version(version)
        self.headers: Headers = headers.copy() if isinstance(headers, Headers) else Headers(headers)
        self.body: Body = body
        self.trailers: Optional[Headers] = trailers
        self.compression: Optional[Compression] = compression
        self.connection_id: Optional[bytes] = None
        self.client: Optional[str] = None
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
        value, and every pair is kept.
        """
        query = self.query()
        if not query:
            return []
        pairs = []
        for piece in query.split("&"):
            if not piece:
                continue
            name, _, value = piece.partition("=")
            pairs.append((urllib.parse.unquote(name.replace("+", " ")), urllib.parse.unquote(value.replace("+", " "))))
        return pairs

    def param(self, name: str) -> Optional[str]:
        """The decoded value of the first query parameter called ``name``."""
        return next((value for key, value in self.params() if key == name), None)

    def cookies(self) -> "Cookie":
        """The cookies the request carries, as a :class:`Cookie <cookies.Cookie>`.

        Every ``Cookie`` field is read, in order, since HTTP/2 and HTTP/3
        allow the field to be split.
        """
        from .cookies import Cookie

        return Cookie.parse("; ".join(self.headers.get_all("cookie")))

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
        if not message.is_request():
            raise InvalidError("the message is not a request")
        request = cls(message.method, message.target or "/", version=message.version, headers=message.headers, body=message.read_body(), trailers=message.trailers, compression=message.compression)
        request.connection_id = message.connection_id
        request.client = message.client
        request.security = message.read_security()
        return request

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

    def __init__(self, status_code: int, *, headers: Optional[Union[Headers, Mapping[str, str], Iterable[Tuple[str, str]]]] = None, body: Body = None, version: Optional["Version"] = None, trailers: Optional[Headers] = None, compression: Optional[Compression] = None) -> None:
        """A response with this status code.

        ``compression`` is ``None`` by default, which sends the body as it
        is; :attr:`Compression.AUTO` picks the best coding the request's
        ``Accept-Encoding`` allows.
        """
        self.status_code: int = status_code
        self.version: Version = Version.V1_1 if version is None else Version(version)
        self.headers: Headers = headers.copy() if isinstance(headers, Headers) else Headers(headers)
        self.body: Body = body
        self.trailers: Optional[Headers] = trailers
        self.compression: Optional[Compression] = compression
        from .tls import Security

        self.security: Security = Security()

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
        return response

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.status_code} {self.version})"
