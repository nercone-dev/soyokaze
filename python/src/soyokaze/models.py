"""The types every HTTP version shares.

:class:`Message` is a request or a response, whichever version framed it, and
:class:`URL`, :class:`Version`, :class:`Method` and :class:`Port` are the
pieces around it — the same vocabulary as the crate's ``models`` module.
:class:`Message` also extends with the constructors in :mod:`responses`, the
same way it does in the crate.
"""

import ctypes
import enum
import pathlib

from typing import Any, Callable, Optional

from . import ffi
from .errors import Error, InvalidError
from .ffi import library
from .helpers.compression import Compression
from .responses import ResponseMixin
from .runtime import Handle, Runtime

class Version(enum.IntEnum):
    """An HTTP version."""

    V1_0 = 0
    V1_1 = 1
    V2_0 = 2
    V3_0 = 3

    def alpn(self):
        """The ALPN identifier this version is negotiated under."""
        return library.soyokaze_version_alpn(int(self)).text()

    @classmethod
    def from_alpn(cls, alpn):
        """The version an ALPN identifier names, or ``None``."""
        alpn = ffi.Library.encoded(alpn)
        version = library.soyokaze_version_from_alpn(alpn, len(alpn))
        return None if version < 0 else cls(version)

    def major(self):
        """The major version number."""
        return library.soyokaze_version_major(int(self))

    def transport(self):
        """What this version runs over."""
        return TransportKind(library.soyokaze_version_transport(int(self)))

    def as_str(self):
        """How the version is written out."""
        return library.soyokaze_version_name(int(self)).text()

    @classmethod
    def parse(cls, name):
        """The version a name spells out, or ``None``."""
        name = ffi.Library.encoded(name)
        version = library.soyokaze_version_parse(name, len(name))
        return None if version < 0 else cls(version)

    def __str__(self):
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

    def as_str(self):
        """The method as it is written on the wire."""
        return library.soyokaze_method_name(int(self)).text()

    @classmethod
    def parse(cls, name):
        """The method a name spells out, or ``None``."""
        name = ffi.Library.encoded(name)
        method = library.soyokaze_method_parse(name, len(name))
        return None if method < 0 else cls(method)

    def safe(self):
        """Whether the method is read-only, so that issuing it changes nothing."""
        return library.soyokaze_method_safe(int(self))

    def idempotent(self):
        """Whether repeating the method has the same effect as issuing it once."""
        return library.soyokaze_method_idempotent(int(self))

    def __str__(self):
        return self.as_str()

class Role(enum.IntEnum):
    """What one end of a connection is doing on it."""

    USER_AGENT = 0
    ORIGIN = 1
    PROXY = 2
    GATEWAY = 3
    TUNNEL = 4

    def is_client(self):
        """Whether this role sends requests and reads responses."""
        return library.soyokaze_role_is_client(int(self))

    def is_server(self):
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
    def from_version(cls, version):
        """The casing a version expects: title case for HTTP/1.x, lowercase above."""
        return cls(library.soyokaze_header_case_from_version(int(version)))

    def apply(self, name):
        """The field name in this casing."""
        name = ffi.Library.encoded(name)
        return library.soyokaze_header_case_apply(int(self), name, len(name)).take().decode()

    def apply_in_place(self, name):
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

class ALPN:
    """The protocol identifiers a TLS or QUIC handshake agrees a version on."""

    @classmethod
    def list(cls, versions):
        """The ALPN identifier for each version, in order."""
        return [Version(version).alpn() for version in versions]

    @classmethod
    def wire(cls, versions):
        """The protocol list, each identifier preceded by its length."""
        array = (ctypes.c_int32 * len(versions))(*[int(version) for version in versions])
        return library.soyokaze_alpn_wire(array, len(versions)).take()

    @classmethod
    def select(cls, versions, client):
        """The first identifier a client offered that these versions also offer."""
        array = (ctypes.c_int32 * len(versions))(*[int(version) for version in versions])
        client = ffi.Library.encoded(client)
        return library.soyokaze_alpn_select(array, len(versions), client, len(client)).bytes()

    @classmethod
    def negotiated(cls, alpn, versions):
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

    def __init__(self, kind, number=0, path=None):
        self.kind = PortKind(kind)
        self.number = number
        self.path = path

    @classmethod
    def TCP(cls, number):
        """A TCP port."""
        return cls(PortKind.TCP, number=number)

    @classmethod
    def QUIC(cls, number):
        """A UDP port carrying QUIC."""
        return cls(PortKind.QUIC, number=number)

    @classmethod
    def UDS(cls, path):
        """A Unix domain socket at the given filesystem path."""
        return cls(PortKind.UDS, path=str(path))

    def build(self):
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

    def transport(self):
        """The transport family this port carries."""
        struct = self.build()
        return TransportKind(library.soyokaze_port_transport(ctypes.byref(struct)))

    def carries(self, version):
        """Whether this port can carry a version at all."""
        struct = self.build()
        return library.soyokaze_port_carries(ctypes.byref(struct), int(version))

    def offers(self, versions):
        """Which of ``versions`` this port can carry, in the order given."""
        struct = self.build()
        array = (ctypes.c_int32 * len(versions))(*[int(version) for version in versions])
        out = (ctypes.c_int32 * len(versions))()
        count = library.soyokaze_port_offers(ctypes.byref(struct), array, len(versions), out)
        return [Version(out[index]) for index in range(min(count, len(versions)))]

    @classmethod
    def array(cls, ports):
        """A C array of ``soyokaze_port_t`` and the structs keeping it alive."""
        structs = [port.build() for port in ports]
        array = (ffi.Port * len(structs))(*structs)
        return array, structs

    def __repr__(self):
        if self.kind == PortKind.UDS:
            return f"Port.UDS({self.path!r})"
        return f"Port.{self.kind.name}({self.number})"

class URL:
    """An absolute URL, split into the parts a request needs."""

    @classmethod
    def default_port(cls, scheme):
        """The port a scheme is reached on when the URL does not say."""
        scheme = ffi.Library.encoded(scheme)
        return library.soyokaze_url_default_port(scheme, len(scheme))

    @classmethod
    def authority_of(cls, scheme, host, port):
        """The authority a scheme, host and port spell out.

        The port is left off when it is the scheme's default, which is what an
        origin expects to see in ``Host`` or ``:authority``.
        """
        scheme, host = ffi.Library.encoded(scheme), ffi.Library.encoded(host)
        return library.soyokaze_url_authority_of(scheme, len(scheme), host, len(host), port).take().decode()

    def __init__(self, url):
        """Parses an absolute URL, raising :class:`ProtocolError` when it will not."""
        handle = ctypes.c_void_p()
        error = Error.out()
        text = ffi.Library.encoded(url)
        Error.raise_for(library.soyokaze_url_parse(text, len(text), ctypes.byref(handle), ctypes.byref(error)), error)
        self.handle = handle

    def __del__(self):
        if getattr(self, "handle", None):
            library.soyokaze_url_free(self.handle)
            self.handle = None

    @property
    def scheme(self):
        """The scheme, lowercased."""
        return library.soyokaze_url_scheme(self.handle).text()

    @property
    def host(self):
        """The host, without the brackets an IPv6 literal wears in a URL."""
        return library.soyokaze_url_host(self.handle).text()

    @property
    def target(self):
        """The request target — path, query and fragment — beginning with ``/``."""
        return library.soyokaze_url_target(self.handle).text()

    @property
    def port(self):
        """The port, defaulted from the scheme when the URL omits one."""
        return library.soyokaze_url_port(self.handle)

    def secure(self):
        """Whether the scheme asks for TLS."""
        return library.soyokaze_url_secure(self.handle)

    def authority(self):
        """The authority as it belongs in a ``Host`` field."""
        return library.soyokaze_url_authority(self.handle).take().decode()

    def __repr__(self):
        return f"URL({self.scheme}://{self.authority()}{self.target})"

class Headers:
    """A field section: an ordered list of name and value pairs.

    Order is preserved, and a name may repeat — HTTP allows several fields with
    the same name, and ``set-cookie`` in particular must never be folded
    together. Names are stored lowercase and compared case-insensitively.

    One borrowed from a :class:`Message` belongs to that message: it reaches
    the section through the message on every use, so it follows the message
    rather than outliving it, and raises :class:`InvalidError` once the
    message has been consumed. One built here owns itself.
    """

    @classmethod
    def bit(cls, matched, index):
        """``1 << index`` when ``matched``, and zero otherwise."""
        return library.soyokaze_headers_bit(matched, index)

    @classmethod
    def well_known(cls, name):
        """The presence bit that stands for a well-known field name, or zero.

        A section keeps the bitwise or of these over every field it holds,
        which lets a lookup for one of these names rule itself out without
        walking the list. The name must already be lowercase.
        """
        name = ffi.Library.encoded(name)
        return library.soyokaze_headers_well_known(name, len(name))

    @classmethod
    def named(cls, stored, name):
        """Whether a stored lowercase name is the field ``name`` asks for."""
        stored, name = ffi.Library.encoded(stored), ffi.Library.encoded(name)
        return library.soyokaze_headers_named(stored, len(stored), name, len(name))

    @classmethod
    def with_capacity(cls, fields):
        """An empty section with room for ``fields`` entries."""
        return cls(handle=library.soyokaze_headers_with_capacity(fields), owned=True)

    def __init__(self, handle: Optional[int] = None, owned: Optional[bool] = None, owner: Any = None, section: Optional[Callable[[int], int]] = None) -> None:
        """An empty section, or a view of one the library handed back.

        ``owner`` is whatever the handle is borrowed from — a :class:`Message`,
        usually. A borrowed view holds it so that the thing it points into
        cannot be collected while the view is still alive; without that,
        ``message.headers`` outliving the message it came from would leave a
        handle pointing at freed memory.

        ``section``, given alongside an ``owner``, is the call that finds the
        section in the owner's handle. The view then holds no pointer of its
        own and asks the owner for one on every use, since the owner's handle
        can be consumed — sent, most of all — while the view is still held,
        and a pointer kept from before would point into freed memory.
        """
        self.owned: bool = owned if owned is not None else (handle is None and section is None)
        self.owner: Any = owner
        self.section: Optional[Callable[[int], int]] = section
        self.pointer: Optional[int] = None if section is not None else (handle if handle is not None else library.soyokaze_headers_new())

    @classmethod
    def borrowed(cls, owner: Any, section: Callable[[int], int]) -> "Headers":
        """A view of the section ``section`` finds in ``owner``'s handle."""
        return cls(owned=False, owner=owner, section=section)

    @property
    def handle(self) -> Optional[int]:
        """The section's pointer, found afresh through the owner for a borrowed view."""
        if self.section is not None:
            return self.section(self.owner.handle)
        return self.pointer

    def __del__(self) -> None:
        if getattr(self, "owned", False) and getattr(self, "pointer", None):
            library.soyokaze_headers_free(self.pointer)
        self.pointer = None

    def len(self):
        """How many fields the section holds."""
        return library.soyokaze_headers_len(self.handle)

    def is_empty(self):
        """Whether the section holds nothing."""
        return library.soyokaze_headers_is_empty(self.handle)

    def contains(self, name):
        """Whether the section carries ``name`` at all."""
        name = ffi.Library.encoded(name)
        return library.soyokaze_headers_contains(self.handle, name, len(name))

    def absent(self, name):
        """Whether the section carries no field named ``name``."""
        name = ffi.Library.encoded(name)
        return library.soyokaze_headers_absent(self.handle, name, len(name))

    def get(self, name):
        """The first value stored under ``name``, or ``None``."""
        name = ffi.Library.encoded(name)
        return library.soyokaze_headers_get(self.handle, name, len(name)).text()

    def get_all(self, name):
        """Every value stored under ``name``, in order."""
        encoded = ffi.Library.encoded(name)
        count = library.soyokaze_headers_get_all_count(self.handle, encoded, len(encoded))
        return [library.soyokaze_headers_get_all(self.handle, encoded, len(encoded), index).text() for index in range(count)]

    def append(self, name, value):
        """Adds a field, keeping any already stored under the same name."""
        name, value = ffi.Library.encoded(name), ffi.Library.encoded(value)
        if not library.soyokaze_headers_append(self.handle, name, len(name), value, len(value)):
            raise InvalidError("the field was refused")

    def append_lowercase(self, name, value):
        """Adds a field whose name is already lowercase, skipping the lowercasing.

        A name carrying an uppercase letter is refused with
        :class:`InvalidError`, since no lookup would ever find it.
        """
        name, value = ffi.Library.encoded(name), ffi.Library.encoded(value)
        if not library.soyokaze_headers_append_lowercase(self.handle, name, len(name), value, len(value)):
            raise InvalidError("the field was refused")

    def insert(self, name, value):
        """Adds a field, dropping any already stored under the same name."""
        name, value = ffi.Library.encoded(name), ffi.Library.encoded(value)
        if not library.soyokaze_headers_insert(self.handle, name, len(name), value, len(value)):
            raise InvalidError("the field was refused")

    def remove(self, name):
        """Drops every field stored under ``name``, reporting whether any were there."""
        name = ffi.Library.encoded(name)
        return library.soyokaze_headers_remove(self.handle, name, len(name))

    def fields(self):
        """Every field in order, as name and value pairs."""
        return [
            (library.soyokaze_headers_name(self.handle, index).text(), library.soyokaze_headers_value(self.handle, index).text())
            for index in range(self.len())
        ]

    def iter(self):
        """Every field in order, as name and value pairs."""
        return iter(self.fields())

    def __iter__(self):
        return self.iter()

    def __len__(self):
        return self.len()

    def __contains__(self, name):
        return self.contains(name)

    def __getitem__(self, name):
        return self.get(name)

    def __eq__(self, other):
        if isinstance(other, Headers):
            return self.fields() == other.fields()
        if isinstance(other, list):
            return self.fields() == other
        return NotImplemented

    def __repr__(self):
        return f"Headers({self.fields()!r})"

class Message(ResponseMixin):
    """One HTTP request or response, whichever version framed it.

    Wraps a native message handle and owns it until a call documented as
    consuming the message takes it over — sending it, most of all — after
    which the object is spent: every use raises :class:`InvalidError`.

    While :meth:`body` or :meth:`materialize` is in flight, the message is
    that call's alone, and every other use raises :class:`InvalidError`
    rather than racing it.
    """

    def __init__(self, version: Any = Version.V1_1, handle: Any = None) -> None:
        """An empty message, or a wrapper around an existing native handle."""
        handle = getattr(handle, "value", handle)
        pointer = handle if handle is not None else library.soyokaze_message_new(int(version))
        self.native: Handle = Handle(pointer, library.soyokaze_message_free, "message")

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

    async def offload(self, call: Callable[[int, int], Any], runtime: Optional[Runtime]) -> Any:
        """Awaits ``call`` with the runtime and message pointers, having the message to itself."""
        runtime = runtime if runtime is not None else Runtime.default()
        return await Handle.offload(lambda: call(runtime.native.current(), self.native.current()), exclusive=self.native, shared=(runtime.native,))

    @classmethod
    def request(cls, method, target, version=Version.V1_1):
        """A request for ``target``."""
        encoded = ffi.Library.encoded(target)
        handle = library.soyokaze_message_request(int(Method(method)), encoded, len(encoded), int(version))
        if not handle:
            raise InvalidError("the target was refused")
        return cls(handle=handle)

    @classmethod
    def response(cls, status_code, version=Version.V1_1):
        """A response carrying ``status_code``."""
        return cls(handle=library.soyokaze_message_response(status_code, int(version)))

    @classmethod
    def version_code(cls, version):
        """The wire number for a version, or the default when none was named."""
        return int(Version.V1_1 if version is None else Version(version))

    @classmethod
    def argument(cls, headers, body, version=Version.V1_1):
        """The consumed request handle for a fetch, or ``None`` when both are absent."""
        if headers is None and body is None:
            return None

        message = cls(version)
        for name, value in headers or []:
            message.append_header(name, value)
        if body is not None:
            message.set_body(body)

        return message.take()

    @property
    def version(self):
        """The version that framed this message, or is about to."""
        return Version(library.soyokaze_message_version(self.handle))

    @version.setter
    def version(self, version):
        library.soyokaze_message_set_version(self.handle, int(Version(version)))

    @property
    def method(self):
        """The request method, or ``None`` on a response."""
        method = library.soyokaze_message_method(self.handle)
        return None if method < 0 else Method(method)

    @method.setter
    def method(self, method):
        library.soyokaze_message_set_method(self.handle, -1 if method is None else int(Method(method)))

    @property
    def status_code(self):
        """The status code, or ``None`` on a request."""
        status_code = library.soyokaze_message_status_code(self.handle)
        return None if status_code < 0 else status_code

    @status_code.setter
    def status_code(self, status_code):
        library.soyokaze_message_set_status_code(self.handle, -1 if status_code is None else status_code)

    @property
    def target(self):
        """The request target, or ``None`` on a response."""
        return library.soyokaze_message_target(self.handle).text()

    @target.setter
    def target(self, target):
        encoded = None if target is None else ffi.Library.encoded(target)
        library.soyokaze_message_set_target(self.handle, encoded, 0 if encoded is None else len(encoded))

    def tunneling(self, method=None):
        """Whether the message opens a tunnel rather than carrying a body.

        ``method`` is the request method a response is being read against, and
        is ignored on a request.
        """
        return library.soyokaze_message_tunneling(self.handle, -1 if method is None else int(Method(method)))

    def is_request(self):
        """Whether this message is a request."""
        return library.soyokaze_message_is_request(self.handle)

    def is_response(self):
        """Whether this message is a response."""
        return library.soyokaze_message_is_response(self.handle)

    def is_informational(self):
        """Whether this is a 1xx response, which precedes the real one."""
        return library.soyokaze_message_is_informational(self.handle)

    @property
    def secure(self):
        """Whether the message travelled over a secure transport."""
        return library.soyokaze_message_secure(self.handle)

    @secure.setter
    def secure(self, secure):
        library.soyokaze_message_set_secure(self.handle, secure)

    @property
    def stream_id(self):
        """The stream this message belongs to, for HTTP/2 and HTTP/3."""
        stream_id = library.soyokaze_message_stream_id(self.handle)
        return None if stream_id < 0 else stream_id

    @stream_id.setter
    def stream_id(self, stream_id):
        library.soyokaze_message_set_stream_id(self.handle, -1 if stream_id is None else stream_id)

    @property
    def connection_id(self):
        """The identifier of the connection the message arrived on, if any."""
        return library.soyokaze_message_connection_id(self.handle).bytes()

    @connection_id.setter
    def connection_id(self, connection_id):
        encoded = None if connection_id is None else ffi.Library.encoded(connection_id)
        library.soyokaze_message_set_connection_id(self.handle, encoded, 0 if encoded is None else len(encoded))

    @property
    def client(self):
        """The address the request was received from, and its port, as text.

        ``None`` on a response, on a message you built, and over a Unix socket,
        whose accepted address names nothing.
        """
        client = library.soyokaze_message_client(self.handle).take()
        return None if not client else client.decode()

    @property
    def compression(self):
        """The content coding the body is to go out in, or ``None``.

        Set it before sending to have the body coded on the way out; on a
        message that was received it reads as the coding the connection took
        off the body. This is ``Content-Encoding`` and nothing else:
        ``Transfer-Encoding`` frames a body rather than codes it.
        """
        coding = library.soyokaze_message_compression(self.handle)
        return None if coding < 0 else Compression(coding)

    @compression.setter
    def compression(self, compression):
        library.soyokaze_message_set_compression(self.handle, -1 if compression is None else int(compression))

    def compressed(self):
        """Whether the body is currently carried compressed.

        Judged from ``Content-Encoding`` alone. A body the library decoded has
        had the field taken off it, so a message that still carries one is
        still coded — including in a coding the library does not implement.
        """
        return library.soyokaze_message_compressed(self.handle)

    def accepted(self):
        """The best coding this message's ``Accept-Encoding`` permits."""
        coding = library.soyokaze_message_accepted(self.handle)
        return None if coding < 0 else Compression(coding)

    async def materialize(self, runtime=None):
        """Reads a body that is still a file into memory, so it can be coded.

        Every other body is left alone and nothing is read.
        """
        error = Error.out()
        status = await self.offload(lambda runtime, message: library.soyokaze_message_materialize(message, runtime, ctypes.byref(error)), runtime)
        Error.raise_for(status, error)

    def compress(self, accepted=None):
        """Codes the body in :attr:`compression`.

        ``accepted`` is the coding the exchange permits, which is what
        :attr:`Compression.AUTO` settles on; ``None`` permits none, so an
        automatic coding sends the body as it stands. The body must already be
        in memory — see :meth:`materialize`.
        """
        error = Error.out()
        status = library.soyokaze_message_compress(self.handle, -1 if accepted is None else int(accepted), ctypes.byref(error))
        Error.raise_for(status, error)

    def decompress(self, max):
        """Decodes a body that arrived coded, taking ``Content-Encoding`` off it.

        Raises :class:`LimitError` once the decoded body would pass ``max``.
        """
        error = Error.out()
        status = library.soyokaze_message_decompress(self.handle, max, ctypes.byref(error))
        Error.raise_for(status, error)

    @property
    def early_data(self):
        """Whether the request arrived in TLS early data, and so may be a replay."""
        return library.soyokaze_message_early_data(self.handle)

    @property
    def tls(self):
        """Whether the transport underneath was TLS."""
        return library.soyokaze_message_tls(self.handle)

    @property
    def tls_version(self):
        """The negotiated TLS version's wire code, or ``None``."""
        code = library.soyokaze_message_tls_version(self.handle)
        return None if code < 0 else code

    @property
    def tls_group(self):
        """The negotiated TLS named group's wire code, or ``None``."""
        code = library.soyokaze_message_tls_group(self.handle)
        return None if code < 0 else code

    @property
    def tls_cipher(self):
        """The negotiated TLS cipher suite's wire code, or ``None``."""
        code = library.soyokaze_message_tls_cipher(self.handle)
        return None if code < 0 else code

    @property
    def quic(self):
        """Whether the transport underneath was QUIC."""
        return library.soyokaze_message_quic(self.handle)

    @property
    def quic_version(self):
        """The negotiated QUIC version, or ``None``."""
        version = library.soyokaze_message_quic_version(self.handle)
        return None if version < 0 else version

    @property
    def headers(self):
        """The message's field section, borrowed from it.

        Built empty when the message has none yet. The view holds the message,
        so it stays valid for as long as the view itself is held.
        """
        return Headers.borrowed(self, library.soyokaze_message_headers)

    def header(self, name):
        """The first header value stored under ``name``, or ``None``.

        The name is matched case-insensitively; an absent field is ``None``,
        which is not the same as a field that is there and empty.
        """
        encoded = ffi.Library.encoded(name)
        return library.soyokaze_message_header(self.handle, encoded, len(encoded)).text()

    def append_header(self, name, value):
        """Adds a header field, keeping any already stored under the same name."""
        name, value = ffi.Library.encoded(name), ffi.Library.encoded(value)
        if not library.soyokaze_message_append_header(self.handle, name, len(name), value, len(value)):
            raise InvalidError("the field was refused")

    def insert_header(self, name, value):
        """Adds a header field, dropping any already stored under the same name."""
        name, value = ffi.Library.encoded(name), ffi.Library.encoded(value)
        if not library.soyokaze_message_insert_header(self.handle, name, len(name), value, len(value)):
            raise InvalidError("the field was refused")

    def remove_header(self, name):
        """Drops every header field stored under ``name``, reporting whether any were there."""
        encoded = ffi.Library.encoded(name)
        return library.soyokaze_message_remove_header(self.handle, encoded, len(encoded))

    @property
    def trailers(self):
        """The message's trailer section, borrowed from it.

        As :attr:`headers`, for the fields that follow the body.
        """
        return Headers.borrowed(self, library.soyokaze_message_trailers)

    def trailer(self, name):
        """The first trailer value stored under ``name``, or ``None``."""
        encoded = ffi.Library.encoded(name)
        return library.soyokaze_message_trailer(self.handle, encoded, len(encoded)).text()

    def append_trailer(self, name, value):
        """Adds a trailer field, keeping any already stored under the same name."""
        name, value = ffi.Library.encoded(name), ffi.Library.encoded(value)
        if not library.soyokaze_message_append_trailer(self.handle, name, len(name), value, len(value)):
            raise InvalidError("the field was refused")

    def insert_trailer(self, name, value):
        """Adds a trailer field, dropping any already stored under the same name."""
        name, value = ffi.Library.encoded(name), ffi.Library.encoded(value)
        if not library.soyokaze_message_insert_trailer(self.handle, name, len(name), value, len(value)):
            raise InvalidError("the field was refused")

    def remove_trailer(self, name):
        """Drops every trailer field stored under ``name``, reporting whether any were there."""
        encoded = ffi.Library.encoded(name)
        return library.soyokaze_message_remove_trailer(self.handle, encoded, len(encoded))

    def set_body(self, body):
        """Sets the payload from whatever Python value stands for one.

        ``bytes`` become an in-memory data body, ``str`` an in-memory text
        body, and :class:`pathlib.Path` a file read only when the body is
        sent — the three variants of the crate's ``Body``.
        """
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

    def clear_body(self):
        """Drops the payload."""
        library.soyokaze_message_clear_body(self.handle)

    def body_kind(self):
        """Which kind of body the message carries."""
        return BodyKind(library.soyokaze_message_body_kind(self.handle))

    def body_is_empty(self):
        """Whether the body is known to be empty.

        A file that has not been read counts as non-empty, since its length is
        not known until it is.
        """
        return library.soyokaze_message_body_is_empty(self.handle)

    def body_inline(self):
        """The body's octets when they are already in memory, or ``None``."""
        return library.soyokaze_message_body_inline(self.handle).bytes()

    def body_path(self):
        """The path a file body names, or ``None``."""
        return library.soyokaze_message_body_path(self.handle).text()

    def body_len(self):
        """How long the body is, or ``None`` when there is none or it is an unread file."""
        length = library.soyokaze_message_body_len(self.handle)
        return None if length < 0 else length

    async def body(self, runtime=None):
        """The body as octets, reading the file behind it if there is one.

        A body already in memory is handed back without waiting for anything,
        but a file body is read here, so this is awaited either way rather
        than being one call in one case and another in the other. Use
        :meth:`body_inline` where only what is already in hand will do.
        """
        out = ffi.Buffer()
        error = Error.out()
        status = await self.offload(lambda runtime, message: library.soyokaze_message_body(runtime, message, ctypes.byref(out), ctypes.byref(error)), runtime)
        Error.raise_for(status, error)
        return out.take()

    def __repr__(self):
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

    FIELDS = [name for name, kind in ffi.Limits._fields_]

    def __init__(self, **ceilings):
        defaults = library.soyokaze_limits_default()

        for name in self.FIELDS:
            setattr(self, name, getattr(defaults, name))

        for name, value in ceilings.items():
            if name not in self.FIELDS:
                raise TypeError(f"{name!r} is not a limit")
            setattr(self, name, value)

    def build(self):
        """The ``soyokaze_limits_t`` this stands for."""
        struct = ffi.Limits()
        for name in self.FIELDS:
            setattr(struct, name, getattr(self, name))
        return struct

    @classmethod
    def argument(cls, limits):
        """The ``soyokaze_limits_t`` for an optional :class:`Limits`, or ``None``.

        The struct is returned itself rather than by reference, so the caller
        can keep it alive for as long as the call needs it.
        """
        return limits.build() if limits is not None else None

    @classmethod
    def pointer(cls, struct):
        """A pointer to an optional struct from :meth:`argument`."""
        return ctypes.byref(struct) if struct is not None else None
