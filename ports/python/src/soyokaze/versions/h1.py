"""HTTP/1.x.

The wire format on its own: :class:`StartLine`, one :class:`Field`, one
:class:`Chunk`, and :class:`BodyLength` for how a body's length is worked out.
Nothing here touches a connection, so a caller can frame and parse HTTP/1.x
messages without opening one.
"""

import ctypes
import enum

from typing import ClassVar, List, Optional, Tuple, Union

from .. import ffi
from ..errors import Error, Status
from ..ffi import library
from ..types import ExtensionMethod, HeaderCase, Headers, Limits, Message, Method, Version
from ..runtime import Handle

class H1Limits:
    """What one HTTP/1.x connection may spend on the peer's behalf.

    Derived from a :class:`Limits <soyokaze.types.Limits>` when a connection
    is built, so a caller sets these through that rather than here.
    """

    FIELDS: ClassVar[List[str]] = [name for name, kind in ffi.H1Limits._fields_]

    max_message_size: int
    max_message_body_size: int
    max_decompressed_body_size: int
    max_start_line_size: int
    max_headers_size: int
    max_header_count: int
    max_chunk_header_size: int
    inline_body_size: int
    max_concurrent_streams: int
    read_chunk_size: int
    stream_chunk_size: int
    idle_capacity: int
    read_timeout: float
    write_timeout: float
    receive_timeout: float
    send_timeout: float
    min_body_rate: int
    body_rate_grace: float
    zstd_level: int
    brotli_quality: int
    brotli_window: int
    deflate_level: int
    content_codings: bool
    linger_timeout: float

    def __init__(self, **ceilings: Union[int, float]) -> None:
        defaults = library.soyokaze_h1_limits_default()

        for name in self.FIELDS:
            setattr(self, name, getattr(defaults, name))

        for name, value in ceilings.items():
            if name not in self.FIELDS:
                raise TypeError(f"{name!r} is not a limit")
            setattr(self, name, value)

    @classmethod
    def taken(cls, struct: ffi.H1Limits) -> "H1Limits":
        """The :class:`H1Limits` a ``soyokaze_h1_limits_t`` stands for."""
        return cls(**{name: getattr(struct, name) for name in cls.FIELDS})

    @classmethod
    def of(cls, limits: Optional[Limits]) -> "H1Limits":
        """The limits a :class:`Limits <soyokaze.types.Limits>` narrows a connection to."""
        struct = Limits.argument(limits)
        return cls.taken(library.soyokaze_h1_limits_of(Limits.pointer(struct)))

    def __repr__(self) -> str:
        return f"H1Limits(max_message_size={self.max_message_size})"

class Octets:
    """Which octets may appear where in an HTTP/1.x message."""

    TOKEN: ClassVar[int] = library.soyokaze_h1_token()
    """The classification bit for an octet that may appear in a token."""

    FIELD: ClassVar[int] = library.soyokaze_h1_field()
    """The classification bit for an octet that may appear in a field value."""

    TABLE: ClassVar[Optional[bytes]] = library.soyokaze_h1_octet_table().bytes()
    """The 256-entry classification table the parsers walk."""

    @classmethod
    def is_control(cls, byte: int) -> bool:
        """Whether an octet is a control character, which no field may carry."""
        return bool(library.soyokaze_h1_is_control(byte))

    @classmethod
    def is_token(cls, text: Union[str, bytes]) -> bool:
        """Whether every octet may appear in a token."""
        encoded = ffi.Library.encoded(text)
        return bool(library.soyokaze_h1_is_token(encoded, len(encoded)))

    @classmethod
    def is_token_bytes(cls, text: Union[str, bytes]) -> bool:
        """Whether every octet may appear in a token. The same as :meth:`is_token`."""
        return cls.is_token(text)

class Persistence:
    """Whether a connection survives the message on it."""

    @classmethod
    def keep_alive(cls, headers: Optional[Headers], version: Version) -> bool:
        """Whether a message may be followed by another on the same connection.

        A ``close`` token in ``Connection`` ends it whatever the version says.
        Otherwise HTTP/1.0 needs an explicit ``keep-alive`` to stay up, and
        every later version stays up by default. ``version`` has no default,
        as in the crate, since the answer turns on it.
        """
        if headers is None:
            return bool(library.soyokaze_h1_keep_alive(None, int(version)))
        native = headers.build()
        try:
            return bool(library.soyokaze_h1_keep_alive(native.peek(), int(version)))
        finally:
            native.release()

class StartLine:
    """The first line of a request or a response."""

    @classmethod
    def encode(cls, message: Message) -> str:
        """The start line a message opens with."""
        return library.soyokaze_h1_start_line_encode(message.handle).take().decode()

    @classmethod
    def parse(cls, line: Union[str, bytes]) -> Message:
        """A message with the start line read in and nothing else filled in."""
        encoded = ffi.Library.encoded(line)
        out, error = ctypes.c_void_p(), Error.out()
        Error.raise_for(library.soyokaze_h1_start_line_parse(encoded, len(encoded), ctypes.byref(out), ctypes.byref(error)), error)
        return Message.adopt(out)

    @classmethod
    def parse_bytes(cls, line: Union[str, bytes]) -> Message:
        """As :meth:`parse`, taking octets."""
        return cls.parse(line)

    @classmethod
    def error_status(cls, line: Union[str, bytes]) -> int:
        """The status code a malformed start line is answered with.

        A method longer than any this end implements earns ``501``, a
        version it will not speak ``505``, and everything else ``400``, a
        method that is not a token included.
        """
        encoded = ffi.Library.encoded(line)
        return int(library.soyokaze_h1_start_line_error_status(encoded, len(encoded)))

    @classmethod
    def error_status_bytes(cls, line: Union[str, bytes]) -> int:
        """As :meth:`error_status`, taking octets."""
        return cls.error_status(line)

    @classmethod
    def version(cls, text: Union[str, bytes]) -> Version:
        """The version an ``HTTP/x.y`` token names."""
        encoded = ffi.Library.encoded(text)
        out, error = ctypes.c_int32(), Error.out()
        Error.raise_for(library.soyokaze_h1_version_parse(encoded, len(encoded), ctypes.byref(out), ctypes.byref(error)), error)
        return Version(out.value)

class Field:
    """One field line, and the block of them a message carries."""

    @classmethod
    def encode(cls, name: Union[str, bytes], value: Union[str, bytes], case: HeaderCase) -> bytes:
        """One field line, terminator included, its name written in ``case``
        and its value exactly as given."""
        encoded_name, encoded_value = ffi.Library.encoded(name), ffi.Library.encoded(value)
        return library.soyokaze_h1_field_encode(encoded_name, len(encoded_name), encoded_value, len(encoded_value), int(case)).take()

    @classmethod
    def encode_all(cls, headers: Headers, case: HeaderCase) -> bytes:
        """A whole field section, one line per field, names written in
        ``case`` and values exactly as held."""
        native = headers.build()
        try:
            return library.soyokaze_h1_field_encode_all(native.peek(), int(case)).take()
        finally:
            native.release()

    @classmethod
    def size(cls, headers: Headers) -> int:
        """How many octets a field section costs against the headers ceiling."""
        native = headers.build()
        try:
            return int(library.soyokaze_h1_field_size(native.peek()))
        finally:
            native.release()

    @classmethod
    def parse(cls, line: Union[str, bytes]) -> Tuple[str, str]:
        """One field line, as a ``(name, value)`` pair."""
        encoded = ffi.Library.encoded(line)
        name, value, error = ffi.Buffer(), ffi.Buffer(), Error.out()
        Error.raise_for(library.soyokaze_h1_field_parse(encoded, len(encoded), ctypes.byref(name), ctypes.byref(value), ctypes.byref(error)), error)
        return name.take().decode(), value.take().decode()

    @classmethod
    def parse_bytes(cls, line: Union[str, bytes]) -> Tuple[str, bytes]:
        """As :meth:`parse`, taking octets and handing the value back exactly
        as it was, ``obs-text`` included (RFC 9110 §5.5)."""
        encoded = ffi.Library.encoded(line)
        name, value, error = ffi.Buffer(), ffi.Buffer(), Error.out()
        Error.raise_for(library.soyokaze_h1_field_parse(encoded, len(encoded), ctypes.byref(name), ctypes.byref(value), ctypes.byref(error)), error)
        return name.take().decode(), value.take()

    @classmethod
    def parse_block(cls, block: Union[str, bytes], max_count: int) -> Headers:
        """A whole field block, as a :class:`Headers <soyokaze.types.Headers>`.

        The block is the octets between the start line and the empty line that
        ends the section, the terminator not included. ``max_count`` is how
        many fields the section may hold — a section with more is refused, so a
        peer cannot spend this end's memory a field at a time.
        """
        encoded = ffi.Library.encoded(block)
        out, error = ctypes.c_void_p(), Error.out()
        Error.raise_for(library.soyokaze_h1_field_parse_block(encoded, len(encoded), max_count, ctypes.byref(out), ctypes.byref(error)), error)
        native = Handle(out.value, library.soyokaze_headers_free, "headers")
        try:
            return Headers.read(native.peek())
        finally:
            native.release()

    @classmethod
    def block_end(cls, data: Union[str, bytes], searched: int) -> Tuple[int, Optional[int], Optional[int]]:
        """Where a field block ends, if it has.

        Returns ``(searched, fields_end, section_end)``: how far this call
        looked, where the field lines stop, and where the section as a whole
        ends with the blank line included. The last two are ``None`` while the
        section is still incomplete. Start ``searched`` at zero and feed the
        returned one back, so repeated calls stay linear — the crate's
        ``&mut usize``, returned rather than written through.
        """
        encoded = ffi.Library.encoded(data)
        looked = ctypes.c_size_t(searched)
        fields_end, section_end = ctypes.c_size_t(), ctypes.c_size_t()
        found = library.soyokaze_h1_field_block_end(encoded, len(encoded), ctypes.byref(looked), ctypes.byref(fields_end), ctypes.byref(section_end))
        if not found:
            return looked.value, None, None
        return looked.value, fields_end.value, section_end.value

class Chunk:
    """One chunk of a chunked body."""

    @classmethod
    def encode(cls, data: Union[str, bytes]) -> bytes:
        """One chunk, header and terminator included."""
        encoded = ffi.Library.encoded(data)
        return library.soyokaze_h1_chunk_encode(encoded, len(encoded)).take()

    @classmethod
    def parse_size(cls, data: Union[str, bytes]) -> Optional[Tuple[int, int]]:
        """The chunk header, as ``(size, read)``, or ``None`` while incomplete."""
        encoded = ffi.Library.encoded(data)
        size, read, error = ctypes.c_size_t(), ctypes.c_size_t(), Error.out()
        status = library.soyokaze_h1_chunk_parse_size(encoded, len(encoded), ctypes.byref(size), ctypes.byref(read), ctypes.byref(error))
        if Status(status) == Status.CLOSED:
            return None
        Error.raise_for(status, error)
        return size.value, read.value

    @classmethod
    def decode(cls, data: Union[str, bytes]) -> Tuple[int, int, int]:
        """One whole chunk, as ``(read, start, end)``."""
        encoded = ffi.Library.encoded(data)
        start, end, read, error = ctypes.c_size_t(), ctypes.c_size_t(), ctypes.c_size_t(), Error.out()
        Error.raise_for(library.soyokaze_h1_chunk_decode(encoded, len(encoded), ctypes.byref(start), ctypes.byref(end), ctypes.byref(read), ctypes.byref(error)), error)
        return read.value, start.value, end.value

class BodyLength:
    """How the length of a message body is determined: the crate's ``BodyLength``.

    The crate's enum carries its data in the ``Fixed`` variant; here the
    variant is :attr:`kind`, one of :class:`BodyLength.Kind`, and
    :attr:`length` is the octet count for :attr:`Kind.FIXED` and zero
    otherwise. Two values are equal when both agree, as the crate's are.
    """

    class Kind(enum.IntEnum):
        """Which variant of the crate's ``BodyLength`` a value is."""

        NONE = 0
        """There is no body."""

        CHUNKED = 1
        """The body is chunked, and ends at a zero-length chunk."""

        FIXED = 2
        """The body is exactly :attr:`BodyLength.length` octets."""

        CLOSE = 3
        """The body ends when the connection closes."""

    CHUNKED: ClassVar[str] = "chunked"
    """The one transfer coding that frames a body rather than coding it."""

    kind: "BodyLength.Kind"
    length: int

    def __init__(self, kind: "BodyLength.Kind", length: int = 0) -> None:
        self.kind = BodyLength.Kind(kind)
        self.length = length

    @classmethod
    def of(cls, message: Message, method: Optional[Union[Method, ExtensionMethod]]) -> "BodyLength":
        """How a message's body is framed.

        ``method`` is the method of the request a response answers, which some
        responses need in order to be framed at all: a response to ``HEAD`` has
        no body however it is labelled, and a successful response to
        ``CONNECT`` is followed by tunnelled octets rather than a body. Pass
        ``None`` for a request.
        """
        kind, length, error = ctypes.c_int32(), ctypes.c_uint64(), Error.out()
        Error.raise_for(
            library.soyokaze_h1_body_length(message.handle, -1 if method is None else Method.code(method), ctypes.byref(kind), ctypes.byref(length), ctypes.byref(error)),
            error,
        )
        return cls(BodyLength.Kind(kind.value), length.value)

    @classmethod
    def content_length(cls, value: Union[str, bytes]) -> int:
        """A ``Content-Length`` field value as a number."""
        encoded = ffi.Library.encoded(value)
        out, error = ctypes.c_uint64(), Error.out()
        Error.raise_for(library.soyokaze_h1_content_length(encoded, len(encoded), ctypes.byref(out), ctypes.byref(error)), error)
        return out.value

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, BodyLength):
            return NotImplemented
        return (self.kind, self.length) == (other.kind, other.length)

    def __hash__(self) -> int:
        return hash((self.kind, self.length))

    def __repr__(self) -> str:
        if self.kind == BodyLength.Kind.FIXED:
            return f"BodyLength(FIXED, {self.length})"
        return f"BodyLength({self.kind.name})"

class Number:
    """How numbers are written into an HTTP/1.x message."""

    @classmethod
    def decimal(cls, value: int) -> bytes:
        """A decimal number, as it is written into a ``Content-Length``."""
        return library.soyokaze_h1_decimal(value).take()

    @classmethod
    def hexadecimal(cls, value: int) -> bytes:
        """A hexadecimal number, as it is written into a chunk header."""
        return library.soyokaze_h1_hexadecimal(value).take()
