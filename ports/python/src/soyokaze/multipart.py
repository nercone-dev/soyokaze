"""Forms and multipart bodies: the crate's ``multipart`` module.

:class:`Form` reads a submitted HTML form, whether it came as
``application/x-www-form-urlencoded`` or as ``multipart/form-data``
(RFC 7578); :meth:`Request.form <soyokaze.types.Request.form>` reads the one
a request carries. :class:`MultipartParser` reads any ``multipart/*`` body
(RFC 2046 §5.1) a piece at a time, for a body too large to hold, or one
whose parts are wanted as they arrive.

Every reader is held to a :class:`MultipartLimits`, since a form is written
by whoever sends it.
"""

import ctypes

from typing import Iterator, List, Optional, Union

from . import ffi
from .errors import Error, InvalidError
from .ffi import library
from .runtime import Serialized
from .types import Headers

class MultipartLimits:
    """What reading one form or multipart body may spend: the crate's
    ``MultipartLimits``.

    By default at most 128 parts (or URL-encoded fields), 8 KiB of fields
    in one part's header section, 16 MiB in one part and 64 MiB in all.
    """

    def __init__(self, max_parts: Optional[int] = None, max_header_size: Optional[int] = None, max_part_size: Optional[int] = None, max_size: Optional[int] = None) -> None:
        defaults = library.soyokaze_multipart_limits_default()
        self.max_parts: int = defaults.max_parts if max_parts is None else max_parts
        self.max_header_size: int = defaults.max_header_size if max_header_size is None else max_header_size
        self.max_part_size: int = defaults.max_part_size if max_part_size is None else max_part_size
        self.max_size: int = defaults.max_size if max_size is None else max_size
        for name in ("max_parts", "max_header_size", "max_part_size", "max_size"):
            if getattr(self, name) <= 0:
                raise InvalidError(f"{name} must be positive")

    def build(self) -> ffi.MultipartLimits:
        """The ``soyokaze_multipart_limits_t`` this stands for."""
        return ffi.MultipartLimits(self.max_parts, self.max_header_size, self.max_part_size, self.max_size)

    @classmethod
    def argument(cls, limits: Optional["MultipartLimits"]) -> ffi.MultipartLimits:
        """The struct for ``limits``, or the defaults' for ``None``."""
        return (limits if limits is not None else cls()).build()

    def __repr__(self) -> str:
        return f"MultipartLimits(max_parts={self.max_parts}, max_header_size={self.max_header_size}, max_part_size={self.max_part_size}, max_size={self.max_size})"

class FormField:
    """One field of a submitted form: the crate's ``FormField``.

    ``filename`` and ``content_type`` are set only for a part of a
    ``multipart/form-data`` form that carries them; ``value`` is the file's
    content for a file field.
    """

    def __init__(self, name: str, value: bytes, filename: Optional[str] = None, content_type: Optional[str] = None) -> None:
        self.name: str = name
        self.value: bytes = value
        self.filename: Optional[str] = filename
        self.content_type: Optional[str] = content_type

    def text(self) -> Optional[str]:
        """The value as text, when it is UTF-8."""
        try:
            return self.value.decode("utf-8")
        except UnicodeDecodeError:
            return None

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, FormField):
            return NotImplemented
        return (self.name, self.value, self.filename, self.content_type) == (other.name, other.value, other.filename, other.content_type)

    def __repr__(self) -> str:
        return f"FormField({self.name!r}, {len(self.value)} octets, filename={self.filename!r}, content_type={self.content_type!r})"

class Form:
    """The fields of a submitted HTML form, in the order they were sent: the
    crate's ``Form``."""

    URLENCODED: str = "application/x-www-form-urlencoded"
    """The media type of a URL-encoded form."""

    MULTIPART: str = "multipart/form-data"
    """The media type of a multipart form."""

    def __init__(self, fields: Optional[List[FormField]] = None) -> None:
        self.fields: List[FormField] = list(fields) if fields is not None else []

    def get(self, name: str) -> Optional[FormField]:
        """The first field called ``name``."""
        return next((field for field in self.fields if field.name == name), None)

    def get_all(self, name: str) -> List[FormField]:
        """Every field called ``name``."""
        return [field for field in self.fields if field.name == name]

    def text(self, name: str) -> Optional[str]:
        """The first field called ``name``, as text."""
        field = self.get(name)
        return None if field is None else field.text()

    @classmethod
    def adopt(cls, handle: int) -> "Form":
        """The fields of a ``soyokaze_form_t``, copied out; the handle is freed."""
        try:
            fields = []
            for index in range(library.soyokaze_form_count(handle)):
                name = library.soyokaze_form_field(handle, index, 0).text() or ""
                filename = library.soyokaze_form_field(handle, index, 1).text()
                content_type = library.soyokaze_form_field(handle, index, 2).text()
                value = library.soyokaze_form_field(handle, index, 3).bytes() or b""
                fields.append(FormField(name, value, filename, content_type))
            return cls(fields)
        finally:
            library.soyokaze_form_free(handle)

    @classmethod
    def urlencoded(cls, body: Union[str, bytes], limits: Optional[MultipartLimits] = None) -> "Form":
        """Reads an ``application/x-www-form-urlencoded`` body, as the WHATWG
        URL standard's parser does: ``+`` is a space, escapes are decoded, and
        octets that are not UTF-8 become U+FFFD.

        Raises :class:`LimitError <soyokaze.errors.LimitError>` past
        ``limits``.
        """
        data = ffi.Library.encoded(body)
        struct = MultipartLimits.argument(limits)
        out, error = ctypes.c_void_p(), Error.out()
        Error.raise_for(library.soyokaze_form_urlencoded(data, len(data), ctypes.byref(struct), ctypes.byref(out), ctypes.byref(error)), error)
        return cls.adopt(out.value or 0)

    @classmethod
    def multipart(cls, boundary: str, body: bytes, limits: Optional[MultipartLimits] = None) -> "Form":
        """Reads a whole ``multipart/form-data`` body delimited by ``boundary``
        (RFC 7578).

        Raises :class:`ProtocolError <soyokaze.errors.ProtocolError>` for a
        body that does not parse, and :class:`LimitError
        <soyokaze.errors.LimitError>` past ``limits``.
        """
        encoded = ffi.Library.encoded(boundary)
        data = ffi.Library.octets(body)
        struct = MultipartLimits.argument(limits)
        out, error = ctypes.c_void_p(), Error.out()
        Error.raise_for(library.soyokaze_form_multipart(encoded, len(encoded), data, len(data), ctypes.byref(struct), ctypes.byref(out), ctypes.byref(error)), error)
        return cls.adopt(out.value or 0)

    def __iter__(self) -> Iterator[FormField]:
        return iter(self.fields)

    def __len__(self) -> int:
        return len(self.fields)

    def __repr__(self) -> str:
        return f"Form({self.fields!r})"

class MultipartEvent:
    """One thing a :class:`MultipartParser` read: the crate's
    ``MultipartEvent``.

    ``kind`` is one of the class constants. ``headers`` is set for
    :attr:`PART`, ``data`` for :attr:`DATA`.
    """

    PART: int = 1
    """A part begins; ``headers`` holds its fields."""
    DATA: int = 2
    """A piece of the current part's content."""
    PART_END: int = 3
    """The current part ended."""
    END: int = 4
    """The closing delimiter was read: there are no more parts."""

    def __init__(self, kind: int, headers: Optional[Headers] = None, data: bytes = b"") -> None:
        self.kind: int = kind
        self.headers: Optional[Headers] = headers
        self.data: bytes = data

    def __repr__(self) -> str:
        return f"MultipartEvent({self.kind}, headers={self.headers!r}, data={len(self.data)} octets)"

class MultipartParser(Serialized):
    """Reads a ``multipart/*`` body a piece at a time: the crate's
    ``MultipartParser``.

    :meth:`push` what arrives, then take :meth:`next_event` until it answers
    ``None``, which asks for more; :meth:`finish` once the body has ended.
    Content is handed out as it is read, so a part is never held whole.
    """

    def __init__(self, boundary: str, limits: Optional[MultipartLimits] = None) -> None:
        encoded = ffi.Library.encoded(boundary)
        struct = MultipartLimits.argument(limits)
        out, error = ctypes.c_void_p(), Error.out()
        Error.raise_for(library.soyokaze_multipart_parser_new(encoded, len(encoded), ctypes.byref(struct), ctypes.byref(out), ctypes.byref(error)), error)
        self.handle: Optional[int] = out.value

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_multipart_parser_free(self.handle)
            self.handle = None

    @classmethod
    def boundary(cls, content_type: str, subtype: str) -> Optional[str]:
        """The boundary a ``Content-Type`` of ``multipart/<subtype>`` names,
        unquoted, or ``None`` when it is of another type or names none.
        Whether RFC 2046 §5.1.1 allows it is checked when a parser is made
        with it."""
        encoded, wanted = ffi.Library.encoded(content_type), ffi.Library.encoded(subtype)
        found = library.soyokaze_multipart_boundary(encoded, len(encoded), wanted, len(wanted)).take()
        return found.decode() if found else None

    def push(self, data: bytes) -> None:
        """Adds the next octets of the body."""
        octets = ffi.Library.octets(data)
        error = Error.out()
        Error.raise_for(library.soyokaze_multipart_parser_push(self.handle, octets, len(octets), ctypes.byref(error)), error)

    def finish(self) -> None:
        """Says the body has ended; a body cut short raises
        :class:`ProtocolError <soyokaze.errors.ProtocolError>` from
        :meth:`next_event`."""
        error = Error.out()
        Error.raise_for(library.soyokaze_multipart_parser_finish(self.handle, ctypes.byref(error)), error)

    def next_event(self) -> Optional[MultipartEvent]:
        """The next event, or ``None`` until more is pushed."""
        out, error = ffi.MultipartEvent(), Error.out()
        Error.raise_for(library.soyokaze_multipart_parser_next_event(self.handle, ctypes.byref(out), ctypes.byref(error)), error)
        data = out.data.take()
        if out.kind == 0:
            return None
        headers = None
        if out.headers:
            try:
                headers = Headers.read(out.headers)
            finally:
                library.soyokaze_headers_free(out.headers)
        return MultipartEvent(out.kind, headers, data)
