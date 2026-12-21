"""Ready-made responses, and what every version shares about status codes.

Each class here is a :class:`Response <soyokaze.types.Response>` with its
``Content-Type`` already set, so a handler can answer in a line, and the
result is an ordinary response that can be adjusted further::

    return PlainTextResponse("Hello!")
    return PlainTextResponse("Not Found").with_status_code(404)
    return JSONResponse({"ok": True})
    return RedirectResponse("/new").with_status_code(308)
    return TextResponse("text/csv; charset=utf-8", "a,b\\n1,2\\n")

The names and arguments are the crate's: ``PlainTextResponse::new("Hello!")``
there. Each also takes ``status_code=`` and ``headers=``, which the crate's
do not (see :class:`Labelled`): keyword arguments are how a Python
constructor is adjusted, where the crate chains ``with_status_code`` and
``headers.set`` — which work here too::

    return JSONResponse({"error": "not found"}, status_code=404)
"""

import ctypes
import json
import pathlib

from typing import Any, ClassVar, Iterable, List, Mapping, Optional, Tuple, TypeAlias, Union

from . import ffi
from .ffi import library
from .errors import InvalidError
from .types import Body, Headers, Message, Request, Response
from .runtime import Runtime

HeadersArgument: TypeAlias = Optional[Union[Headers, Mapping[str, Union[str, bytes]], Iterable[Tuple[str, Union[str, bytes]]]]]
"""What a response constructor takes as ``headers``."""

class Status:
    """HTTP status code semantics every version shares."""

    @classmethod
    def reason(cls, status_code: int) -> str:
        """The reason phrase conventionally paired with a status code.

        Unknown codes get ``"Unknown"``.
        """
        return library.soyokaze_status_reason(status_code).text() or "Unknown"

class Labelled(Response):
    """A response labelled with its media type, as the crate's ready-made ones are.

    The base of every ready-made response with a ``Content-Type``. A
    ``Content-Type`` passed in ``headers`` replaces the label rather than
    joining it, since the field carries a single value (RFC 9110 §8.3); every
    other field in ``headers`` is appended. In the crate, which takes no
    ``headers`` here, the same is done with ``response.headers.set``.
    """

    def __init__(self, content_type: str, body: Body, headers: HeadersArgument, status_code: int = 200) -> None:
        super().__init__(status_code, body=body)
        self.headers.append("content-type", content_type)
        Labelled.apply(self, headers, "content-type")

    @staticmethod
    def apply(response: Response, headers: HeadersArgument, labelled: str) -> None:
        """Adds ``headers`` to ``response``, letting them replace the field
        ``labelled`` that the ready-made response set itself.

        A field the response set is one that carries a single value, so the
        caller's own value takes its place; any other field is appended.
        """
        if headers is None:
            return
        fields = headers if isinstance(headers, Headers) else Headers(headers)
        replaced = False
        for name, value in fields.iter_bytes():
            if name.lower() == labelled and not replaced:
                response.headers.set(name, value)
                replaced = True
            else:
                response.headers.append(name, value)

class TextResponse(Labelled):
    """A ``200 OK`` carrying text, labelled with whatever media type it is given.

    What the named text responses below are built on, for text of a type
    none of them names: ``text/csv; charset=utf-8``, say. The crate's
    ``TextResponse::new(content_type, content)``.
    """

    def __init__(self, content_type: str, content: str, *, status_code: int = 200, headers: HeadersArgument = None) -> None:
        if not isinstance(content, str):
            raise TypeError(f"the content of a {type(self).__name__} is a str, not {type(content).__name__}")
        super().__init__(content_type, content, headers, status_code)

class PlainTextResponse(TextResponse):
    """A ``200 OK`` of ``text/plain; charset=utf-8``."""

    CONTENT_TYPE: ClassVar[str] = "text/plain; charset=utf-8"
    """The media type this response is labelled with."""

    def __init__(self, content: str, *, status_code: int = 200, headers: HeadersArgument = None) -> None:
        super().__init__(self.CONTENT_TYPE, content, status_code=status_code, headers=headers)

class HTMLResponse(TextResponse):
    """A ``200 OK`` of ``text/html; charset=utf-8``."""

    CONTENT_TYPE: ClassVar[str] = "text/html; charset=utf-8"
    """The media type this response is labelled with."""

    def __init__(self, content: str, *, status_code: int = 200, headers: HeadersArgument = None) -> None:
        super().__init__(self.CONTENT_TYPE, content, status_code=status_code, headers=headers)

class MarkdownResponse(TextResponse):
    """A ``200 OK`` of ``text/markdown; charset=utf-8``.

    RFC 7763 §2 makes ``charset`` a required parameter of ``text/markdown``.
    """

    CONTENT_TYPE: ClassVar[str] = "text/markdown; charset=utf-8"
    """The media type this response is labelled with."""

    def __init__(self, content: str, *, status_code: int = 200, headers: HeadersArgument = None) -> None:
        super().__init__(self.CONTENT_TYPE, content, status_code=status_code, headers=headers)

class JSONResponse(TextResponse):
    """A ``200 OK`` of ``application/json``.

    ``content`` is serialized with :func:`json.dumps`; text that is already
    JSON is what the crate's ``JSONResponse::new`` takes instead, since the
    crate has no serializer of its own. RFC 8259 §11 defines no ``charset``
    parameter, so none is sent.
    """

    CONTENT_TYPE: ClassVar[str] = "application/json"
    """The media type this response is labelled with."""

    def __init__(self, content: Any, *, status_code: int = 200, headers: HeadersArgument = None) -> None:
        # Any: ``content`` is whatever the caller wants serialized, as json.dumps takes it.
        super().__init__(self.CONTENT_TYPE, json.dumps(content, ensure_ascii=False), status_code=status_code, headers=headers)

class ByteRanges:
    """What a ``Range`` field asks of a representation when several ranges
    may be answered: the crate's ``ByteRanges``, from ``ByteRange::parse_set``.

    ``kind`` is :attr:`SATISFIABLE`, with ``ranges`` the ``(first, last)``
    octet offsets to send, both inclusive, merged where they overlap or
    nearly touch, and in the order the field names them (RFC 9110 §14.6; a
    merged range stands where the earliest it absorbed stood);
    :attr:`UNSATISFIABLE`, for a set none of whose
    ranges asks for octets that exist (answered ``416``); or :attr:`IGNORED`,
    for one to ignore and answer whole (RFC 9110 §14.2).
    :meth:`FileResponse.serve` answers several ranges with
    ``multipart/byteranges`` itself.
    """

    IGNORED: int = 0
    SATISFIABLE: int = 1
    UNSATISFIABLE: int = 2

    def __init__(self, kind: int, ranges: Optional[List[Tuple[int, int]]] = None) -> None:
        self.kind: int = kind
        self.ranges: List[Tuple[int, int]] = list(ranges) if ranges is not None else []

    @classmethod
    def parse_set(cls, value: str, size: int, max: int) -> "ByteRanges":
        """Reads a ``Range`` field value against a representation of ``size``
        octets; a set of more than ``max`` ranges is ignored."""
        if size < 0 or max < 0:
            raise InvalidError("size and max cannot be negative")
        encoded = ffi.Library.encoded(value)
        numbers = (ctypes.c_uint64 * (2 * max or 1))()
        count = ctypes.c_size_t(0)
        kind = library.soyokaze_byte_ranges_parse(encoded, len(encoded), size, max, numbers, ctypes.byref(count))
        if kind != cls.SATISFIABLE:
            return cls(kind)
        return cls(kind, [(numbers[2 * index], numbers[2 * index + 1]) for index in range(count.value)])

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ByteRanges):
            return NotImplemented
        return (self.kind, self.ranges) == (other.kind, other.ranges)

    def __repr__(self) -> str:
        return f"ByteRanges({self.kind}, {self.ranges!r})"

class FileResponse(Labelled):
    """A ``200 OK`` serving a file, typed by its extension.

    The file is not opened here — the body stays a :class:`pathlib.Path`
    until the connection sends it, so a missing or unreadable file surfaces
    then.
    """

    def __init__(self, path: Union[str, pathlib.Path], *, status_code: int = 200, headers: HeadersArgument = None) -> None:
        if not isinstance(path, (str, pathlib.Path)):
            raise TypeError(f"a path is a str or a pathlib.Path, not {type(path).__name__}")
        path = pathlib.Path(path)
        super().__init__(self.content_type(str(path)), path, headers, status_code)

    @classmethod
    async def serve(cls, request: Request, path: Union[str, pathlib.Path], runtime: Optional[Runtime] = None) -> Response:
        """Answers ``request`` with the file at ``path``, the way a static file server does.

        The crate's ``FileResponse::serve``: ``GET`` and ``HEAD`` alone are
        served (``405`` for another :class:`Method`, ``501`` for an
        :class:`ExtensionMethod`); a missing file is ``404`` and an
        unreadable one ``403``; the response carries ``Last-Modified``, a
        strong ``ETag``, ``Accept-Ranges`` and ``Content-Length``; the
        preconditions of RFC 9110 §13 give ``304`` and ``412``; and a single
        byte range gives ``206`` with ``Content-Range``, or ``416``. The file
        is opened here and read a piece at a time as the response is sent, so
        the body is a :class:`NativeBody <soyokaze.types.NativeBody>`.
        """
        message = Message.from_request(request)
        encoded = ffi.Library.encoded(str(path))

        def serve(runtime: int, request: int) -> Message:
            # Wrapped here, on the worker, so a response whose caller was
            # cancelled meanwhile is freed with the wrapper.
            pointer = library.soyokaze_file_response_serve(runtime, request, encoded, len(encoded))
            if not pointer:
                raise InvalidError("the request or the path was refused")
            return Message.adopt(pointer)

        return Response.from_message(await message.offload(serve, runtime))

    @classmethod
    def content_type(cls, path: str) -> str:
        """The media type a path's extension suggests.

        Anything unrecognised becomes ``application/octet-stream``.
        """
        encoded = ffi.Library.encoded(path)
        return library.soyokaze_content_type(encoded, len(encoded)).text() or "application/octet-stream"

class RedirectResponse(Response):
    """A redirect, ``307 Temporary Redirect`` by default, which keeps the method.

    ``301``, ``302``, ``303`` and ``308`` are the other redirect codes (RFC
    9110 §15.4); pass one as ``status_code``. A ``Location`` passed in
    ``headers`` replaces ``location``, since the field carries a single URI
    (RFC 9110 §10.2.2); every other field is appended.
    """

    def __init__(self, location: str, *, status_code: int = 307, headers: HeadersArgument = None) -> None:
        if not isinstance(location, str):
            raise TypeError(f"a location is a str, not {type(location).__name__}")
        super().__init__(status_code)
        self.headers.append("location", location)
        Labelled.apply(self, headers, "location")
