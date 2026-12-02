"""Ready-made responses, and what every version shares about status codes.

Each class here is a :class:`Response <soyokaze.types.Response>` with its
``Content-Type`` already set, so a handler can answer in a line, and the
result is an ordinary response that can be adjusted further::

    return PlainTextResponse("Hello!")
    return PlainTextResponse("Not Found", status_code=404)
    return JSONResponse({"ok": True})
    return RedirectResponse("/new", status_code=308)

The names are the crate's: ``PlainTextResponse::new("Hello!")`` there, with
``with_status_code`` and ``with_header`` where Python takes keyword
arguments (both work here as well).
"""

import json
import pathlib

from typing import Any, Iterable, Mapping, Optional, Tuple, Union

from . import ffi
from .ffi import library
from .errors import InvalidError
from .types import Headers, Message, Request, Response
from .runtime import Runtime

HeadersArgument = Optional[Union[Headers, Mapping[str, str], Iterable[Tuple[str, str]]]]
"""What a response constructor takes as ``headers``."""

class Status:
    """HTTP status code semantics every version shares."""

    @classmethod
    def reason(cls, status_code: int) -> str:
        """The reason phrase conventionally paired with a status code.

        Unknown codes get ``"Unknown"``.
        """
        return library.soyokaze_status_reason(status_code).text() or ""

class Labelled(Response):
    """A response that names its media type unless the caller already did.

    The base of every ready-made response with a ``Content-Type``. A
    ``Content-Type`` passed in ``headers`` wins, since the field may appear
    only once (RFC 9110 §5.3, §8.3).
    """

    def label(self, content_type: str) -> None:
        """Sets ``Content-Type`` to ``content_type`` when ``headers`` named none."""
        if not self.headers.contains("content-type"):
            self.headers.set("content-type", content_type)

class PlainTextResponse(Labelled):
    """A ``200 OK`` of ``text/plain; charset=utf-8``."""

    CONTENT_TYPE: str = "text/plain; charset=utf-8"

    def __init__(self, content: str, status_code: int = 200, *, headers: HeadersArgument = None) -> None:
        super().__init__(status_code, headers=headers, body=content)
        self.label(self.CONTENT_TYPE)

class HTMLResponse(Labelled):
    """A ``200 OK`` of ``text/html; charset=utf-8``."""

    CONTENT_TYPE: str = "text/html; charset=utf-8"

    def __init__(self, content: str, status_code: int = 200, *, headers: HeadersArgument = None) -> None:
        super().__init__(status_code, headers=headers, body=content)
        self.label(self.CONTENT_TYPE)

class MarkdownResponse(Labelled):
    """A ``200 OK`` of ``text/markdown; charset=utf-8``.

    RFC 7763 §2 makes ``charset`` a required parameter of ``text/markdown``.
    """

    CONTENT_TYPE: str = "text/markdown; charset=utf-8"

    def __init__(self, content: str, status_code: int = 200, *, headers: HeadersArgument = None) -> None:
        super().__init__(status_code, headers=headers, body=content)
        self.label(self.CONTENT_TYPE)

class JSONResponse(Labelled):
    """A ``200 OK`` of ``application/json``.

    ``content`` is serialized with :func:`json.dumps`; text that is already
    JSON is what the crate's ``JSONResponse::new`` takes instead, since the
    crate has no serializer of its own. RFC 8259 §11 defines no ``charset``
    parameter, so none is sent.
    """

    CONTENT_TYPE: str = "application/json"

    def __init__(self, content: Any, status_code: int = 200, *, headers: HeadersArgument = None) -> None:
        # Any: ``content`` is whatever the caller wants serialized, as json.dumps takes it.
        super().__init__(status_code, headers=headers, body=json.dumps(content, ensure_ascii=False))
        self.label(self.CONTENT_TYPE)

class FileResponse(Labelled):
    """A ``200 OK`` serving a file, typed by its extension.

    The file is not opened here — the body stays a :class:`pathlib.Path`
    until the connection sends it, so a missing or unreadable file surfaces
    then.
    """

    def __init__(self, path: Union[str, pathlib.Path], status_code: int = 200, *, headers: HeadersArgument = None) -> None:
        path = pathlib.Path(path)
        super().__init__(status_code, headers=headers, body=path)
        self.label(self.content_type(str(path)))

    @classmethod
    async def serve(cls, request: Request, path: Union[str, pathlib.Path], runtime: Optional[Runtime] = None) -> Response:
        """Answers ``request`` with the file at ``path``, the way a static file server does.

        The crate's ``FileResponse::serve``: ``GET`` and ``HEAD`` alone are
        served (``405`` otherwise); a missing file is ``404`` and an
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
            return Message(handle=pointer)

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
    9110 §15.4).
    """

    def __init__(self, location: str, status_code: int = 307, *, headers: HeadersArgument = None) -> None:
        super().__init__(status_code, headers=headers)
        self.headers.set("location", location)
