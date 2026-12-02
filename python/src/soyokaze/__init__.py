"""An HTTP/1, HTTP/2 and HTTP/3 library.

Python bindings over the soyokaze shared library, reached through its C ABI
the way any C caller would reach it. The names and the shape are the crate's:
:class:`Request`, :class:`Response` and :class:`Headers`; the ready-made
responses (:class:`TextResponse`, :class:`PlainTextResponse`, :class:`HTMLResponse`,
:class:`MarkdownResponse`, :class:`JSONResponse`, :class:`FileResponse`,
:class:`RedirectResponse`); a :class:`Handler` with ``on_request``,
``accept_websocket`` and ``on_websocket``; a :class:`Server` and a
:class:`Client`; and a :class:`WebSocketConnection` read and written a whole
message at a time. A program reads the same in either language.

Everything that waits on a peer is a coroutine, and everything that only
reads or builds what is already in hand is an ordinary call.

Serve::

    async def hello(request: Request) -> Response:
        return PlainTextResponse(f"Hello from {request.path()}!")

    async def main():
        async with await Server().serve(hello, [Port.TCP(8080)]):
            await asyncio.Event().wait()

Fetch::

    async def main():
        response = await Client().get("https://example.com/")
        print(response.status_code, await response.text())
"""

from typing import Optional

from . import api, codecs, cookies, errors, ffi, finalizer, helpers, hsts, responses, runtime, tls, types, versions, websocket
from .api.client import Client, ClientConfig, ClientLimits, Connection
from .api.cluster import Cluster
from .api.common import VERSIONS
from .api.gate import Gate, Permit
from .api.server import FunctionHandler, Handler, RawSocket, Server, ServerConfig, ServerHandle, ServerLimits
from .errors import ClosedError, Error, InvalidError, IOError, LimitError, ProtocolError, StreamError, TimeoutError, TLSError, VersionError
from .finalizer import DateCache, RequestFinalizer, ResponseFinalizer
from .codecs.compression import Compression
from .cookies import Cookie, CookieJar, CookieLimits, SameSite, SetCookie, StoredCookie
from .hsts import HSTSLimits, HSTSPolicy, HSTSStore
from .types import ALPN, Body, BodyKind, BodySender, BodyStream, NativeBody, HeaderCase, Headers, Limits, Message, Method, Port, PortKind, Request, Response, Role, TransportKind, URL, Version
from .responses import FileResponse, HTMLResponse, JSONResponse, MarkdownResponse, PlainTextResponse, RedirectResponse, Status, TextResponse
from .runtime import Runtime, Threads, offload, resolved
from .tls import ECHConfig, ECHConfigList, ECHKeys, Format, Identity, Security, TLSCipher, TLSConfig, TLSGroup, TLSVersion
from .websocket import CloseCode, Connect, Frame, FrameHead, Handshake, Opcode, Upgrade, WebSocketConnection, WebSocketLimits

version: Optional[str] = ffi.Library.version()
