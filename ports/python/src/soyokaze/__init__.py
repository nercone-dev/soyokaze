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

from typing import Optional, TypeAlias

from . import altsvc, api, auth, codecs, connectudp, cookies, errors, ffi, finalizer, forwarded, helpers, hsts, multipart, priority, proxy, proxyprotocol, responses, runtime, sse, tls, types, versions, websocket
from .api.client import Client, ClientConfig, ClientLimits, Connection, Redirect, RedirectPolicy, Resolver, RetryPolicy, Tunnel
from .api.cluster import Cluster
from .api.common import VERSIONS
from .api.gate import Gate, Permit
from .api.server import EventKind, FunctionHandler, Handler, RawSocket, Server, ServerConfig, ServerEvent, ServerHandle, ServerLimits, Shutdown
from .forwarded import Forwarded, ForwardedClient, ForwardedElement, ForwardingFields, TrustedProxies
from .priority import Priority
from .connectudp import Capsule, CapsuleProtocol, UDPForwarder, UDPProxyPolicy, UDPProxyRequest, UDPProxySession, UDPTarget, UDPTemplate
from .multipart import Form, FormField, MultipartEvent, MultipartLimits, MultipartParser
from .proxyprotocol import ProxyHeader, ProxyProtocol
from .errors import ClosedError, Error, InvalidError, IOError, LimitError, ProtocolError, StreamError, TimeoutError, TLSError, VersionError
from .finalizer import DateCache, RequestFinalizer, ResponseFinalizer
from .codecs.compression import Compression
from .helpers.octets import Octets
from .helpers.text import Text, Token
from .cookies import BundledSuffixes, Cookie, CookieJar, CookieLimits, SameSite, SetCookie, StoredCookie
from .hsts import HSTSLimits, HSTSPolicy, HSTSStore
from .types import ALPN, Body, BodyKind, BodySender, BodyStream, NativeBody, HeaderCase, Headers, Limits, Message, Method, Port, PortKind, Request, Response, Role, TransportKind, URL, Version
from .responses import ByteRanges, FileResponse, HTMLResponse, JSONResponse, MarkdownResponse, PlainTextResponse, RedirectResponse, Status, TextResponse
from .runtime import Runtime, Threads, offload, resolved
from .tls import ECHConfig, ECHConfigList, ECHKeys, Format, Identity, Security, TLSCipher, TLSConfig, TLSGroup, TLSVersion
from .websocket import CloseCode, Connect, Frame, FrameHead, Handshake, Opcode, Upgrade, WebSocketConnection, WebSocketLimits

AnyConnection: TypeAlias = Connection
"""The crate's ``AnyConnection``: a connection of whichever version was
negotiated, which is what :class:`Connection` already is here. Both names
are the crate's, so both are here."""

version: Optional[str] = ffi.Library.version()

__all__ = [
    "ALPN",
    "AnyConnection",
    "Body",
    "BodyKind",
    "BodySender",
    "BodyStream",
    "BundledSuffixes",
    "ByteRanges",
    "Capsule",
    "CapsuleProtocol",
    "Client",
    "ClientConfig",
    "ClientLimits",
    "CloseCode",
    "ClosedError",
    "Cluster",
    "Compression",
    "Connect",
    "Connection",
    "Cookie",
    "CookieJar",
    "CookieLimits",
    "DateCache",
    "ECHConfig",
    "ECHConfigList",
    "ECHKeys",
    "Error",
    "EventKind",
    "FileResponse",
    "Form",
    "FormField",
    "Format",
    "Forwarded",
    "ForwardedClient",
    "ForwardedElement",
    "ForwardingFields",
    "Frame",
    "FrameHead",
    "FunctionHandler",
    "Gate",
    "HSTSLimits",
    "HSTSPolicy",
    "HSTSStore",
    "HTMLResponse",
    "Handler",
    "Handshake",
    "HeaderCase",
    "Headers",
    "IOError",
    "Identity",
    "InvalidError",
    "JSONResponse",
    "LimitError",
    "Limits",
    "MarkdownResponse",
    "Message",
    "Method",
    "MultipartEvent",
    "MultipartLimits",
    "MultipartParser",
    "NativeBody",
    "Octets",
    "Opcode",
    "Optional",
    "Permit",
    "PlainTextResponse",
    "Port",
    "PortKind",
    "Priority",
    "ProtocolError",
    "ProxyHeader",
    "ProxyProtocol",
    "RawSocket",
    "Redirect",
    "RedirectPolicy",
    "RedirectResponse",
    "Request",
    "RequestFinalizer",
    "Resolver",
    "Response",
    "ResponseFinalizer",
    "RetryPolicy",
    "Role",
    "Runtime",
    "SameSite",
    "Security",
    "Server",
    "ServerConfig",
    "ServerEvent",
    "ServerHandle",
    "ServerLimits",
    "SetCookie",
    "Shutdown",
    "Status",
    "StoredCookie",
    "StreamError",
    "TLSCipher",
    "TLSConfig",
    "TLSError",
    "TLSGroup",
    "TLSVersion",
    "Text",
    "TextResponse",
    "Threads",
    "TimeoutError",
    "Token",
    "TransportKind",
    "TrustedProxies",
    "Tunnel",
    "TypeAlias",
    "UDPForwarder",
    "UDPProxyPolicy",
    "UDPProxyRequest",
    "UDPProxySession",
    "UDPTarget",
    "UDPTemplate",
    "URL",
    "Upgrade",
    "VERSIONS",
    "Version",
    "VersionError",
    "WebSocketConnection",
    "WebSocketLimits",
    "altsvc",
    "api",
    "auth",
    "codecs",
    "connectudp",
    "cookies",
    "errors",
    "ffi",
    "finalizer",
    "forwarded",
    "helpers",
    "hsts",
    "multipart",
    "offload",
    "priority",
    "proxy",
    "proxyprotocol",
    "resolved",
    "responses",
    "runtime",
    "sse",
    "tls",
    "types",
    "version",
    "versions",
    "websocket",
]
