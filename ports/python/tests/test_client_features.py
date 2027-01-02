"""The client's transport, retry, authentication and redirect settings,
through the bindings.

Every server runs on this machine (a kernel-chosen TCP port or a Unix
socket), and every name the resolver is asked for is answered with the
loopback address or refused, so nothing reaches past the machine.
"""

import base64
import ctypes
import os
import pathlib
import tempfile

from typing import Any, List, Optional, Sequence, Tuple

import pytest

import soyokaze
from soyokaze import Client, ClientConfig, Handler, InvalidError, PlainTextResponse, Port, Redirect, Request, Response, RetryPolicy, Server, ServerConfig, ServerHandle
from soyokaze import ffi
from soyokaze.auth import Credentials

async def serve(handler: Any, port: Optional[Port] = None) -> Tuple[Server, ServerHandle]:
    """A server on this machine."""
    server = Server()
    handle = await server.serve(handler, [port if port is not None else Port.TCP(0)])
    return server, handle

# ------------------------------------------------------------------ layout

def test_the_config_structs_have_the_layout_the_header_declares():
    """include/soyokaze.h is the contract; ctypes has to agree with it field for field."""
    assert ctypes.sizeof(ffi.ClientConfig) == 320
    assert ffi.ClientConfig.identity.offset == 128
    assert ffi.ClientConfig.proxy.offset == 152
    assert ffi.ClientConfig.resolver.offset == 192
    assert ffi.ClientConfig.max_tls_sessions.offset == 208
    assert ffi.ClientConfig.retry_statuses.offset == 224
    assert ffi.ClientConfig.credentials.offset == 264
    assert ffi.ClientConfig.expect_timeout.offset == 288
    assert ffi.ClientConfig.redirect_context.offset == 304
    assert ffi.ClientConfig.role.offset == 312
    assert ctypes.sizeof(ffi.ServerConfig) == 232
    assert ffi.ServerConfig.omit_server_header.offset == 224
    assert ffi.ServerConfig.client_auth_roots.offset == 160
    assert ffi.ServerConfig.client_auth_required.offset == 176
    assert ffi.ServerConfig.server_names.offset == 184
    assert ffi.ServerConfig.server_name_count.offset == 192
    assert ffi.ServerConfig.proxy_protocol.offset == 200
    assert ffi.ServerConfig.observer.offset == 208
    assert ctypes.sizeof(ffi.HandlerCallbacks) == 80
    assert ffi.HandlerCallbacks.on_connection.offset == 40
    assert ffi.HandlerCallbacks.accept_udp_proxy.offset == 48
    assert ffi.HandlerCallbacks.on_udp_proxy.offset == 56
    assert ffi.HandlerCallbacks.udp_proxy_template.offset == 64
    assert ctypes.sizeof(ffi.Limits) == 376
    assert ffi.Limits.keepalive_interval.offset == 312
    assert ffi.Limits.keepalive_timeout.offset == 320
    assert ffi.Limits.h2_fair_share.offset == 328
    assert ffi.Limits.max_queued_datagrams.offset == 332
    assert ffi.Limits.max_datagram_size.offset == 336
    assert ffi.Limits.max_capsule_size.offset == 344
    assert ffi.Limits.websocket_deflate.offset == 352
    assert ffi.Limits.websocket_deflate_no_context_takeover.offset == 353
    assert ffi.Limits.h2_initial_window_size.offset == 356
    assert ffi.Limits.h2_max_send_frame_size.offset == 360
    assert ffi.Limits.disable_grease.offset == 364
    assert ffi.Limits.disable_content_codings.offset == 365
    assert ffi.Limits.h1_linger_timeout.offset == 368
    assert ctypes.sizeof(ffi.ServerLimits) == 432
    assert ffi.ServerLimits.backlog.offset == 376
    assert ffi.ServerLimits.worker_stack_size.offset == 416
    assert ffi.ServerLimits.max_pending_handshakes_per_ip.offset == 424
    assert ctypes.sizeof(ffi.H2Limits) == 224
    assert ffi.H2Limits.content_codings.offset == 216
    assert ctypes.sizeof(ffi.H1Limits) == 168
    assert ffi.H1Limits.content_codings.offset == 152
    assert ffi.H1Limits.linger_timeout.offset == 160
    assert ffi.H2Limits.fair_share.offset == 192
    assert ffi.H2Limits.initial_window_size.offset == 196
    assert ffi.H2Limits.max_send_frame_size.offset == 200
    assert ffi.H2Limits.max_requests_per_connection.offset == 208
    assert ctypes.sizeof(ffi.H3Limits) == 216
    assert ffi.H3Limits.max_datagram_size.offset == 200
    assert ffi.H3Limits.max_queued_datagrams.offset == 208
    assert ffi.H3Limits.grease.offset == 212
    assert ffi.H3Limits.content_codings.offset == 213
    assert ctypes.sizeof(ffi.H2Settings) == 40
    assert ffi.H2Settings.no_rfc7540_priorities.offset == 33
    assert ctypes.sizeof(ffi.H3Settings) == 32
    assert ffi.H3Settings.h3_datagram.offset == 25
    assert ctypes.sizeof(ffi.Priority) == 2
    assert ctypes.sizeof(ffi.Observer) == 16
    assert ctypes.sizeof(ffi.NamedIdentity) == 24
    assert ctypes.sizeof(ffi.ServerEvent) == 144
    assert ffi.ServerEvent.method_name.offset == 128
    assert ctypes.sizeof(ffi.ProxyProtocol) == 32
    assert ctypes.sizeof(ffi.MultipartLimits) == 24
    assert ctypes.sizeof(ffi.MultipartEvent) == 40
    assert ctypes.sizeof(ffi.OriginPath) == 32
    assert ctypes.sizeof(ffi.OriginCredentials) == 48

def test_a_config_left_alone_keeps_every_new_field_at_its_default():
    struct = ClientConfig().build()
    assert not struct.identity and not struct.unix_sockets and not struct.credentials
    assert struct.proxy.data is None or not struct.proxy.data
    assert not struct.proxy_from_environment, "the environment is read only when asked to"
    assert not struct.disable_tls_resumption and not struct.disable_alt_svc
    assert struct.max_retries == 0, "nothing is retried unless asked for"
    assert not struct.basic_over_plaintext, "RFC 7617 §4: Basic sends the password in the clear"

    server = ServerConfig().build()
    assert not server.client_auth_roots and not server.client_auth_required

def test_what_cannot_be_honoured_is_refused_when_the_client_is_built():
    with pytest.raises(InvalidError):
        Client(ClientConfig(proxy="ftp://127.0.0.1:21"))
    with pytest.raises(InvalidError):
        ClientConfig(retry=RetryPolicy(max_retries=-1)).build()
    with pytest.raises(InvalidError):
        ServerConfig(client_auth_required=True).build()

def test_a_valid_proxy_and_its_exceptions_are_accepted():
    client = Client(ClientConfig(proxy="socks5h://user:pass@127.0.0.1:1080", no_proxy="localhost, .test"))
    assert client.alternative_count() == 0
    client.clear_alternatives()
    client.network_changed()

# ---------------------------------------------------------------- resolver

async def test_the_resolver_decides_where_a_name_goes():
    asked: List[Tuple[str, int]] = []

    def resolve(host: str, port: int) -> Sequence[str]:
        asked.append((host, port))
        if host != "loopback.test":
            raise LookupError(host)
        return ["127.0.0.1"]

    async def answer(request: Request) -> Response:
        return PlainTextResponse(request.headers.get("host") or "")

    server, handle = await serve(answer)
    try:
        client = Client(ClientConfig(secure=False, resolver=resolve))
        response = await client.get(f"http://loopback.test:{handle.port}/")
        assert response.status_code == 200
        assert await response.text() == f"loopback.test:{handle.port}", "Host stays the name in the URL"
        assert asked == [("loopback.test", handle.port)]

        # A name the resolver refuses fails; nothing falls back to the
        # platform's resolver behind its back.
        with pytest.raises(soyokaze.Error):
            await client.get(f"http://elsewhere.test:{handle.port}/")
    finally:
        await handle.close(5)

# ------------------------------------------------------------- unix socket

async def test_an_origin_mapped_to_a_unix_socket_is_reached_through_it():
    path = pathlib.Path(tempfile.gettempdir(), f"soyokaze-client-{os.getpid()}.sock")
    path.unlink(missing_ok=True)

    async def answer(request: Request) -> Response:
        return PlainTextResponse(f"{request.headers.get('host')} {request.target}")

    server, handle = await serve(answer, Port.UDS(path))
    try:
        client = Client(ClientConfig(secure=False, unix_sockets={"http://api.test": str(path)}))
        response = await client.get("http://api.test/thing?x=1")
        assert await response.text() == "api.test /thing?x=1", "the request names the origin, not the socket"
    finally:
        await handle.close(5)
        path.unlink(missing_ok=True)

# ------------------------------------------------------------------ retry

async def test_a_503_is_retried_and_the_retry_answers():
    """RFC 9110 §15.6.4: 503 is temporary; a GET may be sent again (§9.2.2)."""
    seen: List[str] = []

    async def flaky(request: Request) -> Response:
        seen.append(request.target)
        if len(seen) == 1:
            return Response(503, headers=[("retry-after", "0")])
        return PlainTextResponse("ok")

    server, handle = await serve(flaky)
    try:
        client = Client(ClientConfig(secure=False, retry=RetryPolicy(max_retries=2, backoff=0, max_backoff=0)))
        response = await client.get(f"http://127.0.0.1:{handle.port}/r")
        assert response.status_code == 200
        assert seen == ["/r", "/r"]
    finally:
        await handle.close(5)

async def test_a_post_is_not_retried_unless_asked():
    """RFC 9110 §9.2.2: a non-idempotent request is not repeated automatically."""
    seen: List[str] = []

    async def unavailable(request: Request) -> Response:
        seen.append(str(request.method))
        return Response(503)

    server, handle = await serve(unavailable)
    try:
        client = Client(ClientConfig(secure=False, retry=RetryPolicy(max_retries=2, backoff=0, max_backoff=0)))
        response = await client.post(f"http://127.0.0.1:{handle.port}/", b"once")
        assert response.status_code == 503
        assert len(seen) == 1
    finally:
        await handle.close(5)

# ----------------------------------------------------------- authentication

def challenging(expected: str) -> Any:
    async def answer(request: Request) -> Response:
        if request.headers.get("authorization") != expected:
            return Response(401, headers=[("www-authenticate", 'Basic realm="test", charset="UTF-8"')])
        return PlainTextResponse("in")
    return answer

async def test_a_basic_challenge_is_answered_with_the_origins_credentials():
    """RFC 7617 §2: the credentials are the Base64 of user-id ":" password."""
    expected = "Basic " + base64.b64encode(b"Aladdin:open sesame").decode()
    server, handle = await serve(challenging(expected))
    origin = f"http://127.0.0.1:{handle.port}"
    try:
        client = Client(ClientConfig(secure=False, credentials={origin: Credentials("Aladdin", "open sesame")}, basic_over_plaintext=True))
        response = await client.get(f"{origin}/")
        assert response.status_code == 200
    finally:
        await handle.close(5)

async def test_basic_credentials_do_not_go_over_plaintext_unless_allowed():
    """RFC 7617 §4: Basic is not secure over an unencrypted connection."""
    expected = "Basic " + base64.b64encode(b"Aladdin:open sesame").decode()
    server, handle = await serve(challenging(expected))
    origin = f"http://127.0.0.1:{handle.port}"
    try:
        client = Client(ClientConfig(secure=False, credentials={origin: Credentials("Aladdin", "open sesame")}))
        response = await client.get(f"{origin}/")
        assert response.status_code == 401, "the challenge comes back unanswered"
    finally:
        await handle.close(5)

async def test_credentials_for_another_origin_are_never_sent():
    expected = "Basic " + base64.b64encode(b"Aladdin:open sesame").decode()
    server, handle = await serve(challenging(expected))
    try:
        client = Client(ClientConfig(secure=False, credentials={"http://127.0.0.1:1": Credentials("Aladdin", "open sesame")}, basic_over_plaintext=True))
        response = await client.get(f"http://127.0.0.1:{handle.port}/")
        assert response.status_code == 401
    finally:
        await handle.close(5)

# --------------------------------------------------------------- redirects

async def test_the_redirect_policy_is_asked_before_each_redirect():
    asked: List[Redirect] = []

    async def redirecting(request: Request) -> Response:
        if request.path() == "/old":
            return Response(301, headers=[("location", "/new")])
        return PlainTextResponse(request.target)

    server, handle = await serve(redirecting)
    origin = f"http://127.0.0.1:{handle.port}"
    try:
        refusing = Client(ClientConfig(secure=False, max_redirects=5, redirect_policy=lambda redirect: asked.append(redirect) is not None))
        response = await refusing.get(f"{origin}/old")
        assert response.status_code == 301, "a refused redirect comes back as it came"
        assert len(asked) == 1
        assert (asked[0].origin, asked[0].target, asked[0].status, asked[0].method, asked[0].hop) == (f"{origin}/old", f"{origin}/new", 301, soyokaze.Method.GET, 1)

        following = Client(ClientConfig(secure=False, max_redirects=5, redirect_policy=lambda redirect: True))
        response = await following.get(f"{origin}/old")
        assert response.status_code == 200
        assert await response.text() == "/new"

        def broken(redirect: Redirect) -> bool:
            raise RuntimeError("a policy that fails")

        failing = Client(ClientConfig(secure=False, max_redirects=5, redirect_policy=broken))
        response = await failing.get(f"{origin}/old")
        assert response.status_code == 301, "a policy that raises follows nothing"
    finally:
        await handle.close(5)

# ---------------------------------------------------------------- websocket

async def test_a_websocket_offers_its_subprotocols_and_headers():
    """RFC 6455 §4.1: the client lists the subprotocols it speaks; a server
    that names none leaves the connection with none (§4.2.2)."""
    seen: List[Tuple[Optional[str], Optional[str]]] = []

    class Recording(Handler):
        async def on_request(self, request: Request) -> Response:
            return Response(404)

        def accept_websocket(self, request: Request) -> bool:
            seen.append((request.headers.get("sec-websocket-protocol"), request.headers.get("x-token")))
            return True

        async def on_websocket(self, socket: soyokaze.WebSocketConnection, request: Request) -> None:
            await socket.close(soyokaze.CloseCode.NORMAL, "done")

    server, handle = await serve(Recording())
    try:
        client = Client(ClientConfig(secure=False))
        socket = await client.websocket(f"ws://127.0.0.1:{handle.port}/chat", headers={"x-token": "abc"}, protocols=["chat.v2", "chat"])
        assert seen == [("chat.v2, chat", "abc")]
        assert socket.subprotocol is None
        await socket.close(soyokaze.CloseCode.NORMAL, "")

        with pytest.raises(soyokaze.Error):
            await client.websocket(f"ws://127.0.0.1:{handle.port}/chat", headers={"sec-websocket-key": "forged"})
        with pytest.raises(soyokaze.Error):
            await client.websocket(f"ws://127.0.0.1:{handle.port}/chat", protocols=["not a token"])
    finally:
        await handle.close(5)

# ----------------------------------------------------------- informational

async def test_a_final_response_carries_no_interim_ones_when_none_came():
    async def answer(request: Request) -> Response:
        return PlainTextResponse("ok")

    server, handle = await serve(answer)
    try:
        response = await Client(ClientConfig(secure=False)).get(f"http://127.0.0.1:{handle.port}/")
        assert response.informational == []
        assert response.security.peer_certificate is None, "a plaintext exchange has no certificate"
    finally:
        await handle.close(5)
