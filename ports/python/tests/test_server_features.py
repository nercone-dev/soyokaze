"""What a server offers beyond answering requests, checked against the RFCs
that define it: interim responses (RFC 9110 §15.2, RFC 8297), the
100-continue handshake (RFC 9110 §10.1.1), forms (RFC 7578 and the WHATWG
URL standard), ``Forwarded`` (RFC 7239), the PROXY protocol, ``CONNECT``
tunnels (RFC 9110 §9.3.6), multiple ranges (RFC 9110 §14) and the observer.

Every server listens on a kernel-chosen loopback port and is closed by the
test that started it. Where the wire itself is what the RFC speaks of, the
test speaks HTTP/1.1 over a plain socket, so nothing the client does could
hide what the server sent.
"""

import asyncio
import ssl
import threading

from typing import Dict, List, Optional, Tuple

import pytest

import soyokaze

from soyokaze import (
    ByteRanges,
    Client,
    Connection,
    EventKind,
    Form,
    Forwarded,
    ForwardedElement,
    Handler,
    InvalidError,
    LimitError,
    Message,
    Method,
    MultipartEvent,
    MultipartLimits,
    MultipartParser,
    PlainTextResponse,
    Port,
    ProtocolError,
    ProxyHeader,
    ProxyProtocol,
    Request,
    Response,
    Server,
    ServerConfig,
    ServerEvent,
    ServerHandle,
    ForwardingFields,
    TrustedProxies,
    Version,
)
from soyokaze.tls import Identity

async def serve(handler: object, config: Optional[ServerConfig] = None) -> Tuple[Server, ServerHandle]:
    """A server on a kernel-chosen loopback port."""
    server = Server(config)
    handle = await server.serve(handler, [Port.TCP(0)])
    return server, handle

async def exchange(port: int, octets: bytes, until: bytes = b"", wait: float = 5.0) -> bytes:
    """Writes ``octets`` to the server and reads until it closes, or until
    ``until`` has been seen, or ``wait`` seconds pass."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(octets)
        await writer.drain()
        received = b""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + wait
        while not until or until not in received:
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            try:
                piece = await asyncio.wait_for(reader.read(65536), remaining)
            except (asyncio.TimeoutError, ConnectionResetError):
                break
            if not piece:
                break
            received += piece
        return received
    except ConnectionResetError:
        return b""
    finally:
        writer.close()

# ------------------------------------------------------------ interim responses

async def test_an_early_hint_reaches_the_wire_ahead_of_the_final_response():
    # RFC 8297 §2: a 103 carries the fields the final response is expected
    # to carry, and RFC 9110 §15.2 lets any number of 1xx precede the final
    # response on HTTP/1.1.
    sent: List[bool] = []

    async def hint(request: Request) -> Response:
        sent.append(await request.send_interim(Response(103, headers=[("link", "</style.css>; rel=preload; as=style")])))
        return PlainTextResponse("final")

    server, handle = await serve(hint)
    async with handle:
        received = await exchange(handle.port, b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", b"final")

    assert sent == [True]
    head = received.split(b"\r\n\r\n", 1)
    assert head[0].startswith(b"HTTP/1.1 103 "), received
    assert b"link: </style.css>; rel=preload; as=style" in head[0].lower()
    assert received.index(b"HTTP/1.1 103") < received.index(b"HTTP/1.1 200"), "the hint must come before the final response"

async def test_an_http_1_0_request_is_sent_no_interim_response():
    # RFC 9110 §15.2: a server must not send a 1xx to an HTTP/1.0 client.
    sent: List[bool] = []

    async def hint(request: Request) -> Response:
        sent.append(await request.send_interim(Response(103)))
        return PlainTextResponse("final")

    server, handle = await serve(hint)
    async with handle:
        received = await exchange(handle.port, b"GET / HTTP/1.0\r\nHost: a\r\n\r\n", b"final")

    assert sent == [False]
    assert received.startswith(b"HTTP/1.0 200") or received.startswith(b"HTTP/1.1 200"), received
    assert b" 103 " not in received

async def test_only_an_informational_status_other_than_101_is_interim():
    # RFC 9110 §15.2: 101 is the final word on the connection it switches,
    # and anything outside 1xx is a final response.
    request = Request(Method.GET, "/")
    for status in (101, 200, 404):
        with pytest.raises(InvalidError):
            await request.send_interim(Response(status))
    assert await request.send_interim(Response(103)) is False, "a request built here has nowhere to send one"

async def test_a_body_that_is_read_is_invited_with_100_continue():
    # RFC 9110 §10.1.1: a client that sent Expect: 100-continue waits for
    # 100 before the body, and a server that will read the body sends it.
    async def read(request: Request) -> Response:
        return PlainTextResponse((await request.bytes()).decode())

    server, handle = await serve(read)
    async with handle:
        reader, writer = await asyncio.open_connection("127.0.0.1", handle.port)
        try:
            writer.write(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")
            await writer.drain()
            invitation = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            assert invitation.startswith(b"HTTP/1.1 100 "), invitation
            writer.write(b"hello")
            await writer.drain()
            rest = await asyncio.wait_for(reader.read(), 5)
        finally:
            writer.close()

    assert rest.startswith(b"HTTP/1.1 200"), rest
    assert rest.endswith(b"hello")

async def test_a_handler_that_does_not_read_the_body_never_invites_it():
    # RFC 9110 §10.1.1: a server may answer with a final status instead of
    # 100, and then the client need not send the body at all.
    async def refuse(request: Request) -> Response:
        return Response(413)

    server, handle = await serve(refuse)
    async with handle:
        received = await exchange(handle.port, b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 100000\r\nExpect: 100-continue\r\n\r\n", b"\r\n\r\n")

    assert received.startswith(b"HTTP/1.1 413"), received
    assert b" 100 " not in received

# ------------------------------------------------------------------------ forms

def test_a_urlencoded_form_reads_as_the_whatwg_parser_reads_it():
    # WHATWG URL §5.1: "+" is a space, escapes are UTF-8, and a name without
    # "=" has an empty value. Order and repeats are kept.
    form = Form.urlencoded("a=1&b=x+y&a=%E3%81%82&flag")
    assert [(field.name, field.text()) for field in form] == [("a", "1"), ("b", "x y"), ("a", "あ"), ("flag", "")]
    assert form.text("a") == "1"
    assert [field.text() for field in form.get_all("a")] == ["1", "あ"]

def test_a_multipart_form_carries_names_files_and_types():
    # RFC 7578 §4.2: each part names its field in Content-Disposition, and a
    # file's part may add a filename and a Content-Type.
    body = (
        b"--XyZ\r\n"
        b'Content-Disposition: form-data; name="title"\r\n\r\n'
        b"hello\r\n"
        b"--XyZ\r\n"
        b'Content-Disposition: form-data; name="upload"; filename="a.txt"\r\n'
        b"Content-Type: text/plain\r\n\r\n"
        b"line one\r\nline two\r\n"
        b"--XyZ--\r\n"
    )
    form = Form.multipart("XyZ", body)
    assert form.text("title") == "hello"
    upload = form.get("upload")
    assert upload is not None
    assert upload.filename == "a.txt"
    assert upload.content_type == "text/plain"
    assert upload.value == b"line one\r\nline two", "the CRLF before a delimiter belongs to the delimiter (RFC 2046 §5.1.1)"

def test_a_form_past_its_limits_is_refused():
    with pytest.raises(LimitError):
        Form.urlencoded("a=1&b=2&c=3", MultipartLimits(max_parts=2))
    with pytest.raises(LimitError):
        Form.urlencoded("a=" + "x" * 100, MultipartLimits(max_size=10))

def test_a_multipart_body_without_its_closing_delimiter_is_refused():
    # RFC 2046 §5.1.1: the body ends with the close-delimiter.
    with pytest.raises(ProtocolError):
        Form.multipart("XyZ", b'--XyZ\r\nContent-Disposition: form-data; name="a"\r\n\r\n1\r\n')

def test_the_boundary_is_read_from_the_content_type_and_checked_by_the_parser():
    # RFC 2046 §5.1.1: the boundary parameter may be quoted, is 1 to 70
    # characters, and does not end in a space.
    assert MultipartParser.boundary('multipart/form-data; boundary="a b"', "form-data") == "a b"
    assert MultipartParser.boundary("Multipart/Form-Data; Boundary=abc", "form-data") == "abc"
    assert MultipartParser.boundary("multipart/mixed; boundary=abc", "form-data") is None
    assert MultipartParser.boundary("text/plain", "form-data") is None
    for refused in ("", "a" * 71, "trailing ", "semi;colon"):
        with pytest.raises(ProtocolError):
            MultipartParser(refused)
    MultipartParser("a" * 70)

def test_a_multipart_body_parses_the_same_however_it_is_split():
    body = b"preamble\r\n--b\r\nX-A: 1\r\n\r\nfirst\r\n--b\r\n\r\nsecond\r\n--b--\r\nepilogue"
    whole = []
    for size in (1, 2, 7, len(body)):
        parser = MultipartParser("b")
        events: List[Tuple[int, bytes]] = []
        for start in range(0, len(body), size):
            parser.push(body[start : start + size])
            while (event := parser.next_event()) is not None:
                events.append((event.kind, event.data))
        parser.finish()
        while (event := parser.next_event()) is not None:
            events.append((event.kind, event.data))
        content = b"".join(data for kind, data in events if kind == MultipartEvent.DATA)
        kinds = [kind for kind, _ in events if kind != MultipartEvent.DATA]
        whole.append((kinds, content))
    assert all(result == whole[0] for result in whole)
    assert whole[0] == ([MultipartEvent.PART, MultipartEvent.PART_END, MultipartEvent.PART, MultipartEvent.PART_END, MultipartEvent.END], b"firstsecond")

async def test_a_handler_reads_the_form_a_request_carries():
    seen: List[Tuple[Optional[str], Optional[str]]] = []

    async def read(request: Request) -> Response:
        form = await request.form()
        seen.append((form.text("name"), None if form.get("file") is None else form.get("file").filename))
        return PlainTextResponse("ok")

    server, handle = await serve(read)
    async with handle:
        client = Client()
        origin = f"http://127.0.0.1:{handle.port}"
        response = await client.send(Request(Method.POST, f"{origin}/", headers=[("content-type", "application/x-www-form-urlencoded")], body=b"name=soyokaze"))
        assert response.status_code == 200
        body = b'--q\r\nContent-Disposition: form-data; name="file"; filename="f.bin"\r\n\r\n\x00\x01\r\n--q--\r\n'
        response = await client.send(Request(Method.POST, f"{origin}/", headers=[("content-type", "multipart/form-data; boundary=q")], body=body))
        assert response.status_code == 200

    assert seen == [("soyokaze", None), (None, "f.bin")]

async def test_a_body_that_is_not_a_form_is_refused():
    request = Request(Method.POST, "/", headers=[("content-type", "application/json")], body=b"{}")
    with pytest.raises(ProtocolError):
        await request.form()

# ------------------------------------------------------------------- forwarding

def test_a_forwarded_field_reads_as_rfc_7239_writes_it():
    # RFC 7239 §4: elements are comma-separated, pairs semicolon-separated,
    # names case-insensitive, and an IPv6 node is quoted.
    elements = Forwarded.parse('for=192.0.2.60;proto=http;by=203.0.113.43, For="[2001:db8:cafe::17]:4711"')
    assert elements == [ForwardedElement("203.0.113.43", "192.0.2.60", None, "http"), ForwardedElement(None, "[2001:db8:cafe::17]:4711", None, None)]

def test_a_forwarded_field_that_does_not_parse_is_refused():
    for value in ("for", "for=a b", "for=1;for=2", 'for="unterminated'):
        with pytest.raises(ProtocolError):
            Forwarded.parse(value)

def test_only_listed_networks_are_trusted():
    proxies = TrustedProxies(["10.0.0.0/8", "::1"])
    assert proxies.trusts("10.1.2.3")
    assert proxies.trusts("::1")
    assert not proxies.trusts("11.0.0.1")
    assert not proxies.trusts(None), "a Unix socket peer is trusted only when asked for"
    assert TrustedProxies([], unix=True).trusts(None)
    with pytest.raises(Exception):
        TrustedProxies(["not an address"])

async def test_forwarding_fields_count_only_from_a_trusted_peer():
    # RFC 7239 §8.1: the fields can be forged by anyone the server does not
    # trust, so they are read only from a proxy it does.
    seen = []
    trusted = TrustedProxies(["127.0.0.1"], fields=ForwardingFields.FORWARDED)
    untrusted = TrustedProxies(["10.0.0.0/8"], fields=ForwardingFields.FORWARDED)

    async def resolve(request: Request) -> Response:
        seen.append((trusted.resolve(request), untrusted.resolve(request)))
        return PlainTextResponse("ok")

    server, handle = await serve(resolve)
    async with handle:
        await exchange(handle.port, b"GET / HTTP/1.1\r\nHost: a\r\nForwarded: for=192.0.2.60;proto=https;host=example.com\r\nConnection: close\r\n\r\n", b"ok")

    through, direct = seen[0]
    assert (through.address, through.proto, through.host, through.hops) == ("192.0.2.60", "https", "example.com", 1)
    assert (direct.address, direct.proto, direct.host, direct.hops) == ("127.0.0.1", None, None, 0)

async def test_only_the_field_the_proxies_write_is_read():
    # A proxy passes every field but its own through as the client wrote it,
    # so a client's Forwarded must not outrank the proxy's X-Forwarded-For.
    seen = []
    proxies = TrustedProxies(["127.0.0.1"])
    assert proxies.fields == ForwardingFields.X_FORWARDED

    async def resolve(request: Request) -> Response:
        seen.append(proxies.resolve(request))
        return PlainTextResponse("ok")

    server, handle = await serve(resolve)
    async with handle:
        await exchange(handle.port, b"GET / HTTP/1.1\r\nHost: a\r\nForwarded: for=192.0.2.66\r\nX-Forwarded-For: 198.51.100.7\r\nConnection: close\r\n\r\n", b"ok")

    assert (seen[0].address, seen[0].hops) == ("198.51.100.7", 1)

def test_a_request_built_here_has_no_peer_to_resolve():
    with pytest.raises(InvalidError):
        TrustedProxies(["127.0.0.1"]).resolve(Request(Method.GET, "/"))

# --------------------------------------------------------------- PROXY protocol

def test_a_v1_header_reads_as_the_specification_writes_it():
    # PROXY protocol §2.1: "PROXY TCP4 src dst sport dport\r\n".
    parsed = ProxyHeader.parse(b"PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\nGET")
    assert parsed is not None
    header, used = parsed
    assert used == 45
    assert (header.version, header.relayed, header.source, header.destination) == (1, True, "192.0.2.1:56324", "198.51.100.1:443")
    unknown, _ = ProxyHeader.parse(b"PROXY UNKNOWN\r\n") or (None, 0)
    assert unknown is not None and not unknown.relayed

def test_a_v2_header_round_trips_with_its_records():
    # PROXY protocol §2.2: the 12-octet signature, version 2 and PROXY in
    # one octet, the family, the length, then the addresses and the TLVs.
    header = ProxyHeader.new("[2001:db8::1]:56324", "[2001:db8::2]:443")
    header.add_tlv(0x01, b"h2")
    encoded = header.encode(2)
    assert encoded[:12] == b"\r\n\r\n\x00\r\nQUIT\n"
    assert encoded[12] == 0x21, "version 2, command PROXY"
    assert encoded[13] == 0x21, "AF_INET6 over STREAM"
    parsed = ProxyHeader.parse(encoded)
    assert parsed is not None
    again, used = parsed
    assert used == len(encoded)
    assert (again.source, again.destination, again.tlvs()) == ("[2001:db8::1]:56324", "[2001:db8::2]:443", [(0x01, b"h2")])

def test_a_partial_header_asks_for_more_and_a_wrong_one_is_refused():
    assert ProxyHeader.parse(b"PROXY TCP4 192.0.2.1") is None
    assert ProxyHeader.parse(b"\r\n\r\n\x00\r\nQU") is None
    with pytest.raises(ProtocolError):
        ProxyHeader.parse(b"GET / HTTP/1.1\r\n\r\n")
    with pytest.raises(ProtocolError):
        ProxyHeader.parse(b"PROXY TCP4 999.0.2.1 198.51.100.1 56324 443\r\n")

async def test_a_server_takes_the_client_from_a_proxy_header():
    clients: List[Optional[str]] = []

    async def record(request: Request) -> Response:
        clients.append(request.client)
        return PlainTextResponse("ok")

    config = ServerConfig(proxy_protocol=ProxyProtocol(TrustedProxies(["127.0.0.1"])))
    server, handle = await serve(record, config)
    async with handle:
        v1 = await exchange(handle.port, b"PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\nGET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", b"ok")
        v2 = await exchange(handle.port, ProxyHeader.new("192.0.2.2:1000", "198.51.100.1:443").encode(2) + b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", b"ok")
        bare = await exchange(handle.port, b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", wait=2.0)

    assert v1.startswith(b"HTTP/1.1 200") and v2.startswith(b"HTTP/1.1 200")
    assert clients == ["192.0.2.1:56324", "192.0.2.2:1000"]
    assert not bare.startswith(b"HTTP/1.1 200"), "a connection without the header is not served"

async def test_a_server_refuses_a_header_from_a_peer_it_does_not_trust():
    config = ServerConfig(proxy_protocol=ProxyProtocol(TrustedProxies(["10.0.0.0/8"])))
    server, handle = await serve(lambda request: PlainTextResponse("ok"), config)
    async with handle:
        received = await exchange(handle.port, b"PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", wait=2.0)
    assert b"200" not in received

# ---------------------------------------------------------------- byte ranges

def test_several_ranges_are_merged_and_kept_in_order():
    # RFC 9110 §14.1.1 and §14.2: ranges may arrive out of order and overlap;
    # a server may coalesce them. §14.6: the parts SHOULD keep the order the
    # request named them in; a merged range stands where its earliest stood.
    assert ByteRanges.parse_set("bytes=500-599,0-99,50-149", 10_000, 8) == ByteRanges(ByteRanges.SATISFIABLE, [(500, 599), (0, 149)])
    assert ByteRanges.parse_set("bytes=-100", 1000, 8) == ByteRanges(ByteRanges.SATISFIABLE, [(900, 999)])

def test_a_set_that_asks_for_nothing_is_unsatisfiable_and_others_are_ignored():
    # RFC 9110 §14.1.1: unsatisfiable only when every range is. §14.2: an
    # unknown unit is ignored, as is a set a server will not serve.
    assert ByteRanges.parse_set("bytes=1000-", 1000, 8).kind == ByteRanges.UNSATISFIABLE
    assert ByteRanges.parse_set("bytes=1000-,0-0", 1000, 8) == ByteRanges(ByteRanges.SATISFIABLE, [(0, 0)])
    assert ByteRanges.parse_set("items=0-1", 1000, 8).kind == ByteRanges.IGNORED
    assert ByteRanges.parse_set("bytes=0-1,10-11,20-21", 1000, 2).kind == ByteRanges.IGNORED

# --------------------------------------------------------------------- tunnels

class TunnelHandler(Handler):
    """Answers a CONNECT with 200 and echoes whatever the tunnel carries."""

    async def on_request(self, request: Request) -> Response:
        return PlainTextResponse("not a tunnel")

    async def on_connection(self, connection: Connection) -> None:
        message = await connection.receive()
        if message.method != Method.CONNECT:
            await connection.send(Message.from_response(Response(405)))
            return
        await connection.send(Message.from_response(Response(200)))
        tunnel = await connection.tunnel(message)
        while piece := await tunnel.read():
            await tunnel.write(piece)
        await tunnel.shutdown()

async def test_a_connect_tunnel_carries_octets_both_ways():
    # RFC 9110 §9.3.6: after a 2xx to CONNECT the connection is a tunnel,
    # and the 2xx carries no Content-Length or Transfer-Encoding.
    server, handle = await serve(TunnelHandler())
    async with handle:
        reader, writer = await asyncio.open_connection("127.0.0.1", handle.port)
        try:
            writer.write(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            await writer.drain()
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            assert head.startswith(b"HTTP/1.1 200"), head
            assert b"content-length" not in head.lower() and b"transfer-encoding" not in head.lower()
            writer.write(b"ping")
            await writer.drain()
            assert await asyncio.wait_for(reader.readexactly(4), 5) == b"ping"
            writer.write_eof()
            assert await asyncio.wait_for(reader.read(), 5) == b""
        finally:
            writer.close()

# -------------------------------------------------------------------- observer

async def test_the_observer_is_told_of_each_connection_and_exchange():
    events: List[ServerEvent] = []
    lock = threading.Lock()

    def observe(event: ServerEvent) -> None:
        with lock:
            events.append(event)

    server, handle = await serve(lambda request: PlainTextResponse("hello"), ServerConfig(observer=observe))
    async with handle:
        received = await exchange(handle.port, b"GET /path?q HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", b"hello")
    assert received.startswith(b"HTTP/1.1 200")

    with lock:
        kinds = [event.kind for event in events]
    assert kinds == [EventKind.CONNECTION_OPENED, EventKind.REQUEST_STARTED, EventKind.REQUEST_FINISHED, EventKind.CONNECTION_CLOSED]
    finished = events[2]
    assert (finished.method, finished.target, finished.status_code, finished.response_bytes, finished.version) == (Method.GET, "/path?q", 200, 5, Version.V1_1)
    assert finished.error is None and finished.duration >= 0
    assert len({event.connection_id for event in events}) == 1
    assert events[0].client is not None and events[0].client.startswith("127.0.0.1:")

async def test_the_observer_is_told_an_extension_methods_name():
    events: List[ServerEvent] = []
    lock = threading.Lock()

    def observe(event: ServerEvent) -> None:
        with lock:
            events.append(event)

    server, handle = await serve(lambda request: PlainTextResponse(request.method.as_str()), ServerConfig(observer=observe))
    async with handle:
        received = await exchange(handle.port, b"PROPFIND /dav/ HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", b"PROPFIND")
    assert received.startswith(b"HTTP/1.1 200")

    with lock:
        finished = [event for event in events if event.kind == EventKind.REQUEST_FINISHED]
    assert len(finished) == 1 and finished[0].method == "PROPFIND"
    assert isinstance(finished[0].method, soyokaze.ExtensionMethod)

# ------------------------------------------------------------------------ TLS

async def test_reloading_a_plaintext_server_is_refused():
    server = Server()
    with pytest.raises(InvalidError):
        server.reload()

KEY = """-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIHyYjIFy/CCe4TwdFelEv7GTH+7AY2VKDO3gDwAMTvzzoAoGCCqGSM49
AwEHoUQDQgAEpiwYdctR4uKgpGUmlR3HliQLGYfZtUrfBCaA77URgnedOTE8AziK
vbz6kBDdCEd6krzz10hZYC6t+eyfRrNecg==
-----END EC PRIVATE KEY-----
"""
"""An EC P-256 key, shared by both certificates below (from tests/tls.rs)."""

SELF_SIGNED = """-----BEGIN CERTIFICATE-----
MIIBhjCCAS2gAwIBAgIUKveDsAApkVlgjHPF3D4GbSwirygwCgYIKoZIzj0EAwIw
GDEWMBQGA1UEAwwNc295b2themUudGVzdDAgFw0yNjA4MDIxNzUzMTFaGA8yMTI2
MDcwOTE3NTMxMVowGDEWMBQGA1UEAwwNc295b2themUudGVzdDBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABKYsGHXLUeLioKRlJpUdx5YkCxmH2bVK3wQmgO+1EYJ3
nTkxPAM4ir28+pAQ3QhHepK889dIWWAurfnsn0azXnKjUzBRMB0GA1UdDgQWBBQm
WKtlF4GuC7aNtmL8yt0rh/wiwDAfBgNVHSMEGDAWgBQmWKtlF4GuC7aNtmL8yt0r
h/wiwDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIBRwzGjXaBnQ
XDJOnnrX9dO/RRyqVVKYeVHaTAv/1uqAAiAQZTRqjcuCBK5ls3CqHHQOxQaegDP2
H+mvYUXE+GqDIw==
-----END CERTIFICATE-----
"""
"""A self-signed certificate for :data:`KEY`."""

CA_SIGNED = """-----BEGIN CERTIFICATE-----
MIIBczCCARqgAwIBAgIUb5V3kbln3c5IrGP8yMzlqMTblUowCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLc295b2themUuY2EwIBcNMjYwODAyMTgwMjQ3WhgPMjEyNjA3
MDkxODAyNDdaMBgxFjAUBgNVBAMMDXNveW9rYXplLnRlc3QwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAASmLBh1y1Hi4qCkZSaVHceWJAsZh9m1St8EJoDvtRGCd505
MTwDOIq9vPqQEN0IR3qSvPPXSFlgLq357J9Gs15yo0IwQDAdBgNVHQ4EFgQUJlir
ZReBrgu2jbZi/MrdK4f8IsAwHwYDVR0jBBgwFoAUCjLnQqMDUUc+J8zHDapRuBSS
SzAwCgYIKoZIzj0EAwIDRwAwRAIgYGNLwCa845/C7j8dZJkE41u9Kkyuqblwq+b9
YZyOi3MCID6xOnLgxJEM7q/NTM1B2mSKOi2yBFeypvm46h50NIgi
-----END CERTIFICATE-----
"""
"""The same key's certificate as a CA issued it: a second identity to tell
apart from the first by its DER alone."""

async def presented(port: int, name: str) -> bytes:
    """The DER certificate the server presents to a client naming ``name``."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=context, server_hostname=name)
    try:
        certificate = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        assert certificate is not None
        return certificate
    finally:
        writer.close()

async def test_the_identity_follows_the_name_the_client_asks_for_and_a_reload():
    # RFC 6066 §3: the server picks its certificate by the server_name the
    # client sent; a wildcard covers exactly one more label.
    self_signed, ca_signed = Identity([SELF_SIGNED], KEY), Identity([CA_SIGNED], KEY)
    first, second = ssl.PEM_cert_to_DER_cert(SELF_SIGNED), ssl.PEM_cert_to_DER_cert(CA_SIGNED)

    config = ServerConfig(identity=ca_signed, server_names=[("a.test", self_signed), ("*.b.test", self_signed)])
    server, handle = await serve(lambda request: PlainTextResponse("ok"), config)
    async with handle:
        assert await presented(handle.port, "a.test") == first
        assert await presented(handle.port, "x.b.test") == first
        assert await presented(handle.port, "y.x.b.test") == second, "a wildcard covers one label, not two"
        assert await presented(handle.port, "other.test") == second

        server.reload(self_signed, [("a.test", ca_signed)])
        assert await presented(handle.port, "a.test") == second
        assert await presented(handle.port, "x.b.test") == first, "names the reload left out are gone"

async def test_a_name_that_matches_nothing_is_refused_without_a_default():
    self_signed = Identity([SELF_SIGNED], KEY)
    server, handle = await serve(lambda request: PlainTextResponse("ok"), ServerConfig(server_names=[("a.test", self_signed)]))
    async with handle:
        assert await presented(handle.port, "a.test") == ssl.PEM_cert_to_DER_cert(SELF_SIGNED)
        with pytest.raises((ssl.SSLError, ConnectionError)):
            await presented(handle.port, "other.test")

@pytest.mark.parametrize("half", [{"certificate": SELF_SIGNED}, {"key": KEY}])
async def test_half_an_identity_is_refused_rather_than_served_in_plaintext(half: Dict[str, str]):
    with pytest.raises(soyokaze.InvalidError, match="certificate and key"):
        await serve(lambda request: PlainTextResponse("ok"), ServerConfig(**half))

    # An identity takes the place of both, so a stray half beside one is moot.
    server, handle = await serve(lambda request: PlainTextResponse("ok"), ServerConfig(identity=Identity([SELF_SIGNED], KEY), **half))
    async with handle:
        assert await presented(handle.port, "a.test") == ssl.PEM_cert_to_DER_cert(SELF_SIGNED)
