"""The Extensible Prioritization Scheme (RFC 9218), capsules (RFC 9297) and
proxying UDP in HTTP (RFC 9298), through the bindings.

The values asserted come from the RFCs, not from what the library does now.
Every server listens on a kernel-chosen loopback port and every UDP target
is a socket on the loopback, so nothing leaves the machine.
"""

import asyncio
import math
import socket
from typing import List, Optional, Tuple

import pytest

from soyokaze import Capsule, CapsuleProtocol, Client, ClientConfig, Handler, Headers, Method, PlainTextResponse, Port, Priority, Request, Response, Server, ServerConfig, ServerHandle, UDPForwarder, UDPProxyPolicy, UDPProxyRequest, UDPProxySession, UDPTarget, UDPTemplate, Version
from soyokaze.errors import ClosedError, InvalidError, VersionError

# --- RFC 9218 §4, §8: the Priority field

def test_the_default_priority_is_urgency_3_and_not_incremental():
    assert Priority() == Priority(3, False)
    assert Priority.DEFAULT_URGENCY == 3 and Priority.LOWEST == 7

def test_the_parameters_are_read_from_a_field_value():
    assert Priority.parse("u=5, i") == Priority(5, True)
    assert Priority.parse(b"u=0") == Priority(0, False)
    assert Priority.parse("i=?0") == Priority(3, False)

def test_a_parameter_out_of_range_or_of_the_wrong_type_is_ignored():
    # §4.1: an urgency outside 0 to 7 is ignored; §4.2: i is a Boolean.
    assert Priority.parse("u=8") == Priority()
    assert Priority.parse("u=-1") == Priority()
    assert Priority.parse('u="1"') == Priority()
    assert Priority.parse("i=1") == Priority()

def test_a_value_that_does_not_parse_leaves_the_defaults():
    assert Priority.parse("((((") == Priority()
    assert Priority.parse("") == Priority()

def test_unknown_parameters_are_ignored():
    # §4: a parameter the recipient does not know is ignored.
    assert Priority.parse("u=2, x=5, y") == Priority(2, False)

def test_the_fields_of_a_message_combine_as_one_list():
    headers = Headers([("priority", "u=1"), ("priority", "i")])
    assert Priority.of(headers) == Priority(1, True)
    assert Priority.of(Headers()) == Priority()

def test_a_servers_answer_overrides_only_what_it_states():
    # §8: a parameter missing from the server's answer keeps the client's.
    assert Priority(1, True).merged("u=6") == Priority(6, True)
    assert Priority(1, True).merged("i=?0") == Priority(1, False)

def test_the_field_value_leaves_out_defaults():
    assert Priority().to_field() == ""
    assert Priority(1, True).to_field() == "u=1, i"
    assert Priority(3, True).to_field() == "i"
    assert Priority(0).to_field() == "u=0"

def test_an_urgency_past_the_lowest_is_taken_as_it():
    assert Priority(9).urgency == 7
    with pytest.raises(InvalidError):
        Priority(-1)

def test_priorities_compare_and_hash_by_value():
    assert len({Priority(2, True), Priority(2, True), Priority(2)}) == 2

# --- RFC 9297 §3: capsules

def test_a_datagram_capsule_has_the_rfc_layout():
    # Type 0x00, a variable-length length, then Context ID 0 and the payload.
    encoded = Capsule.datagram(b"\x00hi").encode()
    assert encoded == b"\x00\x03\x00hi"
    assert Capsule.DATAGRAM == 0

def test_a_capsule_decodes_back_with_the_octets_it_took():
    encoded = Capsule(0x2A, b"value").encode() + b"next"
    decoded = Capsule.decode(encoded, 65600)
    assert decoded is not None
    capsule, read = decoded
    assert capsule == Capsule(0x2A, b"value") and read == len(encoded) - 4

def test_a_long_type_uses_a_longer_varint():
    # RFC 9000 §16: 0x4000 needs the four-octet form.
    assert Capsule(0x4000, b"").encode() == b"\x80\x00\x40\x00\x00"

def test_an_incomplete_capsule_waits_for_more():
    assert Capsule.decode(b"\x00\x05ab", 65600) is None
    assert Capsule.decode(b"", 65600) is None

def test_a_capsule_over_the_limit_is_refused():
    with pytest.raises(Exception):
        Capsule.decode(Capsule(0, b"x" * 100).encode(), 16)

def test_capsule_protocol_is_true_only_for_the_boolean_true():
    # §3.4: the field is an sf-boolean; ?0 and anything else mean no.
    headers = Headers()
    assert not CapsuleProtocol.present(headers)
    CapsuleProtocol.announce(headers)
    assert headers.get("capsule-protocol") == "?1"
    assert CapsuleProtocol.present(headers)
    assert not CapsuleProtocol.present(Headers([("capsule-protocol", "?0")]))
    assert not CapsuleProtocol.present(Headers([("capsule-protocol", "1")]))

# --- RFC 9298 §2: the URI template

def test_the_default_template_is_the_well_known_path():
    assert UDPTemplate.default().as_str() == "/.well-known/masque/udp/{target_host}/{target_port}/"

def test_a_template_expands_with_the_target():
    template = UDPTemplate("https://proxy.test/.well-known/masque/udp/{target_host}/{target_port}/")
    assert template.expand("192.0.2.6", 443) == "https://proxy.test/.well-known/masque/udp/192.0.2.6/443/"

def test_an_ipv6_target_has_its_colons_percent_encoded():
    template = UDPTemplate("https://proxy.test/udp?h={target_host}&p={target_port}")
    assert template.expand("2001:db8::42", 53) == "https://proxy.test/udp?h=2001%3Adb8%3A%3A42&p=53"

def test_a_query_template_expands():
    template = UDPTemplate("https://proxy.test/masque{?target_host,target_port}")
    assert template.expand("example.test", 53) == "https://proxy.test/masque?target_host=example.test&target_port=53"

def test_a_request_target_is_read_against_the_template():
    template = UDPTemplate.default()
    assert template.matches("/.well-known/masque/udp/example.test/53/") == UDPTarget("example.test", 53)
    assert template.matches("/.well-known/masque/udp/2001%3Adb8%3A%3A42/53/") == UDPTarget("2001:db8::42", 53)
    assert template.matches("/elsewhere") is None
    # A port of 0 names no UDP target.
    assert template.matches("/.well-known/masque/udp/example.test/0/") is None

def test_a_template_without_both_variables_is_refused():
    with pytest.raises(InvalidError):
        UDPTemplate("https://proxy.test/udp/{target_host}/")

@pytest.mark.parametrize("text", [
    "https://proxy.test/udp/{target_host}/{target_port}/#here",  # a fragment
    "https://proxy.test/udp/{+target_host}/{target_port}/",  # an operator RFC 9298 leaves out
    "https://proxy.test/udp/{target_host:3}/{target_port}/",  # a prefix modifier
    "https://proxy.test/udp /{target_host}/{target_port}/",  # a character outside 0x21-0x7E
    "https://proxy.test/udp/{target_host/{target_port}/",  # an expression left open
])
def test_a_template_that_breaks_rfc_9298_is_refused(text: str):
    with pytest.raises(InvalidError):
        UDPTemplate(text)

def test_a_template_may_name_variables_of_its_own():
    # RFC 9298 §2: it MAY contain other variables; RFC 6570 §2.3: an
    # undefined one expands to nothing.
    template = UDPTemplate("https://proxy.test/udp{?target_host,target_port,other}")
    assert template.expand("192.0.2.6", 443) == "https://proxy.test/udp?target_host=192.0.2.6&target_port=443"
    assert template.matches("/udp?target_host=192.0.2.6&target_port=443") == UDPTarget("192.0.2.6", 443)

def test_a_query_continuation_expands_after_the_query():
    template = UDPTemplate("https://proxy.test/udp?v=1{&target_host,target_port}")
    assert template.expand("example.test", 53) == "https://proxy.test/udp?v=1&target_host=example.test&target_port=53"
    assert template.matches("/udp?v=1&target_host=example.test&target_port=53") == UDPTarget("example.test", 53)

# --- The forwarder's policy

def test_the_default_policy_permits_nothing():
    assert not UDPProxyPolicy().permits("8.8.8.8")
    assert not UDPProxyPolicy().permits("127.0.0.1")

def test_the_internet_policy_keeps_internal_addresses_out():
    policy = UDPProxyPolicy.internet()
    assert policy.permits("8.8.8.8")
    for address in ["127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "::1", "fe80::1", "fc00::1", "192.0.2.1"]:
        assert not policy.permits(address), address

def test_internal_addresses_take_an_explicit_allow():
    assert not UDPProxyPolicy(allow=["127.0.0.0/8"]).permits("127.0.0.1")
    assert UDPProxyPolicy(allow=["127.0.0.0/8"], allow_internal=True).permits("127.0.0.1")

def test_a_denied_network_wins_over_an_allowed_one():
    policy = UDPProxyPolicy(allow=["8.8.0.0/16"], deny=["8.8.8.8"])
    assert not policy.permits("8.8.8.8")
    assert policy.permits("8.8.4.4")

def test_an_ipv4_mapped_address_is_judged_as_ipv4():
    assert not UDPProxyPolicy.internet().permits("::ffff:127.0.0.1")

def test_internal_classifies_addresses():
    assert UDPProxyPolicy.internal("127.0.0.1")
    assert not UDPProxyPolicy.internal("8.8.8.8")

@pytest.mark.parametrize("address", [
    "192.88.99.1",  # the deprecated 6to4 relay anycast (RFC 7526)
    "2001:db8::1", "3fff::1",  # documentation (RFC 3849, RFC 9637)
    "2001::1", "2001:2::1",  # the IETF protocol assignments (RFC 2928)
    "100::1",  # discard-only (RFC 6666)
    "5f00::1",  # segment routing SIDs (RFC 9602)
    "fec0::1",  # site-local (RFC 3879)
    "ff02::1",  # multicast
    "::ffff:10.0.0.1", "::10.0.0.1", "2002:a00:1::1",  # IPv4 within IPv6, judged as IPv4
    "64:ff9b::808:808",  # NAT64: the proxy cannot tell where it leads
])
def test_the_special_purpose_blocks_are_internal(address: str):
    assert UDPProxyPolicy.internal(address)

@pytest.mark.parametrize("address", ["::ffff:8.8.8.8", "2002:808:808::1", "2606:4700::1111"])
def test_a_global_address_is_not_internal(address: str):
    assert not UDPProxyPolicy.internal(address)

def test_an_endless_idle_timeout_waits_for_ever():
    assert UDPForwarder(idle_timeout=math.inf).idle_timeout == math.inf
    with pytest.raises(InvalidError):
        UDPForwarder(idle_timeout=math.nan)

def test_a_network_that_does_not_parse_is_refused():
    with pytest.raises(InvalidError):
        UDPProxyPolicy(allow=["not a network"]).build()

# --- End to end on the loopback

class Proxy(Handler):
    """Takes on every UDP proxying request and relays it within ``policy``."""

    def __init__(self, policy: UDPProxyPolicy, template: Optional[str] = None) -> None:
        self.forwarder = UDPForwarder(policy)
        self.udp_proxy_template = template
        self.targets: List[UDPTarget] = []

    async def on_request(self, request: Request) -> Response:
        return PlainTextResponse("not a proxy request", status_code=404)

    async def accept_udp_proxy(self, request: Request) -> bool:
        return True

    async def on_udp_proxy(self, proxy: UDPProxyRequest) -> None:
        self.targets.append(proxy.target)
        await self.forwarder.serve(proxy)

def loopback_target() -> socket.socket:
    target = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    target.bind(("127.0.0.1", 0))
    target.setblocking(False)
    return target

async def echo_once(target: socket.socket) -> Tuple[bytes, Tuple[str, int]]:
    loop = asyncio.get_running_loop()
    for _ in range(1000):
        try:
            return target.recvfrom(2048)
        except BlockingIOError:
            await asyncio.sleep(0.01)
    raise AssertionError("nothing reached the target")

async def serve(handler: Handler, versions: List[Version]) -> Tuple[Server, ServerHandle]:
    server = Server(ServerConfig(versions=versions))
    handle = await server.serve(handler, [Port.TCP(0)])
    return server, handle

@pytest.mark.parametrize("version", [Version.V1_1, Version.V2_0])
async def test_a_payload_crosses_the_proxy_and_back(version: Version):
    target = loopback_target()
    target_port = target.getsockname()[1]
    handler = Proxy(UDPProxyPolicy(allow=["127.0.0.1"], allow_internal=True))
    server, handle = await serve(handler, [version])
    async with handle:
        client = Client(ClientConfig(versions=[version]))
        session = await client.udp_proxy(f"http://127.0.0.1:{handle.port}/.well-known/masque/udp/{{target_host}}/{{target_port}}/", "127.0.0.1", target_port)
        assert session.target == UDPTarget("127.0.0.1", target_port)
        assert not session.unreliable, "only HTTP/3 has QUIC datagrams"

        await session.send(b"ping")
        payload, peer = await echo_once(target)
        assert payload == b"ping"
        target.sendto(b"pong", peer)
        assert await session.receive(10.0) == b"pong"

        # An empty UDP payload is a payload too.
        await session.send(b"")
        payload, peer = await echo_once(target)
        assert payload == b""

        await session.close()
        # RFC 9297 §2.1: nothing is sent once this end's side is closed.
        with pytest.raises(ClosedError):
            await session.send(b"late")
    target.close()
    assert handler.targets == [UDPTarget("127.0.0.1", target_port)]

async def test_a_target_the_policy_does_not_permit_is_refused():
    target = loopback_target()
    target_port = target.getsockname()[1]
    server, handle = await serve(Proxy(UDPProxyPolicy.internet()), [Version.V1_1])
    async with handle:
        client = Client(ClientConfig(versions=[Version.V1_1]))
        with pytest.raises(Exception):
            await client.udp_proxy(f"http://127.0.0.1:{handle.port}/.well-known/masque/udp/{{target_host}}/{{target_port}}/", "127.0.0.1", target_port)
    target.close()

async def raw_request(port: int, head: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(head)
    await writer.drain()
    answer = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10.0)
    writer.close()
    return answer

@pytest.mark.parametrize("target, status, error", [
    ("127.0.0.1", b"502", b"destination_ip_prohibited"),
    ("name-that-does-not-resolve.invalid", b"502", b"dns_error"),
])
async def test_a_refusal_says_why_in_proxy_status(target: str, status: bytes, error: bytes):
    # RFC 9298 §3.1 and RFC 9209 §2.3: a proxy that cannot reach the target
    # says so with Proxy-Status, and the status the error recommends.
    server, handle = await serve(Proxy(UDPProxyPolicy.internet()), [Version.V1_1])
    async with handle:
        head = (f"GET /.well-known/masque/udp/{target}/53/ HTTP/1.1\r\nHost: 127.0.0.1:{handle.port}\r\n"
                "Connection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n").encode()
        answer = await raw_request(handle.port, head)
    assert answer.split(b" ")[1] == status, answer
    fields = {line.split(b":", 1)[0].strip().lower(): line.split(b":", 1)[1].strip() for line in answer.split(b"\r\n")[1:] if b":" in line}
    assert fields[b"proxy-status"].endswith(b";error=" + error), answer

async def test_a_connect_udp_request_with_content_is_malformed():
    # RFC 9297 §3.2 / RFC 9298 §3.2: a request that starts the Capsule
    # Protocol has no Content-Length; one with it is malformed (400).
    server, handle = await serve(Proxy(UDPProxyPolicy.internet()), [Version.V1_1])
    async with handle:
        head = (f"GET /.well-known/masque/udp/192.0.2.6/53/ HTTP/1.1\r\nHost: 127.0.0.1:{handle.port}\r\n"
                "Connection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\nContent-Length: 0\r\n\r\n").encode()
        answer = await raw_request(handle.port, head)
    assert answer.split(b" ")[1] == b"400", answer

async def test_a_payload_past_65527_octets_is_not_sent():
    target = loopback_target()
    target_port = target.getsockname()[1]
    server, handle = await serve(Proxy(UDPProxyPolicy(allow=["127.0.0.1"], allow_internal=True)), [Version.V1_1])
    async with handle:
        client = Client(ClientConfig(versions=[Version.V1_1]))
        session = await client.udp_proxy(f"http://127.0.0.1:{handle.port}/.well-known/masque/udp/{{target_host}}/{{target_port}}/", "127.0.0.1", target_port)
        with pytest.raises(InvalidError):
            await session.send(bytes(65_528))
        # The session goes on.
        await session.send(b"after")
        payload, _ = await echo_once(target)
        assert payload == b"after"
        await session.close()
    target.close()

async def test_a_server_that_takes_no_udp_proxying_refuses_it():
    async def answer(request: Request) -> Response:
        return PlainTextResponse("plain")

    server, handle = await serve(answer, [Version.V1_1])  # type: ignore[arg-type]
    async with handle:
        client = Client(ClientConfig(versions=[Version.V1_1]))
        with pytest.raises(Exception):
            await client.udp_proxy(f"http://127.0.0.1:{handle.port}/.well-known/masque/udp/{{target_host}}/{{target_port}}/", "127.0.0.1", 9)

async def test_a_custom_template_is_read_on_the_server():
    target = loopback_target()
    target_port = target.getsockname()[1]
    handler = Proxy(UDPProxyPolicy(allow=["127.0.0.1"], allow_internal=True), "/masque{?target_host,target_port}")
    server, handle = await serve(handler, [Version.V1_1])
    async with handle:
        client = Client(ClientConfig(versions=[Version.V1_1]))
        session = await client.udp_proxy(f"http://127.0.0.1:{handle.port}/masque{{?target_host,target_port}}", "127.0.0.1", target_port)
        await session.send(b"x")
        payload, _ = await echo_once(target)
        assert payload == b"x"
        await session.close()
    target.close()

async def test_a_request_asks_for_its_priority_in_the_priority_field():
    seen: List[Optional[str]] = []

    async def record(request: Request) -> Response:
        seen.append(request.headers.get("priority"))
        return PlainTextResponse("ok")

    server, handle = await serve(record, [Version.V1_1, Version.V2_0])  # type: ignore[arg-type]
    async with handle:
        client = Client(ClientConfig(versions=[Version.V2_0]))
        origin = f"http://127.0.0.1:{handle.port}"
        await (await client.get(f"{origin}/a", priority=Priority(1, True))).bytes()
        await (await client.get(f"{origin}/b", priority=Priority())).bytes()
        await (await client.get(f"{origin}/c")).bytes()
    assert seen == ["u=1, i", None, None]

async def test_prioritize_over_http_1_has_no_stream_to_move():
    server, handle = await serve(lambda request: PlainTextResponse("ok"), [Version.V1_1])  # type: ignore[arg-type]
    async with handle:
        client = Client(ClientConfig(versions=[Version.V1_1], secure=False))
        connection = await client.connect("127.0.0.1", Port.TCP(handle.port))
        with pytest.raises(VersionError):
            await connection.prioritize(1, Priority(0))
        await connection.close()

async def tunnel(handle: ServerHandle, version: Version, target_port: int) -> UDPProxySession:
    client = Client(ClientConfig(versions=[version]))
    return await client.udp_proxy(f"http://127.0.0.1:{handle.port}/.well-known/masque/udp/{{target_host}}/{{target_port}}/", "127.0.0.1", target_port)

@pytest.mark.parametrize("version", [Version.V1_1, Version.V2_0])
async def test_a_cancelled_receive_leaves_sending_and_closing(version: Version):
    target = loopback_target()
    target_port = target.getsockname()[1]
    server, handle = await serve(Proxy(UDPProxyPolicy(allow=["127.0.0.1"], allow_internal=True)), [version])
    async with handle:
        session = await tunnel(handle, version, target_port)
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(session.receive(), 0.05)

        await session.send(b"after")
        payload, _ = await echo_once(target)
        assert payload == b"after"
        assert await asyncio.wait_for(session.receive(), 5) is None, "the direction given up on is fit only for a close"
        await asyncio.wait_for(session.close(), 5)
    target.close()

class Deaf(Proxy):
    """Accepts a tunnel and reads nothing from it."""

    async def on_udp_proxy(self, proxy: UDPProxyRequest) -> None:
        self.session = await proxy.accept()
        self.leave = asyncio.Event()
        await self.leave.wait()

async def test_a_cancelled_send_leaves_receiving_and_a_cancelled_close_ends_the_tunnel():
    handler = Deaf(UDPProxyPolicy(allow=["127.0.0.1"], allow_internal=True))
    server, handle = await serve(handler, [Version.V2_0])
    async with handle:
        session = await tunnel(handle, Version.V2_0, 9)

        async def flood() -> None:
            while True:
                await session.send(bytes(60000))

        # The peer grants no more flow control window than it began with.
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(flood(), 0.5)

        await handler.session.send(b"still heard")
        assert await session.receive(5) == b"still heard"

        # The peer reads nothing, so the close waits; given up on, it ends
        # the tunnel instead, and leaves nothing waiting.
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(session.close(), 0.2)
        with pytest.raises(ClosedError):
            await asyncio.wait_for(session.close(), 5)
        handler.leave.set()
