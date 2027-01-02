"""The bindings take the crate's public API as their specification.

Each test states what the crate's own signature or documentation promises —
which arguments are required, what a value converts from, how an error reads —
and checks the Python counterpart against it, so a Python-only default or a
drifted rendering is caught rather than taken for the behaviour.
"""

import builtins
import inspect
import pathlib
import re

from typing import Any, Callable, List, Type

import pytest

import soyokaze
from soyokaze import (
    BodyStream, CookieJar, CookieLimits, Error, FileResponse, HSTSLimits, HSTSPolicy, HSTSStore, HTMLResponse,
    JSONResponse, Limits, MarkdownResponse, Message, Method, PlainTextResponse, RedirectResponse, Request, Response,
    SetCookie, TextResponse, TLSCipher, TLSConfig, TLSVersion, URL, Version,
)
from soyokaze import errors, ffi, finalizer, websocket
from soyokaze.codecs.date import Civil
from soyokaze.finalizer import DateCache, RequestFinalizer, ResponseFinalizer
from soyokaze.api.cluster import Cluster
from soyokaze.api.server import ServerHandle
from soyokaze.api.gate import Gate
from soyokaze.codecs import fields, hpack, qpack
from soyokaze.codecs.fields import HeaderField
from soyokaze.helpers.sync import Elapsed
from soyokaze.responses import Status
from soyokaze.tls import ECHKeys, Identity
from soyokaze.ffi import library
from soyokaze.types import BodySender
from soyokaze.versions import common, h1, h2, h3, quic
from soyokaze.websocket import Connect, Handshake, Upgrade, WebSocketConnection

# ---------------------------------------------------------------- limits

def test_a_jar_takes_its_own_limits_as_well_as_full_ones():
    """``CookieJar::with_limits(impl Into<CookieLimits>)``: either converts."""
    url = URL("https://example.test/")

    for limits in (CookieLimits(max_cookies=0), Limits(max_cookies=0)):
        jar = CookieJar(limits)
        jar.learn(url, ["a=1"])
        assert jar.cookie(url) is None, f"a jar bounded by {limits!r} to nothing holds nothing"

    assert CookieJar(CookieLimits(5, 2)).limits == CookieLimits(5, 2)
    assert CookieJar(Limits(max_cookies=7, max_cookies_per_domain=3)).limits == CookieLimits(7, 3)

def test_full_limits_convert_into_the_jar_and_store_ceilings():
    """``From<Limits> for CookieLimits`` and ``From<Limits> for HSTSLimits``."""
    limits = Limits(max_cookies=11, max_cookies_per_domain=4, max_hsts_entries=9)

    assert CookieLimits.from_limits(limits) == CookieLimits(11, 4)
    assert HSTSLimits.from_limits(limits) == HSTSLimits(9)

def test_the_default_limits_are_the_crates():
    """``CookieLimits::default()`` is 3000 and 50; ``HSTSLimits::default()`` is 4096."""
    assert CookieLimits() == CookieLimits(3000, 50)
    assert HSTSLimits() == HSTSLimits(4096)
    assert CookieJar().limits == CookieLimits()
    assert HSTSStore().limits == HSTSLimits()

def test_a_store_takes_its_own_limits_as_well_as_full_ones():
    """``HSTSStore::with_limits(impl Into<HSTSLimits>)``: either converts."""
    for limits in (HSTSLimits(0), Limits(max_hsts_entries=0)):
        store = HSTSStore(limits)
        store.learn("example.test", "max-age=60", True)
        assert not store.is_known_host("example.test"), f"a store bounded by {limits!r} to nothing remembers nothing"

    assert HSTSStore(HSTSLimits(7)).limits == HSTSLimits(7)
    assert HSTSStore(Limits(max_hsts_entries=5)).limits == HSTSLimits(5)

def test_a_limit_of_the_wrong_kind_is_refused():
    with pytest.raises(soyokaze.InvalidError):
        CookieJar(HSTSLimits(1))  # type: ignore[arg-type]

    with pytest.raises(soyokaze.InvalidError):
        HSTSStore(CookieLimits(1, 1))  # type: ignore[arg-type]

# ------------------------------------------------------------------- hsts

def test_learning_a_policy_needs_the_transport_named():
    """``HSTSStore::learn(host, header, secure, now)``: ``secure`` is required,
    since RFC 6797 §8.1 ignores the field over an insecure transport."""
    store = HSTSStore()

    with pytest.raises(TypeError):
        store.learn("example.test", "max-age=60")  # type: ignore[call-arg]

    store.learn("example.test", "max-age=60", False)
    assert not store.is_known_host("example.test"), "RFC 6797 §8.1: ignored over an insecure transport"

    store.learn("example.test", "max-age=60", True)
    assert store.is_known_host("example.test")

def test_a_policy_that_cannot_be_trusted_parses_to_nothing():
    """``HSTSPolicy::parse`` returns ``Option``: ``None``, not an error."""
    assert HSTSPolicy.parse("includeSubDomains") is None
    assert HSTSPolicy.parse("max-age=10; max-age=10") is None
    assert HSTSPolicy.parse("max-age=10") == HSTSPolicy(10)
    assert HSTSPolicy(10) == HSTSPolicy(10, False, False), "HSTSPolicy::new covers this host alone"
    assert HSTSPolicy.MAX_AGE == 1 << 31, "RFC 9111 §1.2.2's delta-seconds ceiling"

# ----------------------------------------------------------------- errors

@pytest.mark.parametrize("kind, prefix", [
    (soyokaze.ProtocolError, "protocol violation: "),
    (soyokaze.InvalidError, "invalid argument: "),
    (soyokaze.LimitError, "limit exceeded: "),
    (soyokaze.TimeoutError, "timed out: "),
    (soyokaze.TLSError, "tls error: "),
    (soyokaze.VersionError, "version negotiation failed: "),
    (soyokaze.IOError, "io error: "),
])
def test_an_error_reads_as_the_crates_display_renders_it(kind: Type[Error], prefix: str):
    """``impl Display for Error``: each variant's prefix, then its reason."""
    error = kind("what happened")

    assert str(error) == prefix + "what happened"
    assert error.reason == "what happened", "the reason is the variant's payload, without the prefix"
    assert error.id is None and error.code is None

def test_a_closed_connection_reads_without_a_reason():
    assert str(soyokaze.ClosedError()) == "connection closed"

def test_a_stream_failure_names_its_stream_and_code():
    """``Error::Stream { id, code, reason }``, rendered ``stream {id} failed with {code:#x}: {reason}``."""
    error = Error.stream(3, 0x8, "cancelled")

    assert isinstance(error, soyokaze.StreamError)
    assert (error.id, error.code, error.reason) == (3, 0x8, "cancelled")
    assert str(error) == "stream 3 failed with 0x8: cancelled"

    with pytest.raises(TypeError):
        soyokaze.StreamError("no stream named")

@pytest.mark.parametrize("kind", [soyokaze.ProtocolError, soyokaze.LimitError])
def test_a_connection_failure_narrows_to_a_stream_keeping_its_bare_reason(kind: Type[Error]):
    """``Error::on_stream``: ``Protocol(reason) | Limit(reason) => Stream { id, code, reason }``."""
    narrowed = kind("too many fields").on_stream(5, 0x1)

    assert isinstance(narrowed, soyokaze.StreamError)
    assert narrowed.reason == "too many fields", "the reason carries over without the connection-wide prefix"
    assert (narrowed.id, narrowed.code) == (5, 0x1)
    assert str(narrowed) == "stream 5 failed with 0x1: too many fields"

@pytest.mark.parametrize("error", [
    soyokaze.ClosedError(),
    soyokaze.TimeoutError("late"),
    soyokaze.TLSError("bad"),
    soyokaze.IOError("gone"),
    soyokaze.InvalidError("wrong"),
])
def test_a_failure_one_stream_cannot_absorb_comes_back_unchanged(error: Error):
    assert error.on_stream(5, 0x1) is error

def test_the_constructors_pick_the_crates_variants():
    """``Error::tls`` is ``TLS``; ``Error::quic`` reads as ``IO``."""
    assert isinstance(Error.tls("x"), soyokaze.TLSError)
    quic_failure = Error.quic("x")
    assert isinstance(quic_failure, soyokaze.IOError) and str(quic_failure) == "io error: x"

def test_an_error_from_the_library_carries_the_same_reason_and_rendering():
    with pytest.raises(soyokaze.InvalidError) as raised:
        URL("not a url")

    assert str(raised.value).startswith("invalid argument: ")
    assert str(raised.value) == "invalid argument: " + raised.value.reason

def test_the_runtime_status_is_the_c_abis_own():
    """``SOYOKAZE_STATUS_RUNTIME`` has no crate variant; it reads as its status."""
    assert errors.RuntimeError.status == errors.Status.RUNTIME
    assert errors.Status.RUNTIME.message() == "runtime unavailable"
    assert str(errors.RuntimeError("no runtime")) == "runtime unavailable: no runtime"
    assert isinstance(errors.RuntimeError("x"), builtins.RuntimeError)

def test_the_panic_status_is_the_c_abis_own():
    """``SOYOKAZE_STATUS_PANIC`` has no crate variant either; it reads as its
    status, and is a library error rather than the builtin ``RuntimeError``."""
    assert errors.PanicError.status == errors.Status.PANIC
    assert int(errors.Status.PANIC) == 11
    assert errors.Status.PANIC.message() == "the library panicked"
    assert str(errors.PanicError("boom")) == "the library panicked: boom"
    assert isinstance(errors.PanicError("x"), soyokaze.Error)

def test_an_elapsed_deadline_is_one_of_soyokazes_timeouts():
    """``Elapsed`` renders as ``nothing arrived within {seconds}s`` and
    converts into ``Error::Timeout`` and nothing else."""
    elapsed = Elapsed(1.5)

    assert isinstance(elapsed, soyokaze.TimeoutError) and isinstance(elapsed, builtins.TimeoutError)
    assert elapsed.status == errors.Status.TIMEOUT
    assert elapsed.seconds == 1.5
    assert str(elapsed) == "nothing arrived within 1.5s"
    assert elapsed.reason == "nothing arrived within 1.5s", "Error::Timeout(elapsed.to_string())"

# -------------------------------------------------------------------- tls

def test_the_tls_versions_are_their_wire_codes():
    """RFC 8446 §4.2.1: TLS 1.2 is 0x0303 and TLS 1.3 is 0x0304."""
    assert TLSVersion.V1_2 == 0x0303 and isinstance(TLSVersion.V1_2, TLSVersion)
    assert TLSVersion.V1_3 == 0x0304 and isinstance(TLSVersion.V1_3, TLSVersion)

def test_the_tls_1_3_suites_are_their_wire_codes():
    """RFC 8446 §B.4."""
    assert TLSCipher.AES_128_GCM_SHA256 == 0x1301
    assert TLSCipher.AES_256_GCM_SHA384 == 0x1302
    assert TLSCipher.CHACHA20_POLY1305_SHA256 == 0x1303

    assert TLSCipher.tls13("TLS_AES_256_GCM_SHA384") == TLSCipher.AES_256_GCM_SHA384
    assert TLSCipher.tls13("TLS_CHACHA20_POLY1305_SHA256") == TLSCipher.CHACHA20_POLY1305_SHA256
    assert TLSCipher.tls13("ECDHE-ECDSA-AES256-GCM-SHA384") is None, "a TLS 1.2 suite is no TLS 1.3 one"

def test_a_tls_config_floors_at_tls_1_2():
    """RFC 8996: TLS 1.0 and 1.1 MUST NOT be negotiated; ``TLSConfig::MINIMUM_VERSION``."""
    assert TLSConfig.MINIMUM_VERSION == TLSVersion.V1_2
    assert TLSConfig().minimum_version == TLSVersion.V1_2
    assert TLSConfig(minimum_version=TLSVersion.V1_3).build().minimum_version == 0x0304

# -------------------------------------------------------------- requests

def test_a_request_needs_a_method_it_can_name():
    """``Request::new(method: Method, ...)`` holds any method (RFC 9110 §9.1:
    any token), and nothing that is not one."""
    assert Request("GET", "/").method == Method.GET
    assert Request(Method.POST, "/").method == Method.POST

    frob = Request("FROB", "/").method
    assert isinstance(frob, soyokaze.ExtensionMethod) and frob == "FROB"

    for name in ["FR OB", "", "GET/", "M" * 33]:
        with pytest.raises(soyokaze.InvalidError):
            Request(name, "/")

def test_the_extension_method_capacity_is_the_crates():
    """``ExtensionMethod::CAPACITY`` in ``src/types.rs``."""
    import pathlib
    import re

    source = (pathlib.Path(__file__).resolve().parents[3] / "src" / "types.rs").read_text()
    match = re.search(r"pub const CAPACITY: usize = (\d+);", source)
    assert match is not None
    assert soyokaze.ExtensionMethod.CAPACITY == int(match.group(1))

def test_a_response_needs_its_status_code():
    """``Response::new(status_code)``."""
    with pytest.raises(TypeError):
        Response()  # type: ignore[call-arg]
    assert Response(204).status_code == 204

def test_a_set_cookie_needs_a_name_and_a_value():
    """``SetCookie::new(name, value)``."""
    with pytest.raises(TypeError):
        SetCookie()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        SetCookie("sid")  # type: ignore[call-arg]

    cookie = SetCookie("sid", "")
    assert (cookie.name, cookie.value) == ("sid", "")

# ------------------------------------------------------------- responses

READY_MADE: List[Callable[..., Response]] = [
    lambda **options: PlainTextResponse("x", **options),
    lambda **options: HTMLResponse("x", **options),
    lambda **options: MarkdownResponse("x", **options),
    lambda **options: JSONResponse({"x": 1}, **options),
]

@pytest.mark.parametrize("build", READY_MADE)
def test_a_callers_content_type_replaces_the_label(build: Callable[..., Response]):
    """RFC 9110 §8.3: ``Content-Type`` carries one media type, so the caller's
    own replaces the label instead of joining it; other fields are added."""
    response = build(headers={"content-type": "text/csv", "x-extra": "1"})
    assert response.headers.get_all("content-type") == ["text/csv"]
    assert response.headers.get("x-extra") == "1"

def test_the_ready_made_labels_are_the_crates():
    assert PlainTextResponse("x").headers.get("content-type") == "text/plain; charset=utf-8"
    assert HTMLResponse("x").headers.get("content-type") == "text/html; charset=utf-8"
    assert MarkdownResponse("x").headers.get("content-type") == "text/markdown; charset=utf-8", "RFC 7763 §2"
    assert JSONResponse([]).headers.get("content-type") == "application/json", "RFC 8259 §11: no charset"

def test_a_callers_location_replaces_the_redirects_own():
    """RFC 9110 §10.2.2: ``Location`` carries one URI reference."""
    response = RedirectResponse("/a", headers={"location": "/b", "x-extra": "1"})

    assert response.status_code == 307, "RFC 9110 §15.4.8: 307 keeps the method"
    assert response.headers.get_all("location") == ["/b"]
    assert response.headers.get("x-extra") == "1"

def test_an_unknown_status_code_reads_unknown():
    """``Status::reason``: ``_ => "Unknown"``."""
    assert Status.reason(299) == "Unknown"
    assert Status.reason(999) == "Unknown"
    assert Response(599).reason() == "Unknown"
    assert Status.reason(418) == "I'm a teapot"

# ------------------------------------------------------------------- quic

def test_the_quic_handshake_is_named_as_in_the_crate():
    assert hasattr(quic, "QUICNegotiated")
    assert not hasattr(quic, "Handshake"), "the WebSocket Handshake is the only one"

# ------------------------------------------------------------------- gate

def test_a_gate_needs_every_limit_named():
    """``Gate::new(max_connections, max_connections_per_ip, max_connection_rate, max_connection_history)``."""
    with pytest.raises(TypeError):
        Gate()  # type: ignore[call-arg]

    gate = Gate(1, 0, [], 0)
    assert (gate.max_connections, gate.max_connections_per_ip, gate.max_connection_rate, gate.max_connection_history) == (1, 0, [], 0)

    permit = gate.admit(None)
    assert permit is not None and gate.count() == 1
    assert gate.admit(None) is None, "one connection is the ceiling"

    permit.release()
    assert gate.count() == 0

def test_a_gate_counts_per_address():
    gate = Gate(0, 1, [], 16)

    held = gate.admit("192.0.2.1")
    assert held is not None
    assert gate.count_for("192.0.2.1") == 1 and gate.count_for("192.0.2.2") == 0
    assert gate.admit("192.0.2.1") is None, "one connection per address"
    assert gate.admit("192.0.2.2") is not None

# ------------------------------------------------------------ signatures

REQUIRED = [
    # (callable, the crate's parameters, all required)
    (Identity.from_pkcs12, ["raw", "passphrase"]),
    (ECHKeys.generate, ["public_name", "config_id"]),
    (h1.Persistence.keep_alive, ["headers", "version"]),
    (h1.Field.encode, ["name", "value", "case"]),
    (h1.Field.encode_all, ["headers", "case"]),
    (h1.BodyLength.of, ["message", "method"]),
    (Message.request, ["method", "target", "version"]),
    (Message.response, ["status_code", "version"]),
    (Message.upgrade_required, ["request", "version", "protocol"]),
    (Upgrade.request, ["host", "target", "key", "version"]),
    (Upgrade.response, ["key", "version"]),
    (Connect.request, ["authority", "target", "version"]),
    (Connect.response, ["version"]),
    (Handshake.refusal, ["request", "version"]),
    (Handshake.forbidden, ["request", "version"]),
    (common.Fields.message, ["fields", "version"]),
    (common.Fields.into_message, ["fields", "version"]),
    (fields.Integer.encode, ["value", "prefix_bits", "flags"]),
    (fields.StringLiteral.encode, ["value", "prefix_bits", "flags", "huffman"]),
    (fields.StringLiteral.encode_shorter, ["value", "prefix_bits", "flags"]),
    (HSTSStore.learn, ["self", "host", "header", "secure"]),
    (quic.QUICNegotiated.__init__, ["self", "alpn", "version"]),
    (Gate.__init__, ["self", "max_connections", "max_connections_per_ip", "max_connection_rate", "max_connection_history"]),
    (WebSocketConnection.close, ["self", "code", "reason"]),
    (Handshake.origin_allowed, ["headers", "allowed", "absent"]),
    # h2::Frame's variants, fields in declaration order. `Headers` has no
    # `dependency`, which the C ABI cannot carry.
    (h2.Frame.Data, ["stream_id", "end_stream", "data"]),
    (h2.Frame.Headers, ["stream_id", "end_stream", "end_headers", "block"]),
    (h2.Frame.Priority, ["stream_id", "dependency", "exclusive", "weight"]),
    (h2.Frame.RstStream, ["stream_id", "error_code"]),
    (h2.Frame.Settings, ["ack", "params"]),
    (h2.Frame.PushPromise, ["stream_id", "promised_stream_id", "block"]),
    (h2.Frame.Ping, ["ack", "payload"]),
    (h2.Frame.GoAway, ["last_stream_id", "error_code", "debug_data"]),
    (h2.Frame.WindowUpdate, ["stream_id", "increment"]),
    (h2.Frame.Continuation, ["stream_id", "end_headers", "block"]),
    (h2.Frame.parse, ["buffer", "max_frame_size"]),
    (h3.Frame.Data, ["data"]),
    (h3.Frame.Headers, ["block"]),
    (h3.Frame.CancelPush, ["push_id"]),
    (h3.Frame.Settings, ["params"]),
    (h3.Frame.PushPromise, ["push_id", "block"]),
    (h3.Frame.GoAway, ["id"]),
    (h3.Frame.MaxPushID, ["push_id"]),
    (h3.Frame.parse, ["buffer"]),
    (hpack.Encoder.encode, ["self", "headers"]),
    (hpack.Decoder.decode, ["self", "block"]),
    (hpack.Decoder.resolve, ["self", "index"]),
    (qpack.Encoder.encode, ["self", "stream_id", "headers"]),
    (qpack.Decoder.decode, ["self", "stream_id", "block"]),
    (ServerHandle.close, ["self", "timeout"]),
    (Cluster.close, ["self", "timeout"]),
    (BodyStream.__init__, ["self", "source", "length", "capacity"]),
    (BodySender.send, ["self", "data"]),
    (BodySender.blocking_send, ["self", "data"]),
    (websocket.Frame.__init__, ["self", "opcode", "payload"]),
    (websocket.Frame.take, ["buffer"]),
    (Handshake.same_origin, ["headers", "secure"]),
    (Message.finalize_response, ["self", "date", "hsts"]),
    (Message.finalize_request, ["self", "authority"]),
    (ResponseFinalizer.__init__, ["self", "hsts"]),
    (RequestFinalizer.__init__, ["self", "authority"]),
    (Civil.__init__, ["self", "year", "month", "day", "hour", "minute", "second"]),
]

def test_dates_live_in_codecs_date_as_in_the_crate():
    # codecs::date holds Civil and HTTPDate; finalizer keeps only the cache.
    assert not any(hasattr(finalizer, name) for name in ("DAY_NAMES", "MONTH_NAMES", "DATE_LENGTH"))
    assert not any(hasattr(DateCache, name) for name in ("civil_from_days", "shared", "http_date"))

# ``X::new(content)``: the content (and the media type, for TextResponse) and
# nothing else positional; ``status_code=`` and ``headers=`` are the keywords
# Python adds, standing for ``with_status_code`` and ``headers.set``.
READY_MADE_NEW = [
    (TextResponse.__init__, ["self", "content_type", "content"]),
    (PlainTextResponse.__init__, ["self", "content"]),
    (HTMLResponse.__init__, ["self", "content"]),
    (MarkdownResponse.__init__, ["self", "content"]),
    (JSONResponse.__init__, ["self", "content"]),
    (FileResponse.__init__, ["self", "path"]),
    (RedirectResponse.__init__, ["self", "location"]),
]

@pytest.mark.parametrize("function, names", READY_MADE_NEW, ids=[function.__qualname__ for function, names in READY_MADE_NEW])
def test_a_ready_made_response_takes_what_its_new_takes(function: Callable[..., Any], names: List[str]):
    parameters = list(inspect.signature(function).parameters.values())
    positional = [parameter for parameter in parameters if parameter.kind is not inspect.Parameter.KEYWORD_ONLY]
    keywords = [parameter.name for parameter in parameters if parameter.kind is inspect.Parameter.KEYWORD_ONLY]

    assert [parameter.name for parameter in positional] == names
    assert all(parameter.default is inspect.Parameter.empty for parameter in positional)
    assert keywords == ["status_code", "headers"]

    # The status ``X::new`` gives: 200 OK, and 307 for a redirect, which
    # keeps the method (RFC 9110 §15.4.8).
    status_code = inspect.signature(function).parameters["status_code"].default
    assert status_code == (307 if function is RedirectResponse.__init__ else 200)

@pytest.mark.parametrize("function, names", REQUIRED, ids=[function.__qualname__ for function, names in REQUIRED])
def test_what_the_crate_requires_has_no_default_here(function: Callable[..., Any], names: List[str]):
    parameters = list(inspect.signature(function).parameters.values())

    assert [parameter.name for parameter in parameters] == names, "the crate's parameter names, in its order"
    for parameter in parameters:
        assert parameter.default is inspect.Parameter.empty, f"{parameter.name} has no default in the crate"

# The structs' fields in declaration order; Settings::default() is `default`.
# The last of each came to Python after the others, so it may be left out, and
# then says what a peer that never sends the setting says (RFC 9218 §2.1.1,
# RFC 9297 §2.1.1: 0 unless sent).
SETTINGS = [
    (h2.Settings, ["header_table_size", "enable_push", "max_concurrent_streams", "initial_window_size", "max_frame_size", "max_header_list_size", "enable_connect_protocol", "no_rfc7540_priorities"]),
    (h3.Settings, ["qpack_max_table_capacity", "qpack_blocked_streams", "max_field_section_size", "enable_connect_protocol", "h3_datagram"]),
]

@pytest.mark.parametrize("settings, names", SETTINGS, ids=["h2", "h3"])
def test_settings_hold_every_field_the_crates_do(settings: Any, names: List[str]):
    parameters = list(inspect.signature(settings.__init__).parameters.values())[1:]

    assert [parameter.name for parameter in parameters] == names
    assert all(parameter.default is inspect.Parameter.empty for parameter in parameters[:-1])
    assert parameters[-1].default is False

    struct = ffi.H2Settings if settings is h2.Settings else ffi.H3Settings
    assert names == [name for name, kind in struct._fields_], "a field the ABI carries is dropped on the way through Python"

    default = settings.default()
    assert default.parameters() == settings(*[getattr(default, name) for name in names]).parameters()

def test_a_settings_parameter_of_either_kind_is_applied():
    http2 = h2.Settings.default()
    for value in (0, 1):
        http2.apply(h2.Settings.NO_RFC7540_PRIORITIES, value)
        assert (h2.Settings.NO_RFC7540_PRIORITIES, value) in http2.parameters(), "RFC 9218 §2.1.1"

    http3 = h3.Settings.peer()
    http3.apply(h3.Settings.H3_DATAGRAM, 1)
    assert (h3.Settings.H3_DATAGRAM, 1) in http3.parameters(), "RFC 9297 §2.1.1"

def test_every_frame_type_the_library_reads_has_a_name():
    # RFC 9218 §7.1: type 0x10 on stream 0, the prioritized stream first.
    wire = b"\x00\x00\x07\x10\x00\x00\x00\x00\x00" + b"\x00\x00\x00\x01u=1"
    read, frame = h2.Frame.parse(wire, 16384)
    assert read == len(wire) and frame is not None
    assert frame.kind() is h2.FrameType.PRIORITY_UPDATE and "PRIORITY_UPDATE" in repr(frame)
    assert h2.Frame.PriorityUpdate(1, "u=1").encode() == wire

    # RFC 9218 §7.2: 0xF0700 for a request stream, 0xF0701 for a push.
    for push, code, kind in ((False, b"\x80\x0f\x07\x00", h3.FrameType.PRIORITY_UPDATE_REQUEST), (True, b"\x80\x0f\x07\x01", h3.FrameType.PRIORITY_UPDATE_PUSH)):
        wire = code + b"\x04\x00u=1"
        read, frame = h3.Frame.parse(wire)
        assert read == len(wire) and frame is not None and frame.kind() is kind
        assert h3.Frame.PriorityUpdate(push, 0, b"u=1").encode() == wire

    for code in range(256):
        h2.FrameType.from_code(code)
    assert h3.Code.DATAGRAM_ERROR.name_of() == "H3_DATAGRAM_ERROR"

def test_required_arguments_still_produce_the_specified_values():
    assert h1.Persistence.keep_alive(None, Version.V1_1), "RFC 9112 §9.3: HTTP/1.1 persists by default"
    assert not h1.Persistence.keep_alive(None, Version.V1_0), "RFC 9112 §9.3: HTTP/1.0 does not"
    assert h1.Field.encode("x-a", "b", soyokaze.HeaderCase.LOWER) == b"x-a: b\r\n"
    assert fields.Integer.encode(10, 5, 0) == bytes([0b000_01010]), "RFC 7541 §C.1.1"
    assert fields.Integer.encode(10, 5, 0b111_00000) == bytes([0b111_01010]), "flags fill the bits above the prefix"

    message = common.Fields.message([(":status", "204")], Version.V2_0)
    assert message.status_code == 204 and message.version == Version.V2_0

@pytest.mark.parametrize("error", [
    soyokaze.ProtocolError("bad"),
    Error.stream(3, 0x8, "cancelled"),
    soyokaze.ClosedError(),
    Elapsed(2.0),
])
def test_an_error_survives_pickling_and_copying_unchanged(error: Error):
    import copy
    import pickle

    for clone in (pickle.loads(pickle.dumps(error)), copy.copy(error)):
        assert type(clone) is type(error)
        assert str(clone) == str(error)
        assert (clone.reason, clone.id, clone.code) == (error.reason, error.id, error.code)

def test_a_reason_that_is_not_valid_text_still_renders():
    error = soyokaze.ProtocolError("bad \udc80 octet")
    assert str(error).startswith("protocol violation: bad ")

# ------------------------------------------------------------ h2 frames

def test_a_ping_payload_is_exactly_eight_octets() -> None:
    # h2::Frame::Ping carries a [u8; 8]; RFC 9113 §6.7 fixes the length.
    assert h2.Frame.Ping(True, b"12345678").payload() == b"12345678"
    for payload in (b"", b"1234567", b"123456789"):
        with pytest.raises(soyokaze.InvalidError):
            h2.Frame.Ping(False, payload)

def test_a_frame_past_the_advertised_maximum_is_refused() -> None:
    # RFC 9113 §4.2: a frame over SETTINGS_MAX_FRAME_SIZE is an error; the
    # crate's Frame::parse returns Error::Limit.
    encoded = h2.Frame.Data(1, False, bytes(17)).encode()
    with pytest.raises(soyokaze.LimitError):
        h2.Frame.parse(encoded, 16)
    read, frame = h2.Frame.parse(encoded, 17)
    assert frame is not None and read == len(encoded)

# ---------------------------------------------------------------- fields

def test_hpack_resolves_across_both_tables_or_fails() -> None:
    decoder = hpack.Decoder()
    assert decoder.resolve(1) == HeaderField(":authority", ""), "RFC 7541 Appendix A: index 1"
    assert decoder.resolve(61) == HeaderField("www-authenticate", ""), "RFC 7541 Appendix A: index 61"
    with pytest.raises(soyokaze.ProtocolError):
        decoder.resolve(0)  # RFC 7541 §6.1: index 0 is a decoding error
    with pytest.raises(soyokaze.ProtocolError):
        decoder.resolve(62)  # the dynamic table is empty

def test_qpack_resolves_or_fails() -> None:
    decoder = qpack.Decoder()
    assert decoder.resolve(True, 0, 0) == HeaderField(":authority", ""), "RFC 9204 Appendix A: index 0"
    assert decoder.resolve_name(True, 0, 98) == "x-frame-options", "RFC 9204 Appendix A: index 98"
    with pytest.raises(soyokaze.ProtocolError):
        decoder.resolve(True, 0, 99)
    with pytest.raises(soyokaze.ProtocolError):
        decoder.resolve_name(False, 0, 0)

def test_a_field_marked_never_indexed_is_never_indexed() -> None:
    marked = HeaderField("x-token", "v").with_never_indexed(True)
    assert marked.never_indexed and not marked.indexable()

    # RFC 7541 §6.2.3: the literal never indexed starts 0001.
    assert hpack.Encoder().encode([marked])[0] & 0xF0 == 0x10

    # The single-field call cannot carry the mark, so it refuses rather than
    # letting the field be indexed.
    with pytest.raises(soyokaze.InvalidError):
        hpack.Encoder().encode_field(marked)

def test_a_section_decodes_to_header_fields() -> None:
    decoder = hpack.Decoder()
    # RFC 7541 C.3.1.
    decoded = decoder.decode(bytes.fromhex("828684410f7777772e6578616d706c652e636f6d"))
    assert decoded == [
        HeaderField(":method", "GET"),
        HeaderField(":scheme", "http"),
        HeaderField(":path", "/"),
        HeaderField(":authority", "www.example.com"),
    ]

# ---------------------------------------------------------------- bodies

def test_a_piece_past_the_declared_length_is_refused_and_not_sent() -> None:
    # BodySender::send returns Error::Limit for a piece that would take the
    # body past its length; the piece is not sent, so the budget is unspent.
    message = Message.response(200, Version.V1_1)
    sender = BodySender(library.soyokaze_message_set_body_channel(message.handle, 4, 4))
    try:
        sender.blocking_send(b"abc")
        with pytest.raises(soyokaze.LimitError):
            sender.blocking_send(b"de")
        sender.blocking_send(b"d")  # the refused piece spent nothing
    finally:
        sender.end()

def test_a_send_once_the_stream_is_gone_is_closed() -> None:
    # BodySender::send returns Error::Closed once nothing will read the stream.
    message = Message.response(200, Version.V1_1)
    sender = BodySender(library.soyokaze_message_set_body_channel(message.handle, 4, -1))
    message.clear_body()
    with pytest.raises(soyokaze.ClosedError):
        sender.blocking_send(b"x")
    sender.end()
    with pytest.raises(soyokaze.ClosedError):
        sender.blocking_send(b"x")

async def test_an_awaited_send_raises_as_the_blocking_one_does() -> None:
    message = Message.response(200, Version.V1_1)
    sender = BodySender(library.soyokaze_message_set_body_channel(message.handle, 4, 1))
    try:
        await sender.send(b"a")
        with pytest.raises(soyokaze.LimitError):
            await sender.send(b"b")
    finally:
        sender.end()
    with pytest.raises(soyokaze.ClosedError):
        await sender.send(b"c")

# --------------------------------------------------------------- finalizer

def test_finalizing_a_response_stamps_a_date_and_no_policy_when_given_none() -> None:
    # Message::finalize_response(&DateCache, None): RFC 9110 §6.6.1 Date, no HSTS.
    message = Message.response(200, Version.V1_1)
    message.secure = True
    message.finalize_response(DateCache(), None)

    headers = message.headers
    assert len(headers.get_all("date")) == 1
    assert not headers.contains("strict-transport-security")

def test_finalizing_a_request_without_an_authority_leaves_host_out() -> None:
    message = Message.request(Method.GET, "/", Version.V1_1)
    message.finalize_request(None)
    assert not message.headers.contains("host")

    message = Message.request(Method.GET, "/", Version.V1_1)
    message.finalize_request("example.test")
    assert message.headers.get_all("host") == ["example.test"], "RFC 9112 §3.2"

def test_a_request_finalizer_adds_alt_used_once_set() -> None:
    # RequestFinalizer::with_alt_used: RFC 7838 §5, Alt-Used on every request.
    finalizer = RequestFinalizer("example.test")
    assert finalizer.alt_used is None
    assert finalizer.with_alt_used("alt.example:443") is finalizer
    assert finalizer.alt_used == "alt.example:443"

    message = Message.request(Method.GET, "/", Version.V1_1)
    finalizer.finalize(soyokaze.Role.USER_AGENT, message)
    assert message.headers.get_all("alt-used") == ["alt.example:443"]

# ---------------------------------------------------------------- settings

def test_the_http_2_defaults_are_the_crates() -> None:
    settings = h2.Settings.default()

    assert settings.header_table_size == 4096, "RFC 9113 §6.5.2: the initial SETTINGS_HEADER_TABLE_SIZE"
    assert settings.initial_window_size == 65_535, "RFC 9113 §6.5.2"
    assert settings.max_frame_size == 16_384, "RFC 9113 §6.5.2"
    assert settings.max_concurrent_streams is None and settings.max_header_list_size is None
    assert settings.no_rfc7540_priorities, "the crate's default: it follows RFC 9218, not RFC 7540's tree"

def test_the_http_3_defaults_leave_the_field_section_unbounded() -> None:
    settings = h3.Settings.default()

    assert settings.max_field_section_size is None, "RFC 9114 §7.2.4.1: unlimited unless set"
    explicit = h3.Settings(settings.qpack_max_table_capacity, settings.qpack_blocked_streams, 8192, settings.enable_connect_protocol)
    assert (h3.Settings.MAX_FIELD_SECTION_SIZE, 8192) in explicit.parameters()

# --------------------------------------------------------------- websocket

def test_a_new_frame_is_whole_and_unmasked() -> None:
    # Frame::new(opcode, payload): fin set, no mask.
    frame = websocket.Frame(websocket.Opcode.TEXT, b"Hello")

    assert frame.fin and frame.mask is None
    assert frame.encode() == bytes([0x81, 0x05]) + b"Hello", "RFC 6455 §5.7: a single-frame unmasked text message"

def test_taking_a_frame_consumes_it_from_the_buffer_and_unmasks_it() -> None:
    # RFC 6455 §5.7: a single-frame masked text message containing "Hello".
    masked = bytes([0x81, 0x85, 0x37, 0xFA, 0x21, 0x3D, 0x7F, 0x9F, 0x4D, 0x51, 0x58])
    buffer = bytearray(masked + b"\x89")

    frame = websocket.Frame.take(buffer)
    assert frame is not None
    assert (frame.fin, frame.opcode, frame.mask, frame.payload) == (True, websocket.Opcode.TEXT, bytes([0x37, 0xFA, 0x21, 0x3D]), b"Hello")
    assert buffer == bytearray(b"\x89"), "only the frame's octets are taken"

    assert websocket.Frame.take(buffer) is None, "more octets are needed"
    assert buffer == bytearray(b"\x89"), "nothing is taken when the frame is incomplete"

# ---------------------------------------------------------------- server

async def test_a_server_needs_a_port() -> None:
    # Server::serve and Server::run return Error::Invalid for no ports.
    with pytest.raises(soyokaze.InvalidError):
        await soyokaze.Server().serve(lambda request: Response(204), [])
    with pytest.raises(soyokaze.InvalidError):
        await soyokaze.Server().run(lambda request: Response(204), [], 1)

# ---------------------------------------------------------------- exports

# Names the crate re-exports at its root that the package does not, each with
# why. Everything else the crate's root names, the package's root names too.
NOT_EXPORTED = {
    "BodyReader": "an AsyncRead adapter; Python reads a body with chunk() or async iteration",
    "ConnectionID": "a newtype over octets; Python passes bytes",
    "StreamID": "a newtype over a number; Python passes int",
    "Piece": "a streamed body's item; Python streams bytes",
    "PublicSuffixList": "the cookie jar's suffix rules are reached through CookieJar here",
    "PublicSuffixes": "as PublicSuffixList",
    "SingleLabel": "as PublicSuffixList",
    "ByteRange": "ByteRanges.parse_set reads a Range field; FileResponse.serve answers it",
    "EntityTag": "as ByteRange",
    "RequestBuilder": "the verbs take headers=, params=, timeout= and total_timeout= as keywords",
    "RequestOptions": "send() takes timeout= and total_timeout= as keywords",
    "SystemResolver": "the platform's resolver is what ClientConfig(resolver=None) takes",
    "PoolLimits": "ClientConfig takes the pool_idle_* fields flat",
    "AcceptBackoff": "ServerConfig takes accept_backoff as an (initial, maximum) pair",
    "ECHStatus": "Security reports ECH as its own fields",
    "WebSocketMessage": "WebSocketConnection.read() hands back str or bytes",
    "Interim": "a handler sends an interim response with Request.send_interim",
    "InterimReceiver": "the server's end of Interim, which the library holds",
    "ByteRangesBody": "the multipart/byteranges body FileResponse.serve builds and sends itself",
    "Observation": "the per-connection state the server keeps; ServerConfig(observer=) is the hook",
    "ObservedConnection": "the guard the server holds to tell an observer a connection opened and closed",
    "Observer": "ServerConfig(observer=) takes any function of a ServerEvent",
    "IdentityStore": "the server's replaceable identities, which Server.reload replaces",
    "PlatformRoots": "the platform trust store the native library loads itself when no roots are given",
    "NamedIdentity": "ServerConfig(server_names=) and Server.reload take (name, Identity) pairs",
    "ForwardedNode": "ForwardedElement carries each node as the text it was sent as",
    "IPNetwork": "TrustedProxies takes its networks as text",
}

def crate_root_names() -> List[str]:
    """Every name ``src/lib.rs`` re-exports with a root ``pub use``."""
    import pathlib
    import re

    lib = pathlib.Path(__file__).resolve().parents[3] / "src" / "lib.rs"
    names: List[str] = []
    for match in re.finditer(r"^pub use [\w:]+::(?:\{([^}]*)\}|(\w+));", lib.read_text(), re.MULTILINE):
        listed = match.group(1) if match.group(1) is not None else match.group(2)
        names.extend(name.strip() for name in listed.split(",") if name.strip())
    return names

def test_the_package_root_names_what_the_crate_root_names():
    names = crate_root_names()
    assert "Client" in names and "Shutdown" in names, "the crate's root re-exports were read"

    missing = [name for name in names if name not in NOT_EXPORTED and not hasattr(soyokaze, name)]
    assert missing == [], f"re-exported by the crate but not by the package: {missing}"

    stale = [name for name in NOT_EXPORTED if name not in names or hasattr(soyokaze, name)]
    assert stale == [], f"listed as not exported, but the crate does not name them or the package does: {stale}"

# ------------------------------------------------------------- zero rule

def test_a_c_number_keeps_the_crates_zero():
    """A zero here is the crate's zero (no bound, at once); the ABI's own zero
    takes the default, so the crate's zero crosses as a negative number and
    comes back as zero (``ffi::Double``)."""
    limits = Limits(read_timeout=0, handshake_timeout=2.5)
    struct = limits.build()
    assert struct.read_timeout < 0
    assert struct.handshake_timeout == 2.5
    assert Limits.taken(struct).read_timeout == 0
    assert Limits.taken(struct).handshake_timeout == 2.5

    config = soyokaze.ClientConfig(request_timeout=0, total_timeout=0, connection_attempt_delay=0, pool_idle_timeout=0).build()
    assert config.request_timeout < 0 and config.total_timeout < 0
    assert config.connection_attempt_delay < 0 and config.pool_idle_timeout < 0

    untouched = soyokaze.ClientConfig().build()
    assert untouched.request_timeout == 300.0, "a field left alone takes the crate's default"
    assert untouched.total_timeout == 0.0, "the C zero: the default, which is no total bound"

    server = soyokaze.ServerConfig(shutdown_timeout=0, accept_backoff=(0, 0)).build()
    assert server.shutdown_timeout < 0
    assert server.accept_backoff_initial < 0 and server.accept_backoff_maximum < 0
    assert soyokaze.ServerConfig(shutdown_timeout=5).build().shutdown_timeout == 5

def test_an_optional_timeout_crosses_as_none_zero_or_itself():
    """``Option<f64>``: ``None`` is the C zero (the configured value), the
    crate's zero is negative (no bound), and anything else is itself."""
    assert soyokaze.ffi.Double.optional(None) == 0.0
    assert soyokaze.ffi.Double.optional(0) < 0
    assert soyokaze.ffi.Double.optional(2.5) == 2.5

# ----------------------------------------------------------------- tokens

def test_a_member_equals_and_hashes_as_the_text_it_is_written_as():
    assert Method.POST == "POST" and Method.POST != "post", "RFC 9110 §9.1: a method is case-sensitive"
    assert Version.V1_1 == "HTTP/1.1"
    assert soyokaze.Compression.GZIP == "gzip"
    assert soyokaze.SameSite.LAX == "Lax"
    assert "GET" in {Method.GET} and Method.GET in {"GET"}
    assert {Method.GET: 1}["GET"] == 1
    assert str(Method.POST) == "POST" and int(Method.POST) == 2
    assert Method.GET != Version.V1_0, "members of different enumerations differ"
    assert Method.GET != 0, "equality agrees with the hash, so a member is not its number"
    assert Request("GET", "/").method == "GET"

# ---------------------------------------------------------- constructors

@pytest.mark.parametrize("build", [
    lambda: Response("hi"),
    lambda: Response(True),
    lambda: Response(200, body={"a": 1}),
    lambda: Response(200, headers={"a": 1}),
    lambda: Response(200, version="HTTP/1.1"),
    lambda: Request(0.5, "/"),
    lambda: Request("GET", b"/"),
    lambda: Request("GET", "/", body=[1, 2]),
    lambda: Request("GET", "/").with_params([("q", 1)]),
    lambda: PlainTextResponse(b"bytes"),
    lambda: PlainTextResponse("x", status_code="404"),
    lambda: RedirectResponse(None),
    lambda: soyokaze.Headers("a: b"),
])
def test_a_constructor_refuses_an_argument_of_the_wrong_type(build: Callable[[], Any]):
    with pytest.raises(TypeError):
        build()

def test_a_ready_made_response_takes_its_status_code():
    assert JSONResponse({"error": "not found"}, status_code=404).status_code == 404
    assert PlainTextResponse("x", status_code=201, headers={"x-a": "b"}).headers.get("x-a") == "b"
    assert RedirectResponse("/new").status_code == 307
    assert RedirectResponse("/new", status_code=308).status_code == 308

# ------------------------------------------------- functions live on types

@pytest.mark.parametrize("module, owner, names", [
    ("soyokaze.codecs.base64", "Base64", ["symbol", "value", "encoded_len", "sextets", "encode", "decode"]),
    ("soyokaze.codecs.huffman", "Huffman", ["table", "encoded_len", "encode", "decode"]),
    ("soyokaze.helpers.scan", "Scan", ["holds_zero", "holds_less", "marks_zero", "word_at", "find", "copy", "same", "classify_field_value", "is_field_value", "all_in_class"]),
    ("soyokaze.helpers.sha1", "SHA1", ["digest"]),
    ("soyokaze.helpers.sha256", "SHA256", ["digest"]),
    ("soyokaze.helpers.md5", "MD5", ["digest"]),
    ("soyokaze.runtime", "Threads", ["offload"]),
    ("soyokaze.runtime", "Runtime", ["resolved"]),
])
def test_functions_are_on_the_type_the_crate_puts_them_on(module: str, owner: str, names: List[str]):
    # As in the crate, a module's top level holds types and its functions
    # belong to one: `Base64::encode`, `SHA1::digest`.
    import importlib

    loaded = importlib.import_module(module)
    kind = getattr(loaded, owner)
    assert all(callable(getattr(kind, name, None)) for name in names), [name for name in names if not callable(getattr(kind, name, None))]
    # Dunder names are the interpreter's own (Python 3.14 adds `__annotate__`).
    free = [name for name, value in vars(loaded).items() if inspect.isfunction(value) and value.__module__ == loaded.__name__ and not name.startswith("__")]
    assert free == [], f"{module} has functions at its top level: {free}"

# ----------------------------------------------------------------- names

REPOSITORY: pathlib.Path = pathlib.Path(__file__).resolve().parents[3]

def test_every_status_the_texts_name_is_one_the_header_declares():
    header = (REPOSITORY / "include" / "soyokaze.h").read_text(encoding="utf-8")
    declared = set(re.findall(r"\bSOYOKAZE_\w+", re.sub(r"/\*.*?\*/", "", header, flags=re.S))) | {"SOYOKAZE_LIBRARY"}
    texts = [REPOSITORY / "include" / "soyokaze.h", REPOSITORY / "docs" / "c.md", REPOSITORY / ".docs" / "ffi.md", *(REPOSITORY / "src" / "ffi").rglob("*.rs"), *(REPOSITORY / "ports" / "python" / "src").rglob("*.py")]
    unknown = {(text.name, name) for text in texts for name in re.findall(r"\bSOYOKAZE_\w*[A-Z0-9]\b", text.read_text(encoding="utf-8")) if name not in declared}
    assert unknown == set()

def test_what_the_package_exports_is_its_own():
    assert not {"Optional", "TypeAlias"} & set(soyokaze.__all__), "the typing module's names are not the package's"
