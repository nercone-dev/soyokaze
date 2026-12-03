"""Content-coding settings and the presets for small memory.

The coding settings are checked against what the codings promise: a body
coded at any setting decodes to what was coded (RFC 9110 §8.4.1), and a
setting outside a codec's range is brought into it rather than failing. The
presets are checked for what they promise: they only lower ceilings, and they
keep what HTTP itself requires.
"""

import pathlib
import re
from typing import Dict, List, Tuple

import pytest

import soyokaze
from soyokaze import ClientConfig, ClientLimits, Compression, Limits, Message, ServerConfig, ServerLimits, Version
from soyokaze.codecs.compression import EncoderSettings
from soyokaze.versions import h1, h2, h3

CODINGS: List[Compression] = [Compression.ZSTD, Compression.BROTLI, Compression.GZIP, Compression.DEFLATE]

BODY: bytes = b"soyokaze " * 4096

# ------------------------------------------------------------- settings

def test_default_settings_code_exactly_as_no_settings_do():
    for coding in CODINGS:
        assert coding.encode(BODY, EncoderSettings()) == coding.encode(BODY), coding.as_str()

def test_a_body_coded_at_any_setting_decodes_to_what_was_coded():
    extremes = [
        EncoderSettings(zstd_level=-7, brotli_quality=0, brotli_window=10, deflate_level=0),
        EncoderSettings(zstd_level=19, brotli_quality=11, brotli_window=24, deflate_level=9),
        EncoderSettings.compact(),
    ]

    for settings in extremes:
        for coding in CODINGS:
            encoded = coding.encode(BODY, settings)
            assert coding.decode(encoded, len(BODY)) == BODY, f"{coding.as_str()} at {settings!r}"

def test_a_setting_out_of_range_is_brought_into_range_rather_than_refused():
    wild = EncoderSettings(zstd_level=1000, brotli_quality=99, brotli_window=99, deflate_level=99)

    for coding in CODINGS:
        assert coding.decode(coding.encode(BODY, wild), len(BODY)) == BODY, coding.as_str()

def test_deflate_level_zero_stores_without_compressing():
    """RFC 1951 §3.2.4: a stored block carries its octets as they are, so the
    coded body is at least as long as the body."""
    stored = EncoderSettings(deflate_level=0)

    assert len(Compression.DEFLATE.encode(BODY, stored)) >= len(BODY)
    assert len(Compression.DEFLATE.encode(BODY)) < len(BODY)

def test_settings_cross_the_boundary_unchanged():
    for settings in (EncoderSettings(), EncoderSettings.compact(), EncoderSettings(zstd_level=-3, brotli_quality=0, brotli_window=12, deflate_level=0)):
        copy = EncoderSettings.__new__(EncoderSettings)
        copy.load(settings.build())
        assert copy == settings

def test_the_compact_settings_spend_less_than_the_defaults():
    default, compact = EncoderSettings(), EncoderSettings.compact()

    assert compact.zstd_level <= default.zstd_level
    assert compact.brotli_quality <= default.brotli_quality
    assert compact.brotli_window <= default.brotli_window
    assert compact.deflate_level <= default.deflate_level

async def test_a_message_is_compressed_with_the_settings_it_is_given():
    for coding in CODINGS:
        message = Message.response(200, Version.V1_1)
        message.set_body(BODY)
        message.compression = coding
        message.compress(None, EncoderSettings(deflate_level=0, brotli_quality=0, zstd_level=-7))

        assert message.header("content-encoding") == coding.as_str()
        assert coding.decode(await message.body(), len(BODY)) == BODY

    sizes: List[int] = []
    for level in (0, 9):
        message = Message.response(200, Version.V1_1)
        message.set_body(BODY)
        message.compression = Compression.DEFLATE
        message.compress(None, EncoderSettings(deflate_level=level))
        sizes.append(len(await message.body()))

    assert sizes[0] >= len(BODY) > sizes[1], "the level given is the level used"

# ------------------------------------------------------------- limits

def test_the_coding_settings_are_part_of_the_limits():
    limits = Limits(zstd_level=7, brotli_quality=2, brotli_window=16, deflate_level=1)

    assert limits.encoder() == EncoderSettings(7, 2, 16, 1)
    assert Limits.taken(limits.build()).encoder() == EncoderSettings(7, 2, 16, 1)
    assert Limits().encoder() == EncoderSettings(), "the defaults are the codec defaults"

def test_a_zero_level_survives_the_boundary():
    limits = Limits(zstd_level=0, brotli_quality=0, deflate_level=0)
    back = Limits.taken(limits.build())

    assert (back.zstd_level, back.brotli_quality, back.deflate_level) == (0, 0, 0)

def test_each_versions_limits_carry_the_coding_settings():
    limits = Limits(zstd_level=5, brotli_quality=3, brotli_window=19, deflate_level=2)

    for view in (h1.H1Limits.of(limits), h2.H2Limits.of(limits), h3.H3Limits.of(limits)):
        assert (view.zstd_level, view.brotli_quality, view.brotli_window, view.deflate_level) == (5, 3, 19, 2)

# ------------------------------------------------------------- presets

CEILINGS: Tuple[str, ...] = (
    "max_message_size", "max_message_body_size", "max_decompressed_body_size", "max_start_line_size",
    "max_headers_size", "max_header_count", "max_chunk_header_size", "read_chunk_size", "stream_chunk_size",
    "idle_capacity", "inline_body_size", "output_high_water", "max_pending_handshakes", "max_concurrent_streams",
    "max_connection_buffer_size", "max_encoder_table_size", "max_outstanding_sections", "max_peer_uni_streams",
    "max_blocked_streams", "tunnel_backlog", "command_backlog", "brotli_window", "brotli_quality",
)

def test_compact_limits_raise_no_ceiling():
    default, compact = Limits(), Limits.compact()

    for name in CEILINGS:
        assert getattr(compact, name) <= getattr(default, name), name
    assert compact.max_concurrent_streams < default.max_concurrent_streams
    assert compact.max_connection_buffer_size < default.max_connection_buffer_size

def test_compact_limits_keep_what_http_requires():
    """RFC 9110 §4.1 has every recipient take at least 8000 octets of URI, so
    the request line and the field section must hold that much; RFC 9113
    §6.5.2 starts the HPACK table at 4096 octets; RFC 8446 §5.1 lets one TLS
    record carry 2^14 octets; RFC 6265 §6.1 has a user agent keep at least
    3000 cookies and 50 per domain."""
    compact = Limits.compact()

    assert compact.max_start_line_size >= 8000
    assert compact.max_headers_size >= 8000
    assert compact.max_encoder_table_size >= 4096
    assert compact.stream_chunk_size >= 1 << 14
    assert compact.max_cookies >= 3000 and compact.max_cookies_per_domain >= 50
    assert compact.max_concurrent_streams > 0, "a server that allows no stream serves nothing"

def test_compact_limits_leave_the_timeouts_and_flood_counters_as_they_are():
    default, compact = Limits(), Limits.compact()

    for name in ("handshake_timeout", "read_timeout", "write_timeout", "receive_timeout", "send_timeout", "max_premature_resets", "max_idle_frames"):
        assert getattr(compact, name) == getattr(default, name), name

def fields(limits: Limits) -> Dict[str, object]:
    """Every field of ``limits``, to compare two of them by value."""
    return {name: getattr(limits, name) for name in Limits.FIELDS}

def test_server_and_client_presets_are_built_on_compact_limits():
    compact = fields(Limits.compact())

    assert fields(ServerLimits.compact().message) == compact
    server = ServerConfig.compact().limits
    assert server is not None and fields(server.message) == compact
    assert server.max_connections == ServerLimits.compact().max_connections

    client = ClientLimits.compact().message
    assert {**fields(client), "min_body_rate": compact["min_body_rate"]} == compact
    assert client.min_body_rate == 0, "a client sets no floor on body rate, as by default"
    assert fields(ClientConfig.compact().limits.message) == fields(client)

def test_the_server_preset_admits_fewer_connections():
    default, compact = ServerLimits(), ServerLimits.compact()

    assert 0 < compact.max_connections < default.max_connections
    assert 0 < compact.max_connections_per_ip <= compact.max_connections
    assert compact.backlog <= default.backlog
    assert compact.max_connection_history <= default.max_connection_history

def test_the_client_preset_pool_is_the_crates():
    """Python keeps the pool's compact figures itself (the ABI has no pool
    struct); they must be the ones ``PoolLimits::compact`` holds."""
    source = (pathlib.Path(__file__).resolve().parents[3] / "src" / "api" / "pool.rs").read_text()
    match = re.search(r"pub fn compact\(\) -> Self \{\s*Self \{ per_origin: (\d+), total: (\d+),", source)
    assert match is not None, "PoolLimits::compact was read"

    assert ClientConfig.POOL_COMPACT == (int(match.group(1)), int(match.group(2)))

    config = ClientConfig.compact()
    built = config.build()
    assert (built.pool_idle_per_origin, built.pool_idle_total) == ClientConfig.POOL_COMPACT

@pytest.mark.parametrize("make", [ServerConfig.compact, ServerConfig])
async def test_a_compact_server_and_client_serve(make):
    async def hello(request: soyokaze.Request) -> soyokaze.Response:
        return soyokaze.PlainTextResponse("hello")

    handle = await soyokaze.Server(make()).serve(hello, [soyokaze.Port.TCP(0)])
    async with handle:
        response = await soyokaze.Client(ClientConfig.compact()).get(f"http://127.0.0.1:{handle.port}/")
        assert response.status_code == 200
        assert await response.bytes() == b"hello"
