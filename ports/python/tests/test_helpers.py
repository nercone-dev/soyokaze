"""The codecs, verified against their RFCs' own test vectors."""

import pytest

import soyokaze
from soyokaze import hsts
from soyokaze.codecs import base64, hpack, huffman, qpack
from soyokaze.codecs.fields import HeaderField
from soyokaze.helpers import sha1

def test_base64_round_trips_and_matches_rfc_4648():
    assert base64.Base64.encode(b"") == ""
    assert base64.Base64.encode(b"f") == "Zg=="
    assert base64.Base64.encode(b"fo") == "Zm8="
    assert base64.Base64.encode(b"foo") == "Zm9v"
    assert base64.Base64.decode("Zm9vYmFy") == b"foobar"

    with pytest.raises(soyokaze.InvalidError):
        base64.Base64.decode("not base64!")

def test_sha1_matches_rfc_3174():
    assert sha1.SHA1.digest(b"abc").hex() == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert sha1.SHA1.digest(b"").hex() == "da39a3ee5e6b4b0d3255bfef95601890afd80709"

def test_huffman_matches_rfc_7541_appendix_c():
    assert huffman.Huffman.encode(b"www.example.com").hex() == "f1e3c2e5f23a6ba0ab90f4ff"
    assert huffman.Huffman.decode(bytes.fromhex("f1e3c2e5f23a6ba0ab90f4ff")) == b"www.example.com"

    with pytest.raises(soyokaze.ProtocolError):
        huffman.Huffman.decode(bytes.fromhex("ff" * 5))

def test_hpack_round_trips_a_section_through_its_dynamic_tables():
    encoder = hpack.Encoder()
    decoder = hpack.Decoder()

    fields = [HeaderField(":method", "GET"), HeaderField(":path", "/"), HeaderField("x-custom", "value")]

    for _ in range(2):
        block = encoder.encode(fields)
        assert decoder.decode(block) == fields, "the second block leans on the dynamic table and must still decode"

def test_hpack_refuses_a_block_that_references_nothing():
    decoder = hpack.Decoder()
    with pytest.raises(soyokaze.ProtocolError):
        decoder.decode(bytes([0xFF, 0xFF, 0xFF]))

def test_qpack_round_trips_without_a_dynamic_table():
    encoder = qpack.Encoder()
    decoder = qpack.Decoder()

    fields = [HeaderField(":method", "GET"), HeaderField("x-custom", "value")]
    block, instructions = encoder.encode(0, fields)
    assert instructions == b"", "with no capacity, nothing rides the encoder stream"

    decoded, answer = decoder.decode(0, block)
    assert decoded == fields

def test_qpack_round_trips_through_the_dynamic_table():
    encoder = qpack.Encoder()
    decoder = qpack.Decoder()

    decoder.set_max_capacity(4096)

    setup = encoder.set_max_capacity(4096)
    assert setup != b"", "announcing capacity rides the encoder stream"
    assert decoder.on_encoder_instructions(setup) == b""

    fields = [HeaderField("x-custom", "value"), HeaderField("x-other", "thing")]

    block, instructions = encoder.encode(0, fields)
    assert instructions != b"", "fresh fields are inserted into the dynamic table"

    increment = decoder.on_encoder_instructions(instructions)
    assert increment != b"", "insertions are answered with an Insert Count Increment"
    encoder.on_decoder_instructions(increment)

    decoded, answer = decoder.decode(0, block)
    assert decoded == fields

    later, instructions = encoder.encode(4, fields)
    assert instructions == b"", "acknowledged fields need no new insertions"
    assert len(later) < len(block), "the second block leans on the dynamic table"

    decoded, answer = decoder.decode(4, later)
    assert decoded == fields
    assert answer != b"", "a section leaning on the table is acknowledged"
    encoder.on_decoder_instructions(answer)

def test_hsts_policy_parses_and_builds():
    policy = hsts.HSTSPolicy.parse("max-age=31536000; includeSubDomains")
    assert policy.max_age == 31536000
    assert policy.include_subdomains and not policy.preload

    assert hsts.HSTSPolicy(60, preload=True).build() == "max-age=60; preload"

    # RFC 6797 §6.1: a field that cannot be trusted is not acted on at all,
    # which the crate's ``HSTSPolicy::parse`` says by returning ``None``.
    assert hsts.HSTSPolicy.parse("includeSubDomains") is None, "max-age is mandatory (§6.1.1)"
    assert hsts.HSTSPolicy.parse("max-age=1; max-age=2") is None, "a repeated directive cannot be trusted (§6.1)"
    assert hsts.HSTSPolicy.parse("max-age=abc") is None, "max-age is delta-seconds (§6.1.1)"

def test_hsts_store_remembers_and_withdraws():
    store = hsts.HSTSStore()

    store.learn("example.test", "max-age=60; includeSubDomains", secure=True)
    assert store.is_known_host("example.test")
    assert store.is_known_host("sub.example.test"), "includeSubDomains covers children"
    assert not store.is_known_host("other.test")

    store.learn("plain.test", "max-age=60", secure=False)
    assert not store.is_known_host("plain.test"), "a policy over plaintext could be injected and is ignored"

    store.learn("example.test", "max-age=0", secure=True)
    assert not store.is_known_host("example.test"), "max-age=0 withdraws"

    store.learn("kept.test", "max-age=60", secure=True)
    store.prune()
    assert store.is_known_host("kept.test"), "an unexpired entry survives a prune"

# RFC 6455 §5.7: "Hello" under the masking key 37 fa 21 3d.
def test_a_mask_applies_as_rfc_6455_section_5_7_shows():
    from soyokaze.websocket import Frame

    masked = Frame.apply_mask(bytes.fromhex("37fa213d"), b"Hello")
    assert masked.hex() == "7f9f4d5158"
    assert Frame.apply_mask(bytes.fromhex("37fa213d"), masked) == b"Hello"

def test_a_mask_covers_every_octet_of_text_that_is_not_ascii():
    from soyokaze.websocket import Frame

    text = "h\u00e9llo \u3042"
    masked = Frame.apply_mask(b"\x01\x02\x03\x04", text)
    assert len(masked) == len(text.encode())
    assert Frame.apply_mask(b"\x01\x02\x03\x04", masked) == text.encode()

@pytest.mark.parametrize("mask", [b"", b"\x01", b"\x01\x02\x03", b"\x01\x02\x03\x04\x05"])
def test_a_masking_key_that_is_not_four_octets_is_refused(mask: bytes):
    # RFC 6455 §5.2: the masking key is exactly 32 bits.
    from soyokaze.websocket import Frame, Opcode

    with pytest.raises(soyokaze.InvalidError):
        Frame.apply_mask(mask, b"payload")

    frame = Frame(Opcode.TEXT, b"payload")
    frame.mask = mask
    with pytest.raises(soyokaze.InvalidError):
        frame.encode()

def test_a_frame_with_a_four_octet_key_is_masked_on_the_wire():
    # RFC 6455 §5.7: a single-frame masked text message containing "Hello".
    from soyokaze.websocket import Frame, Opcode

    frame = Frame(Opcode.TEXT, b"Hello")
    frame.mask = bytes.fromhex("37fa213d")
    assert frame.encode().hex() == "818537fa213d7f9f4d5158"

def test_re_casing_in_place_keeps_every_octet_of_a_name_that_is_not_ascii():
    from soyokaze.types import HeaderCase

    assert HeaderCase.TITLE.apply_in_place("content-type") == b"Content-Type"
    name = "x-\u00e9t\u00e9"
    assert len(HeaderCase.LOWER.apply_in_place(name)) == len(name.encode())

@pytest.mark.parametrize("length", [0, 255, 257])
def test_a_classification_table_must_be_256_octets(length: int):
    from soyokaze.helpers.scan import Scan

    with pytest.raises(soyokaze.InvalidError):
        Scan.all_in_class(b"abc", bytes(length), 1)

def test_a_classification_table_of_256_octets_classifies():
    from soyokaze.helpers.scan import Scan

    table = bytes(1 if octet in b"abc" else 0 for octet in range(256))
    assert Scan.all_in_class(b"abcabc", table, 1)
    assert not Scan.all_in_class(b"abcd", table, 1)
    assert Scan.all_in_class(b"", table, 1)

def test_a_taken_buffer_is_left_empty_and_cannot_be_freed_twice():
    from soyokaze.ffi import library

    buffer = library.soyokaze_base64_encode(b"foo", 3)
    assert buffer.take() == b"Zm9v"
    assert not buffer.data and buffer.len == 0 and buffer.capacity == 0
    assert buffer.take() == b""
    assert buffer.taken() is None
