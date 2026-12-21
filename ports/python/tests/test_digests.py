"""MD5 and SHA-256, verified against the test vectors of their specifications:
the RFC 1321 §A.5 test suite and the FIPS 180-4 examples NIST publishes."""

import pytest

from soyokaze.helpers import md5, sha256

RFC_1321_SUITE = [
    (b"", "d41d8cd98f00b204e9800998ecf8427e"),
    (b"a", "0cc175b9c0f1b6a831c399e269772661"),
    (b"abc", "900150983cd24fb0d6963f7d28e17f72"),
    (b"message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
    (b"abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b"),
    (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "d174ab98d277d9f5a5611c2c9f419d9f"),
    (b"1234567890" * 8, "57edf4a22be3c955ac49da2e2107b67a"),
]

FIPS_180_4_EXAMPLES = [
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
]

@pytest.mark.parametrize("message, digest", RFC_1321_SUITE)
def test_md5_matches_the_rfc_1321_test_suite(message: bytes, digest: str) -> None:
    assert md5.MD5.digest(message).hex() == digest

@pytest.mark.parametrize("message, digest", FIPS_180_4_EXAMPLES)
def test_sha256_matches_the_fips_180_4_examples(message: bytes, digest: str) -> None:
    assert sha256.SHA256.digest(message).hex() == digest

def test_sha256_of_a_million_a_fed_in_uneven_pieces_matches_nist() -> None:
    hash = sha256.SHA256()
    remaining = 1_000_000
    size = 1
    while remaining:
        piece = min(size, remaining)
        hash.update(b"a" * piece)
        remaining -= piece
        size = size * 3 % 997 + 1
    assert hash.finish().hex() == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"

def test_md5_fed_in_pieces_equals_md5_in_one_call() -> None:
    hash = md5.MD5()
    for piece in (b"message", b" ", b"digest"):
        hash.update(piece)
    assert hash.finish().hex() == "f96b697d7cb7938d525a2f31aaf161d0"

def test_the_sizes_and_constants_are_the_specifications() -> None:
    # RFC 1321 §3.3 and §3.4; FIPS 180-4 §4.2.2 and §5.3.3.
    assert (md5.BLOCK_SIZE, md5.DIGEST_SIZE) == (64, 16)
    assert (sha256.BLOCK_SIZE, sha256.DIGEST_SIZE) == (64, 32)
    assert md5.INITIAL_STATE == (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
    assert len(md5.CONSTANTS) == 64 and md5.CONSTANTS[0] == 0xD76AA478 and md5.CONSTANTS[63] == 0xEB86D391
    assert sha256.INITIAL_STATE == (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
    assert len(sha256.CONSTANTS) == 64 and sha256.CONSTANTS[0] == 0x428A2F98 and sha256.CONSTANTS[63] == 0xC67178F2
