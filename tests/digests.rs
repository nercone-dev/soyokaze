use soyokaze::helpers::md5::{self, MD5};
use soyokaze::helpers::sha256::{self, SHA256};

fn hex(octets: &[u8]) -> String {
    octets.iter().map(|octet| format!("{octet:02x}")).collect()
}

/// The test suite of RFC 1321 §A.5.
const MD5_SUITE: &[(&str, &str)] = &[
    ("", "d41d8cd98f00b204e9800998ecf8427e"),
    ("a", "0cc175b9c0f1b6a831c399e269772661"),
    ("abc", "900150983cd24fb0d6963f7d28e17f72"),
    ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
    ("abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b"),
    ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "d174ab98d277d9f5a5611c2c9f419d9f"),
    ("12345678901234567890123456789012345678901234567890123456789012345678901234567890", "57edf4a22be3c955ac49da2e2107b67a"),
];

/// The examples of FIPS 180-2 Appendix B (one block, two blocks, one million
/// 'a'), and the digest of the empty message NIST publishes with them.
const SHA256_EXAMPLES: &[(&str, &str)] = &[
    ("", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ("abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    ("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
];

const SHA256_MILLION_A: &str = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";

#[test]
fn md5_matches_the_rfc_1321_test_suite() {
    for (input, expected) in MD5_SUITE {
        assert_eq!(hex(&md5::md5(input.as_bytes())), *expected, "MD5({input:?})");
    }
}

#[test]
fn sha256_matches_the_fips_180_examples() {
    for (input, expected) in SHA256_EXAMPLES {
        assert_eq!(hex(&sha256::sha256(input.as_bytes())), *expected, "SHA-256({input:?})");
    }
}

#[test]
fn sha256_of_one_million_a_matches_fips_180() {
    let mut hash = SHA256::new();
    for _ in 0..1000 {
        hash.update(&[b'a'; 1000]);
    }
    assert_eq!(hex(&hash.finish()), SHA256_MILLION_A);
    assert_eq!(hex(&sha256::sha256(&vec![b'a'; 1_000_000])), SHA256_MILLION_A);
}

/// Every length from empty to past two blocks, so each padding case (the
/// length fitting in the last block or spilling into another) is crossed.
fn messages() -> impl Iterator<Item = Vec<u8>> {
    (0..200usize).map(|length| (0..length).map(|index| (index * 31 + 7) as u8).collect())
}

#[test]
fn md5_in_pieces_of_any_size_equals_md5_at_once() {
    for message in messages() {
        let whole = md5::md5(&message);
        for piece in [1, 3, 7, 63, 64, 65] {
            let mut hash = MD5::new();
            for chunk in message.chunks(piece) {
                hash.update(chunk);
            }
            hash.update(&[]);
            assert_eq!(hash.finish(), whole, "length {} in pieces of {piece}", message.len());
        }
    }
}

#[test]
fn sha256_in_pieces_of_any_size_equals_sha256_at_once() {
    for message in messages() {
        let whole = sha256::sha256(&message);
        for piece in [1, 3, 7, 63, 64, 65] {
            let mut hash = SHA256::new();
            for chunk in message.chunks(piece) {
                hash.update(chunk);
            }
            hash.update(&[]);
            assert_eq!(hash.finish(), whole, "length {} in pieces of {piece}", message.len());
        }
    }
}

#[test]
fn the_rfc_1321_suite_holds_when_fed_one_octet_at_a_time() {
    for (input, expected) in MD5_SUITE {
        let mut hash = MD5::default();
        for octet in input.as_bytes() {
            hash.update(std::slice::from_ref(octet));
        }
        assert_eq!(hex(&hash.finish()), *expected, "MD5({input:?})");
    }
}

#[test]
fn the_fips_180_examples_hold_when_fed_one_octet_at_a_time() {
    for (input, expected) in SHA256_EXAMPLES {
        let mut hash = SHA256::default();
        for octet in input.as_bytes() {
            hash.update(std::slice::from_ref(octet));
        }
        assert_eq!(hex(&hash.finish()), *expected, "SHA-256({input:?})");
    }
}
