mod harness;

use harness::rng::Rng;

const CASES: usize = 2_000;

fn case_count() -> usize {
    std::env::var("SOYOKAZE_FUZZ_CASES").ok().and_then(|value| value.parse().ok()).unwrap_or(CASES)
}

const ALPHABET: &[u8] = &[
    0x00, 0x01, 0x0f, 0x10, 0x1f, 0x20, 0x3f, 0x40, 0x7f, 0x80, 0x81, 0xc0, 0xfe, 0xff, b'a', b':',
];

const SEEDS: &[&[u8]] = &[
    b"",
    b"\x00",
    b"\xff",
    b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
    b"\x82\x44\x0fwww.example.com",
    b"\x3f\xe1\xff\xff\xff\x07",
    b"\x1f\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80",
    b"\xff\xff\xff\xff\xff",
    b"\xff\xff\xff\x00",
    b"\x00\x00\x03\x04\x00\x00\x00\x00\x00\x01\x02\x03",
    b"\x00\x00\x05\x00\x08\x00\x00\x00\x01\xff\x01\x02\x03\x04",
    b"\x01\xbf\xff\xff\xff\x00",
    b"\x82\xff\xff\xff\xff\xff\xff\xff\xff\xff",
];

/// Inputs shaped like what each harness parses, which random octets would
/// rarely reach. The same inputs are in `fuzz/corpus/` under the names given.
const HTTP1_SEEDS: &[&[u8]] = &[
    // http1-request
    b"POST /a?b HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3;x=y\r\nabc\r\n0\r\nT: 1\r\n\r\n",
    // http1-response
    b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Encoding: gzip\r\n\r\nabc",
    // http1-smuggle
    b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    // http1-bad-line
    b"GET /a b HTTP/1.1\r\nHost: a\r\n\r\n",
];

const CODEC_SEEDS: &[&[u8]] = &[
    // gzip-header: FEXTRA, FNAME, FCOMMENT and FHCRC set, then an empty deflate body.
    b"\x1f\x8b\x08\x1e\x00\x00\x00\x00\x00\xff\x02\x00ab\x6e\x00\x63\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    // url
    b"https://[::1]:8443/a/b?c=d#e",
    // set-cookie
    b"id=a3fWa; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Secure; HttpOnly; SameSite=Lax; Path=/",
    // http-date
    b"Sun, 06 Nov 1994 08:49:37 GMT",
];

const SESSION_SEEDS: &[&[u8]] = &[
    // h2-session: HEADERS (:method GET, :scheme http, :path /, :authority a) on stream 1, then RST_STREAM on it.
    b"\x00\x00\x06\x01\x05\x00\x00\x00\x01\x82\x86\x84\x41\x01a\x00\x00\x04\x03\x00\x00\x00\x00\x01\x00\x00\x00\x08",
    // h2-priority-update: PRIORITY_UPDATE for stream 3 (u=1, i) ahead of its HEADERS, then one for stream 0.
    b"\x00\x00\x0a\x10\x00\x00\x00\x00\x00\x00\x00\x00\x03u=1, i\x00\x00\x06\x01\x05\x00\x00\x00\x03\x82\x86\x84\x41\x01a\x00\x00\x07\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00u=0",
];

const CAPSULE_SEEDS: &[&[u8]] = &[
    // capsule-datagram: a DATAGRAM capsule under Context ID 0, an unknown one, and a cut one.
    b"\x00\x05\x00hello\x40\x2a\x03abc\x00\x09\x00cut",
    // capsule-long-length: a length in the eight-octet form.
    b"\x00\xc0\x00\x00\x00\x00\x00\x00\x02hi",
    // priority-field
    b"u=5, i, x=(1 2);a, u=9",
];

fn cases(seed: u64) -> impl Iterator<Item = Vec<u8>> {
    let mut rng = Rng::new(seed);

    SEEDS.iter().map(|seed| seed.to_vec()).chain((0..case_count()).map(move |index| {
        if index % 2 == 0 { rng.bytes(256) } else { rng.biased(256, ALPHABET) }
    }))
}

#[test]
fn field_harness() {
    for case in cases(0x5eed_0005) {
        harness::fields::check(&case);
    }
}

#[test]
fn huffman_harness() {
    for case in cases(0x5eed_0001) {
        harness::huffman::check(&case);
    }
}

#[test]
fn hpack_harness() {
    for case in cases(0x5eed_0002) {
        harness::hpack::check(&case);
    }
}

#[test]
fn qpack_harness() {
    for case in cases(0x5eed_0003) {
        harness::qpack::check(&case);
    }
}

#[test]
fn frame_harness() {
    for case in cases(0x5eed_0004) {
        harness::frames::check(&case);
    }
}

#[test]
fn http1_harness() {
    for case in cases(0x5eed_0006).chain(HTTP1_SEEDS.iter().map(|seed| seed.to_vec())) {
        harness::http1::check(&case);
    }
}

#[test]
fn websocket_harness() {
    for case in cases(0x5eed_0007) {
        harness::frames::websocket(&case);
    }
}

#[test]
fn codec_harness() {
    for case in cases(0x5eed_0008).chain(CODEC_SEEDS.iter().map(|seed| seed.to_vec())) {
        harness::codecs::check(&case);
    }
}

#[test]
fn session_harness() {
    for case in cases(0x5eed_0009).chain(SESSION_SEEDS.iter().map(|seed| seed.to_vec())) {
        harness::session::check(&case);
    }
}

#[test]
fn capsule_harness() {
    for case in cases(0x5eed_000a).chain(CAPSULE_SEEDS.iter().map(|seed| seed.to_vec())) {
        harness::capsules::check(&case);
    }
}

#[test]
fn every_harness_runs_over_every_seed() {
    for case in SEEDS {
        harness::all(case);
    }
}

#[test]
fn the_generator_is_deterministic() {
    let first: Vec<Vec<u8>> = cases(0x5eed_0001).take(32).collect();
    let second: Vec<Vec<u8>> = cases(0x5eed_0001).take(32).collect();

    assert_eq!(first, second, "the same seed produced different cases");
    assert_ne!(
        first,
        cases(0x5eed_0002).take(32).collect::<Vec<_>>(),
        "different seeds produced the same cases",
    );
}
