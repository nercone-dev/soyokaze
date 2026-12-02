mod harness;

use harness::rng::Rng;
use soyokaze::codecs::compression::{Coding, Compression, Error};

/// `Hello, soyokaze!` as each coding writes it.
///
/// Produced by implementations outside this crate — GNU gzip, Python's zlib,
/// the reference `zstd` and `brotli` command line tools — so that decoding
/// them tests interoperability rather than this crate agreeing with itself.
const PLAINTEXT: &[u8] = b"Hello, soyokaze!";

const VECTORS: &[(Compression, &str)] = &[
    (Compression::Gzip, "1f8b0800000000000203f348cdc9c9d75128ceafcccf4eac4a550400e098594b10000000"),
    (Compression::Deflate, "78daf348cdc9c9d75128ceafcccf4eac4a550400319705d7"),
    (Compression::Zstd, "28b52ffd241081000048656c6c6f2c20736f796f6b617a65217b5cfec0"),
    (Compression::Brotli, "213c000448656c6c6f2c20736f796f6b617a652103"),
];

/// The same plaintext as raw RFC 1951 deflate, with no zlib wrapper.
const RAW_DEFLATE: &str = "f348cdc9c9d75128ceafcccf4eac4a550400";

/// A ceiling large enough that no test body reaches it.
const ROOMY: u64 = 16 * 1024 * 1024;

fn octets(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2).map(|index| u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap()).collect()
}

fn noise(length: usize) -> Vec<u8> {
    let mut rng = Rng::new(0x5040_3020_1008_0402);
    (0..length).map(|_| rng.next_u64() as u8).collect()
}

#[test]
fn decodes_what_other_implementations_produce() {
    for (coding, encoded) in VECTORS {
        assert_eq!(coding.decode(&octets(encoded), ROOMY).as_deref(), Ok(PLAINTEXT), "decoding {coding}");
    }
}

#[test]
fn deflate_reads_both_a_zlib_stream_and_a_raw_one() {
    assert_eq!(Compression::Deflate.decode(&octets(RAW_DEFLATE), ROOMY).as_deref(), Ok(PLAINTEXT));
}

#[test]
fn every_coding_round_trips() {
    let bodies: &[Vec<u8>] = &[Vec::new(), vec![0x2a], PLAINTEXT.to_vec(), vec![0; 1024 * 1024], noise(64 * 1024)];

    for coding in Compression::CODINGS {
        for body in bodies {
            let encoded = coding.encode(body).unwrap_or_else(|err| panic!("encoding {} octets as {coding}: {err}", body.len()));
            let decoded = coding.decode(&encoded, ROOMY).unwrap_or_else(|err| panic!("decoding {} octets of {coding}: {err}", body.len()));

            assert_eq!(&decoded[..], &body[..], "round tripping {} octets through {coding}", body.len());
        }
    }
}

#[test]
fn encoding_into_a_buffer_appends_to_what_is_there() {
    for coding in Compression::CODINGS {
        let mut out = b"kept".to_vec();
        coding.encode_into(PLAINTEXT, &mut out).unwrap();

        assert_eq!(&out[..4], b"kept", "{coding} overwrote the buffer it was given");
        assert_eq!(coding.decode(&out[4..], ROOMY).as_deref(), Ok(PLAINTEXT), "{coding}");
    }
}

#[test]
fn codings_are_named_by_their_rfc_tokens() {
    assert_eq!(Compression::Zstd.as_str(), "zstd");
    assert_eq!(Compression::Brotli.as_str(), "br");
    assert_eq!(Compression::Gzip.as_str(), "gzip");
    assert_eq!(Compression::Deflate.as_str(), "deflate");
}

#[test]
fn auto_names_no_coding_of_its_own() {
    assert_eq!(Compression::Auto.as_str(), "");
    assert_eq!(Compression::parse(""), None);
    assert!(matches!(Compression::Auto.encode(PLAINTEXT), Err(Error::Settled)));
    assert!(matches!(Compression::Auto.decode(PLAINTEXT, ROOMY), Err(Error::Settled)));
}

#[test]
fn a_token_parses_whatever_case_it_is_written_in() {
    assert_eq!(Compression::parse("GZIP"), Some(Compression::Gzip));
    assert_eq!(Compression::parse("Br"), Some(Compression::Brotli));
    assert_eq!(Compression::parse(" zstd "), Some(Compression::Zstd));
    assert_eq!(Compression::parse("X-Gzip"), Some(Compression::Gzip));
}

#[test]
fn a_coding_this_crate_does_not_implement_names_nothing() {
    for token in ["compress", "x-compress", "identity", "auto", "", "gzip2"] {
        assert_eq!(Compression::parse(token), None, "{token:?} must not name a coding");
    }
}

#[test]
fn the_advertised_field_lists_exactly_the_codings_that_decode() {
    let advertised: Vec<Compression> = Coding::list(Compression::ACCEPTED).filter_map(|coding| coding.compression()).collect();
    assert_eq!(advertised, Compression::CODINGS);
}

#[test]
fn accept_encoding_prefers_this_ends_order_not_the_peers() {
    assert_eq!(Compression::accepted(["gzip;q=1.0, zstd;q=0.1"].into_iter()), Some(Compression::Zstd));
    assert_eq!(Compression::accepted(["deflate, gzip"].into_iter()), Some(Compression::Gzip));
}

#[test]
fn an_absent_accept_encoding_permits_nothing() {
    assert_eq!(Compression::accepted(std::iter::empty()), None);
    assert_eq!(Compression::accepted([""].into_iter()), None);
    assert_eq!(Compression::accepted(["identity"].into_iter()), None);
}

#[test]
fn a_coding_at_zero_quality_is_refused() {
    assert_eq!(Compression::accepted(["zstd;q=0, br;q=0, gzip"].into_iter()), Some(Compression::Gzip));
    assert_eq!(Compression::accepted(["gzip;q=0"].into_iter()), None);
    assert_eq!(Compression::accepted(["gzip;q=0.000"].into_iter()), None);
}

#[test]
fn a_wildcard_accepts_everything_it_does_not_name() {
    assert_eq!(Compression::accepted(["*"].into_iter()), Some(Compression::Zstd));
    assert_eq!(Compression::accepted(["*, zstd;q=0"].into_iter()), Some(Compression::Brotli));
    assert_eq!(Compression::accepted(["*;q=0, gzip"].into_iter()), Some(Compression::Gzip));
    assert_eq!(Compression::accepted(["*;q=0"].into_iter()), None);
}

#[test]
fn accept_encoding_is_read_across_repeated_fields() {
    assert_eq!(Compression::accepted(["gzip", "zstd"].into_iter()), Some(Compression::Zstd));
    assert_eq!(Compression::accepted(["zstd;q=0", "br"].into_iter()), Some(Compression::Brotli));
}

#[test]
fn a_quality_outside_zero_to_one_is_a_refusal() {
    assert_eq!(Compression::accepted(["gzip;q=2"].into_iter()), None);
    assert_eq!(Compression::accepted(["gzip;q=-1"].into_iter()), None);
    assert_eq!(Compression::accepted(["gzip;q=what"].into_iter()), None);
}

#[test]
fn parameters_other_than_quality_are_ignored() {
    assert_eq!(Compression::accepted(["gzip;level=9"].into_iter()), Some(Compression::Gzip));
    assert_eq!(Compression::accepted(["gzip; level=9 ; Q=0"].into_iter()), None);
}

#[test]
fn content_encoding_names_a_coding_only_when_it_names_one() {
    assert_eq!(Compression::applied(["gzip"].into_iter()), Some(Compression::Gzip));
    assert_eq!(Compression::applied(["gzip, br"].into_iter()), None);
    assert_eq!(Compression::applied(["gzip", "br"].into_iter()), None);
    assert_eq!(Compression::applied(["compress"].into_iter()), None);
    assert_eq!(Compression::applied(std::iter::empty()), None);
}

#[test]
fn identity_codes_nothing() {
    assert_eq!(Compression::applied(["identity"].into_iter()), None);
    assert_eq!(Compression::applied(["identity, gzip"].into_iter()), Some(Compression::Gzip));
    assert!(!Compression::encoded(["identity"].into_iter()));
    assert!(!Compression::encoded([""].into_iter()));
    assert!(!Compression::encoded(std::iter::empty()));
}

#[test]
fn a_body_is_encoded_whether_or_not_this_crate_can_decode_it() {
    assert!(Compression::encoded(["gzip"].into_iter()));
    assert!(Compression::encoded(["compress"].into_iter()));
    assert!(Compression::encoded(["gzip, br"].into_iter()));
}

#[test]
fn decoding_stops_at_the_ceiling() {
    let bomb = Compression::Gzip.encode(&vec![0u8; 64 * 1024 * 1024]).unwrap();
    assert!(bomb.len() < 128 * 1024, "the fixture is not a compression bomb");

    match Compression::Gzip.decode(&bomb, 1024) {
        Err(Error::TooLarge(1024)) => {}
        other => panic!("a 64 MiB body decoded under a 1 KiB ceiling: {other:?}"),
    }
}

#[test]
fn a_ceiling_admits_a_body_of_exactly_its_size() {
    let body = noise(4096);

    for coding in Compression::CODINGS {
        let encoded = coding.encode(&body).unwrap();

        assert_eq!(coding.decode(&encoded, 4096).as_deref(), Ok(&body[..]), "{coding} refused a body of exactly the ceiling");
        assert!(matches!(coding.decode(&encoded, 4095), Err(Error::TooLarge(4095))), "{coding} admitted a body one octet past the ceiling");
    }
}

#[test]
fn a_refused_decode_leaves_the_buffer_as_it_was() {
    let bomb = Compression::Gzip.encode(&vec![0u8; 1024 * 1024]).unwrap();
    let mut out = b"kept".to_vec();

    assert!(Compression::Gzip.decode_into(&bomb, 16, &mut out).is_err());
    assert_eq!(out, b"kept");
}

#[test]
fn a_stream_that_will_not_decode_is_refused() {
    for coding in Compression::CODINGS {
        assert!(matches!(coding.decode(b"not a compressed stream at all", ROOMY), Err(Error::Coding(_))), "{coding} accepted rubbish");
    }
}

#[test]
fn never_panics_on_arbitrary_octets() {
    let mut rng = Rng::new(7);

    for _ in 0..256 {
        let input = rng.bytes(64);

        for coding in Compression::CODINGS {
            let _ = coding.decode(&input, ROOMY);
        }
    }
}

#[test]
fn a_coding_writes_itself_as_its_token() {
    for coding in Compression::CODINGS {
        assert_eq!(coding.to_string(), coding.as_str());
        assert_eq!(coding.as_str().parse::<Compression>(), Ok(*coding));
    }

    assert_eq!("nonsense".parse::<Compression>(), Err(()));
}

#[test]
fn an_entry_without_a_quality_is_fully_acceptable() {
    assert_eq!(Coding::parse("gzip").quality, Coding::FULL);
    assert_eq!(Coding::parse("gzip;q=0.5").quality, 0.5);
    assert!(Coding::parse("gzip").accepts());
    assert!(!Coding::parse("gzip;q=0").accepts());
    assert!(Coding::parse("*").wildcard());
    assert!(!Coding::parse("gzip").wildcard());
}

#[test]
fn a_quality_is_read_exactly_as_its_grammar_writes_it() {
    // RFC 9110 §12.4.2: qvalue = ( "0" [ "." 0*3DIGIT ] ) / ( "1" [ "." 0*3("0") ] ),
    // and a quality outside zero to one is a refusal. Every decimal of that
    // shape is checked against the general float reader, which is what the
    // shorter road through Coding::quality has to agree with.
    for whole in 0..=1u32 {
        for places in 0..=3u32 {
            for fraction in 0..10u32.pow(places) {
                let written = match places {
                    0 => format!("{whole}"),
                    _ => format!("{whole}.{fraction:0width$}", width = places as usize),
                };

                let named = written.parse::<f32>().expect("a decimal this crate wrote itself");
                let expected = match (Coding::NONE..=Coding::FULL).contains(&named) {
                    true => named,
                    false => Coding::NONE,
                };

                assert_eq!(Coding::parse(&format!("gzip;q={written}")).quality, expected, "q={written}");
            }
        }
    }

    assert_eq!(Coding::parse("gzip;q=0.").quality, 0.0);
    assert_eq!(Coding::parse("gzip;q=1.").quality, 1.0);
}

#[test]
fn a_parameter_that_is_no_quality_at_all_is_a_refusal() {
    // Reading one as full acceptance would let a malformed field talk this end
    // into coding a body the peer cannot read.
    for written in ["", " ", "q", "0.5.5", "2", "1.5", "9", "-0.5", "0x1", "nan", "inf", "0,5", "\u{661}"] {
        assert!(!Coding::parse(&format!("gzip;q={written}")).accepts(), "q={written:?} was not read as a refusal");
    }
}

#[test]
fn a_quality_the_grammar_does_not_admit_still_names_the_decimal_it_holds() {
    // A leading plus, a bare point and more than three places are each outside
    // RFC 9110's grammar but name one decimal and nothing else, so they are
    // read rather than refused.
    assert_eq!(Coding::parse("gzip;q=+0.5").quality, 0.5);
    assert_eq!(Coding::parse("gzip;q=.5").quality, 0.5);
    assert_eq!(Coding::parse("gzip;q=0.1234").quality, 0.1234);
}

#[test]
fn errors_describe_themselves() {
    assert_eq!(Error::Settled.to_string(), "the content coding was never settled");
    assert_eq!(Error::TooLarge(64).to_string(), "the decoded body exceeds 64 octets");
    assert_eq!(Error::coding("broken").to_string(), "the content coding failed: broken");
}

#[test]
fn a_ceiling_failure_is_a_limit_and_a_broken_stream_is_a_protocol_error() {
    assert!(matches!(soyokaze::Error::from(Error::TooLarge(64)), soyokaze::Error::Limit(_)));
    assert!(matches!(soyokaze::Error::from(Error::coding("broken")), soyokaze::Error::Protocol(_)));
    assert!(matches!(soyokaze::Error::from(Error::Settled), soyokaze::Error::Protocol(_)));
}

/// A body cut short anywhere is refused, in every coding: each format marks
/// its own end — the final block of RFC 1951 §3.2.3, the ADLER-32 trailer of
/// RFC 1950 §2.2, the CRC-32 and ISIZE trailer of RFC 1952 §2.3, the last
/// block of RFC 8878 §3.1.1.2 and ISLAST of RFC 7932 §9.2 — so a decoder that
/// runs out of input before the end has not read the body the sender wrote.
#[test]
fn a_truncated_body_is_refused_in_every_coding() {
    for (coding, encoded) in VECTORS {
        let encoded = octets(encoded);

        for cut in 0..encoded.len() {
            // An empty body is no body at all, which callers decide about
            // before ever reaching a decoder.
            if cut == 0 {
                continue;
            }

            assert!(coding.decode(&encoded[..cut], ROOMY).is_err(), "{coding} cut to {cut} of {} octets decoded", encoded.len());
        }
    }
}

#[test]
fn a_truncated_raw_deflate_stream_is_refused() {
    let encoded = octets(RAW_DEFLATE);

    for cut in 1..encoded.len() {
        assert!(Compression::Deflate.decode(&encoded[..cut], ROOMY).is_err(), "raw deflate cut to {cut} of {} octets decoded", encoded.len());
    }
}

/// Octets after the end of a body are not part of it. RFC 1950 and RFC 1951
/// define one stream ending at its final block (and, for zlib, its ADLER-32),
/// so a `deflate` body that goes on past that is not one stream; reading it
/// as though the rest were not there would hand on a body other than what was
/// sent. RFC 1952 §2.2 and RFC 8878 §3.1 do admit further members and frames,
/// and anything after the last that is not one is refused just the same.
#[test]
fn octets_after_the_end_of_a_body_are_refused_in_every_coding() {
    for (coding, encoded) in VECTORS {
        let mut encoded = octets(encoded);
        encoded.extend_from_slice(b"trailing");

        assert!(coding.decode(&encoded, ROOMY).is_err(), "{coding} with trailing octets decoded");
    }

    let mut raw = octets(RAW_DEFLATE);
    raw.extend_from_slice(b"trailing");
    assert!(Compression::Deflate.decode(&raw, ROOMY).is_err(), "raw deflate with trailing octets decoded");
}

mod streaming {
    //! `Encoder`, which codes a body piece by piece. Whatever pieces it is
    //! fed, the octets it produces joined together must be one valid body in
    //! the coding, which the decoder — and so any other implementation of the
    //! format — reads back to the input.

    use super::*;
    use soyokaze::codecs::compression::Encoder;

    fn content() -> Vec<u8> {
        let mut rng = Rng::new(7);
        // Compressible and not: runs, then noise.
        let mut content = vec![b'a'; 50_000];
        content.extend((0..50_000).map(|_| rng.next_u64() as u8));
        content
    }

    #[test]
    fn pieces_join_into_one_body_in_every_coding() {
        let content = content();

        for &coding in Compression::CODINGS {
            for size in [1, 7, 4096, 65_536, content.len()] {
                let mut encoder = Encoder::new(coding).expect("the encoder did not start");
                let mut out = Vec::new();

                for piece in content.chunks(size) {
                    encoder.write(piece, &mut out).expect("a piece did not code");
                }
                encoder.finish(&mut out).expect("the body did not end");

                let decoded = coding.decode(&out, 1 << 24).unwrap_or_else(|error| panic!("{coding} in pieces of {size}: {error}"));
                assert!(decoded[..] == content[..], "{coding} in pieces of {size} decoded to something else");
            }
        }
    }

    #[test]
    fn a_flush_makes_everything_so_far_decodable() {
        // What a body produced over time relies on: after a flush, the octets
        // out so far decode to everything written so far, without the end.
        for &coding in Compression::CODINGS {
            let mut encoder = Encoder::new(coding).expect("the encoder did not start");
            let mut out = Vec::new();

            encoder.write(b"data: first event\n\n", &mut out).expect("the piece did not code");
            encoder.flush(&mut out).expect("the flush failed");

            let partial = match coding {
                Compression::Gzip => {
                    use std::io::Read;
                    let mut decoded = Vec::new();
                    let _ = flate2::read::GzDecoder::new(&out[..]).read_to_end(&mut decoded);
                    decoded
                }
                Compression::Deflate => {
                    use std::io::Read;
                    let mut decoded = Vec::new();
                    let _ = flate2::read::ZlibDecoder::new(&out[..]).read_to_end(&mut decoded);
                    decoded
                }
                Compression::Brotli => {
                    use std::io::Read;
                    let mut decoded = Vec::new();
                    let _ = brotli::Decompressor::new(&out[..], 4096).read_to_end(&mut decoded);
                    decoded
                }
                Compression::Zstd => {
                    use std::io::Read;
                    let mut decoded = Vec::new();
                    let mut decoder = zstd::stream::read::Decoder::new(&out[..]).expect("no decoder");
                    let mut buffer = [0u8; 64];
                    while let Ok(read) = decoder.read(&mut buffer) {
                        if read == 0 {
                            break;
                        }
                        decoded.extend_from_slice(&buffer[..read]);
                    }
                    decoded
                }
                Compression::Auto => unreachable!(),
            };

            assert_eq!(&partial[..], b"data: first event\n\n", "{coding}: a flushed piece was held back");
        }
    }

    #[test]
    fn auto_names_no_coding_to_stream_in() {
        assert!(matches!(Encoder::new(Compression::Auto), Err(Error::Settled)));
    }
}
