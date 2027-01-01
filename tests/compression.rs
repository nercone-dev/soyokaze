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

mod decoding {
    //! `Decoder`, which undoes a coding piece by piece. Whatever pieces the
    //! coded body arrives in and however little room each call is given, the
    //! octets it hands back joined together must be the body the sender
    //! coded, and it must refuse exactly what the formats themselves refuse.

    use super::*;
    use soyokaze::codecs::compression::Decoder;

    /// Runs `body` through a decoder in pieces of `size` octets, into `room`
    /// octets a call, and checks the promise `decode` makes on every call:
    /// unless it filled the room, it used all of its input.
    fn decode_in_pieces(coding: Compression, body: &[u8], size: usize, room: usize, max: u64) -> Result<Vec<u8>, Error> {
        let mut decoder = Decoder::new(coding, max)?;
        let mut decoded = Vec::new();
        let mut out = vec![0u8; room];

        for piece in body.chunks(size.max(1)) {
            let mut rest = piece;
            loop {
                let (used, written) = decoder.decode(rest, &mut out)?;
                assert!(used <= rest.len() && written <= room, "{coding}: a call reported more than it was given");
                assert!(
                    written == room || used == rest.len(),
                    "{coding}: a call neither filled its room ({written} of {room}) nor used its input ({used} of {})",
                    rest.len()
                );
                rest = &rest[used..];
                decoded.extend_from_slice(&out[..written]);
                if rest.is_empty() && written < room {
                    break;
                }
            }
        }

        decoder.finish()?;
        Ok(decoded)
    }

    fn content() -> Vec<u8> {
        let mut content = vec![b'a'; 70_000];
        content.extend(noise(30_000));
        content
    }

    #[test]
    fn any_pieces_and_any_room_decode_to_the_body_in_every_coding() {
        let content = content();

        for &coding in Compression::CODINGS {
            let encoded = coding.encode(&content).expect("the fixture did not encode");

            for size in [1, 2, 3, 7, 4096, encoded.len()] {
                for room in [1, 13, 8192, 1 << 20] {
                    // One octet in and one out at a time is slow; the
                    // smallest sizes are checked against the smaller rooms
                    // only where it is quick enough to matter.
                    if size < 4 && room < 8192 {
                        continue;
                    }

                    let decoded = decode_in_pieces(coding, &encoded, size, room, ROOMY)
                        .unwrap_or_else(|error| panic!("{coding} in pieces of {size}, room {room}: {error}"));
                    assert!(decoded == content, "{coding} in pieces of {size}, room {room} decoded to something else");
                }
            }
        }
    }

    #[test]
    fn what_other_implementations_produce_decodes_an_octet_at_a_time() {
        for (coding, encoded) in VECTORS {
            for room in [1, 64] {
                assert_eq!(decode_in_pieces(*coding, &octets(encoded), 1, room, ROOMY).as_deref(), Ok(PLAINTEXT), "{coding} with room {room}");
            }
        }

        assert_eq!(decode_in_pieces(Compression::Deflate, &octets(RAW_DEFLATE), 1, 1, ROOMY).as_deref(), Ok(PLAINTEXT), "raw deflate");
    }

    /// RFC 1950, 1951, 1952, 7932 and 8878 each mark where a body ends, so a
    /// body cut short anywhere — or never begun — has not been read whole.
    #[test]
    fn a_body_that_ends_short_is_refused_at_its_end() {
        for (coding, encoded) in VECTORS {
            let encoded = octets(encoded);

            for cut in 0..encoded.len() {
                for size in [1, encoded.len().max(1)] {
                    assert!(decode_in_pieces(*coding, &encoded[..cut], size, 64, ROOMY).is_err(), "{coding} cut to {cut} of {} octets decoded", encoded.len());
                }
            }
        }

        let raw = octets(RAW_DEFLATE);
        for cut in 0..raw.len() {
            assert!(decode_in_pieces(Compression::Deflate, &raw[..cut], 1, 64, ROOMY).is_err(), "raw deflate cut to {cut} decoded");
        }
    }

    /// Octets past the end are refused whether they arrive with the last
    /// piece of the body or in a piece of their own.
    #[test]
    fn octets_after_the_end_are_refused_however_they_arrive() {
        let mut bodies: Vec<(Compression, Vec<u8>)> = VECTORS.iter().map(|(coding, encoded)| (*coding, octets(encoded))).collect();
        bodies.push((Compression::Deflate, octets(RAW_DEFLATE)));

        for (coding, mut encoded) in bodies {
            let length = encoded.len();
            encoded.extend_from_slice(b"trailing");

            for size in [1, length, encoded.len()] {
                assert!(decode_in_pieces(coding, &encoded, size, 64, ROOMY).is_err(), "{coding} with trailing octets in pieces of {size} decoded");
            }
        }
    }

    #[test]
    fn the_ceiling_is_held_as_the_octets_pass_through() {
        let content = vec![0u8; 256 * 1024];

        for &coding in Compression::CODINGS {
            let encoded = coding.encode(&content).expect("the fixture did not encode");

            let exact = decode_in_pieces(coding, &encoded, 1024, 4096, content.len() as u64);
            assert_eq!(exact.map(|decoded| decoded.len()), Ok(content.len()), "{coding}: a body of exactly the ceiling must decode");

            let over = decode_in_pieces(coding, &encoded, 1024, 4096, content.len() as u64 - 1);
            assert_eq!(over, Err(Error::TooLarge(content.len() as u64 - 1)), "{coding}: one octet past the ceiling must be refused");
        }
    }

    #[test]
    fn a_decoder_never_writes_more_than_one_octet_past_the_ceiling() {
        // A small body that decodes to a great deal: the decoder is given far
        // more room than the ceiling, and must stop just past it.
        for &coding in Compression::CODINGS {
            let bomb = coding.encode(&vec![0u8; 1024 * 1024]).expect("the fixture did not encode");
            let mut decoder = Decoder::new(coding, 1000).expect("the decoder did not start");
            let mut out = vec![0xa5u8; 64 * 1024];

            assert_eq!(decoder.decode(&bomb, &mut out), Err(Error::TooLarge(1000)), "{coding}");
            assert!(out[1001..].iter().all(|octet| *octet == 0xa5), "{coding}: the decoder wrote past the ceiling");
        }
    }

    /// Whole-body decoding sets aside room that grows with what it has
    /// decoded, not with the ceiling it was given.
    #[test]
    fn decoding_whole_does_not_reserve_the_ceiling() {
        let small = Compression::Gzip.encode(b"tiny").expect("the fixture did not encode");
        let decoded = Compression::Gzip.decode(&small, u64::MAX).expect("the body did not decode");
        assert_eq!(&decoded[..], b"tiny");

        let mut out = Vec::new();
        Compression::Gzip.decode_into(&small, 1 << 40, &mut out).expect("the body did not decode");
        assert!(out.capacity() <= 2 * Compression::BUFFER, "{} octets set aside for a four-octet body", out.capacity());
    }

    #[test]
    fn auto_names_no_coding_to_decode() {
        assert!(matches!(Decoder::new(Compression::Auto, ROOMY), Err(Error::Settled)));
    }

    #[test]
    fn a_decoder_reports_what_it_reads_and_has_produced() {
        let mut decoder = Decoder::new(Compression::Gzip, ROOMY).expect("the decoder did not start");
        assert_eq!(decoder.coding(), Compression::Gzip);

        let mut out = [0u8; 1024];
        decoder.decode(&octets(VECTORS[0].1), &mut out).expect("the body did not decode");
        assert_eq!(decoder.produced(), PLAINTEXT.len() as u64);
    }

    /// A gzip member written field by field (RFC 1952 §2.3): `flags` picks
    /// the optional parts, and the CRC-32 and length close it.
    fn member(flags: u8, content: &[u8]) -> Vec<u8> {
        let mut member = vec![0x1f, 0x8b, 8, flags, 0, 0, 0, 0, 0, 255];

        if flags & 0x04 != 0 {
            member.extend_from_slice(&5u16.to_le_bytes());
            member.extend_from_slice(b"extra");
        }
        if flags & 0x08 != 0 {
            member.extend_from_slice(b"name.txt\0");
        }
        if flags & 0x10 != 0 {
            member.extend_from_slice(b"a comment\0");
        }
        if flags & 0x02 != 0 {
            let mut crc = flate2::Crc::new();
            crc.update(&member);
            member.extend_from_slice(&(crc.sum() as u16).to_le_bytes());
        }

        let mut deflated = Vec::new();
        {
            use std::io::Write;
            let mut encoder = flate2::write::DeflateEncoder::new(&mut deflated, flate2::Compression::default());
            encoder.write_all(content).expect("the fixture did not deflate");
            encoder.finish().expect("the fixture did not deflate");
        }
        member.extend_from_slice(&deflated);

        let mut crc = flate2::Crc::new();
        crc.update(content);
        member.extend_from_slice(&crc.sum().to_le_bytes());
        member.extend_from_slice(&(content.len() as u32).to_le_bytes());
        member
    }

    fn both_ways(body: &[u8]) -> [Result<Vec<u8>, Error>; 2] {
        [decode_in_pieces(Compression::Gzip, body, 1, 7, ROOMY), Compression::Gzip.decode(body, ROOMY).map(|decoded| decoded.to_vec())]
    }

    #[test]
    fn every_optional_part_of_a_gzip_header_is_read() {
        for flags in 0..0x20u8 {
            for result in both_ways(&member(flags, PLAINTEXT)) {
                assert_eq!(result.as_deref(), Ok(PLAINTEXT), "a member with flags {flags:#04x}");
            }
        }
    }

    /// RFC 1952 §2.2: a gzip file is a series of members.
    #[test]
    fn every_gzip_member_is_decoded() {
        let mut body = member(0x08, b"first ");
        body.extend(member(0x02, b"second"));

        for result in both_ways(&body) {
            assert_eq!(result.as_deref(), Ok(&b"first second"[..]));
        }
    }

    #[test]
    fn a_gzip_member_that_breaks_its_format_is_refused() {
        let good = member(0x1e, PLAINTEXT);
        let length = good.len();

        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();

        let mut magic = good.clone();
        magic[1] = 0x8c;
        cases.push(("a wrong magic number", magic));

        let mut method = good.clone();
        method[2] = 7;
        cases.push(("a method other than deflate", method));

        // RFC 1952 §2.3.1.2: a decoder must refuse a reserved flag.
        for bit in [0x20u8, 0x40, 0x80] {
            let mut reserved = member(bit, PLAINTEXT);
            reserved[3] = bit;
            cases.push(("a reserved flag", reserved));
        }

        let crc_at = 10 + 2 + 5 + 9 + 10;
        let mut header_crc = good.clone();
        header_crc[crc_at] ^= 1;
        cases.push(("a header CRC that does not match", header_crc));

        let mut content_crc = good.clone();
        content_crc[length - 8] ^= 1;
        cases.push(("a CRC-32 that does not match", content_crc));

        let mut size = good.clone();
        size[length - 4] ^= 1;
        cases.push(("an ISIZE that does not match", size));

        let mut garbage = good.clone();
        garbage.extend_from_slice(&[0, 0, 0, 0]);
        cases.push(("zeros after the last member", garbage));

        for (what, body) in cases {
            for result in both_ways(&body) {
                assert!(result.is_err(), "a member with {what} decoded");
            }
        }
    }

    /// RFC 7932 §9.1 gives a window of at most 2^24 − 16 octets; the
    /// large-window extension is another format and is refused.
    #[test]
    fn a_large_window_brotli_stream_is_refused() {
        let params = brotli::enc::BrotliEncoderParams { large_window: true, lgwin: 26, quality: 5, ..Default::default() };
        let mut source = PLAINTEXT;
        let mut encoded = Vec::new();
        brotli::BrotliCompress(&mut source, &mut encoded, &params).expect("the fixture did not encode");

        assert!(decode_in_pieces(Compression::Brotli, &encoded, 1, 64, ROOMY).is_err(), "a large-window stream decoded");
        assert!(Compression::Brotli.decode(&encoded, ROOMY).is_err(), "a large-window stream decoded whole");
    }

    /// RFC 9659 §3: a decoder may refuse a zstd window over 8 MiB.
    #[test]
    fn a_zstd_window_past_eight_mebibytes_is_refused() {
        use std::io::Write;

        let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 3).expect("the fixture did not start");
        encoder.set_parameter(zstd::stream::raw::CParameter::WindowLog(25)).expect("the window was refused");
        encoder.write_all(&noise(64 * 1024)).expect("the fixture did not encode");
        let encoded = encoder.finish().expect("the fixture did not end");

        assert!(decode_in_pieces(Compression::Zstd, &encoded, 1024, 4096, ROOMY).is_err(), "a 32 MiB window decoded");
        assert!(Compression::Zstd.decode(&encoded, ROOMY).is_err(), "a 32 MiB window decoded whole");
    }

    /// RFC 8878 §3.1: zstd data is one or more frames.
    #[test]
    fn every_zstd_frame_is_decoded() {
        let mut body = Compression::Zstd.encode(b"first ").expect("the fixture did not encode").to_vec();
        body.extend_from_slice(&Compression::Zstd.encode(b"second").expect("the fixture did not encode"));

        assert_eq!(decode_in_pieces(Compression::Zstd, &body, 3, 5, ROOMY).as_deref(), Ok(&b"first second"[..]));
        assert_eq!(Compression::Zstd.decode(&body, ROOMY).as_deref(), Ok(&b"first second"[..]));
    }
}

/// What [`EncoderSettings`] promises: every setting in a codec's range, and
/// every one brought into it, produces a body the coding's own format
/// describes (RFC 8878, RFC 7932, RFC 1952, RFC 1950).
mod settings {
    use super::*;
    use soyokaze::codecs::compression::{Encoder, EncoderSettings};

    fn extremes() -> Vec<EncoderSettings> {
        let edge = |zstd_level, brotli_quality, brotli_window, deflate_level| EncoderSettings { zstd_level, brotli_quality, brotli_window, deflate_level };

        vec![
            EncoderSettings::default(),
            EncoderSettings::compact(),
            edge(EncoderSettings::ZSTD_LEVEL_MIN, 0, EncoderSettings::BROTLI_WINDOW_MIN, 0),
            edge(EncoderSettings::ZSTD_LEVEL_MAX, EncoderSettings::BROTLI_QUALITY_MAX, EncoderSettings::BROTLI_WINDOW_MAX, EncoderSettings::DEFLATE_LEVEL_MAX),
            // Past every range, which is brought into it rather than refused.
            edge(i32::MAX, u32::MAX, u32::MAX, u32::MAX),
            edge(i32::MIN, 0, 0, 0),
        ]
    }

    #[test]
    fn every_setting_round_trips_whole_and_streamed() {
        let body = noise(48 * 1024);

        for settings in extremes() {
            for &coding in Compression::CODINGS {
                let whole = coding.encode_with(&body, &settings).unwrap_or_else(|error| panic!("{coding} {settings:?}: {error}"));
                assert_eq!(coding.decode(&whole, ROOMY).as_deref(), Ok(&body[..]), "{coding} {settings:?} whole");

                let mut encoder = Encoder::with_settings(coding, &settings).expect("the encoder did not start");
                let mut streamed = Vec::new();
                for piece in body.chunks(5000) {
                    encoder.write(piece, &mut streamed).expect("a piece did not encode");
                }
                encoder.finish(&mut streamed).expect("the body did not end");
                assert_eq!(coding.decode(&streamed, ROOMY).as_deref(), Ok(&body[..]), "{coding} {settings:?} streamed");
            }
        }
    }

    /// RFC 9659 §3: a `zstd` content coding uses a window of at most 8 MiB,
    /// and a recipient may refuse a larger one, as this crate's decoder does.
    /// The highest level the settings reach, and any level past it, stays
    /// within that bound even when the body's size is not known.
    #[test]
    fn no_zstd_level_writes_a_window_past_eight_mebibytes() {
        for zstd_level in [EncoderSettings::ZSTD_LEVEL_MAX, 22, i32::MAX] {
            let settings = EncoderSettings { zstd_level, ..EncoderSettings::default() };
            let mut encoder = Encoder::with_settings(Compression::Zstd, &settings).expect("the encoder did not start");
            let mut coded = Vec::new();
            encoder.write(&noise(4096), &mut coded).expect("the body did not encode");
            encoder.finish(&mut coded).expect("the body did not end");

            assert!(Compression::Zstd.decode(&coded, ROOMY).is_ok(), "level {zstd_level} wrote a window an RFC 9659 decoder refuses");
        }
    }

    /// RFC 7932 §9.1: a window of `2^w` octets holds `2^w - 16` of them, for
    /// `w` from 10 to 24. The window chosen for a body of known size holds the
    /// whole body unless the configured window is smaller, and is never
    /// outside the range.
    #[test]
    fn the_brotli_window_holds_a_known_body_within_the_range() {
        for brotli_quality in 0..=EncoderSettings::BROTLI_QUALITY_MAX {
            for configured in [0, 10, 16, 18, 22, 24, 30] {
                let settings = EncoderSettings { brotli_quality, brotli_window: configured, ..EncoderSettings::default() };
                let ceiling = configured.clamp(EncoderSettings::BROTLI_WINDOW_MIN, EncoderSettings::BROTLI_WINDOW_MAX);
                let floor =
                    if (5..=9).contains(&brotli_quality) { EncoderSettings::BROTLI_WINDOW_HASHED.min(ceiling) } else { EncoderSettings::BROTLI_WINDOW_MIN };

                assert_eq!(settings.brotli_window_for(None), ceiling);

                for size in [0usize, 1, 1008, 1009, 4096, 65_520, 65_521, 1 << 20, usize::MAX] {
                    let window = settings.brotli_window_for(Some(size));

                    assert!((floor..=ceiling).contains(&window), "{size} octets at quality {brotli_quality} under {configured}: {window}");
                    assert!(window == ceiling || (1usize << window) - 16 >= size, "{size} octets do not fit a window of 2^{window}");
                    assert!(window == floor || (1usize << (window - 1)) - 16 < size, "{size} octets were given a window larger than they need");
                }
            }
        }
    }

    /// RFC 1951 §3.2.4: level 0 stores the body in uncompressed blocks, so
    /// what comes out is never smaller than what went in.
    #[test]
    fn deflate_level_zero_stores_the_body() {
        let body = vec![b'a'; 4096];
        let settings = EncoderSettings { deflate_level: 0, ..EncoderSettings::default() };

        for coding in [Compression::Gzip, Compression::Deflate] {
            let stored = coding.encode_with(&body, &settings).expect("the body did not encode");
            assert!(stored.len() > body.len(), "{coding} at level 0 compressed");
            assert_eq!(coding.decode(&stored, ROOMY).as_deref(), Ok(&body[..]));
        }
    }

    #[test]
    fn the_defaults_are_what_encode_uses() {
        let body = noise(16 * 1024);

        for &coding in Compression::CODINGS {
            assert_eq!(coding.encode(&body), coding.encode_with(&body, &EncoderSettings::default()), "{coding}");
        }
    }
}
