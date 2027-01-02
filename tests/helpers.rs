mod harness;

use std::time::{Duration, Instant};

use soyokaze::DateCache;
use soyokaze::codecs::base64::{self, Base64, DecodeError};
use soyokaze::helpers::scan::{self, Scan};
use soyokaze::helpers::sha1::{self, SHA1};
use soyokaze::hsts::{HSTSPolicy, HSTSStore};
use soyokaze::types::{Headers, Message, Version};
use soyokaze::versions::common::Fields;
use soyokaze::versions::h1;

const VECTORS: &[(&[u8], &str)] =
    &[(b"", ""), (b"f", "Zg=="), (b"fo", "Zm8="), (b"foo", "Zm9v"), (b"foob", "Zm9vYg=="), (b"fooba", "Zm9vYmE="), (b"foobar", "Zm9vYmFy")];

#[test]
fn base64_matches_the_specification_vectors() {
    for (plain, encoded) in VECTORS {
        assert_eq!(Base64::encode(plain), *encoded, "encoding {plain:?}");
        assert_eq!(Base64::decode(encoded).as_deref(), Ok(*plain), "decoding {encoded:?}");
    }
}

#[test]
fn base64_round_trips_every_length() {
    for length in 0..64usize {
        let input: Vec<u8> = (0..length).map(|index| (index * 7) as u8).collect();

        let encoded = Base64::encode(&input);
        assert_eq!(encoded.len(), Base64::encoded_len(&input));
        assert_eq!(Base64::decode(&encoded).as_deref(), Ok(&input[..]));
    }
}

#[test]
fn base64_covers_the_whole_alphabet() {
    let all: Vec<u8> = (0..=255).collect();
    let encoded = Base64::encode(&all);

    assert!(encoded.bytes().all(|byte| base64::ALPHABET.contains(&byte) || byte == base64::PAD));
    assert_eq!(Base64::decode(&encoded).as_deref(), Ok(&all[..]));
}

#[test]
fn base64_refuses_a_length_that_is_not_a_multiple_of_four() {
    assert_eq!(Base64::decode("Zg="), Err(DecodeError::InvalidLength(3)));
    assert_eq!(Base64::decode("Z"), Err(DecodeError::InvalidLength(1)));
}

#[test]
fn base64_refuses_a_symbol_outside_the_alphabet() {
    assert_eq!(Base64::decode("Zm9-"), Err(DecodeError::InvalidSymbol(b'-')));
    assert_eq!(Base64::decode("Zm9 "), Err(DecodeError::InvalidSymbol(b' ')));
}

#[test]
fn base64_refuses_misplaced_or_dirty_padding() {
    assert_eq!(Base64::decode("=Zm9"), Err(DecodeError::InvalidPadding));
    assert_eq!(Base64::decode("Zg==Zg=="), Err(DecodeError::InvalidPadding));
    assert_eq!(Base64::decode("Z==="), Err(DecodeError::InvalidPadding));
    assert_eq!(Base64::decode("Zh=="), Err(DecodeError::InvalidPadding));
}

fn hex(digest: &[u8]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn sha1_matches_the_specification_vectors() {
    assert_eq!(hex(&SHA1::digest(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    assert_eq!(hex(&SHA1::digest(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(hex(&SHA1::digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")), "84983e441c3bd26ebaae4aa1f95129e5e54670f1",);
    assert_eq!(hex(&SHA1::digest(&[b'a'; 1_000_000])), "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
}

#[test]
fn sha1_is_indifferent_to_how_the_input_arrives() {
    let input: Vec<u8> = (0..1000u32).map(|index| index as u8).collect();
    let expected = SHA1::digest(&input);

    for chunk in [1usize, 7, 63, 64, 65, 128] {
        let mut hash = SHA1::new();
        for part in input.chunks(chunk) {
            hash.update(part);
        }
        assert_eq!(hash.finish(), expected, "chunked into {chunk} octets");
    }
}

#[test]
fn sha1_pads_across_the_awkward_block_boundaries() {
    for length in [54usize, 55, 56, 57, 63, 64, 119, 120] {
        let input = vec![b'x'; length];
        assert_eq!(SHA1::digest(&input).len(), sha1::DIGEST_SIZE, "length {length}");
    }
}

#[test]
fn hsts_builds_and_parses_a_policy() {
    let mut policy = HSTSPolicy::new(31_536_000);
    assert_eq!(policy.build(), "max-age=31536000");

    policy.include_subdomains = true;
    policy.preload = true;
    assert_eq!(policy.build(), "max-age=31536000; includeSubDomains; preload");

    assert_eq!(HSTSPolicy::parse("max-age=31536000; includeSubDomains; preload"), Some(policy));
}

#[test]
fn hsts_parsing_ignores_case_and_quotes_and_unknown_directives() {
    let policy = HSTSPolicy::parse("MAX-AGE=\"600\"; IncludeSubDomains; something-else");

    assert_eq!(policy, Some(HSTSPolicy { max_age: 600, include_subdomains: true, preload: false }));
}

#[test]
fn hsts_refuses_a_header_with_no_usable_max_age() {
    assert_eq!(HSTSPolicy::parse(""), None);
    assert_eq!(HSTSPolicy::parse("includeSubDomains"), None);
    assert_eq!(HSTSPolicy::parse("max-age"), None);
    assert_eq!(HSTSPolicy::parse("max-age=-1"), None);
    assert_eq!(HSTSPolicy::parse("max-age=abc"), None);
    assert_eq!(HSTSPolicy::parse("max-age=1; max-age=2"), None);
}

/// RFC 6797 §6.1: a directive value is `token / quoted-string`, and §6.1
/// item 4 has the UA ignore a field that does not follow that syntax. A quote
/// with no partner is neither a token (DQUOTE is not a tchar) nor a
/// quoted-string, and only one pair of quotes wraps a quoted-string.
#[test]
fn hsts_refuses_a_max_age_with_unbalanced_quotes() {
    assert_eq!(HSTSPolicy::parse("max-age=\"600").map(|policy| policy.max_age), None);
    assert_eq!(HSTSPolicy::parse("max-age=600\"").map(|policy| policy.max_age), None);
    assert_eq!(HSTSPolicy::parse("max-age=\"\"600\"\"").map(|policy| policy.max_age), None);
    assert_eq!(HSTSPolicy::parse("max-age=\"").map(|policy| policy.max_age), None);
    assert_eq!(HSTSPolicy::parse("max-age=\"\"").map(|policy| policy.max_age), None);
    assert_eq!(HSTSPolicy::parse("max-age=\"600\"").map(|policy| policy.max_age), Some(600), "one pair is a quoted-string");
}

/// RFC 6797 §8.1 item 2: a UA that receives a valid STS field over a secure
/// transport caches the host as a Known HSTS Host. A lifetime longer than the
/// clock can reach is still a valid policy, so it must be kept, never dropped.
#[test]
fn hsts_keeps_a_policy_whose_expiry_the_clock_cannot_reach() {
    let now = Instant::now();

    assert!(HSTSStore::deadline(now, Duration::MAX) > now, "an unreachable expiry is shortened, not lost");
    assert_eq!(HSTSStore::deadline(now, Duration::from_secs(10)), now + Duration::from_secs(10));

    let store = HSTSStore::new();
    store.learn("example.test", &format!("max-age={}", u64::MAX), true, now);
    assert!(store.is_known_host("example.test", now + Duration::from_secs(365 * 24 * 60 * 60)));
}

#[test]
fn hsts_is_only_learned_over_a_secure_connection() {
    let store = HSTSStore::new();
    let now = Instant::now();

    store.learn("example.test", "max-age=600", false, now);
    assert!(!store.is_known_host("example.test", now));

    store.learn("example.test", "max-age=600", true, now);
    assert!(store.is_known_host("example.test", now));
}

#[test]
fn hsts_covers_subdomains_only_when_asked() {
    let store = HSTSStore::new();
    let now = Instant::now();

    store.learn("example.test", "max-age=600", true, now);
    assert!(!store.is_known_host("api.example.test", now));

    store.learn("other.test", "max-age=600; includeSubDomains", true, now);
    assert!(store.is_known_host("api.other.test", now));
    assert!(!store.is_known_host("notother.test", now));
}

#[test]
fn hsts_forgets_an_expired_or_withdrawn_policy() {
    let store = HSTSStore::new();
    let now = Instant::now();

    store.learn("example.test", "max-age=60", true, now);
    assert!(store.is_known_host("example.test", now));
    assert!(!store.is_known_host("example.test", now + Duration::from_secs(61)));

    store.learn("other.test", "max-age=60", true, now);
    store.learn("other.test", "max-age=0", true, now);
    assert!(!store.is_known_host("other.test", now));
}

#[test]
fn hsts_prunes_expired_entries_and_keeps_live_ones() {
    let store = HSTSStore::new();
    let now = Instant::now();

    store.learn("brief.test", "max-age=60", true, now);
    store.learn("lasting.test", "max-age=600", true, now);

    store.prune(now + Duration::from_secs(61));
    assert!(!store.is_known_host("brief.test", now));
    assert!(store.is_known_host("lasting.test", now));
}

/// RFC 6797 section 8.3: a host is covered by a congruent match against a
/// Known HSTS Host, or by a superdomain match against one whose policy carries
/// `includeSubDomains`. Anything else, and any policy past its `max-age`, is
/// not a match.
#[test]
fn hsts_matches_a_host_congruently_or_by_a_superdomain_that_asked() {
    let store = HSTSStore::new();
    let now = Instant::now();

    store.learn("alone.test", "max-age=600", true, now);
    store.learn("covered.test", "max-age=600; includeSubDomains", true, now);
    store.learn("brief.test", "max-age=60; includeSubDomains", true, now);

    // A congruent match, whether or not the policy covers subdomains.
    assert!(store.is_known_host("alone.test", now), "a congruent match was refused");
    assert!(store.is_known_host("covered.test", now), "a congruent match was refused");

    // A superdomain match, at every depth, when the policy covers subdomains.
    assert!(store.is_known_host("api.covered.test", now), "a superdomain match was refused");
    assert!(store.is_known_host("a.b.c.d.covered.test", now), "a deep superdomain match was refused");

    // A superdomain match when the policy does not cover subdomains.
    assert!(!store.is_known_host("api.alone.test", now), "a policy leaked to a subdomain");
    assert!(!store.is_known_host("a.b.api.alone.test", now), "a policy leaked to a subdomain");

    // Matching is by label, so a shared suffix is not a superdomain.
    assert!(!store.is_known_host("notcovered.test", now), "a suffix was read as a superdomain");
    assert!(!store.is_known_host("test", now), "a parent label was read as a match");
    assert!(!store.is_known_host("covered.test.example", now), "a subdomain was read as a superdomain");

    // A host no policy names at all.
    assert!(!store.is_known_host("unrelated.example", now), "an unnamed host was called secure");

    // An expired policy matches nothing, congruently or as a superdomain.
    let later = now + Duration::from_secs(61);
    assert!(!store.is_known_host("brief.test", later), "an expired policy still matched congruently");
    assert!(!store.is_known_host("api.brief.test", later), "an expired policy still matched a subdomain");
    assert!(store.is_known_host("covered.test", later), "a live policy was dropped with an expired one");
}

/// RFC 6797 section 8.2: host names are canonicalized before they are matched,
/// so case and a trailing root label do not change the answer.
#[test]
fn hsts_matches_a_host_however_it_was_written() {
    let store = HSTSStore::new();
    let now = Instant::now();

    store.learn("Example.Test.", "max-age=600; includeSubDomains", true, now);

    assert!(store.is_known_host("example.test", now), "a stored name was not canonicalized");
    assert!(store.is_known_host("EXAMPLE.TEST", now), "a queried name was not canonicalized");
    assert!(store.is_known_host("API.Example.Test.", now), "a queried subdomain was not canonicalized");
}

#[test]
fn hsts_never_applies_to_an_address_literal() {
    let store = HSTSStore::new();
    let now = Instant::now();

    store.learn("127.0.0.1", "max-age=600", true, now);
    store.learn("[::1]", "max-age=600", true, now);

    assert!(!store.is_known_host("127.0.0.1", now));
    assert!(!store.is_known_host("::1", now));
    assert_eq!(HSTSStore::normalize("192.0.2.1"), None);
    assert_eq!(HSTSStore::normalize("Example.Test."), Some("example.test".to_owned()));
}

#[test]
fn http_date_formats_the_imf_fixdate_form() {
    assert_eq!(DateCache::format(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(DateCache::format(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
    assert_eq!(DateCache::format(1_382_386_401), "Mon, 21 Oct 2013 20:13:21 GMT");
    assert_eq!(DateCache::format(951_782_400), "Tue, 29 Feb 2000 00:00:00 GMT");
}

#[test]
fn the_date_cache_returns_a_well_formed_date() {
    let cache = DateCache::new();

    // The machine running the tests has a clock, so a date is given.
    let first = cache.now().expect("a working clock gives a date");
    assert!(first.ends_with(" GMT"), "{first:?} is not an IMF-fixdate");
    assert_eq!(first.len(), 29);
    assert_eq!(cache.now(), Some(first));
}

#[test]
fn a_response_gains_a_date_and_a_server_field() {
    let cache = DateCache::new();
    let mut response = Message::response(200, Version::V1_1);

    response.finalize_response(&cache, None);

    let headers = &response.headers;
    assert!(headers.contains("date"));
    assert_eq!(headers.get("server"), Some("Soyokaze"));
}

#[test]
fn a_finalizer_told_to_omit_server_adds_none_but_keeps_the_handlers() {
    let cache = DateCache::new();

    let mut bare = Message::response(200, Version::V1_1);
    bare.finalize_response_with(&cache, None, false);
    assert!(bare.headers.contains("date"), "Date is owed either way (RFC 9110 §6.6.1)");
    assert!(!bare.headers.contains("server"));

    let mut named = Message::response(200, Version::V1_1);
    named.headers.append("server", "something-else");
    named.finalize_response_with(&cache, None, false);
    assert_eq!(named.headers.get_all("server").collect::<Vec<_>>(), vec!["something-else"]);

    let finalizer = soyokaze::ResponseFinalizer::default();
    assert!(finalizer.server, "a finalizer names the server unless told not to");
    let mut through = Message::response(200, Version::V1_1);
    finalizer.with_server(false).finalize(soyokaze::Role::Origin, false, &mut through);
    assert!(!through.headers.contains("server"));
}

#[test]
fn a_status_code_that_cannot_be_sent_goes_out_as_500() {
    // RFC 9110 §15: a status code is 100 to 599, and a client reads any
    // other as a 5xx.
    let finalizer = soyokaze::ResponseFinalizer::default();
    for (given, sent) in [(600, 500), (999, 500), (99, 500), (0, 500), (599, 599), (200, 200), (100, 100)] {
        let mut response = Message::response(given, Version::V1_1);
        finalizer.finalize(soyokaze::Role::Origin, false, &mut response);
        assert_eq!(response.status_code, Some(sent), "{given}");
    }
}

#[test]
fn finalizing_leaves_fields_the_handler_already_set() {
    let cache = DateCache::new();

    let mut headers = Headers::new();
    headers.append("date", "Thu, 01 Jan 1970 00:00:00 GMT");
    headers.append("server", "something-else");

    let mut response = Message::response(200, Version::V1_1);
    response.headers = headers;

    response.finalize_response(&cache, None);

    let headers = &response.headers;
    assert_eq!(headers.get("date"), Some("Thu, 01 Jan 1970 00:00:00 GMT"));
    assert_eq!(headers.get("server"), Some("something-else"));
    assert_eq!(headers.get_all("date").count(), 1);
}

#[test]
fn an_informational_response_is_left_alone() {
    let cache = DateCache::new();
    let mut response = Message::response(103, Version::V2_0);

    response.finalize_response(&cache, None);

    let headers = &response.headers;
    assert!(!headers.contains("date"), "an informational response must not carry a Date");
}

#[test]
fn hsts_is_only_advertised_on_a_secure_response() {
    let cache = DateCache::new();
    let policy = HSTSPolicy::new(600);

    let mut plain = Message::response(200, Version::V1_1);
    plain.finalize_response(&cache, Some(&policy));
    assert!(!plain.headers.contains("strict-transport-security"));

    let mut secure = Message::response(200, Version::V1_1);
    secure.security.secure = true;
    secure.finalize_response(&cache, Some(&policy));
    assert_eq!(secure.headers.get("strict-transport-security"), Some("max-age=600"),);
}

#[test]
fn a_request_gains_the_authority_it_was_dialled_with() {
    // RFC 9112 §3.2 requires Host on every HTTP/1.1 request.
    let mut request = Message::request(soyokaze::Method::GET, "/", Version::V1_1);
    request.finalize_request(Some("example.test:8443"));
    assert_eq!(request.headers.get("host"), Some("example.test:8443"), "an HTTP/1.1 request must carry the authority it was dialled with",);

    // RFC 9113 §8.3.1 and RFC 9114 §4.3.1 require the same authority, framed
    // as :authority rather than Host — which is what Fields::of does with it,
    // so every version has to be given one.
    for version in [Version::V2_0, Version::V3_0] {
        let mut later = Message::request(soyokaze::Method::GET, "/", version);
        later.finalize_request(Some("example.test"));

        let fields = Fields::of(&later).expect("a well-formed request did not frame");
        assert!(fields.iter().any(|field| field.name == ":authority" && field.value == "example.test"), "{version} must carry the authority as :authority",);
        assert!(!fields.iter().any(|field| field.name == "host"), "{version} must not carry the authority as Host as well",);
    }

    // Nothing the caller set is overwritten.
    let mut chosen = Message::request(soyokaze::Method::GET, "/", Version::V1_1);
    chosen.headers.append("host", "chosen.test");
    chosen.finalize_request(Some("example.test"));
    assert_eq!(chosen.headers.get("host"), Some("chosen.test"), "an authority the caller set must not be replaced",);

    // Only a request carries an authority.
    let mut response = Message::response(200, Version::V1_1);
    response.finalize_request(Some("example.test"));
    assert!(!response.headers.contains("host"), "a response must not gain an authority",);
}

#[test]
fn the_hsts_store_does_not_remember_hosts_without_limit() {
    let store = HSTSStore::new();
    let now = Instant::now();

    let ceiling = store.limits.max_hsts_entries as usize;

    for index in 0..(ceiling + 128) {
        store.learn(&format!("host{index}.test"), "max-age=31536000", true, now);
    }

    let held = store.entries.lock().expect("the store was poisoned").len();
    assert!(held <= ceiling, "the store remembered {held} hosts");
}

#[test]
fn an_expired_hsts_entry_makes_room_for_a_new_one() {
    let store = HSTSStore::new();
    let now = Instant::now();

    for index in 0..store.limits.max_hsts_entries {
        store.learn(&format!("host{index}.test"), "max-age=1", true, now);
    }

    let later = now + Duration::from_secs(2);
    store.learn("fresh.test", "max-age=31536000", true, later);

    assert!(store.is_known_host("fresh.test", later), "the newest policy was not kept");
    assert!(!store.is_known_host("host0.test", later), "an expired policy still applies");
}

#[test]
fn an_unreachable_hsts_expiry_does_not_overflow_the_clock() {
    let store = HSTSStore::new();
    let now = Instant::now();

    store.learn("example.test", &format!("max-age={}", i64::MAX), true, now);
    store.learn("other.test", "max-age=31536000", true, now);

    assert!(store.is_known_host("other.test", now), "an unreachable expiry disturbed the store");
}

#[test]
fn the_field_value_classifier_agrees_with_a_byte_at_a_time_reading() {
    fn naive(text: &[u8]) -> u8 {
        let control = text.iter().any(|octet| (*octet < 0x20 && *octet != b'\t') || *octet == 0x7f);
        let obs_text = text.iter().any(|octet| *octet >= 0x80);

        (control as u8) | (obs_text as u8) << 1
    }

    let mut rng = harness::rng::Rng::new(0x5f3c_11a9_0d27_4e6b);

    for octet in 0..=255u8 {
        for length in 0..24usize {
            for at in 0..length {
                let mut text = vec![b'x'; length];
                text[at] = octet;

                assert_eq!(Scan::classify_field_value(&text), naive(&text), "{octet:#04x} at {at} of {length} octets");
            }
        }
    }

    const NEIGHBOURS: &[u8] = &[0x00, 0x08, b'\t', 0x0a, 0x1f, b' ', b'!', b'x', 0x7e, 0x7f, 0x80, 0xc3, 0xff];

    for first in NEIGHBOURS {
        for second in NEIGHBOURS {
            for at in 0..12usize {
                for gap in 1..4usize {
                    let mut text = vec![b'x'; 16];
                    text[at] = *first;
                    text[at + gap] = *second;

                    assert_eq!(Scan::classify_field_value(&text), naive(&text), "{first:#04x} at {at} and {second:#04x} {gap} along");
                }
            }
        }
    }

    for _ in 0..4_000 {
        let text = rng.bytes(64);
        assert_eq!(Scan::classify_field_value(&text), naive(&text), "{text:?}");
    }
}

/// Every run the word-at-a-time scans are swept with: each length from 0 to
/// 80 — every way a run splits into whole words, a tail, and an overlapping
/// last word — starting on a word boundary of its buffer, one past one, and
/// one short of the next, holding `filler` throughout and then every octet
/// value at every position in turn.
fn sweep(filler: u8, mut check: impl FnMut(&[u8])) {
    let mut backing = [0u8; 80 + scan::LANES];

    for length in 0..=80usize {
        for align in [0, 1, scan::LANES - 1] {
            backing.fill(!filler);
            let text = &mut backing[align..align + length];
            text.fill(filler);
            check(text);

            for at in 0..length {
                for value in 0..=255u8 {
                    text[at] = value;
                    check(text);
                }
                text[at] = filler;
            }
        }
    }
}

#[test]
fn the_word_scans_agree_with_a_byte_at_a_time_reading_at_every_length_and_offset() {
    // RFC 9110 §5.5: a field value is VCHAR, obs-text, SP and HTAB; any other
    // control octet, and DEL, is not one.
    fn classify(text: &[u8]) -> u8 {
        let control = text.iter().any(|octet| (*octet < 0x20 && *octet != b'\t') || *octet == 0x7f);
        let obs_text = text.iter().any(|octet| *octet >= 0x80);
        (control as u8) | (obs_text as u8) << 1
    }

    // RFC 9110 §5.6.2 VCHAR (%x21-7E) and obs-text (%x80-FF).
    fn visible(text: &[u8]) -> bool {
        text.iter().all(|octet| *octet > 0x20 && *octet != 0x7f)
    }

    // A visible ASCII filler, and an obs-text one.
    for filler in [b'x', 0xff] {
        sweep(filler, |text| {
            let classified = classify(text);
            assert_eq!(Scan::classify_field_value(text), classified, "classify_field_value {text:?}");
            assert_eq!(Scan::all_visible(text), visible(text), "all_visible {text:?}");
            assert_eq!(Scan::find(text, b'\t'), text.iter().position(|octet| *octet == b'\t'), "find in {text:?}");
        });
    }
}

#[test]
fn same_agrees_with_a_byte_at_a_time_comparison_at_every_length_and_offset() {
    for filler in [b'x', 0xff] {
        // The right-hand run starts at another offset than the left-hand one.
        for offset in [0, 3] {
            let right = vec![filler; 80 + offset];
            let right = &right[offset..];

            sweep(filler, |left| {
                let right = &right[..left.len()];
                assert_eq!(Scan::same(left, right), left == right, "{left:?} against {right:?}");
                if let Some((_, shorter)) = right.split_last() {
                    assert!(!Scan::same(left, shorter), "runs of different lengths are never the same");
                }
            });
        }
    }
}

#[test]
fn copy_writes_exactly_the_source_at_every_length_and_offset() {
    let mut source_backing = [0u8; 80 + scan::LANES];
    for (index, octet) in source_backing.iter_mut().enumerate() {
        *octet = index as u8 ^ 0xa5;
    }

    for length in 0..=80usize {
        for from in 0..scan::LANES {
            for to in 0..scan::LANES {
                for slack in [0usize, 1, 7, 8, 33] {
                    let source = &source_backing[from..from + length];
                    let mut backing = vec![0x5au8; to + length + slack];
                    let destination = &mut backing[to..];

                    Scan::copy(destination, source);

                    assert_eq!(&destination[..length], source, "{length} octets from {from} to {to}");
                    assert!(destination[length..].iter().all(|octet| *octet == 0x5a), "octets past {length} were written");
                    assert!(backing[..to].iter().all(|octet| *octet == 0x5a), "octets before the destination were written");
                }
            }
        }
    }
}

#[test]
fn a_field_value_carrying_obs_text_is_kept_as_its_octets() {
    // RFC 9110 §5.5: field-vchar includes obs-text (%x80-FF), which a
    // recipient SHOULD treat as opaque data. Neither value is altered, and
    // the one that is not UTF-8 has no string view rather than a replaced one.
    let block = b"x-note: caf\xc3\xa9\r\nx-latin: caf\xe9\r\n";
    let headers = h1::Field::parse_block(block, 100).expect("obs-text is allowed in a field value");

    assert_eq!(headers.get_bytes("x-note"), Some(&b"caf\xc3\xa9"[..]));
    assert_eq!(headers.get("x-note"), Some("café"), "a UTF-8 value reads as its string");
    assert_eq!(headers.get_bytes("x-latin"), Some(&b"caf\xe9"[..]), "obs-text that is not UTF-8 was altered");
    assert_eq!(headers.get("x-latin"), None, "octets that are not UTF-8 have no string view");
    assert!(headers.contains("x-latin"), "a value without a string view is still there");
}

#[test]
fn two_runs_are_the_same_exactly_when_their_octets_are() {
    let mut rng = harness::rng::Rng::new(0x9e37_79b9_7f4a_7c15);
    let run = |rng: &mut harness::rng::Rng, length: usize| (0..length).map(|_| rng.bytes(1)[0]).collect::<Vec<u8>>();

    for length in 0..40usize {
        let left = run(&mut rng, length);

        assert!(Scan::same(&left, &left), "a run of {length} octets is not the same as itself");
        assert!(!Scan::same(&left, &left[..length.saturating_sub(1)]) || length == 0, "runs of different lengths were called the same");

        for at in 0..length {
            for difference in [1u8, 0x7f, 0x80, 0xff] {
                let mut right = left.clone();
                right[at] ^= difference;

                assert!(!Scan::same(&left, &right), "a difference of {difference:#04x} at {at} of {length} octets was not noticed");
            }
        }
    }

    for _ in 0..20_000 {
        for length in [0usize, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64] {
            let left = run(&mut rng, length);
            let right = run(&mut rng, length);

            assert_eq!(Scan::same(&left, &right), left == right, "{left:?} against {right:?}");
        }
    }
}

#[test]
fn the_octet_class_check_agrees_with_a_byte_at_a_time_reading() {
    let mut table = [0u8; 256];
    for (value, slot) in table.iter_mut().enumerate() {
        let byte = value as u8;
        *slot = (byte.is_ascii_lowercase() as u8) | (byte.is_ascii_alphabetic() as u8) << 1;
    }

    let naive = |text: &[u8], mask: u8| text.iter().all(|octet| table[*octet as usize] & mask != 0);

    assert!(Scan::all_in_class(&[], &table, 1), "an empty run was not accepted");
    assert!(Scan::all_in_class(&[], &table, 2), "an empty run was not accepted");

    for mask in [1u8, 2] {
        for octet in 0..=255u8 {
            for length in 1..24usize {
                for at in 0..length {
                    let mut text = vec![b'a'; length];
                    text[at] = octet;

                    assert_eq!(Scan::all_in_class(&text, &table, mask), naive(&text, mask), "{octet:#04x} at {at} of {length} octets, mask {mask}");
                }
            }
        }
    }

    let mut rng = harness::rng::Rng::new(0x2c1b_57ea_9048_d3f7);

    for _ in 0..4_000 {
        for length in [1usize, 7, 8, 9, 15, 16, 17, 31, 64] {
            let text = rng.bytes(length);
            assert_eq!(Scan::all_in_class(&text, &table, 1), naive(&text, 1), "{text:?}");
        }
    }
}

#[tokio::test]
async fn how_much_room_a_read_is_given_follows_the_limit_it_was_configured_with() {
    use soyokaze::versions::common::Buffer;

    // Each read is measured on a fresh buffer, so what is seen is the room the
    // read was given rather than whatever capacity a grown buffer happened to
    // have left over.
    async fn first_read(chunk_size: usize) -> usize {
        let mut buffer = Buffer::with_chunk_size(chunk_size);
        assert_eq!(buffer.chunk_size(), chunk_size.max(1), "the buffer did not take the size it was given");

        let (mut writer, mut reader) = tokio::io::duplex(1 << 20);
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let _ = writer.write_all(&vec![0u8; 1 << 20]).await;
        });

        assert!(buffer.fill(&mut reader, 5.0).await.expect("the read failed"), "nothing was read");
        buffer.len()
    }

    // The size is a tunable and not a constant: a connection told to read in
    // small pieces must actually do so, and one told to read in large pieces
    // must reach them. The first read is a CHUNK_RAMP-th of the size, so a
    // small message costs a small read.
    let sizes = [1024usize, 16 * 1024, 256 * 1024];
    let mut previous = 0;

    for size in sizes {
        let read = first_read(size).await;

        assert!(read >= size / Buffer::CHUNK_RAMP, "a size of {size} gave its first read only {read} octets");
        assert!(read > previous, "a size of {size} read {read} octets, no more than the {previous} a smaller size did");
        previous = read;
    }

    // A size of zero would ask for nothing at all, so it is floored rather than
    // leaving a connection unable to read.
    assert!(Buffer::with_chunk_size(0).chunk_size() >= 1, "a zero size must not stop reads entirely");
    assert!(first_read(0).await >= 1, "a zero size must still read");
}

#[test]
fn a_shared_heap_text_is_not_lowercased_under_its_other_holders() {
    use soyokaze::helpers::text::{INLINE, Text};

    let long = "X".repeat(INLINE + 10);
    let mut text = Text::from_str(&long);
    let held = text.clone();

    text.make_ascii_lowercase();
    assert_eq!(text.as_str(), long.to_ascii_lowercase());
    assert_eq!(held.as_str(), long, "a clone must keep the octets it was cloned with");

    let mut inline = Text::from_str("MiXeD");
    let held = inline.clone();
    inline.make_ascii_lowercase();
    assert_eq!(inline.as_str(), "mixed");
    assert_eq!(held.as_str(), "MiXeD");
}

#[test]
fn text_round_trips_across_the_inline_boundary() {
    use soyokaze::helpers::text::{INLINE, Text};

    for length in [0, 1, INLINE - 1, INLINE, INLINE + 1, 4 * INLINE] {
        let source = "a".repeat(length);
        let text = Text::from_str(&source);

        assert_eq!(text.len(), length);
        assert_eq!(text.as_str(), source);
        assert_eq!(text.is_inline(), length <= INLINE);
        assert_eq!(text.clone().into_string(), source);
    }
}

#[test]
fn the_visible_scan_answers_the_octets_a_target_may_carry() {
    // RFC 9110 §5.6.4 and RFC 9112 §3: a request target carries VCHAR and
    // obs-text — everything above SP but for DEL. The scan is asked about each
    // octet on its own, at every offset a word boundary can fall on, and about
    // runs that are all of one octet.
    for value in 0..=255u8 {
        let admitted = value > 0x20 && value != 0x7f;

        for length in 1..=24usize {
            for at in 0..length {
                let mut text = vec![b'a'; length];
                text[at] = value;

                assert_eq!(Scan::all_visible(&text), admitted, "{value:#04x} at offset {at} of {length} is answered wrongly");
            }
        }
    }

    assert!(Scan::all_visible(b""), "an empty run is vacuously all of anything");
}

#[test]
fn the_visible_scan_and_the_start_line_table_agree() {
    // The HTTP/1 line scanner and the decoded-text check must admit exactly
    // the same octets, or a target would parse and then fail to be written
    // back out.
    for value in 0..=255u8 {
        let octet = [value];

        assert_eq!(Scan::all_visible(&octet), h1::Octets::is_target_bytes(&octet), "{value:#04x} is answered one way by the scan and another by the table");
    }
}

#[test]
fn connection_specific_and_forbidden_trailer_are_their_own_lists() {
    // Both are recognised by length and first octet rather than by walking the
    // list, so the two have to be checked against each other.
    let corpus: Vec<String> = Fields::CONNECTION_SPECIFIC
        .iter()
        .chain(Fields::FORBIDDEN_TRAILERS)
        .flat_map(|name| {
            let name = name.to_string();
            let cut = name[..name.len() - 1].to_string();
            let grown = format!("{name}x");
            let changed = format!("x{}", &name[1..]);
            [name, cut, grown, changed]
        })
        .chain(["".into(), "accept".into(), "content-type".into(), "x-forwarded-for".into()])
        .collect();

    for name in &corpus {
        assert_eq!(Fields::connection_specific(name), Fields::CONNECTION_SPECIFIC.contains(&name.as_str()), "{name:?} is not classified as the list says");

        assert_eq!(
            Fields::forbidden_trailer(name),
            Fields::CONNECTION_SPECIFIC.contains(&name.as_str()) || Fields::FORBIDDEN_TRAILERS.contains(&name.as_str()),
            "{name:?} is not classified as the lists say"
        );
    }
}

#[test]
fn a_pseudo_header_is_a_name_beginning_with_a_colon() {
    assert!(Fields::pseudo(":method"));
    assert!(Fields::pseudo(":"));
    assert!(!Fields::pseudo(""));
    assert!(!Fields::pseudo("method"));
    assert!(!Fields::pseudo("m:ethod"));
}

#[test]
fn an_hsts_max_age_too_large_to_represent_is_clamped_not_dropped() {
    let store = HSTSStore::new();
    let now = std::time::Instant::now();

    store.learn("example.test", "max-age=9223372036854775807", true, now);
    assert!(store.is_known_host("example.test", now), "a huge max-age must still protect the host");

    store.learn("other.test", "max-age=99999999999999999999999999", true, now);
    assert!(store.is_known_host("other.test", now));
}

#[test]
fn a_full_hsts_store_evicts_from_the_crowded_domain_first() {
    let store = HSTSStore::new().with_limits(soyokaze::HSTSLimits { max_hsts_entries: 8 });
    let now = std::time::Instant::now();

    store.learn("bank.test", "max-age=60", true, now);
    for index in 0..32 {
        store.learn(&format!("x{index}.evil.test"), "max-age=31536000", true, now);
    }

    assert!(store.is_known_host("bank.test", now), "one party's subdomains must not push out another host's policy");
}

#[test]
fn hsts_refuses_a_repeated_directive() {
    // RFC 6797 §6.1: each directive appears at most once.
    assert_eq!(HSTSPolicy::parse("max-age=1; max-age=2"), None);
    assert_eq!(HSTSPolicy::parse("max-age=1; includeSubDomains; INCLUDESUBDOMAINS"), None);
}

#[test]
fn gzip_decoding_reads_every_member_and_refuses_trailing_garbage() {
    use soyokaze::codecs::compression::Compression;

    // RFC 1952 §2.2: a gzip file is a series of members.
    let mut both = Compression::Gzip.encode(b"AAAA").expect("encoding failed").to_vec();
    both.extend_from_slice(&Compression::Gzip.encode(b"BBBB").expect("encoding failed"));
    assert_eq!(Compression::Gzip.decode(&both, 1 << 20).ok().as_deref(), Some(&b"AAAABBBB"[..]));

    let mut junk = Compression::Gzip.encode(b"AAAA").expect("encoding failed").to_vec();
    junk.extend_from_slice(b"junk");
    assert!(Compression::Gzip.decode(&junk, 1 << 20).is_err());
}

#[test]
fn deflate_decoding_reads_zlib_and_raw_streams() {
    use soyokaze::codecs::compression::Compression;
    use std::io::Write;

    let zlib = Compression::Deflate.encode(b"hello").expect("encoding failed");
    assert_eq!(Compression::Deflate.decode(&zlib, 1 << 20).ok().as_deref(), Some(&b"hello"[..]));

    let mut raw = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    raw.write_all(b"hello").expect("writing failed");
    let raw = raw.finish().expect("finishing failed");
    assert_eq!(Compression::Deflate.decode(&raw, 1 << 20).ok().as_deref(), Some(&b"hello"[..]));
}

#[test]
fn zstd_decoding_refuses_a_window_over_eight_mebibytes() {
    use soyokaze::codecs::compression::Compression;

    // RFC 9659 §3: a zstd content coding window is at most 8 MB.
    let large = zstd::bulk::Compressor::new(19)
        .and_then(|mut compressor| {
            compressor.set_parameter(zstd::stream::raw::CParameter::WindowLog(27))?;
            compressor.set_parameter(zstd::stream::raw::CParameter::ContentSizeFlag(false))?;
            compressor.compress(&vec![7u8; 1 << 25])
        })
        .expect("encoding failed");
    assert!(Compression::Zstd.decode(&large, 1 << 26).is_err());

    let small = Compression::Zstd.encode(b"hello").expect("encoding failed");
    assert_eq!(Compression::Zstd.decode(&small, 1 << 20).ok().as_deref(), Some(&b"hello"[..]));
}

/// Unicode 15 §3.9, "U+FFFD Substitution of Maximal Subparts", Table 3-8: each
/// maximal subpart of an ill-formed sequence becomes one U+FFFD.
#[test]
fn lossy_text_substitutes_each_maximal_subpart() {
    use soyokaze::helpers::text::Text;

    let octets = [0x61, 0xf1, 0x80, 0x80, 0xe1, 0x80, 0xc2, 0x62, 0x80, 0x63, 0x80, 0xbf, 0x64];
    assert_eq!(Text::from_utf8_lossy(&octets).as_str(), "a\u{FFFD}\u{FFFD}\u{FFFD}b\u{FFFD}c\u{FFFD}\u{FFFD}d");
}

/// Lossy decoding agrees with the standard library's, which follows the same
/// substitution practice, across short and long inputs, inline and heap
/// results, and invalid octets at the start, middle and end.
#[test]
fn lossy_text_agrees_with_the_standard_library() {
    use soyokaze::helpers::text::{INLINE, Text};

    let pieces: [&[u8]; 8] =
        [b"a", "\u{e9}".as_bytes(), "\u{1F600}".as_bytes(), &[0xff], &[0xe2, 0x82], &[0xc0, 0xaf], &[0xed, 0xa0, 0x80], &[0xf4, 0x90, 0x80, 0x80]];
    let mut state = 0x2545_f491_4f6c_dd1du64;

    for length in 0..(INLINE * 3) {
        for _ in 0..8 {
            let mut octets = Vec::new();
            while octets.len() < length {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                octets.extend_from_slice(pieces[(state % pieces.len() as u64) as usize]);
            }

            let expected = String::from_utf8_lossy(&octets);
            let text = Text::from_utf8_lossy(&octets);
            assert_eq!(text.as_str(), expected, "{octets:02x?}");
            assert_eq!(text.is_inline(), expected.len() <= INLINE, "{octets:02x?}");
        }
    }
}

/// RFC 9110 §6.5.1 names the kinds of field that "cannot be processed outside
/// the header section": framing, routing, authentication, request modifiers,
/// response controls and content format. One or more of each is forbidden in
/// a trailer section; fields defined for trailers are not.
#[test]
fn trailers_may_not_carry_fields_needed_before_the_content() {
    let forbidden = [
        ("framing", "content-length"),
        ("framing", "transfer-encoding"),
        ("framing", "trailer"),
        ("routing", "host"),
        ("authentication", "authorization"),
        ("authentication", "proxy-authorization"),
        ("authentication", "www-authenticate"),
        ("authentication", "cookie"),
        ("authentication", "set-cookie"),
        ("request modifier", "expect"),
        ("request modifier", "te"),
        ("request modifier", "max-forwards"),
        ("request modifier", "range"),
        ("request modifier", "if-match"),
        ("request modifier", "if-none-match"),
        ("request modifier", "if-modified-since"),
        ("request modifier", "if-unmodified-since"),
        ("request modifier", "if-range"),
        ("response control", "cache-control"),
        ("response control", "expires"),
        ("response control", "location"),
        ("response control", "vary"),
        ("content format", "content-encoding"),
        ("content format", "content-type"),
        ("content format", "content-range"),
    ];

    for (kind, name) in forbidden {
        assert!(Fields::forbidden_trailer(name), "{name:?} ({kind}) was allowed in a trailer section");
    }

    // RFC 9530 §2 and §3 define Content-Digest and Repr-Digest for trailers;
    // Server-Timing and gRPC's status fields are sent there in practice.
    for name in ["content-digest", "repr-digest", "server-timing", "grpc-status", "grpc-message", "x-checksum"] {
        assert!(!Fields::forbidden_trailer(name), "{name:?} is meant for trailers but was refused");
    }
}

#[tokio::test]
async fn a_send_on_drop_sends_its_message_unless_disarmed() {
    use soyokaze::helpers::sync::SendOnDrop;

    let (sender, mut receiver) = tokio::sync::mpsc::channel::<u32>(1);
    let same = |message: u32| message;

    drop(SendOnDrop::new(sender.clone(), 1, same));
    assert_eq!(receiver.try_recv(), Ok(1));

    let mut disarmed = SendOnDrop::new(sender.clone(), 2, same);
    disarmed.disarm();
    drop(disarmed);
    assert!(receiver.try_recv().is_err());

    let mut replaced = SendOnDrop::new(sender.clone(), 3, same);
    replaced.disarm();
    replaced.replace(4);
    drop(replaced);
    assert_eq!(receiver.try_recv(), Ok(4));

    // A full channel cannot take the message at once; it is made, handed to
    // a task, and arrives once there is room.
    sender.try_send(5).expect("the channel was full");
    drop(SendOnDrop::new(sender.clone(), 6, |message: u32| message * 10));
    assert_eq!(receiver.recv().await, Some(5));
    assert_eq!(receiver.recv().await, Some(60));
}

/// A pace of zero octets a second is no floor at all.
#[test]
fn a_pace_of_zero_is_no_floor() {
    assert!(soyokaze::helpers::sync::Pace::new(0, 20.0).is_none());
}

/// Before anything moves, the transfer may wait out its grace and no
/// longer; every octet that arrives earns another 1/rate seconds.
#[test]
fn a_pace_allows_its_grace_and_then_earns_time_by_the_octet() {
    use soyokaze::helpers::sync::Pace;

    let start = Instant::now();
    let mut pace = Pace::new(100, 2.0).expect("a positive rate makes a floor");
    assert_eq!(pace.allowance(), Duration::from_secs(2));

    let deadline = pace.wait(start).expect("the deadline is near enough to name");
    assert_eq!(deadline, start + Duration::from_secs(2));
    assert!(!pace.overdue(start + Duration::from_millis(1999)));
    assert!(pace.overdue(start + Duration::from_millis(2001)));

    // 100 octets after one second of waiting: one more second is earned,
    // and the second already spent stays spent.
    pace.arrived(100, start + Duration::from_secs(1));
    assert_eq!(pace.moved(), 100);
    assert_eq!(pace.allowance(), Duration::from_secs(3));

    // Time between waits (the reader busy elsewhere) is not counted.
    let later = start + Duration::from_secs(60);
    let deadline = pace.wait(later).expect("the deadline is near enough to name");
    assert_eq!(deadline, later + Duration::from_secs(2));
    assert!(!pace.overdue(later + Duration::from_millis(1999)));
    assert!(pace.overdue(later + Duration::from_millis(2001)));
}

/// A grace that is not a usable duration allows nothing: the rate holds
/// from the first wait.
#[test]
fn a_pace_with_no_usable_grace_holds_from_the_start() {
    use soyokaze::helpers::sync::Pace;

    for grace in [0.0, -1.0, f64::NAN] {
        let start = Instant::now();
        let mut pace = Pace::new(10, grace).expect("a positive rate makes a floor");
        pace.wait(start);
        assert!(pace.overdue(start + Duration::from_millis(1)), "grace {grace}");
    }
}

#[test]
fn octets_hold_any_octets_exactly_across_the_inline_boundary() {
    use soyokaze::helpers::octets::{INLINE, Octets};

    for length in [0, 1, INLINE - 1, INLINE, INLINE + 1, 4 * INLINE] {
        // Every octet value, 0x80 to 0xFF included, cycled to the length.
        let source: Vec<u8> = (0..length).map(|index| (index * 37 + 0x80) as u8).collect();
        let octets = Octets::from_slice(&source);

        assert_eq!(octets.as_bytes(), source, "{length} octets did not come back as they went in");
        assert_eq!(octets.len(), length);
        assert_eq!(octets.is_inline(), length <= INLINE);
        assert_eq!(Octets::from_vec(source.clone()), octets, "a copy and a moved vector must hold the same octets");
        assert_eq!(octets.clone().into_vec(), source);
    }
}

#[test]
fn octets_have_a_string_view_only_when_they_are_utf_8() {
    use soyokaze::helpers::octets::Octets;

    assert_eq!(Octets::from("caf\u{e9}").to_str(), Some("caf\u{e9}"));
    assert_eq!(Octets::from(&b"caf\xe9"[..]).to_str(), None, "ISO-8859-1 octets are not UTF-8 and are not replaced");
    assert_eq!(Octets::from(&b"\xff"[..]).to_str(), None);
}

#[test]
fn octets_that_differ_stay_different() {
    use soyokaze::helpers::octets::{INLINE, Octets};

    // Each pair was one value once both were read as UTF-8 with replacement.
    let pairs: [(&[u8], &[u8]); 3] = [(b"\xff", b"\xfe"), (b"caf\xe9", b"caf\xc3\xa9"), (b"\x80\x81", b"\xef\xbf\xbd")];

    for (left, right) in pairs {
        assert_ne!(Octets::from(left), Octets::from(right), "{left:02x?} and {right:02x?} compared equal");
        assert_ne!(format!("{:?}", Octets::from(left)), format!("{:?}", Octets::from(right)), "{left:02x?} and {right:02x?} debug the same");
    }

    let long = |last: u8| {
        let mut octets = vec![b'a'; INLINE * 2];
        octets.push(last);
        Octets::from_vec(octets)
    };
    assert_ne!(long(0xff), long(0xfe), "two heap values differing in their last octet compared equal");
}

#[test]
fn text_takes_utf_8_octets_without_copying_and_hands_back_the_rest() {
    use soyokaze::helpers::octets::{INLINE, Octets};
    use soyokaze::helpers::text::Text;

    let long = Octets::from("x".repeat(INLINE * 2));
    let text = Text::from_octets(long.clone()).expect("UTF-8 octets are text");
    assert_eq!(text.as_str(), "x".repeat(INLINE * 2));
    assert_eq!(text.as_octets(), &long);

    let refused = Text::from_octets(Octets::from(&b"caf\xe9"[..])).expect_err("ISO-8859-1 octets are not text");
    assert_eq!(refused.as_bytes(), b"caf\xe9", "the octets were not handed back as they were");
}

/// RFC 6797 §6.1: a directive appears at most once, recognised or not, a
/// value is a token or a quoted-string, `includeSubDomains` has none, and a
/// field that is anything else is ignored whole.
#[test]
fn an_hsts_field_outside_the_grammar_is_ignored_whole() {
    for field in [
        "max-age=1; foo; foo",
        "max-age=1; foo=1; FOO=2",
        "max-age=1; includeSubDomains=foo",
        "max-age=1; includeSubDomains=\"\"",
        "max-age=1; a b",
        "max-age=1; x=\"open",
        "max-age=\"1",
        "max-age",
        "max-age=; includeSubDomains",
        "max-age=1, max-age=2",
    ] {
        assert_eq!(HSTSPolicy::parse(field), None, "{field}");
    }

    // What is inside a quoted-string is its content, `;` included.
    let policy = HSTSPolicy::parse("max-age=1; x=\"a; includeSubDomains; b\";;").expect("the field was refused");
    assert_eq!((policy.max_age, policy.include_subdomains), (1, false));
}
