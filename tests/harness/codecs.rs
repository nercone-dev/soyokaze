//! The text codecs a peer's input reaches: content codings (the gzip member
//! header is parsed by hand), URLs, cookies, HTTP dates, percent-encoding
//! and Punycode.

use soyokaze::codecs::compression::{Compression, Decoder};
use soyokaze::codecs::date::HTTPDate;
use soyokaze::codecs::percent::Percent;
use soyokaze::codecs::punycode::Punycode;
use soyokaze::cookies::{Cookie, SetCookie};
use soyokaze::types::URL;

pub fn check(data: &[u8]) {
    decompression(data);
    compression(data);
    url(data);
    cookies(data);
    date(data);
    percent(data);
    punycode(data);
}

pub const CODINGS: [Compression; 4] = [Compression::Gzip, Compression::Deflate, Compression::Brotli, Compression::Zstd];

/// The most a decoder here may produce: small, so a bomb is cut off rather
/// than inflated.
pub const MAX_DECODED: u64 = 64 * 1024;

/// Arbitrary octets fed to every decoder, whole and in small pieces: no panic,
/// never more out than the ceiling, and the two feeds agree.
pub fn decompression(data: &[u8]) {
    for coding in CODINGS {
        let whole = coding.decode(data, MAX_DECODED);
        if let Ok(decoded) = &whole {
            assert!(decoded.len() as u64 <= MAX_DECODED, "{coding} decoded past its ceiling");
        }

        let Ok(mut decoder) = Decoder::new(coding, MAX_DECODED) else {
            continue;
        };

        let mut out = [0u8; 97];
        let mut produced = Vec::new();
        let mut failed = false;

        'pieces: for piece in data.chunks(13) {
            let mut rest = piece;
            loop {
                match decoder.decode(rest, &mut out) {
                    Ok((used, written)) => {
                        assert!(used <= rest.len() && written <= out.len(), "{coding} reported more than it was given");
                        produced.extend_from_slice(&out[..written]);
                        rest = &rest[used..];
                        if rest.is_empty() && written < out.len() {
                            break;
                        }
                        if used == 0 && written == 0 {
                            break;
                        }
                    }
                    Err(_) => {
                        failed = true;
                        break 'pieces;
                    }
                }
            }
        }

        assert!(produced.len() as u64 <= MAX_DECODED, "{coding} decoded past its ceiling in pieces");

        if !failed
            && decoder.finish().is_ok()
            && let Ok(decoded) = whole
        {
            assert_eq!(&decoded[..], &produced[..], "{coding} decoded differently in pieces than whole");
        }
    }
}

/// What is encoded decodes back to itself.
pub fn compression(data: &[u8]) {
    for coding in CODINGS {
        let encoded = coding.encode(data).unwrap_or_else(|error| panic!("{coding} refused to encode: {error}"));
        let decoded = coding.decode(&encoded, data.len() as u64 + 1).unwrap_or_else(|error| panic!("{coding} refused its own output: {error}"));
        assert_eq!(&decoded[..], data, "{coding} did not round trip");
    }
}

/// A URL that parses is written back as one that parses to the same URL.
pub fn url(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let Ok(url) = URL::parse(&text) else {
        return;
    };

    assert!(url.port > 0, "a URL parsed with port 0");
    assert!(url.target.starts_with('/') || url.target == "*", "a URL parsed with target {:?}", url.target);
    assert!(!url.target.bytes().any(|octet| octet <= 0x20 || octet == 0x7f), "a URL target carries whitespace or a control octet");

    let again = URL::parse(&format!("{}{}", url.origin(), url.target)).unwrap_or_else(|error| panic!("{url:?} did not parse back: {error}"));
    assert_eq!(again, url, "a URL did not survive being written back");
}

/// Cookie fields never panic; what `Set-Cookie` accepts and can write back
/// reads back the same.
pub fn cookies(data: &[u8]) {
    let text = String::from_utf8_lossy(data);

    let cookie = Cookie::parse(&text);
    for (name, _) in &cookie.pairs {
        assert!(!name.is_empty(), "a cookie pair parsed with an empty name");
    }

    let Ok(set) = SetCookie::parse(&text) else {
        return;
    };

    if let Ok(written) = set.build() {
        let again = SetCookie::parse(&written).unwrap_or_else(|error| panic!("{written:?} did not parse back: {error}"));
        assert_eq!((&again.name, &again.value), (&set.name, &set.value), "a Set-Cookie did not survive being written back");
    }
}

/// A date that parses is formatted as an IMF-fixdate that parses to the same
/// instant (RFC 9110 §5.6.7).
pub fn date(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let now = 1_700_000_000;

    let Some(seconds) = HTTPDate::parse(&text, now) else {
        return;
    };

    let written = HTTPDate::format(seconds);
    assert_eq!(written.len(), HTTPDate::LENGTH, "an IMF-fixdate has a fixed length");
    assert_eq!(HTTPDate::parse(&written, now), Some(seconds), "{written:?} did not parse back");
}

/// Percent-encoding round trips whatever it is given, and decoding never
/// panics.
pub fn percent(data: &[u8]) {
    let _ = Percent::decode(data);
    let encoded = Percent::encode(data, |octet| octet.is_ascii_alphanumeric());
    assert!(encoded.is_ascii(), "percent-encoding produced non-ASCII");
    assert_eq!(Percent::decode(encoded.as_bytes()), data, "percent-encoding did not round trip");
}

/// Punycode never panics, and what it produces is plain ASCII (RFC 3492 §5).
pub fn punycode(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    if let Some(encoded) = Punycode::encode(&text) {
        assert!(encoded.is_ascii(), "Punycode produced non-ASCII");
    }
}
