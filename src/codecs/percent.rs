//! Percent-encoding and the `application/x-www-form-urlencoded` format.
//!
//! [`Percent`] decodes and encodes octets as `%XX` triplets, and [`Form`]
//! reads and writes the name and value lists a query string or a form body
//! carries. Both follow the WHATWG URL Standard (§1.3 and §5), which is what
//! browsers send; it agrees with RFC 3986 §2.1 on what a triplet is.

use crate::helpers::scan::Scan;

/// Percent-encoding, as RFC 3986 §2.1 and the WHATWG URL Standard §1.3 define it.
pub struct Percent;

impl Percent {
    /// The value of one hexadecimal digit, or `None` for anything else.
    pub fn hex_value(digit: u8) -> Option<u8> {
        match digit {
            b'0'..=b'9' => Some(digit - b'0'),
            b'a'..=b'f' => Some(digit - b'a' + 10),
            b'A'..=b'F' => Some(digit - b'A' + 10),
            _ => None,
        }
    }

    /// Decodes every `%XX` triplet in `input`.
    ///
    /// A `%` that is not followed by two hexadecimal digits is kept as it is,
    /// as the WHATWG percent-decode algorithm does, so decoding never fails.
    /// The result is octets, since a triplet can stand for any octet; see
    /// [`Percent::decode_text`] for text.
    pub fn decode(input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len());
        let mut index = 0;

        while index < input.len() {
            let octet = input[index];

            if octet == b'%'
                && let (Some(high), Some(low)) = (input.get(index + 1).copied().and_then(Self::hex_value), input.get(index + 2).copied().and_then(Self::hex_value))
            {
                out.push(high << 4 | low);
                index += 3;
                continue;
            }

            out.push(octet);
            index += 1;
        }

        out
    }

    /// [`Percent::decode`], read as UTF-8.
    ///
    /// A sequence that is not UTF-8 becomes U+FFFD, which is what the WHATWG
    /// form parser does with it.
    pub fn decode_text(input: &str) -> String {
        Self::decode_lossy(input.as_bytes())
    }

    /// [`Percent::decode_text`] over octets, which need not be UTF-8
    /// themselves: only what they decode to is read as text.
    pub fn decode_lossy(input: &[u8]) -> String {
        String::from_utf8(Self::decode(input)).unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
    }

    /// Encodes every octet of `input` that `keep` does not accept as a `%XX`
    /// triplet with uppercase digits.
    ///
    /// Uppercase is what RFC 3986 §2.1 recommends producers use. An octet of
    /// 0x80 or above is always encoded, whatever `keep` says: a URI is ASCII
    /// (RFC 3986 §2), and every WHATWG percent-encode set takes in all code
    /// points above U+007E, so such an octet has no form but a triplet.
    pub fn encode(input: &[u8], keep: impl Fn(u8) -> bool) -> String {
        const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
        let mut out = String::with_capacity(input.len());

        for &octet in input {
            if octet.is_ascii() && keep(octet) {
                out.push(octet as char);
            } else {
                out.push('%');
                out.push(DIGITS[(octet >> 4) as usize] as char);
                out.push(DIGITS[(octet & 0x0f) as usize] as char);
            }
        }

        out
    }

    /// Whether an octet is left as it is by the `application/x-www-form-urlencoded`
    /// encode set: ASCII letters and digits, and `*`, `-`, `.` and `_`.
    pub fn form_safe(octet: u8) -> bool {
        octet.is_ascii_alphanumeric() || matches!(octet, b'*' | b'-' | b'.' | b'_')
    }
}

/// The `application/x-www-form-urlencoded` format, which is what a query
/// string and a submitted HTML form carry.
pub struct Form;

impl Form {
    /// Reads the name and value pairs out of `input`, in order.
    ///
    /// The WHATWG URL Standard §5.1 parser: the input is split on `&`, empty
    /// pieces are skipped, each piece is split at its first `=` (a piece
    /// without one is a name with an empty value), `+` stands for a space,
    /// and each side is percent-decoded and read as UTF-8. Names may repeat,
    /// and every pair is kept. Nothing is ever refused.
    pub fn parse(input: &str) -> Vec<(String, String)> {
        Self::parse_bytes(input.as_bytes())
    }

    /// [`Form::parse`] over octets, which is what the parser is defined on
    /// (WHATWG URL Standard §5.1): each side is read as UTF-8 only once it has
    /// been percent-decoded, so a character may be sent partly as raw octets
    /// and partly as triplets.
    pub fn parse_bytes(input: &[u8]) -> Vec<(String, String)> {
        input
            .split(|octet| *octet == b'&')
            .filter(|piece| !piece.is_empty())
            .map(|piece| {
                let (name, value) = match Scan::find(piece, b'=') {
                    Some(at) => (&piece[..at], &piece[at + 1..]),
                    None => (piece, &[][..]),
                };
                (Self::decode_octets(name), Self::decode_octets(value))
            })
            .collect()
    }

    /// Writes name and value pairs out, in order: the WHATWG URL Standard §5.2
    /// serializer, which [`Form::parse`] reads back to the same pairs.
    pub fn build<N: AsRef<str>, V: AsRef<str>>(pairs: &[(N, V)]) -> String {
        pairs
            .iter()
            .map(|(name, value)| format!("{}={}", Self::encode_part(name.as_ref()), Self::encode_part(value.as_ref())))
            .collect::<Vec<_>>()
            .join("&")
    }

    /// `target` — a URL or a request target — with `pairs` added to the end
    /// of its query, written as [`Form::build`] writes them.
    ///
    /// The pairs already in the query are kept, and so is a fragment, which
    /// stays after the query (RFC 3986 §3). A target without a query is given
    /// one; with no pairs the target comes back as it was.
    ///
    /// ```
    /// use soyokaze::codecs::percent::Form;
    ///
    /// assert_eq!(Form::extend("/search", &[("q", "a b")]), "/search?q=a+b");
    /// assert_eq!(Form::extend("/search?page=2#top", &[("q", "x&y")]), "/search?page=2&q=x%26y#top");
    /// ```
    pub fn extend<N: AsRef<str>, V: AsRef<str>>(target: &str, pairs: &[(N, V)]) -> String {
        if pairs.is_empty() {
            return target.to_owned();
        }

        let (before, fragment) = match target.split_once('#') {
            Some((before, fragment)) => (before, Some(fragment)),
            None => (target, None),
        };

        let built = Self::build(pairs);
        let mut out = String::with_capacity(target.len() + built.len() + 2);
        out.push_str(before);

        match before.split_once('?') {
            None => out.push('?'),
            Some((_, "")) => {}
            Some((_, query)) if query.ends_with('&') => {}
            Some(_) => out.push('&'),
        }

        out.push_str(&built);
        if let Some(fragment) = fragment {
            out.push('#');
            out.push_str(fragment);
        }

        out
    }

    /// One name or value, with `+` read as a space and then percent-decoded.
    pub fn decode_part(part: &str) -> String {
        Self::decode_octets(part.as_bytes())
    }

    /// [`Form::decode_part`] over octets.
    pub fn decode_octets(part: &[u8]) -> String {
        let mut spaced = part.to_vec();
        for octet in &mut spaced {
            if *octet == b'+' {
                *octet = b' ';
            }
        }
        Percent::decode_lossy(&spaced)
    }

    /// One name or value, percent-encoded with a space written as `+`.
    pub fn encode_part(part: &str) -> String {
        Percent::encode(part.as_bytes(), |octet| Percent::form_safe(octet) || octet == b' ').replace(' ', "+")
    }
}
