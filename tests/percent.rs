//! Percent-encoding and application/x-www-form-urlencoded, checked against
//! RFC 3986 §2.1 and the WHATWG URL Standard §1.3 and §5.

use soyokaze::codecs::percent::{Form, Percent};

#[test]
fn a_triplet_decodes_to_its_octet_in_either_case() {
    assert_eq!(Percent::decode(b"%41%62%2f%2F"), b"Ab//");
    assert_eq!(Percent::decode(b"%E3%81%82"), "あ".as_bytes());
}

#[test]
fn a_percent_without_two_hex_digits_stays_as_it_is() {
    // WHATWG URL §1.3, percent-decode step 1.
    assert_eq!(Percent::decode(b"100%"), b"100%");
    assert_eq!(Percent::decode(b"%4"), b"%4");
    assert_eq!(Percent::decode(b"%zz%41"), b"%zzA");
}

#[test]
fn decoded_text_that_is_not_utf_8_is_replaced() {
    assert_eq!(Percent::decode_text("%FF"), "\u{FFFD}");
}

#[test]
fn encoding_uses_uppercase_digits_and_keeps_what_it_is_told() {
    // RFC 3986 §2.1: producers should use uppercase hexadecimal digits.
    assert_eq!(Percent::encode("a b/é".as_bytes(), |octet| octet.is_ascii_alphanumeric()), "a%20b%2F%C3%A9");
}

#[test]
fn a_form_is_parsed_as_whatwg_specifies() {
    // WHATWG URL §5.1.
    assert_eq!(
        Form::parse("a=1&&b=x+y&c&=d&a=2&e=%26%3D"),
        [
            ("a".to_owned(), "1".to_owned()),
            ("b".to_owned(), "x y".to_owned()),
            ("c".to_owned(), String::new()),
            (String::new(), "d".to_owned()),
            ("a".to_owned(), "2".to_owned()),
            ("e".to_owned(), "&=".to_owned()),
        ]
    );
    assert!(Form::parse("").is_empty());
    assert_eq!(Form::parse("k=v=w"), [("k".to_owned(), "v=w".to_owned())], "only the first = splits");
}

#[test]
fn a_form_is_serialized_as_whatwg_specifies_and_reads_back() {
    // WHATWG URL §5.2: the application/x-www-form-urlencoded percent-encode
    // set leaves ASCII alphanumerics and *-._ alone, and a space becomes +.
    let pairs = [("name", "a b+c"), ("sym", "*-._~!"), ("ja", "あ")];
    let built = Form::build(&pairs);

    assert_eq!(built, "name=a+b%2Bc&sym=*-._%7E%21&ja=%E3%81%82");

    let read: Vec<(String, String)> = Form::parse(&built);
    let expected: Vec<(String, String)> = pairs.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect();
    assert_eq!(read, expected);
}

#[test]
fn an_octet_outside_ascii_is_always_encoded() {
    // RFC 3986 §2: a URI is a sequence of US-ASCII characters, so §2.1 is the
    // only way to carry any other octet; the WHATWG URL Standard §1.3 puts
    // every code point above U+007E in the C0 control percent-encode set, on
    // which every other set builds. Whatever an encoder is told to keep, the
    // octets of "é" have no form but triplets.
    assert_eq!(Percent::encode("é".as_bytes(), |_| true), "%C3%A9");
    assert_eq!(Percent::encode(&[0x80, 0xff, b'a'], |_| true), "%80%FFa");
    assert!(Percent::encode(&(0u8..=255).collect::<Vec<_>>(), |_| true).is_ascii());
}

/// Pairs added to a target go after the query it already has, joined by `&`,
/// and a fragment stays at the end (RFC 3986 §3: the fragment follows the
/// query).
#[test]
fn pairs_are_added_after_the_query_and_before_the_fragment() {
    assert_eq!(Form::extend("/a", &[("q", "1")]), "/a?q=1");
    assert_eq!(Form::extend("/a?", &[("q", "1")]), "/a?q=1");
    assert_eq!(Form::extend("/a?x=1", &[("q", "1")]), "/a?x=1&q=1");
    assert_eq!(Form::extend("/a?x=1&", &[("q", "1")]), "/a?x=1&q=1");
    assert_eq!(Form::extend("https://h.test/a#f", &[("q", "a b")]), "https://h.test/a?q=a+b#f");
    assert_eq!(Form::extend("/a?x#f", &[] as &[(&str, &str)]), "/a?x#f");

    let extended = Form::extend("/a?x=1", &[("k", "v&w=z"), ("k", "")]);
    let query = extended.split_once('?').map(|(_, query)| query).expect("a query");
    assert_eq!(Form::parse(query), vec![("x".to_owned(), "1".to_owned()), ("k".to_owned(), "v&w=z".to_owned()), ("k".to_owned(), String::new())]);
}

#[test]
fn a_character_may_be_sent_partly_raw_and_partly_escaped() {
    // WHATWG URL §5.1: the parser works on a byte sequence, percent-decodes
    // it, and only then runs UTF-8 decode on the result.
    assert_eq!(Form::parse_bytes(b"\xE3%81%82=%E3\x81%82+b&x"), [("\u{3042}".to_owned(), "\u{3042} b".to_owned()), ("x".to_owned(), String::new())]);
    assert_eq!(Form::parse_bytes(b"a=\xFF%FF"), [("a".to_owned(), "\u{FFFD}\u{FFFD}".to_owned())]);

    let form = soyokaze::multipart::Form::urlencoded(b"a=\xE3%81%82", &soyokaze::multipart::MultipartLimits::default()).expect("the form was refused");
    assert_eq!(form.text("a"), Some("\u{3042}"));
}
