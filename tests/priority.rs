//! Structured Field Values (RFC 9651) and the Extensible Prioritization
//! Scheme (RFC 9218).

use soyokaze::Priority;
use soyokaze::codecs::structured::{BareItem, Dictionary, InnerList, Item, List, Member, Parameters};
use soyokaze::types::Headers;

fn item(bare: BareItem) -> Item {
    Item { bare, parameters: Parameters::default() }
}

// ------------------------------------------------------- structured fields

/// RFC 9651 §3.3: the bare item types, each as its section shows it.
#[test]
fn every_bare_item_type_parses() {
    let cases: [(&str, BareItem); 10] = [
        ("42", BareItem::Integer(42)),
        ("-999999999999999", BareItem::Integer(-999_999_999_999_999)),
        ("4.5", BareItem::Decimal(4500)),
        ("-0.001", BareItem::Decimal(-1)),
        ("\"hello \\\"world\\\"\"", BareItem::String("hello \"world\"".into())),
        ("foo123/456", BareItem::Token("foo123/456".into())),
        (":cHJldGVuZCB0aGlzIGlzIGJpbmFyeSBjb250ZW50Lg==:", BareItem::ByteSequence(b"pretend this is binary content.".to_vec())),
        ("?1", BareItem::Boolean(true)),
        ("@1659578233", BareItem::Date(1_659_578_233)),
        ("%\"This is intended for display to %c3%bcsers.\"", BareItem::DisplayString("This is intended for display to \u{fc}sers.".into())),
    ];

    for (text, bare) in cases {
        assert_eq!(Item::parse(text.as_bytes()).ok(), Some(item(bare.clone())), "{text}");
        assert_eq!(Item::parse(item(bare.clone()).to_string().as_bytes()).ok().map(|parsed| parsed.bare), Some(bare), "{text} round-trips");
    }
}

/// RFC 9651 §3.3.1, §3.3.2: integers have at most fifteen digits, decimals
/// at most twelve before the point and three after.
#[test]
fn numbers_past_their_range_are_refused() {
    for text in ["1000000000000000", "-1000000000000000", "1234567890123.0", "1.1234", "1.", "--1", "1e3"] {
        assert!(Item::parse(text.as_bytes()).is_err(), "{text}");
    }
}

/// RFC 9651 §4.2: leading and trailing spaces are discarded, but nothing
/// else may follow a value.
#[test]
fn only_spaces_surround_a_value() {
    assert_eq!(Item::parse(b"  42  ").ok().map(|parsed| parsed.bare), Some(BareItem::Integer(42)));
    assert!(Item::parse(b"42 43").is_err());
    assert!(Item::parse(b"\t42").is_err(), "tabs are not discarded");
    assert!(Item::parse(b"").is_err(), "an empty item is not one");
}

/// RFC 9651 §3.1: a list of items and inner lists, with parameters.
#[test]
fn a_list_parses_with_inner_lists_and_parameters() {
    let list = List::parse(b"(\"foo\" \"bar\");lvl=5, (\"baz\");lvl=1, tok;a").expect("the list was refused");
    assert_eq!(list.0.len(), 3);

    let Member::InnerList(InnerList { items, parameters }) = &list.0[0] else {
        panic!("the first member is not an inner list");
    };
    assert_eq!(items.iter().map(|item| item.bare.clone()).collect::<Vec<_>>(), vec![BareItem::String("foo".into()), BareItem::String("bar".into())]);
    assert_eq!(parameters.get("lvl"), Some(&BareItem::Integer(5)));

    let Member::Item(Item { bare, parameters }) = &list.0[2] else {
        panic!("the last member is not an item");
    };
    assert_eq!(bare, &BareItem::Token("tok".into()));
    assert_eq!(parameters.get("a"), Some(&BareItem::Boolean(true)), "a bare key is true");
}

/// RFC 9651 §3.2: a dictionary member without a value is the Boolean true,
/// and a key that repeats keeps its first place and its last value.
#[test]
fn a_dictionary_parses_bare_keys_and_repeats() {
    let dictionary = Dictionary::parse(b"a=1, b, c=?0, a=3").expect("the dictionary was refused");
    assert_eq!(dictionary.0.iter().map(|(key, _)| key.as_str()).collect::<Vec<_>>(), vec!["a", "b", "c"]);
    assert_eq!(dictionary.get("a"), Some(&Member::Item(item(BareItem::Integer(3)))));
    assert_eq!(dictionary.get("b"), Some(&Member::Item(item(BareItem::Boolean(true)))));
    assert_eq!(dictionary.get("c"), Some(&Member::Item(item(BareItem::Boolean(false)))));

    assert_eq!(dictionary.to_string(), "a=3, b, c=?0", "serialized as RFC 9651 §4.1.2 does");
}

/// RFC 9651 §3.1.2, §3.2: keys start with a lowercase letter or `*`.
#[test]
fn keys_are_lowercase() {
    assert!(Dictionary::parse(b"A=1").is_err());
    assert!(Dictionary::parse(b"1a=1").is_err());
    assert!(Dictionary::parse(b"*a=1").is_ok());
    assert!(Dictionary::parse(b"a-b_c.d*=1").is_ok());
}

/// RFC 9651 §3.3.5: a byte sequence is base64 between colons, padding
/// optional, and nothing but padding after an `=`.
#[test]
fn byte_sequences_take_padding_or_none() {
    assert_eq!(Item::parse(b":aGk=:").ok().map(|parsed| parsed.bare), Some(BareItem::ByteSequence(b"hi".to_vec())));
    assert_eq!(Item::parse(b":aGk:").ok().map(|parsed| parsed.bare), Some(BareItem::ByteSequence(b"hi".to_vec())));
    assert!(Item::parse(b":aG=k:").is_err());
    assert!(Item::parse(b":aGk=").is_err(), "an unterminated sequence");
}

/// RFC 9651 §4.2.7: "If base64 decoding fails, parsing fails." A last group
/// of a single symbol carries six bits, less than an octet, and decodes to
/// nothing that RFC 4648 §4 allows; padding may be left out, but padding of
/// the wrong length does not decode either.
#[test]
fn a_byte_sequence_that_base64_cannot_decode_fails() {
    for text in [&b":a:"[..], b":aGkhY:", b":aGkhY===:", b":a===:", b":aGk==:", b":aGkh=:", b":====:", b":aGkh====:"] {
        assert!(Item::parse(text).is_err(), "{:?}", String::from_utf8_lossy(text));
    }

    for (text, octets) in [(&b"::"[..], &b""[..]), (b":aGkh:", b"hi!"), (b":aA==:", b"h"), (b":aA:", b"h"), (b":aGk=:", b"hi")] {
        assert_eq!(Item::parse(text).ok().map(|parsed| parsed.bare), Some(BareItem::ByteSequence(octets.to_vec())), "{:?}", String::from_utf8_lossy(text));
    }
}

// ------------------------------------------------------------- priorities

/// RFC 9218 §4.1, §4.2: urgency 3 and not incremental unless said.
#[test]
fn the_defaults_are_urgency_three_not_incremental() {
    assert_eq!(Priority::DEFAULT, Priority { urgency: 3, incremental: false });
    assert_eq!(Priority::default(), Priority::DEFAULT);
    assert_eq!(Priority::parse(b""), Priority::DEFAULT);
    assert_eq!(Priority::of(&Headers::new()), Priority::DEFAULT);
}

/// RFC 9218 §4.1, §4.2: `u` is an Integer from 0 to 7, `i` a Boolean, and a
/// bare `i` is true.
#[test]
fn the_parameters_parse() {
    assert_eq!(Priority::parse(b"u=0"), Priority::new(0, false));
    assert_eq!(Priority::parse(b"u=5, i"), Priority::new(5, true));
    assert_eq!(Priority::parse(b"i=?1, u=7"), Priority::new(7, true));
    assert_eq!(Priority::parse(b"i=?0"), Priority::new(3, false));
}

/// RFC 9218 §4: unknown parameters, out-of-range values and values of
/// unexpected types are ignored; a value that does not parse as a
/// Dictionary leaves the defaults.
#[test]
fn what_is_not_understood_is_ignored() {
    assert_eq!(Priority::parse(b"u=8"), Priority::DEFAULT);
    assert_eq!(Priority::parse(b"u=-1"), Priority::DEFAULT);
    assert_eq!(Priority::parse(b"u=1.0"), Priority::DEFAULT);
    assert_eq!(Priority::parse(b"u=\"1\""), Priority::DEFAULT);
    assert_eq!(Priority::parse(b"i=1"), Priority::DEFAULT);
    assert_eq!(Priority::parse(b"u=2, x=9, i"), Priority::new(2, true));
    assert_eq!(Priority::parse(b"u=(1 2)"), Priority::DEFAULT, "an inner list is not an integer");
    assert_eq!(Priority::parse(b"u=1, ,"), Priority::DEFAULT);
    assert_eq!(Priority::parse(b"U=1"), Priority::DEFAULT);
}

/// RFC 9110 §5.3: field lines of one name are one list; RFC 9651 §3.2: a
/// key repeated keeps its last value.
#[test]
fn several_priority_lines_are_read_as_one() {
    let mut headers = Headers::new();
    headers.append("priority", "u=1");
    headers.append("priority", "i, u=6");
    assert_eq!(Priority::of(&headers), Priority::new(6, true));
}

/// RFC 9218 §8: a parameter a response leaves out keeps the client's value;
/// the section's own example has u=5, i merged with u=1 give u=1, i.
#[test]
fn a_response_merges_over_the_request() {
    let client = Priority::parse(b"u=5, i");
    assert_eq!(client.merged(b"u=1"), Priority::new(1, true));
    assert_eq!(client.merged(b"i=?0"), Priority::new(5, false));
    assert_eq!(client.merged(b"u=("), client, "a value that does not parse changes nothing");

    let mut response = Headers::new();
    assert_eq!(client.merged_from(&response), None, "no field, no change");
    response.append("priority", "u=1");
    assert_eq!(client.merged_from(&response), Some(Priority::new(1, true)));
}

/// RFC 9218 §4: a parameter at its default may be left out, and is.
#[test]
fn the_field_value_leaves_out_the_defaults() {
    assert_eq!(Priority::DEFAULT.to_field(), "");
    assert_eq!(Priority::new(0, false).to_field(), "u=0");
    assert_eq!(Priority::new(3, true).to_field(), "i");
    assert_eq!(Priority::new(7, true).to_field(), "u=7, i");

    for urgency in 0..=7 {
        for incremental in [false, true] {
            let priority = Priority::new(urgency, incremental);
            assert_eq!(Priority::parse(priority.to_field().as_bytes()), priority);
        }
    }
}

#[test]
fn an_urgency_past_the_lowest_is_the_lowest() {
    assert_eq!(Priority::new(200, false).urgency, Priority::LOWEST);
    assert_eq!(Priority::LOWEST, 7);
    assert_eq!(Priority::FIELD, "priority");
}

// ------------------------------------------------------- many members

/// RFC 9651 §3.1.2, §3.2: a repeated key keeps its first place and its last
/// value, and a parser takes at least 1024 members and 256 parameters. How
/// many come is the peer's choice, so past the few that real fields carry the
/// rule has to hold without comparing every key with every other one: 64 KiB
/// of short keys, a field section at its default ceiling, must not cost
/// seconds.
#[test]
fn many_keys_keep_their_places_and_do_not_cost_their_square() {
    let names: Vec<String> = (0..16_000u32).map(|index| format!("k{index}")).collect();

    for count in [3, 16, 17, 18, 1024] {
        let keys = &names[..count];
        // Every key once, then each again in reverse order with a value.
        let again: Vec<String> = keys.iter().rev().enumerate().map(|(index, key)| format!("{key}={index}")).collect();
        let expected = |index: usize| BareItem::Integer((count - 1 - index) as i64);

        let text = format!("{}, {}", keys.join(", "), again.join(", "));
        let dictionary = Dictionary::parse(text.as_bytes()).expect("the dictionary did not parse");
        let expected_members: Vec<_> = keys.iter().enumerate().map(|(index, key)| (key.clone(), Member::Item(item(expected(index))))).collect();
        assert_eq!(dictionary.0, expected_members, "{count} keys");

        let text = format!("a;{};{}", keys.join(";"), again.join(";"));
        let parsed = Item::parse(text.as_bytes()).expect("the parameters did not parse");
        let expected_parameters: Vec<_> = keys.iter().enumerate().map(|(index, key)| (key.clone(), expected(index))).collect();
        assert_eq!(parsed.parameters.0, expected_parameters, "{count} keys");
    }

    // The same number of keys in all, in fields of 16,000 and of 2,000: a cost
    // that grows with the keys takes the two about as long, and one that grows
    // with their square takes the large fields eight times as long. A limit in
    // seconds would measure the machine instead.
    let time = |keys: &[String], fields: usize| {
        let (dictionary, parameters) = (keys.join(","), format!("a;{}", keys.join(";")));
        // The fastest of three, as other work on the machine only adds time.
        let run = || {
            let started = std::time::Instant::now();
            for _ in 0..fields {
                assert_eq!(Dictionary::parse(dictionary.as_bytes()).map(|parsed| parsed.0.len()).ok(), Some(keys.len()));
                assert_eq!(Item::parse(parameters.as_bytes()).map(|parsed| parsed.parameters.0.len()).ok(), Some(keys.len()));
            }
            started.elapsed()
        };
        run().min(run()).min(run())
    };
    let (small, large) = (time(&names[..2000], 8), time(&names, 1));
    assert!(large < small * 4, "{large:?} for 16,000 keys, {small:?} for the same number in fields of 2,000");
}
