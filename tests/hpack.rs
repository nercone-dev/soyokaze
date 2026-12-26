use soyokaze::codecs::fields::{HeaderField, Integer};
use soyokaze::codecs::hpack::{Decoder, DynamicTable, Encoder, Error, StaticTable};

fn field(name: &str, value: &str) -> HeaderField {
    HeaderField::new(name, value)
}

fn literal_with_indexing(name: &str, value: &str) -> Vec<u8> {
    let mut block = vec![0x40, name.len() as u8];
    block.extend_from_slice(name.as_bytes());
    block.push(value.len() as u8);
    block.extend_from_slice(value.as_bytes());
    block
}

#[test]
fn resolves_the_static_table() {
    let decoder = Decoder::new();

    assert_eq!(decoder.resolve(1), Ok(&field(":authority", "")));
    assert_eq!(decoder.resolve(2), Ok(&field(":method", "GET")));
    assert_eq!(decoder.resolve(61), Ok(&field("www-authenticate", "")));
}

#[test]
fn refuses_index_zero_and_anything_past_the_end() {
    let decoder = Decoder::new();

    assert_eq!(decoder.resolve(0), Err(Error::IndexOutOfRange(0)));
    assert_eq!(decoder.resolve(62), Err(Error::IndexOutOfRange(62)));
    assert_eq!(decoder.resolve(u64::MAX), Err(Error::IndexOutOfRange(u64::MAX)));
}

#[test]
fn indexes_the_dynamic_table_from_the_newest_entry() {
    let mut decoder = Decoder::new();

    decoder.decode(&literal_with_indexing("first", "1")).expect("the literal did not decode");
    decoder.decode(&literal_with_indexing("second", "2")).expect("the literal did not decode");

    assert_eq!(decoder.resolve(62), Ok(&field("second", "2")));
    assert_eq!(decoder.resolve(63), Ok(&field("first", "1")));
    assert_eq!(decoder.dynamic_table().len(), 2);
}

#[test]
fn evicts_the_oldest_entries_to_make_room() {
    let mut table = DynamicTable::new(2 * (HeaderField::OVERHEAD + 5));

    table.insert(field("aaaa", "a"));
    table.insert(field("bbbb", "b"));
    assert_eq!(table.len(), 2);

    table.insert(field("cccc", "c"));
    assert_eq!(table.len(), 2);
    assert_eq!(table.get(0), Some(&field("cccc", "c")));
    assert_eq!(table.get(1), Some(&field("bbbb", "b")));
}

#[test]
fn drops_an_entry_larger_than_the_whole_table() {
    let mut table = DynamicTable::new(HeaderField::OVERHEAD + 4);

    table.insert(field("aa", "a"));
    table.insert(field("a-very-long-name-indeed", "and a very long value"));

    assert!(table.is_empty(), "an oversized entry must clear the table and not be stored");
    assert_eq!(table.size(), 0);
}

#[test]
fn resizing_evicts_down_to_the_new_maximum() {
    let mut table = DynamicTable::new(DynamicTable::DEFAULT_CAPACITY);

    for index in 0..8 {
        table.insert(field(&format!("name-{index}"), "value"));
    }

    table.set_capacity(HeaderField::OVERHEAD + 11);
    assert_eq!(table.len(), 1);
    assert!(table.size() <= table.capacity());

    table.set_capacity(0);
    assert!(table.is_empty());
}

#[test]
fn finds_a_full_match_before_a_name_only_match() {
    assert_eq!(StaticTable::find(&field(":method", "GET")), Some((2, true)));
    assert_eq!(StaticTable::find(&field(":method", "PATCH")), Some((2, false)));
    assert_eq!(StaticTable::find(&field("x-nothing", "here")), None);

    let mut table = DynamicTable::new(DynamicTable::DEFAULT_CAPACITY);
    table.insert(field("x-custom", "one"));
    table.insert(field("x-custom", "two"));

    assert_eq!(table.find(&field("x-custom", "two")), Some((0, true)));
    assert_eq!(table.find(&field("x-custom", "one")), Some((1, true)));
    assert_eq!(table.find(&field("x-custom", "missing")), Some((0, false)));
    assert_eq!(table.find(&field("x-nothing", "here")), None);
}

#[test]
fn references_dynamic_entries_after_the_static_table() {
    let mut encoder = Encoder::new();
    let custom = field("x-custom", "value");

    assert_eq!(encoder.reference(&custom), None);
    encoder.encode(std::slice::from_ref(&custom));

    assert_eq!(encoder.reference(&custom), Some((62, true)), "RFC 7541 §2.3.3: the dynamic table starts at index 62");
    assert_eq!(encoder.reference(&field("x-custom", "other")), Some((62, false)));
    assert_eq!(encoder.reference(&field(":method", "GET")), Some((2, true)));
    assert_eq!(encoder.reference(&field(":method", "PATCH")), Some((2, false)), "a static name match wins over no match at all");
}

#[test]
fn decodes_the_specification_request_sequence() {
    let mut decoder = Decoder::new();

    let first = decoder.decode(&[0x82, 0x86, 0x84, 0x41, 0x0f, b'w', b'w', b'w', b'.', b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm']);
    assert_eq!(
        first,
        Ok(vec![
            field(":method", "GET"),
            field(":scheme", "http"),
            field(":path", "/"),
            field(":authority", "www.example.com"),
        ]),
    );
    assert_eq!(decoder.dynamic_table().size(), 57);

    let second = decoder.decode(&[0x82, 0x86, 0x84, 0xbe, 0x58, 0x08, b'n', b'o', b'-', b'c', b'a', b'c', b'h', b'e']);
    assert_eq!(
        second,
        Ok(vec![
            field(":method", "GET"),
            field(":scheme", "http"),
            field(":path", "/"),
            field(":authority", "www.example.com"),
            field("cache-control", "no-cache"),
        ]),
    );
    assert_eq!(decoder.dynamic_table().size(), 110);
}

#[test]
fn round_trips_a_request() {
    let fields = vec![
        field(":method", "GET"),
        field(":scheme", "https"),
        field(":authority", "example.test"),
        field(":path", "/index.html"),
        field("accept", "*/*"),
        field("user-agent", "soyokaze/0.1"),
    ];

    let mut encoder = Encoder::new();
    let mut decoder = Decoder::new();

    let first = encoder.encode(&fields);
    assert_eq!(decoder.decode(&first), Ok(fields.clone()));

    let second = encoder.encode(&fields);
    assert!(second.len() < first.len(), "the dynamic table did not shorten the second block");
    assert_eq!(decoder.decode(&second), Ok(fields));
}

#[test]
fn never_indexes_a_sensitive_field() {
    let secret = field("authorization", "Bearer opensesame");

    let mut encoder = Encoder::new();
    let mut decoder = Decoder::new();

    let block = encoder.encode(std::slice::from_ref(&secret));
    assert_eq!(decoder.decode(&block), Ok(vec![secret.clone().with_never_indexed(true)]), "RFC 7541 6.2.3: the field arrives marked never-indexed");

    assert!(encoder.dynamic_table().is_empty(), "a sensitive field was stored by the encoder");
    assert!(decoder.dynamic_table().is_empty(), "a sensitive field was stored by the decoder");

    assert_eq!(block[0] & 0xf0, 0x10);
}

#[test]
fn a_size_update_leads_the_next_block() {
    let mut encoder = Encoder::new();
    encoder.set_max_capacity(256);

    let block = encoder.encode(&[field("x-a", "1")]);
    assert_eq!(block[0] & 0xe0, 0x20, "the block does not open with a dynamic table size update");

    let mut decoder = Decoder::new();
    assert_eq!(decoder.decode(&block), Ok(vec![field("x-a", "1")]));
    assert_eq!(decoder.dynamic_table().capacity(), 256);

    let next = encoder.encode(&[field("x-b", "2")]);
    assert_ne!(next[0] & 0xe0, 0x20);
}

#[test]
fn the_capacity_limit_caps_what_the_peer_permits() {
    let mut encoder = Encoder::new();
    encoder.set_capacity_limit(128);
    encoder.set_max_capacity(4096);

    assert_eq!(encoder.dynamic_table().capacity(), 128);

    let block = encoder.encode(&[field("x-a", "1")]);
    assert_eq!(block[0] & 0xe0, 0x20, "the block does not open with a dynamic table size update");

    let mut decoder = Decoder::new();
    assert_eq!(decoder.decode(&block), Ok(vec![field("x-a", "1")]));
    assert_eq!(decoder.dynamic_table().capacity(), 128);
}

#[test]
fn refuses_a_size_update_above_the_negotiated_maximum() {
    let mut decoder = Decoder::new();
    decoder.set_max_capacity(512);

    let mut block = Vec::new();
    Integer::encode(&mut block, 4096, 5, 0x20);

    assert_eq!(decoder.decode(&block), Err(Error::InvalidCapacityUpdate));
}

#[test]
fn refuses_an_index_that_names_nothing() {
    let mut decoder = Decoder::new();

    assert_eq!(decoder.decode(&[0x80]), Err(Error::IndexOutOfRange(0)));
    assert_eq!(decoder.decode(&[0xbe]), Err(Error::IndexOutOfRange(62)));
}

#[test]
fn refuses_a_block_that_ends_mid_representation() {
    let mut decoder = Decoder::new();

    assert_eq!(decoder.decode(&[0x40, 0x05, b'a']), Err(Error::Incomplete));
}

#[test]
fn stops_once_the_decoded_list_grows_too_large() {
    let mut decoder = Decoder::new();
    decoder.set_max_decoded_size(128);

    let mut encoder = Encoder::new();
    let fields: Vec<HeaderField> = (0..8).map(|index| field(&format!("x-name-{index}"), "value")).collect();
    let block = encoder.encode(&fields);

    assert_eq!(decoder.decode(&block), Err(Error::DecodedSizeExceeded));
}

#[test]
fn a_huffman_fault_inside_a_block_surfaces_as_a_huffman_error() {
    let mut decoder = Decoder::new();

    let block = [0x00, 0x01, b'a', 0x85, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert!(matches!(decoder.decode(&block), Err(Error::Huffman(_))));
}

#[test]
fn decoding_arbitrary_octets_never_panics() {
    for first in 0..=255u8 {
        let mut decoder = Decoder::new();
        let _ = decoder.decode(&[first, 0x00, 0x7f, 0xff, first]);
    }
}

#[test]
fn errors_describe_themselves() {
    assert_eq!(Error::IndexOutOfRange(9).to_string(), "index 9 is out of range");
    assert_eq!(Error::IntegerOverflow.to_string(), "integer representation overflowed");
    assert_eq!(Error::Incomplete.to_string(), "representation ends before the block does");
}

/// RFC 7541 §4.2: "This dynamic table size update MUST occur at the beginning
/// of the first header block following the change", and §6.3 makes one
/// anywhere else a decoding error.
#[test]
fn refuses_a_size_update_after_a_field() {
    let mut decoder = Decoder::new();

    let mut block = vec![0x82];
    Integer::encode(&mut block, 256, 5, 0x20);

    assert_eq!(decoder.decode(&block), Err(Error::MisplacedCapacityUpdate));
}

/// RFC 7541 §4.2: two updates may open a block, the smallest size reached and
/// then the final one.
#[test]
fn accepts_two_size_updates_that_open_a_block() {
    let mut decoder = Decoder::new();

    let mut block = Vec::new();
    Integer::encode(&mut block, 0, 5, 0x20);
    Integer::encode(&mut block, 4096, 5, 0x20);
    block.push(0x82);

    assert_eq!(decoder.decode(&block), Ok(vec![field(":method", "GET")]));
    assert_eq!(decoder.dynamic_table().capacity(), 4096);
}

/// RFC 7541 §4.2: "the smallest maximum table size that occurs in that
/// interval MUST be signaled in a dynamic table size update", so a table that
/// went down and back up is announced at both sizes, smallest first, and the
/// peer's decoder evicts what the smaller table would have.
#[test]
fn a_table_that_shrank_and_grew_announces_the_smallest_size_first() {
    let mut encoder = Encoder::new();
    let mut decoder = Decoder::new();

    let warm = encoder.encode(&[field("x-a", "1")]);
    decoder.decode(&warm).expect("the first block did not decode");
    assert_eq!(decoder.dynamic_table().len(), 1);

    encoder.set_max_capacity(0);
    encoder.set_max_capacity(4096);

    let block = encoder.encode(&[field("x-b", "2")]);
    let mut expected = Vec::new();
    Integer::encode(&mut expected, 0, 5, 0x20);
    Integer::encode(&mut expected, 4096, 5, 0x20);
    assert!(block.starts_with(&expected), "the block opens with {:02x?} rather than both updates", &block[..block.len().min(4)]);

    assert_eq!(decoder.decode(&block), Ok(vec![field("x-b", "2")]));
    assert_eq!(decoder.dynamic_table().len(), encoder.dynamic_table().len(), "the two tables parted ways");
}

/// A ceiling that leaves the table as it was changes nothing the peer holds,
/// so nothing needs announcing.
#[test]
fn an_unchanged_ceiling_announces_nothing() {
    let mut encoder = Encoder::new();
    encoder.set_max_capacity(DynamicTable::DEFAULT_CAPACITY);

    let block = encoder.encode(&[field("x-a", "1")]);
    assert_ne!(block[0] & 0xe0, 0x20, "a size update was sent for a table that did not change");
}

// ------------------------------------------------------ never indexed

/// RFC 7541 Appendix C.2.3: "password: secret" as a literal never indexed.
/// The decoder adds nothing to its table, and the field carries the mark.
#[test]
fn a_literal_never_indexed_is_decoded_with_its_mark() {
    let block = [0x10, 0x08, b'p', b'a', b's', b's', b'w', b'o', b'r', b'd', 0x06, b's', b'e', b'c', b'r', b'e', b't'];

    let mut decoder = Decoder::new();
    let decoded = decoder.decode(&block).expect("the RFC example did not decode");

    assert_eq!(decoded, vec![field("password", "secret").with_never_indexed(true)]);
    assert!(decoder.dynamic_table().is_empty(), "C.2.3: the dynamic table stays empty");
}

/// RFC 7541 Appendix C.2.2: a literal without indexing is not never-indexed;
/// the two representations differ by exactly this.
#[test]
fn a_literal_without_indexing_carries_no_mark() {
    let block = [0x04, 0x0c, b'/', b's', b'a', b'm', b'p', b'l', b'e', b'/', b'p', b'a', b't', b'h'];

    let decoded = Decoder::new().decode(&block).expect("the RFC example did not decode");
    assert_eq!(decoded, vec![field(":path", "/sample/path")]);
    assert!(!decoded[0].never_indexed);
}

/// RFC 7541 §6.2.3: "Intermediaries MUST use the same representation for
/// encoding this header field." A section decoded and handed straight to an
/// encoder goes out never-indexed again, and stays out of both tables.
#[test]
fn a_field_received_never_indexed_is_forwarded_never_indexed() {
    let block = [0x10, 0x08, b'p', b'a', b's', b's', b'w', b'o', b'r', b'd', 0x06, b's', b'e', b'c', b'r', b'e', b't'];
    let decoded = Decoder::new().decode(&block).expect("the RFC example did not decode");

    let mut forwarder = Encoder::new();
    let mut next = Decoder::new();

    for _ in 0..2 {
        let forwarded = forwarder.encode(&decoded);
        assert_eq!(forwarded[0] & 0xf0, 0x10, "a never-indexed field was forwarded in another representation");
        assert_eq!(next.decode(&forwarded), Ok(decoded.clone()));
    }

    assert!(forwarder.dynamic_table().is_empty(), "the forwarder indexed a never-indexed field");
    assert!(next.dynamic_table().is_empty());
}

/// RFC 7541 §6.2.3: a never-indexed field is a literal, even when a table
/// holds it whole; only its name may be referenced. `:method: GET` is static
/// entry 2, so it goes out as name index 2 and a literal value.
#[test]
fn a_never_indexed_field_is_never_sent_as_a_full_index() {
    let mut encoder = Encoder::new();
    let block = encoder.encode(&[field(":method", "GET").with_never_indexed(true)]);

    assert_eq!(block[0], 0x12, "a never-indexed field went out as {block:02x?}");
    assert_eq!(Decoder::new().decode(&block), Ok(vec![field(":method", "GET").with_never_indexed(true)]));

    // A field already in the dynamic table is not referenced whole either.
    let mut encoder = Encoder::new();
    encoder.encode(&[field("x-token", "abc")]);
    assert_eq!(encoder.dynamic_table().len(), 1);

    let block = encoder.encode(&[field("x-token", "abc").with_never_indexed(true)]);
    assert_eq!(block[0] & 0xf0, 0x10, "{block:02x?}");
    assert_eq!(encoder.dynamic_table().len(), 1, "a never-indexed field was inserted");
}

/// RFC 7541 §7.1.3: credentials are always sent never-indexed, even when the
/// caller did not mark them, including an empty cookie the static table
/// holds whole (entry 32).
#[test]
fn a_sensitive_field_is_never_indexed_unmarked() {
    let block = Encoder::new().encode(&[field("cookie", "")]);
    assert_eq!(block[0], 0x1f, "{block:02x?}");
    assert_eq!(block[1], 32 - 15, "{block:02x?}");
}

/// RFC 7541 §4.2: only the encoder changes the table's size. A lower ceiling
/// leaves the table as it is, and the first block after has to open with a
/// size update that brings it under.
#[test]
fn a_lower_ceiling_waits_for_the_encoders_size_update() {
    let mut decoder = Decoder::new();
    decoder.decode(&literal_with_indexing("x-a", "1")).expect("the literal did not decode");

    decoder.set_max_capacity(0);
    assert_eq!(decoder.max_capacity(), 0);
    assert_eq!(decoder.dynamic_table().capacity(), DynamicTable::DEFAULT_CAPACITY, "the decoder resized the table on its own");
    assert_eq!(decoder.dynamic_table().len(), 1, "the decoder evicted an entry the encoder still holds");

    assert_eq!(decoder.decode(&[0x82]), Err(Error::MissingCapacityUpdate));

    let mut block = Vec::new();
    Integer::encode(&mut block, 0, 5, 0x20);
    block.push(0x82);
    assert_eq!(decoder.decode(&block), Ok(vec![field(":method", "GET")]));
    assert_eq!(decoder.dynamic_table().capacity(), 0);
    assert!(decoder.dynamic_table().is_empty());
}

#[test]
fn a_ceiling_at_or_above_the_table_needs_no_size_update() {
    let mut decoder = Decoder::new();
    decoder.set_max_capacity(8192);

    assert_eq!(decoder.decode(&[0x82]), Ok(vec![field(":method", "GET")]));
}

#[test]
fn a_size_update_too_large_for_the_address_space_is_refused() {
    let mut decoder = Decoder::new();

    for capacity in [u32::MAX as u64 + 1, u64::MAX] {
        let mut block = Vec::new();
        Integer::encode(&mut block, capacity, 5, 0x20);
        assert_eq!(decoder.decode(&block), Err(Error::InvalidCapacityUpdate), "{capacity}");
    }
}

#[test]
fn a_literal_value_decodes_to_its_octets_whatever_they_are() {
    // RFC 7541 §5.2 carries any octets, and RFC 9110 §5.5 has obs-text kept
    // as opaque: UTF-8 or not, the value is the octets that were sent.
    let mut decoder = Decoder::new();
    let mut block = vec![0x00, 0x01, b'a', 0x02, 0xc3, 0xa9];
    block.extend_from_slice(&[0x00, 0x01, b'b', 0x01, 0xff]);

    let decoded = decoder.decode(&block).expect("the block did not decode");
    assert_eq!(decoded, vec![field("a", "é"), HeaderField::new("b", &b"\xff"[..])]);
}

/// RFC 7541 §4.4: an entry larger than the table empties it and is not an
/// error.
#[test]
fn an_entry_larger_than_the_table_empties_it() {
    let mut table = DynamicTable::new(HeaderField::OVERHEAD + 2);
    table.insert(field("a", "1"));

    table.insert(field("too-long", "for this table"));
    assert!(table.is_empty());
    assert_eq!(table.size(), 0);
}

/// RFC 7541 §5.2 carries any octets in a value, and RFC 9110 §5.5 has a
/// recipient treat obs-text as opaque: every value decodes to the octets it
/// was encoded from, through a literal, the dynamic table and Huffman alike,
/// and two values that differ are never taken for one another.
#[test]
fn obs_text_values_round_trip_and_stay_apart() {
    let long: Vec<u8> = (0x80..=0xffu8).collect();
    let fields = vec![
        HeaderField::new("x-latin", &b"caf\xe9"[..]),
        HeaderField::new("x-utf8", "caf\u{e9}"),
        HeaderField::new("x-a", &b"\xff"[..]),
        HeaderField::new("x-a", &b"\xfe"[..]),
        HeaderField::new("x-long", long),
    ];

    let mut encoder = Encoder::new();
    let mut decoder = Decoder::new();

    for round in 0..2 {
        let block = encoder.encode(&fields);
        assert_eq!(decoder.decode(&block), Ok(fields.clone()), "round {round}: a value changed on the way through");
    }

    // The second round came from the dynamic table: each entry still holds
    // its own octets, so its size is what the encoder charged for it.
    assert_eq!(decoder.dynamic_table().size(), encoder.dynamic_table().size());
}

#[test]
fn a_literal_name_that_is_not_utf_8_is_refused() {
    // Literal Header Field with Incremental Indexing, New Name (RFC 7541 §6.2.1).
    let block = [0x40, 0x03, b'x', b'-', 0xff, 0x01, b'v'];

    assert_eq!(Decoder::new().decode(&block), Err(Error::InvalidName));
}

/// RFC 9113 §6.5.2 makes SETTINGS_MAX_HEADER_LIST_SIZE advisory and §10.5.1
/// lets a receiver refuse a larger section with a stream error, which is only
/// possible if the section was still processed: RFC 9113 §4.3 says a
/// receiver "MUST" decode every field block to keep the compression state in
/// step. So a block past the ceiling still makes every insertion it carries
/// (RFC 7541 §3.2, §6.2.1), and a later block that refers to them decodes.
#[test]
fn a_block_past_the_ceiling_still_updates_the_table() {
    let mut decoder = Decoder::new();
    decoder.set_max_decoded_size(128);

    let mut block = Vec::new();
    for index in 0..8 {
        block.extend(literal_with_indexing(&format!("x-name-{index}"), "value"));
    }
    assert_eq!(decoder.decode(&block), Err(Error::DecodedSizeExceeded));
    assert_eq!(decoder.dynamic_table().len(), 8, "insertions after the ceiling were skipped");

    // Index 62 is the newest insertion (RFC 7541 §2.3.3): the last one made.
    assert_eq!(decoder.decode(&[0x80 | 62]), Ok(vec![field("x-name-7", "value")]));
    assert_eq!(decoder.decode(&[0x80 | 69]), Ok(vec![field("x-name-0", "value")]));
}

/// RFC 7541 §4.2: a dynamic table size update "MUST occur at the beginning
/// of the first header block"; one after a field is a decoding error, even
/// in a block already past the size ceiling whose fields are not kept.
#[test]
fn a_capacity_update_after_a_field_is_refused_past_the_ceiling_too() {
    let mut decoder = Decoder::new();
    decoder.set_max_decoded_size(32);

    let mut block = literal_with_indexing("x-name", "value");
    block.push(0x20);
    assert_eq!(decoder.decode(&block), Err(Error::MisplacedCapacityUpdate));
}

/// Whatever the encoder chooses to reference, the decoder must rebuild the
/// fields exactly (RFC 7541 §2): a long run of blocks that repeat, vary and
/// evict entries round-trips field for field, with the tables of both ends
/// the same size after every block.
#[test]
fn blocks_round_trip_through_a_churning_table() {
    // A table of 512 octets holds about a dozen of these fields, so most
    // blocks evict.
    let mut encoder = Encoder::new();
    encoder.set_max_capacity(512);
    let mut decoder = Decoder::new();
    decoder.set_max_capacity(512);

    for round in 0..400u32 {
        let fields: Vec<HeaderField> = (0..6u32)
            .map(|index| {
                let name = format!("x-{}", (round + index) % 9);
                let value = format!("{}", (round * 7 + index * 3) % 13);
                field(&name, &value)
            })
            .chain([field(":method", "GET"), field("x-session", &format!("id={}", round % 5))])
            .collect();

        let block = encoder.encode(&fields);
        assert_eq!(decoder.decode(&block).as_ref(), Ok(&fields), "round {round}");
        assert_eq!(encoder.dynamic_table().size(), decoder.dynamic_table().size(), "round {round}");
        assert_eq!(encoder.dynamic_table().len(), decoder.dynamic_table().len(), "round {round}");
    }
}

/// A field already in the dynamic table whole is sent as one indexed
/// representation (RFC 7541 §6.1), even with many other entries of the same
/// name beside it.
#[test]
fn a_field_held_among_many_of_its_name_is_sent_as_an_index() {
    let mut encoder = Encoder::new();
    encoder.set_capacity_limit(64 * 1024);
    encoder.set_max_capacity(64 * 1024);
    let mut decoder = Decoder::new();
    decoder.set_max_capacity(64 * 1024);
    decoder.decode(&encoder.encode(&[])).expect("the size update did not decode");

    let many: Vec<HeaderField> = (0..500).map(|index| field("x-same", &format!("{index}"))).collect();
    decoder.decode(&encoder.encode(&many)).expect("the block did not decode");

    let wanted = field("x-same", "123");
    let block = encoder.encode(std::slice::from_ref(&wanted));
    assert_eq!(block.first().map(|first| first & 0x80), Some(0x80), "{block:?} is not an indexed representation");
    assert_eq!(decoder.decode(&block), Ok(vec![wanted]));
}

/// RFC 7541 §4.4: inserting an entry larger than the table empties it, so an
/// encoder that did would send every other field in full for ever after.
#[test]
fn a_field_larger_than_the_table_leaves_the_other_entries_in_it() {
    let mut encoder = Encoder::new();
    let mut decoder = Decoder::new();
    let fields = [HeaderField::new("x-frame-options", "DENY"), HeaderField::new("content-security-policy", "a".repeat(5000))];

    let first = encoder.encode(&fields);
    assert_eq!(decoder.decode(&first).expect("the block did not decode"), fields);
    assert_eq!(encoder.dynamic_table().len(), 1, "the small field was not kept");

    let second = encoder.encode(&fields);
    // §6.1: an indexed field is one octet with the top bit set.
    assert!(second[0] & 0x80 != 0, "the small field was sent in full again");
    // §6.2.2: a literal without indexing begins with 0000.
    assert_eq!(second[1] >> 4, 0, "the large field was sent for indexing");
    assert_eq!(decoder.decode(&second).expect("the block did not decode"), fields);
}
