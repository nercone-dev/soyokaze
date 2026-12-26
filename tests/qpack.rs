use soyokaze::codecs::fields::HeaderField;
use soyokaze::codecs::qpack::{self, Decoder, DecoderInstruction, DynamicTable, Encoder, EncoderInstruction, Error};

fn field(name: &str, value: &str) -> HeaderField {
    HeaderField::new(name, value)
}

fn paired() -> (Encoder, Decoder) {
    let mut encoder = Encoder::new();
    let mut decoder = Decoder::new();

    let update = encoder.set_max_capacity(Decoder::DEFAULT_MAX_CAPACITY).expect("the table was not sized");
    decoder.on_encoder_instruction(update).expect("the decoder refused the capacity update");

    (encoder, decoder)
}

fn section(encoder: &mut Encoder, stream_id: u64, fields: &[HeaderField]) -> (Vec<u8>, Vec<u8>) {
    let block = encoder.encode(stream_id, fields);
    (block, encoder.take_encoder_stream())
}

fn exchange(encoder: &mut Encoder, decoder: &mut Decoder, stream: &[u8]) {
    decoder.on_encoder_stream(stream).expect("the decoder rejected the encoder stream");
    let answers = decoder.take_decoder_stream();
    encoder.on_decoder_stream(&answers).expect("the encoder rejected the decoder stream");
}

#[test]
fn the_static_table_has_the_specified_shape() {
    let table = qpack::StaticTable::entries();

    assert_eq!(table.len(), 99);
    assert_eq!(table[0], field(":authority", ""));
    assert_eq!(table[17], field(":method", "GET"));
    assert_eq!(table[25], field(":status", "200"));
    assert_eq!(table[98], field("x-frame-options", "sameorigin"));
}

#[test]
fn finds_a_full_static_match_before_a_name_only_one() {
    assert_eq!(qpack::StaticTable::find(&field(":method", "GET")), Some((17, true)));
    assert_eq!(qpack::StaticTable::find(&field(":method", "BREW")), Some((15, false)));
    assert_eq!(qpack::StaticTable::find(&field("x-nothing", "here")), None);
}

#[test]
fn absolute_indices_count_up_from_the_first_insert() {
    let mut table = DynamicTable::new(Decoder::DEFAULT_MAX_CAPACITY);

    assert_eq!(table.insert(field("first", "1")), Some(0));
    assert_eq!(table.insert(field("second", "2")), Some(1));

    assert_eq!(table.get(0), Some(&field("first", "1")));
    assert_eq!(table.get(1), Some(&field("second", "2")));
    assert_eq!(table.get(2), None);
    assert_eq!(table.inserted_count(), 2);
}

#[test]
fn relative_and_post_base_indices_resolve_around_the_base() {
    let mut table = DynamicTable::new(Decoder::DEFAULT_MAX_CAPACITY);
    for index in 0..4 {
        table.insert(field(&format!("name-{index}"), "value"));
    }

    assert_eq!(table.relative(0), Some(3));
    assert_eq!(table.relative(3), Some(0));
    assert_eq!(table.relative(4), None);

    assert_eq!(table.indexed(4, 0), Some(3));
    assert_eq!(table.indexed(4, 4), None);
    assert_eq!(table.post_base(2, 1), Some(3));
    assert_eq!(table.post_base(u64::MAX, 1), None);
}

#[test]
fn eviction_leaves_the_absolute_indices_alone() {
    let mut table = DynamicTable::new(2 * (HeaderField::OVERHEAD + 5));

    table.insert(field("aaaa", "a"));
    table.insert(field("bbbb", "b"));
    table.insert(field("cccc", "c"));

    assert_eq!(table.len(), 2);
    assert_eq!(table.inserted_count(), 3);
    assert_eq!(table.get(0), None, "the evicted entry is still reachable");
    assert_eq!(table.get(2), Some(&field("cccc", "c")));
}

#[test]
fn an_entry_larger_than_the_capacity_does_not_fit() {
    let table = DynamicTable::new(64);

    assert!(table.fits(&field("ab", "cd")));
    assert!(!table.fits(&field("a-rather-long-name", "and a rather long value")));
}

#[test]
fn setting_a_smaller_capacity_evicts() {
    let mut table = DynamicTable::new(Decoder::DEFAULT_MAX_CAPACITY);
    for index in 0..8 {
        table.insert(field(&format!("name-{index}"), "value"));
    }

    table.set_capacity(0);
    assert!(table.is_empty());
    assert_eq!(table.size(), 0);
}

#[test]
fn a_section_that_needs_no_dynamic_entry_encodes_a_zero() {
    assert_eq!(qpack::Prefix::encode_insert_count(0, Decoder::DEFAULT_MAX_CAPACITY), 0);
    assert_eq!(qpack::Prefix::decode_insert_count(0, 0, Decoder::DEFAULT_MAX_CAPACITY), Ok(0));
}

#[test]
fn the_wrapped_insert_count_recovers_inside_its_window() {
    let capacity = Decoder::DEFAULT_MAX_CAPACITY;
    let entries = qpack::Prefix::max_entries(capacity);
    assert_eq!(entries, 128);

    for inserted in [1u64, 5, 127, 128, 129, 255, 256, 1_000] {
        let floor = (inserted + entries).saturating_sub(2 * entries);

        for required in (floor + 1)..=inserted {
            let encoded = qpack::Prefix::encode_insert_count(required, capacity);
            assert_eq!(
                qpack::Prefix::decode_insert_count(encoded, inserted, capacity),
                Ok(required),
                "required {required} with {inserted} inserted",
            );
        }
    }
}

#[test]
fn refuses_an_insert_count_no_encoder_could_have_sent() {
    let capacity = Decoder::DEFAULT_MAX_CAPACITY;
    let full_range = 2 * qpack::Prefix::max_entries(capacity);

    assert_eq!(qpack::Prefix::decode_insert_count(full_range + 1, 0, capacity), Err(Error::InvalidInsertCount));
    assert_eq!(qpack::Prefix::decode_insert_count(1, 0, capacity), Err(Error::InvalidInsertCount));
}

#[test]
fn encoder_instructions_round_trip() {
    let instructions = [
        EncoderInstruction::SetDynamicTableCapacity { capacity: 0 },
        EncoderInstruction::SetDynamicTableCapacity { capacity: 4096 },
        EncoderInstruction::InsertWithNameReference { from_static: true, name_index: 17, value: b"GET".to_vec() },
        EncoderInstruction::InsertWithNameReference { from_static: false, name_index: 0, value: Vec::new() },
        EncoderInstruction::InsertWithLiteralName { name: b"x-soyokaze".to_vec(), value: b"1".to_vec() },
        EncoderInstruction::Duplicate { index: 0 },
        EncoderInstruction::Duplicate { index: 1_000_000 },
    ];

    for instruction in instructions {
        let encoded = instruction.encode();
        assert_eq!(EncoderInstruction::decode(&encoded), Ok((encoded.len(), instruction)));
    }
}

#[test]
fn decoder_instructions_round_trip() {
    let instructions = [
        DecoderInstruction::SectionAcknowledgment { stream_id: 0 },
        DecoderInstruction::SectionAcknowledgment { stream_id: 1 << 40 },
        DecoderInstruction::StreamCancellation { stream_id: 4 },
        DecoderInstruction::InsertCountIncrement { increment: 1 },
        DecoderInstruction::InsertCountIncrement { increment: 63 },
    ];

    for instruction in instructions {
        let encoded = instruction.encode();
        assert_eq!(DecoderInstruction::decode(&encoded), Ok((encoded.len(), instruction)));
    }
}

#[test]
fn instructions_report_a_truncated_encoding() {
    assert_eq!(EncoderInstruction::decode(&[]), Err(Error::Incomplete));
    assert_eq!(DecoderInstruction::decode(&[]), Err(Error::Incomplete));

    assert_eq!(EncoderInstruction::decode(&[0x42, b'a', b'b', 0x05, b'x']), Err(Error::Incomplete));
}

#[test]
fn a_capacity_above_the_maximum_is_refused() {
    let mut decoder = Decoder::new();
    decoder.set_max_capacity(512);

    let too_large = EncoderInstruction::SetDynamicTableCapacity { capacity: 4096 };
    assert_eq!(decoder.on_encoder_instruction(too_large), Err(Error::InvalidCapacityUpdate));

    let allowed = EncoderInstruction::SetDynamicTableCapacity { capacity: 512 };
    assert_eq!(decoder.on_encoder_instruction(allowed), Ok(None));
}

#[test]
fn an_insert_naming_a_missing_entry_is_refused() {
    let mut decoder = Decoder::new();

    let from_static = EncoderInstruction::InsertWithNameReference { from_static: true, name_index: 99, value: Vec::new() };
    assert_eq!(decoder.on_encoder_instruction(from_static), Err(Error::IndexOutOfRange(99)));

    let from_dynamic = EncoderInstruction::InsertWithNameReference { from_static: false, name_index: 0, value: Vec::new() };
    assert_eq!(decoder.on_encoder_instruction(from_dynamic), Err(Error::IndexOutOfRange(0)));

    assert_eq!(decoder.on_encoder_instruction(EncoderInstruction::Duplicate { index: 0 }), Err(Error::IndexOutOfRange(0)));
}

#[test]
fn an_entry_larger_than_the_table_is_refused() {
    let mut decoder = Decoder::new();
    decoder.set_max_capacity(64);
    let _ = decoder.on_encoder_instruction(EncoderInstruction::SetDynamicTableCapacity { capacity: 64 });

    let oversized = EncoderInstruction::InsertWithLiteralName {
        name: vec![b'a'; 64],
        value: vec![b'b'; 64],
    };

    assert_eq!(decoder.on_encoder_instruction(oversized), Err(Error::EntryTooLarge));
}

#[test]
fn an_insert_raises_the_decoders_insert_count() {
    let mut decoder = Decoder::new();
    decoder.apply(EncoderInstruction::SetDynamicTableCapacity { capacity: 4096 }).expect("the capacity update was refused");

    let insert = EncoderInstruction::InsertWithLiteralName { name: b"x-a".to_vec(), value: b"1".to_vec() };
    assert_eq!(
        decoder.on_encoder_instruction(insert),
        Ok(Some(DecoderInstruction::InsertCountIncrement { increment: 1 })),
    );

    assert_eq!(decoder.dynamic_table().inserted_count(), 1);
}

#[test]
fn round_trips_a_request_over_the_static_table() {
    let fields = vec![
        field(":method", "GET"),
        field(":scheme", "https"),
        field(":path", "/"),
        field(":authority", "example.test"),
    ];

    let mut encoder = Encoder::new();
    let mut decoder = Decoder::new();

    let (block, stream) = section(&mut encoder, 0, &fields);
    exchange(&mut encoder, &mut decoder, &stream);

    assert_eq!(decoder.decode(0, &block), Ok((fields, None)));
}

#[test]
fn a_fresh_encoder_holds_no_dynamic_table() {
    let encoder = Encoder::new();

    assert_eq!(encoder.dynamic_table().capacity(), 0, "RFC 9204 §3.2.3 starts the table at zero");
    assert_eq!(encoder.max_capacity(), 0, "RFC 9204 §5 defaults the peer's allowance to zero");
}

#[test]
fn nothing_is_inserted_before_the_peer_permits_a_table() {
    let fields = vec![field(":method", "GET"), field("x-request-id", "0123456789abcdef")];

    let mut encoder = Encoder::new();
    let mut decoder = Decoder::new();

    let (block, stream) = section(&mut encoder, 0, &fields);
    assert!(stream.is_empty(), "the encoder inserted before the peer allowed a dynamic table");
    assert!(encoder.dynamic_table().is_empty());
    assert_eq!(encoder.dynamic_table().inserted_count(), 0);

    assert_eq!(decoder.decode(0, &block), Ok((fields, None)), "the section must stand on its own");
}

#[test]
fn a_peer_that_permits_nothing_keeps_the_table_shut() {
    let mut encoder = Encoder::new();

    assert_eq!(encoder.set_max_capacity(0), None, "a capacity no peer permits must not be announced");
    assert_eq!(encoder.dynamic_table().capacity(), 0);

    let (_, stream) = section(&mut encoder, 0, &[field("x-custom", "value")]);
    assert!(stream.is_empty(), "the encoder inserted into a table the peer refused");
}

#[test]
fn the_capacity_update_precedes_the_first_insert() {
    let mut encoder = Encoder::new();

    assert_eq!(
        encoder.set_max_capacity(512),
        Some(EncoderInstruction::SetDynamicTableCapacity { capacity: 512 }),
        "the capacity must be clamped to what the peer permits",
    );
    assert_eq!(encoder.set_max_capacity(512), None, "an unchanged capacity says nothing");

    let (_, stream) = section(&mut encoder, 0, &[field("x-custom", "value")]);
    assert!(!stream.is_empty(), "the encoder ignored the table the peer permitted");
}

#[test]
fn the_dynamic_table_shortens_a_repeated_section() {
    let fields = vec![
        field(":method", "GET"),
        field(":authority", "example.test"),
        field("user-agent", "soyokaze/0.1"),
        field("x-request-id", "01234567-89ab-cdef-0123-456789abcdef"),
    ];

    let (mut encoder, mut decoder) = paired();

    let (first, stream) = section(&mut encoder, 0, &fields);
    assert!(!stream.is_empty(), "nothing was inserted into the dynamic table");
    exchange(&mut encoder, &mut decoder, &stream);

    let (decoded, acknowledgment) = decoder.decode(0, &first).expect("the first section did not decode");
    assert_eq!(decoded, fields);
    assert_eq!(acknowledgment, None, "a section over the static table needs no acknowledgement");

    let (second, stream) = section(&mut encoder, 4, &fields);
    assert!(stream.is_empty(), "the encoder inserted the same fields twice");
    assert!(second.len() < first.len(), "the dynamic table did not shorten the second section");

    let (decoded, acknowledgment) = decoder.decode(4, &second).expect("the second section did not decode");
    assert_eq!(decoded, fields);
    assert_eq!(
        acknowledgment,
        Some(DecoderInstruction::SectionAcknowledgment { stream_id: 4 }),
        "a section that used the dynamic table must be acknowledged",
    );
}

#[test]
fn a_section_that_outruns_the_inserts_blocks() {
    let fields = vec![field("x-custom", "value")];

    let (mut encoder, mut decoder) = paired();

    let _ = section(&mut encoder, 0, &fields);
    assert_eq!(encoder.dynamic_table().inserted_count(), 1);
    encoder.on_decoder_instruction(DecoderInstruction::InsertCountIncrement { increment: 1 }).expect("the decoder instruction was refused");

    let (block, _) = section(&mut encoder, 4, &fields);
    assert_eq!(decoder.decode(4, &block), Err(Error::Blocked));
}

#[test]
fn never_indexes_a_sensitive_field() {
    let secret = field("authorization", "Bearer opensesame");

    let (mut encoder, mut decoder) = paired();

    let (block, stream) = section(&mut encoder, 0, std::slice::from_ref(&secret));
    assert!(stream.is_empty(), "a sensitive field was inserted into the dynamic table");
    exchange(&mut encoder, &mut decoder, &stream);

    assert_eq!(decoder.decode(0, &block), Ok((vec![secret.with_never_indexed(true)], None)), "RFC 9204 4.5.4: the field arrives with the N bit");
    assert!(encoder.dynamic_table().is_empty());
}

#[test]
fn trailers_and_empty_sections_survive() {
    let (mut encoder, mut decoder) = paired();

    let (block, stream) = section(&mut encoder, 0, &[]);
    exchange(&mut encoder, &mut decoder, &stream);
    assert_eq!(decoder.decode(0, &block), Ok((Vec::new(), None)));

    let trailers = vec![field("x-checksum", "deadbeef")];
    let (block, stream) = section(&mut encoder, 4, &trailers);
    exchange(&mut encoder, &mut decoder, &stream);
    assert_eq!(decoder.decode(4, &block), Ok((trailers, None)));
}

#[test]
fn stops_once_the_decoded_section_grows_too_large() {
    let fields: Vec<HeaderField> = (0..8).map(|index| field(&format!("x-name-{index}"), "value")).collect();

    let (mut encoder, mut decoder) = paired();
    decoder.set_max_decoded_size(128);

    let (block, stream) = section(&mut encoder, 0, &fields);
    exchange(&mut encoder, &mut decoder, &stream);

    assert_eq!(decoder.decode(0, &block), Err(Error::DecodedSizeExceeded));
}

#[test]
fn refuses_a_section_that_ends_early() {
    let mut decoder = Decoder::new();

    assert_eq!(decoder.decode(0, &[]), Err(Error::Incomplete));
    assert_eq!(decoder.decode(0, &[0x00]), Err(Error::Incomplete));
}

#[test]
fn refuses_a_section_naming_an_entry_that_does_not_exist() {
    let mut decoder = Decoder::new();

    let block = [0x00, 0x00, 0xff, 0x24];
    assert!(matches!(decoder.decode(0, &block), Err(Error::IndexOutOfRange(_))));
}

#[test]
fn decoding_arbitrary_octets_never_panics() {
    for first in 0..=255u8 {
        let mut decoder = Decoder::new();
        let _ = decoder.decode(0, &[0x00, 0x00, first, 0x7f, 0xff, first]);
    }
}

#[test]
fn a_stream_cancellation_drops_the_pending_section() {
    let fields = vec![field("x-custom", "value")];

    let (mut encoder, mut decoder) = paired();

    let (_, stream) = section(&mut encoder, 0, &fields);
    exchange(&mut encoder, &mut decoder, &stream);

    let _ = section(&mut encoder, 4, &fields);
    encoder.on_decoder_instruction(DecoderInstruction::StreamCancellation { stream_id: 4 }).expect("the decoder instruction was refused");

    // RFC 9204 §4.4.1: the cancelled section is gone, so acknowledging it is
    // a decoder stream error, and teaches the encoder nothing.
    let known = encoder.known_received_count();
    assert_eq!(
        encoder.on_decoder_instruction(DecoderInstruction::SectionAcknowledgment { stream_id: 4 }),
        Err(Error::UnexpectedAcknowledgment),
    );
    assert_eq!(encoder.known_received_count(), known);
}

#[test]
fn errors_describe_themselves() {
    assert_eq!(Error::Blocked.to_string(), "decoding is blocked on a pending dynamic table insertion");
    assert_eq!(Error::IndexOutOfRange(3).to_string(), "absolute index 3 is out of range");
    assert_eq!(Error::EntryTooLarge.to_string(), "entry is larger than the dynamic table capacity");
}

#[test]
fn a_decoder_that_never_acknowledges_cannot_grow_the_section_queue() {
    let (mut encoder, mut decoder) = paired();
    let fields = vec![field("x-request", "one")];

    let (_, stream) = section(&mut encoder, 0, &fields);
    exchange(&mut encoder, &mut decoder, &stream);

    let ceiling = Encoder::DEFAULT_MAX_OUTSTANDING_SECTIONS;

    for stream_id in 1..(ceiling as u64 * 4) {
        let (_, stream) = section(&mut encoder, stream_id * 4, &fields);
        exchange(&mut encoder, &mut decoder, &stream);
    }

    assert!(
        encoder.outstanding() <= ceiling,
        "a silent decoder grew the queue to {} sections",
        encoder.outstanding()
    );
}

#[test]
fn sections_beyond_the_queue_still_decode() {
    let (mut encoder, mut decoder) = paired();
    let fields = vec![field("x-request", "one"), field(":method", "GET")];

    let (_, stream) = section(&mut encoder, 0, &fields);
    exchange(&mut encoder, &mut decoder, &stream);

    let mut block = Vec::new();
    for stream_id in 1..(Encoder::DEFAULT_MAX_OUTSTANDING_SECTIONS as u64 + 8) {
        let (encoded, stream) = section(&mut encoder, stream_id * 4, &fields);
        exchange(&mut encoder, &mut decoder, &stream);
        block = encoded;
    }

    let (decoded, _) = decoder.decode(4, &block).expect("a section encoded past the queue did not decode");
    assert_eq!(decoded, fields, "the fields survive the fallback to literal representations");
}

#[test]
fn a_cancelled_stream_releases_its_sections() {
    let (mut encoder, mut decoder) = paired();
    let fields = vec![field("x-request", "one")];

    let (_, stream) = section(&mut encoder, 0, &fields);
    exchange(&mut encoder, &mut decoder, &stream);

    encoder.encode(4, &fields);
    assert_eq!(encoder.outstanding(), 1, "a section referencing the table waits to be acknowledged");

    encoder.cancel(4);
    assert_eq!(encoder.outstanding(), 0, "a stream that is gone leaves no section behind");
}

#[test]
fn a_blocked_stream_is_registered_until_its_insertions_arrive() {
    let fields = vec![field("x-custom", "value")];

    let (mut encoder, mut decoder) = paired();

    let (_, stream) = section(&mut encoder, 0, &fields);
    encoder.on_decoder_instruction(DecoderInstruction::InsertCountIncrement { increment: 1 }).expect("the decoder instruction was refused");
    let (block, _) = section(&mut encoder, 4, &fields);

    assert_eq!(decoder.decode(4, &block), Err(Error::Blocked));
    assert_eq!(decoder.blocked(), 1);
    assert!(decoder.unblocked().is_empty(), "nothing arrived, so nothing is unblocked");

    decoder.on_encoder_stream(&stream).expect("the instructions did not apply");

    assert_eq!(decoder.unblocked(), vec![4]);
    let (decoded, acknowledgment) = decoder.decode(4, &block).expect("the unblocked section did not decode");
    assert_eq!(decoded, fields);
    assert_eq!(acknowledgment, Some(DecoderInstruction::SectionAcknowledgment { stream_id: 4 }));
    assert_eq!(decoder.blocked(), 0, "a decoded section leaves the blocked set");
}

#[test]
fn refuses_more_blocked_streams_than_were_advertised() {
    let fields = vec![field("x-custom", "value")];

    let (mut encoder, mut decoder) = paired();
    decoder.set_max_blocked_streams(2);

    let _ = section(&mut encoder, 0, &fields);
    encoder.on_decoder_instruction(DecoderInstruction::InsertCountIncrement { increment: 1 }).expect("the decoder instruction was refused");

    let (block, _) = section(&mut encoder, 4, &fields);
    assert_eq!(decoder.decode(4, &block), Err(Error::Blocked));
    assert_eq!(decoder.decode(8, &block), Err(Error::Blocked));

    assert_eq!(decoder.decode(4, &block), Err(Error::Blocked), "a stream already blocked takes no new slot");
    assert_eq!(decoder.decode(12, &block), Err(Error::TooManyBlockedStreams));

    decoder.cancel(4);
    assert_eq!(decoder.decode(12, &block), Err(Error::Blocked), "a cancelled stream frees its slot");
}

#[test]
fn a_partial_instruction_waits_for_the_rest_of_the_stream() {
    let mut decoder = Decoder::new();

    let mut stream = Vec::new();
    EncoderInstruction::SetDynamicTableCapacity { capacity: 128 }.encode_into(&mut stream);
    EncoderInstruction::InsertWithLiteralName { name: b"x-custom".to_vec(), value: b"value".to_vec() }.encode_into(&mut stream);

    let (head, tail) = stream.split_at(stream.len() - 4);
    decoder.on_encoder_stream(head).expect("a partial instruction is not an error");
    assert_eq!(decoder.dynamic_table().len(), 0, "a partial insert must not apply");

    decoder.on_encoder_stream(tail).expect("the completed instruction did not apply");
    assert_eq!(decoder.dynamic_table().len(), 1);

    let answer = decoder.take_decoder_stream();
    assert_eq!(DecoderInstruction::decode(&answer), Ok((answer.len(), DecoderInstruction::InsertCountIncrement { increment: 1 })));
    assert!(decoder.take_decoder_stream().is_empty(), "taking the stream drains it");
}

#[test]
fn refuses_an_instruction_that_grows_past_its_ceiling() {
    let mut decoder = Decoder::new();
    decoder.set_max_instruction_size(4);

    let mut stream = Vec::new();
    EncoderInstruction::InsertWithLiteralName { name: b"x-very-long-name".to_vec(), value: b"value".to_vec() }.encode_into(&mut stream);

    assert_eq!(decoder.on_encoder_stream(&stream[..3]), Ok(()));
    assert_eq!(decoder.on_encoder_stream(&stream[3..]), Err(Error::InstructionTooLarge));

    let mut encoder = Encoder::new();
    encoder.set_max_instruction_size(0);
    assert_eq!(encoder.on_decoder_stream(&[0x80]), Err(Error::InstructionTooLarge));
}

#[test]
fn acknowledgements_on_the_decoder_stream_free_the_encoder() {
    let fields = vec![field("x-custom", "value")];

    let (mut encoder, _) = paired();

    let _ = section(&mut encoder, 0, &fields);
    encoder.on_decoder_instruction(DecoderInstruction::InsertCountIncrement { increment: 1 }).expect("the decoder instruction was refused");

    let _ = section(&mut encoder, 4, &fields);
    assert_eq!(encoder.outstanding(), 1);

    let mut stream = Vec::new();
    DecoderInstruction::SectionAcknowledgment { stream_id: 4 }.encode_into(&mut stream);
    encoder.on_decoder_stream(&stream).expect("the acknowledgement did not apply");

    assert_eq!(encoder.outstanding(), 0);
    assert_eq!(encoder.known_received_count(), 1);
}

#[test]
fn queued_instructions_ride_the_encoder_stream() {
    let mut encoder = Encoder::new();

    let update = encoder.set_max_capacity(4096).expect("the table was not sized");
    encoder.queue(&[update]);

    let stream = encoder.take_encoder_stream();
    assert_eq!(EncoderInstruction::decode(&stream), Ok((stream.len(), EncoderInstruction::SetDynamicTableCapacity { capacity: 4096 })));
    assert!(encoder.take_encoder_stream().is_empty(), "taking the stream drains it");
}

#[test]
fn the_capacity_limit_caps_what_the_peer_permits() {
    let mut encoder = Encoder::new();
    encoder.set_capacity_limit(128);

    assert_eq!(
        encoder.set_max_capacity(4096),
        Some(EncoderInstruction::SetDynamicTableCapacity { capacity: 128 }),
        "the capacity must be clamped to the encoder's own limit",
    );

    assert_eq!(
        encoder.set_capacity_limit(64),
        Some(EncoderInstruction::SetDynamicTableCapacity { capacity: 64 }),
        "shrinking the limit must be announced",
    );
    assert_eq!(encoder.set_capacity_limit(4096), None, "raising the limit grows nothing on its own");
    assert_eq!(encoder.dynamic_table().capacity(), 64);
}

/// The side-channel buffers are the encoder's and the decoder's own.
///
/// RFC 9204 §4.2 gives each end an encoder stream and a decoder stream, and
/// what is queued for them is state of the codec, not of whoever drives it. A
/// caller sends the octets and hands the buffer back; it never reaches into the
/// codec to do that itself.
#[test]
fn the_encoder_stream_can_be_read_without_draining_it() {
    let mut encoder = Encoder::new();
    let update = encoder.set_max_capacity(4096).expect("the table was not sized");
    encoder.queue(&[update]);

    let queued = encoder.encoder_stream().to_vec();
    assert!(!queued.is_empty(), "a queued instruction must reach the stream");
    assert_eq!(encoder.encoder_stream(), queued, "reading the stream must not drain it");
    assert_eq!(encoder.take_encoder_stream(), queued, "taking it must yield what was read");
    assert!(encoder.encoder_stream().is_empty(), "taking the stream drains it");
}

#[test]
fn the_decoder_stream_can_be_read_without_draining_it() {
    let mut decoder = Decoder::new();
    decoder.queue(&[DecoderInstruction::SectionAcknowledgment { stream_id: 0 }]);

    let queued = decoder.decoder_stream().to_vec();
    assert!(!queued.is_empty(), "a queued instruction must reach the stream");
    assert_eq!(decoder.decoder_stream(), queued, "reading the stream must not drain it");
    assert_eq!(decoder.take_decoder_stream(), queued, "taking it must yield what was read");
    assert!(decoder.decoder_stream().is_empty(), "taking the stream drains it");
}

#[test]
fn a_reclaimed_encoder_buffer_is_reused_and_keeps_what_was_queued_meanwhile() {
    let mut encoder = Encoder::new();
    let update = encoder.set_max_capacity(4096).expect("the table was not sized");
    encoder.queue(&[update]);

    let taken = encoder.take_encoder_stream();
    assert!(taken.capacity() > 0, "the taken buffer must carry its allocation");

    // Something queued while the caller held the buffer must survive the reclaim.
    encoder.queue(&[EncoderInstruction::Duplicate { index: 0 }]);
    let meanwhile = encoder.encoder_stream().to_vec();
    assert!(!meanwhile.is_empty(), "the second instruction must reach the stream");

    encoder.reclaim_encoder_stream(taken);

    assert_eq!(encoder.encoder_stream(), meanwhile, "a reclaim must not drop what was queued");
}

#[test]
fn a_reclaimed_buffer_that_outgrew_the_idle_capacity_is_given_up() {
    let mut encoder = Encoder::new();
    encoder.set_idle_capacity(1024);

    let grown = Vec::with_capacity(64 * 1024);
    encoder.reclaim_encoder_stream(grown);

    assert!(
        encoder.take_encoder_stream().capacity() <= 1024,
        "a buffer past the idle capacity must not stay attached to an idle encoder",
    );

    let mut decoder = Decoder::new();
    decoder.set_idle_capacity(1024);
    decoder.reclaim_decoder_stream(Vec::with_capacity(64 * 1024));

    assert!(decoder.take_decoder_stream().capacity() <= 1024, "the decoder must give the memory back too");
}

/// The codecs stand alone, so their ceilings are their own.
#[test]
fn a_codec_carries_no_setting_that_is_not_qpack() {
    let mut encoder = Encoder::new();
    encoder.set_idle_capacity(2048);
    encoder.set_max_outstanding_sections(4);
    encoder.set_max_instruction_size(999);

    // Nothing above is an HTTP/3 or QUIC setting, and the encoder needs none.
    let update = encoder.set_max_capacity(4096).expect("the table was not sized");
    encoder.queue(&[update]);
    assert!(!encoder.encoder_stream().is_empty());
}

#[test]
fn an_unacknowledged_entry_is_not_inserted_again() {
    let fields = vec![field("x-custom", "value")];
    let (mut encoder, mut decoder) = paired();

    let (first, stream) = section(&mut encoder, 0, &fields);
    assert_eq!(encoder.dynamic_table().inserted_count(), 1);

    let (second, _) = section(&mut encoder, 4, &fields);
    assert_eq!(encoder.dynamic_table().inserted_count(), 1, "an exact copy already in the table must not be inserted again");

    decoder.on_encoder_stream(&stream).expect("the instructions did not apply");
    let (decoded, _) = decoder.decode(0, &first).expect("the first section did not decode");
    assert_eq!(decoded, fields);
    let (decoded, _) = decoder.decode(4, &second).expect("the second section did not decode");
    assert_eq!(decoded, fields);
}

// ---------------------------------------------------------------- conformance

#[test]
fn a_table_will_not_evict_an_entry_a_section_still_names() {
    let mut table = DynamicTable::new(2 * (HeaderField::OVERHEAD + 2));
    table.insert(field("a", "1"));
    table.insert(field("b", "2"));

    assert_eq!(table.oldest(), 0, "the oldest entry is the one the next eviction would take");

    assert!(table.admits(&field("c", "3"), u64::MAX), "with nothing in flight the table may make room as it likes");
    assert!(
        !table.admits(&field("c", "3"), 0),
        "RFC 9204 2.1.1.1: an entry a field block still names may not be evicted to make room"
    );
    assert!(table.admits(&field("c", "3"), 1), "an entry nothing names any longer may be");
}

#[test]
fn an_encoder_never_evicts_what_its_unacknowledged_sections_name() {
    // Room for two entries and no more, so every insertion past the second
    // has to evict one.
    let capacity = 2 * (HeaderField::OVERHEAD + 8);

    let mut encoder = Encoder::new();
    let update = encoder.set_max_capacity(capacity).expect("the table was not sized");
    encoder.queue(&[update]);
    encoder.set_capacity_limit(capacity);

    let mut decoder = Decoder::new();
    decoder.set_max_capacity(capacity);

    // A first section fills the table.
    let first = encoder.encode(0, &[field("aaaa", "1111"), field("bbbb", "2222")]);
    decoder.on_encoder_stream(&encoder.take_encoder_stream()).expect("the encoder stream was refused");

    // Tell the encoder the insertions arrived, so it may reference them, but
    // never acknowledge the section itself.
    encoder.on_decoder_instruction(DecoderInstruction::InsertCountIncrement { increment: 2 }).expect("the decoder instruction was refused");
    let referencing = encoder.encode(4, &[field("aaaa", "1111"), field("bbbb", "2222")]);

    let before = encoder.dynamic_table().inserted_count();

    // Now encode a section of fresh fields on another stream. Making room for
    // them would mean evicting what stream 4 still names.
    let _ = encoder.encode(8, &[field("cccc", "3333"), field("dddd", "4444")]);

    assert_eq!(
        encoder.dynamic_table().inserted_count(),
        before,
        "nothing may be inserted while doing so would evict an entry an unacknowledged section names"
    );

    // The peer can still read the section that is in flight.
    decoder.on_encoder_stream(&encoder.take_encoder_stream()).expect("the encoder stream was refused");
    let (fields, _) = decoder.decode(4, &referencing).expect("a section the encoder promised became unreadable");
    assert_eq!(fields, vec![field("aaaa", "1111"), field("bbbb", "2222")]);

    let (fields, _) = decoder.decode(0, &first).expect("the first section became unreadable");
    assert_eq!(fields, vec![field("aaaa", "1111"), field("bbbb", "2222")]);
}

#[test]
fn acknowledging_a_section_frees_what_it_named() {
    let capacity = 2 * (HeaderField::OVERHEAD + 8);

    let mut encoder = Encoder::new();
    encoder.set_max_capacity(capacity);
    encoder.set_capacity_limit(capacity);

    let _ = encoder.encode(0, &[field("aaaa", "1111"), field("bbbb", "2222")]);
    encoder.on_decoder_instruction(DecoderInstruction::InsertCountIncrement { increment: 2 }).expect("the decoder instruction was refused");
    let _ = encoder.encode(4, &[field("aaaa", "1111"), field("bbbb", "2222")]);

    assert_eq!(encoder.outstanding(), 1, "the section on stream 4 names dynamic entries and is not acknowledged");
    encoder.on_decoder_instruction(DecoderInstruction::SectionAcknowledgment { stream_id: 4 }).expect("the decoder instruction was refused");
    assert_eq!(encoder.outstanding(), 0);

    let before = encoder.dynamic_table().inserted_count();
    let _ = encoder.encode(8, &[field("cccc", "3333"), field("dddd", "4444")]);

    assert!(
        encoder.dynamic_table().inserted_count() > before,
        "once nothing names them, the table is free to evict and insert again"
    );
}

// ---------------------------------------------------------------- RFC 9204

/// RFC 9204 §3.2.2: the dynamic table starts at a capacity of zero, so the
/// encoder must size it before inserting anything.
#[test]
fn a_decoders_table_starts_with_no_capacity() {
    let mut decoder = Decoder::new();
    assert_eq!(decoder.dynamic_table().capacity(), 0);

    let insert = EncoderInstruction::InsertWithLiteralName { name: b"x-a".to_vec(), value: b"1".to_vec() };
    assert_eq!(decoder.apply(insert), Err(Error::EntryTooLarge), "an insertion into an unsized table was accepted");
}

/// A decoder whose table holds `x-a: 1` at absolute 0 and `x-b: 2` at 1.
fn holding_two() -> Decoder {
    let mut decoder = Decoder::new();
    decoder.apply(EncoderInstruction::SetDynamicTableCapacity { capacity: 4096 }).expect("the capacity update was refused");
    for (name, value) in [("x-a", "1"), ("x-b", "2")] {
        decoder
            .apply(EncoderInstruction::InsertWithLiteralName { name: name.as_bytes().to_vec(), value: value.as_bytes().to_vec() })
            .expect("the insertion was refused");
    }
    decoder
}

/// RFC 9204 §2.2.3: a field line naming an entry at or above the section's
/// Required Insert Count is a QPACK_DECOMPRESSION_FAILED error, even when the
/// decoder happens to hold that entry already.
#[test]
fn a_section_may_not_name_an_entry_at_or_above_its_required_insert_count() {
    let required = qpack::Prefix::encode_insert_count(1, Decoder::DEFAULT_MAX_CAPACITY) as u8;

    // Base 1, relative index 0: absolute 0, within the count.
    let (fields, _) = holding_two().decode(0, &[required, 0x00, 0x80]).expect("a reference below the count was refused");
    assert_eq!(fields, vec![field("x-a", "1")]);

    // Base 2 (delta 1), relative index 0: absolute 1.
    assert!(holding_two().decode(0, &[required, 0x01, 0x80]).is_err(), "an indexed line at the count was accepted");

    // Base 1, post-base index 0: absolute 1.
    assert!(holding_two().decode(0, &[required, 0x00, 0x10]).is_err(), "a post-base line at the count was accepted");

    // Base 1, post-base name reference 0: absolute 1.
    assert!(holding_two().decode(0, &[required, 0x00, 0x00, 0x01, b'v']).is_err(), "a post-base name at the count was accepted");
}

/// RFC 9204 §3.2.5 and §2.2.3: with Base 2, relative index 0 is absolute 1
/// and relative 1 is absolute 0; a Required Insert Count of 1 admits only
/// absolute 0, and static references are not bounded by it.
#[test]
fn a_reference_resolves_relative_to_the_base_and_below_the_required_insert_count() {
    let decoder = holding_two();

    assert_eq!(decoder.resolve(false, 2, 0, u64::MAX), Ok(&field("x-b", "2")));
    assert_eq!(decoder.resolve(false, 2, 1, u64::MAX), Ok(&field("x-a", "1")));
    assert_eq!(decoder.resolve(false, 2, 1, 1), Ok(&field("x-a", "1")));
    assert!(matches!(decoder.resolve(false, 2, 0, 1), Err(Error::IndexOutOfRange(_))));
    assert!(matches!(decoder.resolve(false, 2, 2, u64::MAX), Err(Error::IndexOutOfRange(_))));

    // RFC 9204 Appendix A: static index 17 is `:method: GET`.
    assert_eq!(decoder.resolve(true, 0, 17, 0), Ok(&field(":method", "GET")));
}

/// RFC 9204 §2.2.2.3: the insertions in one batch of the encoder stream are
/// acknowledged together, with one Insert Count Increment.
#[test]
fn insertions_that_arrive_together_are_acknowledged_together() {
    let mut decoder = Decoder::new();

    let mut stream = EncoderInstruction::SetDynamicTableCapacity { capacity: 4096 }.encode();
    for value in ["1", "2", "3"] {
        EncoderInstruction::InsertWithLiteralName { name: b"x-a".to_vec(), value: value.as_bytes().to_vec() }.encode_into(&mut stream);
    }

    decoder.on_encoder_stream(&stream).expect("the encoder stream was refused");
    assert_eq!(decoder.take_decoder_stream(), DecoderInstruction::InsertCountIncrement { increment: 3 }.encode());
}

/// RFC 9204 §2.1.4: a Section Acknowledgment tells the encoder of every
/// insertion the section needed, so those are not counted again — doing so
/// would lift the encoder's Known Received Count past what it sent.
#[test]
fn an_acknowledged_section_is_not_followed_by_an_increment_for_the_same_insertions() {
    let mut decoder = holding_two();
    let required = qpack::Prefix::encode_insert_count(2, Decoder::DEFAULT_MAX_CAPACITY) as u8;

    let (_, acknowledgment) = decoder.decode(0, &[required, 0x00, 0x80]).expect("the section was refused");
    assert_eq!(acknowledgment, Some(DecoderInstruction::SectionAcknowledgment { stream_id: 0 }));
    assert_eq!(decoder.increment(), None, "insertions the acknowledgement covered were reported again");
}

/// What a decoder sends back must always be acceptable to the encoder that
/// produced the stream, however the inserts and sections interleave.
#[test]
fn a_decoders_answers_never_overrun_the_encoder() {
    let (mut encoder, mut decoder) = paired();

    for round in 0..32u64 {
        let fields = vec![field("x-round", &round.to_string()), field("x-fixed", "same")];
        let (block, stream) = section(&mut encoder, round * 4, &fields);

        // The section first, ahead of its insertions, then the insertions.
        let _ = decoder.decode(round * 4, &block);
        decoder.on_encoder_stream(&stream).expect("the encoder stream was refused");
        if let Ok((_, Some(acknowledgment))) = decoder.decode(round * 4, &block) {
            decoder.queue(&[acknowledgment]);
        }

        let answers = decoder.take_decoder_stream();
        encoder.on_decoder_stream(&answers).unwrap_or_else(|error| panic!("round {round}: the encoder refused {answers:?}: {error}"));
    }
}

/// RFC 9204 §4.4.1 and §4.4.3: decoder instructions no working decoder
/// could send are refused.
#[test]
fn an_encoder_refuses_instructions_no_working_decoder_could_send() {
    let (mut encoder, _) = paired();

    assert_eq!(
        encoder.on_decoder_instruction(DecoderInstruction::SectionAcknowledgment { stream_id: 0 }),
        Err(Error::UnexpectedAcknowledgment),
        "an acknowledgement for a stream with nothing outstanding was accepted"
    );
    assert_eq!(encoder.on_decoder_instruction(DecoderInstruction::InsertCountIncrement { increment: 0 }), Err(Error::InvalidIncrement));
    assert_eq!(
        encoder.on_decoder_instruction(DecoderInstruction::InsertCountIncrement { increment: 1 }),
        Err(Error::InvalidIncrement),
        "an increment past the insertions made was accepted"
    );

    // A Stream Cancellation for a stream with nothing outstanding is not an
    // error: the decoder cannot know whether anything was.
    encoder.on_decoder_instruction(DecoderInstruction::StreamCancellation { stream_id: 8 }).expect("a harmless cancellation was refused");
}

/// Sections on one stream are acknowledged oldest first (RFC 9204 §4.4.1).
#[test]
fn sections_on_one_stream_are_acknowledged_in_order() {
    let (mut encoder, mut decoder) = paired();
    let fields = vec![field("x-one", "1")];

    let (_, stream) = section(&mut encoder, 0, &fields);
    exchange(&mut encoder, &mut decoder, &stream);

    let _ = section(&mut encoder, 4, &fields);
    let _ = section(&mut encoder, 4, &[field("x-one", "1"), field("x-two", "2")]);
    assert_eq!(encoder.outstanding(), 2);

    encoder.on_decoder_instruction(DecoderInstruction::SectionAcknowledgment { stream_id: 4 }).expect("the first acknowledgement was refused");
    encoder.on_decoder_instruction(DecoderInstruction::SectionAcknowledgment { stream_id: 4 }).expect("the second acknowledgement was refused");
    assert_eq!(encoder.outstanding(), 0);

    assert!(encoder.on_decoder_instruction(DecoderInstruction::SectionAcknowledgment { stream_id: 4 }).is_err());
}

// ------------------------------------------------------ never indexed

/// RFC 9204 §4.5.4 and §4.5.6: the N bit of a literal field line is decoded
/// onto the field, for a static name reference (`01NT`) and a literal name
/// (`001NH`) alike; without it the field carries no mark.
#[test]
fn the_n_bit_of_a_literal_is_decoded_with_the_field() {
    let mut decoder = Decoder::new();

    // Required Insert Count 0, Base 0; `:path` is static entry 1.
    let marked = [0x00, 0x00, 0x71, 0x03, b'/', b'a', b'b', 0x32, b'x', b'y', 0x01, b'z'];
    let (decoded, _) = decoder.decode(0, &marked).expect("the section did not decode");
    assert_eq!(decoded, vec![field(":path", "/ab").with_never_indexed(true), field("xy", "z").with_never_indexed(true)]);

    let plain = [0x00, 0x00, 0x51, 0x03, b'/', b'a', b'b', 0x22, b'x', b'y', 0x01, b'z'];
    let (decoded, _) = decoder.decode(4, &plain).expect("the section did not decode");
    assert_eq!(decoded, vec![field(":path", "/ab"), field("xy", "z")]);
}

/// RFC 9204 §4.5.4: "When the 'N' bit is set, the encoded field line MUST
/// always be encoded with a literal representation." An exact static match
/// becomes a name reference with N, and nothing is inserted.
#[test]
fn a_never_indexed_field_is_encoded_as_a_literal_with_the_n_bit() {
    let (mut encoder, mut decoder) = paired();

    let fields = [field(":method", "GET").with_never_indexed(true), field("x-secret", "v").with_never_indexed(true)];
    let (block, stream) = section(&mut encoder, 0, &fields);

    assert!(stream.is_empty(), "a never-indexed field was inserted into the dynamic table");
    assert_eq!(block[2], 0x50 | 0x20 | 0x0f, "{block:02x?}");
    assert_eq!(block[3], 17 - 15, "{block:02x?}");
    assert_eq!(decoder.decode(0, &block), Ok((fields.to_vec(), None)));
}

/// RFC 9204 §7.1.3 and §4.5.4: an intermediary forwards a field that arrived
/// with the N bit with the N bit, which re-encoding what was decoded does.
#[test]
fn a_field_received_with_the_n_bit_is_forwarded_with_it() {
    let mut decoder = Decoder::new();
    let (decoded, _) = decoder.decode(0, &[0x00, 0x00, 0x32, b'x', b'y', 0x01, b'z']).expect("the section did not decode");

    let (mut forwarder, mut next) = paired();
    let (block, stream) = section(&mut forwarder, 0, &decoded);
    assert!(stream.is_empty());
    assert_eq!(block[2] & 0xf0, 0x30, "{block:02x?}");
    assert_eq!(next.decode(0, &block), Ok((decoded, None)));
}

/// An index as large as the wire can carry addresses nothing; adding one to it
/// must not wrap round onto an entry that is there.
#[test]
fn an_index_at_the_top_of_the_integer_range_addresses_nothing() {
    let mut table = DynamicTable::new(4096);
    for value in ["0", "1", "2", "3"] {
        table.insert(field("x-entry", value));
    }

    assert_eq!(table.get(u64::MAX), None);
    assert_eq!(table.relative(u64::MAX), None);
    assert_eq!(table.indexed(2, u64::MAX), None);
    assert_eq!(table.indexed(u64::MAX, u64::MAX), None);
    assert_eq!(table.post_base(u64::MAX, u64::MAX), None);

    let mut decoder = Decoder::new();
    decoder.on_encoder_instruction(EncoderInstruction::SetDynamicTableCapacity { capacity: 4096 }).expect("the capacity was refused");
    for value in ["0", "1", "2", "3"] {
        decoder.on_encoder_instruction(EncoderInstruction::InsertWithLiteralName { name: b"x-entry".to_vec(), value: value.as_bytes().to_vec() }).expect("the insertion was refused");
    }

    assert!(matches!(decoder.apply(EncoderInstruction::Duplicate { index: u64::MAX }), Err(Error::IndexOutOfRange(_))));
    assert!(matches!(decoder.apply(EncoderInstruction::InsertWithNameReference { from_static: false, name_index: u64::MAX, value: Vec::new() }), Err(Error::IndexOutOfRange(_))));
    assert!(decoder.resolve(false, 2, u64::MAX, u64::MAX).is_err());

    // Required Insert Count 4 (encoded 5 against 4096 / 32 = 128 entries),
    // Base 4 - 1 - 1 = 2, then an indexed field line with the largest index.
    let mut block = vec![0x05, 0x81];
    soyokaze::codecs::fields::Integer::encode(&mut block, u64::MAX, 6, 0x80);
    assert!(matches!(decoder.decode(0, &block), Err(Error::IndexOutOfRange(_))));
}

#[test]
fn a_static_index_past_the_address_space_addresses_nothing() {
    let decoder = Decoder::new();

    for index in [99, u32::MAX as u64 + 1, u32::MAX as u64 + 18, u64::MAX] {
        assert_eq!(qpack::StaticTable::get(index), None, "{index}");
        assert_eq!(decoder.resolve(true, 0, index, u64::MAX), Err(Error::IndexOutOfRange(index)));
    }
}

#[test]
fn a_capacity_too_large_for_the_address_space_is_refused() {
    for capacity in [u32::MAX as u64 + 1, u64::MAX] {
        let mut instruction = Vec::new();
        soyokaze::codecs::fields::Integer::encode(&mut instruction, capacity, 5, 0x20);

        // Refused whether the address space can hold the number or not:
        // either way it is past any ceiling a decoder advertised.
        let mut decoder = Decoder::new();
        assert_eq!(decoder.on_encoder_stream(&instruction), Err(Error::InvalidCapacityUpdate), "{capacity}");
    }
}

/// RFC 9204 §2.1.1: an entry is evictable only once its insertion has been
/// acknowledged and nothing in flight references it, and the encoder MUST NOT
/// evict one that is not.
#[test]
fn an_unacknowledged_insertion_is_not_evicted() {
    let first = field("x-first", "1");
    let second = field("x-other", "2");

    let mut encoder = Encoder::new();
    encoder.set_capacity_limit(first.size());
    let mut decoder = Decoder::new();
    let update = encoder.set_max_capacity(Decoder::DEFAULT_MAX_CAPACITY).expect("the table was not sized");
    decoder.on_encoder_instruction(update).expect("the capacity was refused");

    let (block, stream) = section(&mut encoder, 0, std::slice::from_ref(&first));
    assert_eq!(encoder.dynamic_table().inserted_count(), 1);
    assert_eq!(encoder.evictable(), 0, "an unacknowledged insertion counts as evictable");

    // The table holds one entry, whose insertion is not acknowledged yet:
    // making room for another would evict it.
    let (_, unsent) = section(&mut encoder, 4, std::slice::from_ref(&second));
    assert_eq!(encoder.dynamic_table().inserted_count(), 1, "an unacknowledged entry was evicted");
    assert!(unsent.is_empty(), "an insertion that evicts an unacknowledged entry was queued");
    assert_eq!(encoder.dynamic_table().get(0), Some(&first));

    // Once the peer has the entry and nothing references it, it may go.
    decoder.on_encoder_stream(&stream).expect("the decoder refused the encoder stream");
    decoder.decode(0, &block).expect("the section did not decode");
    let answers = decoder.take_decoder_stream();
    encoder.on_decoder_stream(&answers).expect("the encoder refused the decoder stream");
    assert_eq!(encoder.evictable(), 1);

    let (_, stream) = section(&mut encoder, 8, std::slice::from_ref(&second));
    assert_eq!(encoder.dynamic_table().inserted_count(), 2);
    assert!(!stream.is_empty());
    decoder.on_encoder_stream(&stream).expect("the decoder refused the insertion");
    assert_eq!(decoder.dynamic_table().get(1), Some(&second));
}

/// RFC 9204 §3.2.2 and §4.3.1: lowering the capacity MUST NOT evict an entry
/// that is not evictable. The table stops where those entries begin, and
/// reaches the target once they are acknowledged.
#[test]
fn a_lower_capacity_stops_short_of_entries_that_are_not_evictable() {
    let (mut encoder, mut decoder) = paired();
    let entry = field("x-kept", "value");

    let (block, stream) = section(&mut encoder, 0, std::slice::from_ref(&entry));
    assert_eq!(encoder.dynamic_table().len(), 1);

    let instruction = encoder.set_capacity_limit(0).expect("the capacity did not move at all");
    assert_eq!(instruction, EncoderInstruction::SetDynamicTableCapacity { capacity: entry.size() });
    assert_eq!(encoder.dynamic_table().len(), 1, "an unacknowledged entry was evicted");
    assert_eq!(encoder.target_capacity(), 0);

    let mut stream = stream;
    instruction.encode_into(&mut stream);
    exchange(&mut encoder, &mut decoder, &stream);
    decoder.decode(0, &block).expect("the section did not decode");
    let answers = decoder.take_decoder_stream();
    encoder.on_decoder_stream(&answers).expect("the encoder refused the decoder stream");

    // Nothing is inserted while the table is above the target; the next
    // attempt finishes the shrink instead.
    let (_, stream) = section(&mut encoder, 4, &[field("x-new", "1")]);
    assert_eq!(encoder.dynamic_table().capacity(), 0);
    assert!(encoder.dynamic_table().is_empty());
    decoder.on_encoder_stream(&stream).expect("the decoder refused the encoder stream");
    assert_eq!(decoder.dynamic_table().capacity(), 0);
    assert_eq!(decoder.dynamic_table().inserted_count(), 1);
}

/// `reference` answers what `encode` writes: a field that is not indexable is
/// never named by a full index, even when the static table holds it whole.
#[test]
fn the_reference_offered_is_the_one_encoded() {
    let (mut encoder, _) = paired();

    let sensitive = field("authorization", "");
    let (static_index, exact) = qpack::StaticTable::find(&sensitive).expect("authorization is in the static table");
    assert!(exact);
    assert_eq!(encoder.reference(&sensitive), Some((true, static_index, false)));

    let never = field(":method", "GET").with_never_indexed(true);
    assert!(matches!(encoder.reference(&never), Some((true, _, false))));

    // An entry inserted but not acknowledged is not referenced.
    let plain = field("x-plain", "1");
    section(&mut encoder, 0, std::slice::from_ref(&plain));
    assert_eq!(encoder.reference(&plain), None);

    // With the dynamic table out of use, only the static table is offered.
    encoder.set_max_outstanding_sections(0);
    assert_eq!(encoder.select(&field("x-new", "2")), (None, false));
}

/// The decoder's ceiling bounds what the encoder may ask for; it does not
/// resize the table, which only the encoder does (RFC 9204 §3.2.2).
#[test]
fn the_decoders_ceiling_leaves_the_table_to_the_encoder() {
    let mut decoder = Decoder::new();
    decoder.on_encoder_instruction(EncoderInstruction::SetDynamicTableCapacity { capacity: 4096 }).expect("the capacity was refused");
    decoder.on_encoder_instruction(EncoderInstruction::InsertWithLiteralName { name: b"x-a".to_vec(), value: b"1".to_vec() }).expect("the insertion was refused");

    decoder.set_max_capacity(0);
    assert_eq!(decoder.dynamic_table().capacity(), 4096);
    assert_eq!(decoder.dynamic_table().len(), 1);
    assert_eq!(decoder.apply(EncoderInstruction::SetDynamicTableCapacity { capacity: 64 }), Err(Error::InvalidCapacityUpdate));
}

/// RFC 9204 §3.2.2: an entry larger than the table is an error, so a table
/// refuses it and keeps what it held.
#[test]
fn an_entry_larger_than_the_table_is_refused_without_evicting() {
    let mut table = DynamicTable::new(HeaderField::OVERHEAD + 2);
    assert_eq!(table.insert(field("a", "1")), Some(0));

    assert_eq!(table.insert(field("too-long", "for this table")), None);
    assert_eq!(table.len(), 1);
    assert_eq!(table.inserted_count(), 1);
    assert_eq!(table.get(0), Some(&field("a", "1")));
}

/// RFC 9204 §4.5 and §4.3 carry any octets in a value, whether in a field
/// line or an insertion, and RFC 9110 §5.5 has a recipient treat obs-text as
/// opaque: values come back as the octets they went in as, and two that differ
/// are never taken for one another.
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

    let (mut encoder, mut decoder) = paired();

    for stream_id in [0u64, 4] {
        let (block, stream) = section(&mut encoder, stream_id, &fields);
        exchange(&mut encoder, &mut decoder, &stream);

        let (decoded, _) = decoder.decode(stream_id, &block).expect("the section did not decode");
        assert_eq!(decoded, fields, "stream {stream_id}: a value changed on the way through");
    }

    assert_eq!(decoder.dynamic_table().size(), encoder.dynamic_table().size(), "the two tables charged different sizes");
}

#[test]
fn an_insertion_whose_name_is_not_utf_8_is_refused() {
    let mut decoder = Decoder::new();
    decoder.set_max_capacity(4096);
    decoder.on_encoder_instruction(EncoderInstruction::SetDynamicTableCapacity { capacity: 4096 }).expect("the capacity was refused");

    let insertion = EncoderInstruction::InsertWithLiteralName { name: b"x-\xff".to_vec(), value: b"v".to_vec() };
    assert_eq!(decoder.on_encoder_instruction(insertion), Err(Error::InvalidName));
}

#[test]
fn an_insertion_keeps_an_obs_text_value_as_sent() {
    let mut decoder = Decoder::new();
    decoder.set_max_capacity(4096);
    decoder.on_encoder_instruction(EncoderInstruction::SetDynamicTableCapacity { capacity: 4096 }).expect("the capacity was refused");

    let insertion = EncoderInstruction::InsertWithLiteralName { name: b"x-v".to_vec(), value: b"\xff\xfe".to_vec() };
    decoder.on_encoder_instruction(insertion).expect("an obs-text value was refused");

    let entry = decoder.dynamic_table().get(0).expect("nothing was inserted");
    assert_eq!(entry.value.as_bytes(), b"\xff\xfe");
    assert_eq!(decoder.dynamic_table().size(), 3 + 2 + 32, "RFC 9204 §3.2.1: the size is the octets plus 32");
}

/// RFC 9204 §2.1.4 has an encoder refer only to entries the peer is known to
/// hold unless it means to risk blocking. An indexed table finds the same
/// ones a table walked from end to end does, evictions and repeated fields
/// included, whatever the peer has acknowledged.
#[test]
fn an_indexed_table_finds_what_a_walk_does() {
    let mut walked = DynamicTable::new(600);
    let mut indexed = DynamicTable::indexed_by_field(600);
    let mut state = 7u64;
    let mut next = |below: u64| {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (state >> 33) % below
    };

    for _ in 0..5_000 {
        let probed = field(&format!("name-{}", next(4)), &format!("value-{}", next(5)));
        let below = walked.oldest() + next(walked.len() as u64 + 2);
        assert_eq!(indexed.probe(&probed, below), walked.probe(&probed, below), "{probed:?} below {below}");

        if next(50) == 0 {
            let capacity = 100 + next(600) as usize;
            walked.set_capacity(capacity);
            indexed.set_capacity(capacity);
        }
        assert_eq!(indexed.insert(probed.clone()), walked.insert(probed));
    }
}

/// An instruction may arrive an octet at a time (RFC 9204 §4.3), and is
/// decoded once it is whole: the lengths that have arrived say when.
#[test]
fn an_instruction_says_how_much_of_it_is_still_to_come() {
    let instructions = [
        EncoderInstruction::InsertWithLiteralName { name: vec![b'\\'; 300], value: vec![b'\\'; 700] },
        EncoderInstruction::InsertWithNameReference { from_static: true, name_index: 90, value: vec![b'\\'; 700] },
        EncoderInstruction::Duplicate { index: 5_000 },
        EncoderInstruction::SetDynamicTableCapacity { capacity: 4_000 },
    ];

    for instruction in instructions {
        let encoded = instruction.encode();
        let mut decodes = 0;
        let mut wanted = 0;

        for arrived in 1..encoded.len() {
            assert_eq!(EncoderInstruction::decode(&encoded[..arrived]), Err(Error::Incomplete));
            if arrived < wanted {
                continue;
            }

            decodes += 1;
            wanted = EncoderInstruction::wanted(&encoded[..arrived]).unwrap();
            assert!(wanted > arrived && wanted <= encoded.len(), "{wanted} of {} wanted with {arrived} in hand", encoded.len());
        }
        assert!(decodes < 10, "{instruction:?} was decoded {decodes} times");
    }
}
