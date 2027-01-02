use bytes::BytesMut;

use soyokaze::Error;
use soyokaze::codecs::compression::Compression;
use soyokaze::codecs::fields::HeaderField;
use soyokaze::codecs::qpack::{self, DecoderInstruction, Encoder, EncoderInstruction};
use soyokaze::types::Limits;
use soyokaze::types::{Body, ConnectionID, Headers, Message, Method, Role, StreamID, Version};
use soyokaze::versions::h3::{self, Frame, FrameType, H3Connection, H3Session, H3Worker, Settings, StreamKind};
use soyokaze::versions::quic;

fn limits() -> Limits {
    Limits::default()
}

fn id() -> ConnectionID {
    ConnectionID(bytes::Bytes::from_static(b"test"))
}

fn server() -> H3Session {
    let mut session = H3Session::new(Role::Origin, id(), limits());

    let settings = Frame::Settings(Settings::default().parameters()).encode();
    session.on_control_bytes(&settings).expect("the peer settings were refused");

    session
}

fn client() -> H3Session {
    let mut session = H3Session::new(Role::UserAgent, id(), limits());

    let settings = Frame::Settings(Settings::default().parameters()).encode();
    session.on_control_bytes(&settings).expect("the peer settings were refused");

    session
}

#[test]
fn varints_use_the_shortest_form_that_fits() {
    for (value, length) in [(0u64, 1usize), (63, 1), (64, 2), (16_383, 2), (16_384, 4), (1_073_741_823, 4), (1_073_741_824, 8)] {
        assert_eq!(quic::Varint::len(value), length, "{value} should take {length} octets");

        let mut out = BytesMut::new();
        quic::Varint::encode(&mut out, value);
        assert_eq!(out.len(), length);
        assert_eq!(quic::Varint::decode(&out), (length, value));
    }
}

#[test]
fn varints_match_the_specification_vectors() {
    assert_eq!(quic::Varint::decode(&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c]), (8, 151_288_809_941_952_652));
    assert_eq!(quic::Varint::decode(&[0x9d, 0x7f, 0x3e, 0x7d]), (4, 494_878_333));
    assert_eq!(quic::Varint::decode(&[0x7b, 0xbd]), (2, 15_293));
    assert_eq!(quic::Varint::decode(&[0x25]), (1, 37));
}

#[test]
fn an_incomplete_varint_consumes_nothing() {
    assert_eq!(quic::Varint::decode(&[]), (0, 0));
    assert_eq!(quic::Varint::decode(&[0x40]), (0, 0), "a two-octet varint needs two octets");
    assert_eq!(quic::Varint::decode(&[0xc0, 0, 0, 0]), (0, 0), "an eight-octet varint needs eight octets");
}

#[test]
fn the_largest_varint_round_trips() {
    let mut out = BytesMut::new();
    quic::Varint::encode(&mut out, quic::Varint::MAXIMUM);
    assert_eq!(quic::Varint::decode(&out), (8, quic::Varint::MAXIMUM));
}

fn parse_one(encoded: &[u8]) -> Option<Frame> {
    let mut buffer = BytesMut::from(encoded);
    h3::Frame::parse(&mut buffer).ok().flatten()
}

#[test]
fn every_frame_round_trips() {
    let frames = [
        Frame::Data(b"hello".to_vec().into()),
        Frame::Data(Vec::new().into()),
        Frame::Headers(vec![0x00, 0x00, 0xd1].into()),
        Frame::CancelPush { push_id: 7 },
        Frame::Settings(vec![(h3::Settings::QPACK_MAX_TABLE_CAPACITY, 4096), (h3::Settings::QPACK_BLOCKED_STREAMS, 0)]),
        Frame::PushPromise { push_id: 1, block: vec![0xd1].into() },
        Frame::GoAway { id: 12 },
        Frame::MaxPushID { push_id: 100 },
    ];

    for frame in frames {
        assert_eq!(parse_one(&frame.encode()).as_ref(), Some(&frame), "{frame:?} did not survive re-encoding");
    }
}

#[test]
fn frame_types_map_to_and_from_their_codes() {
    for kind in
        [FrameType::Data, FrameType::Headers, FrameType::CancelPush, FrameType::Settings, FrameType::PushPromise, FrameType::GoAway, FrameType::MaxPushID]
    {
        assert_eq!(FrameType::from_code(kind.code()), Some(kind));
    }

    assert_eq!(FrameType::from_code(0x02), None);
    assert_eq!(FrameType::from_code(0x21), None);
}

#[test]
fn a_frame_that_has_not_fully_arrived_is_left_in_the_buffer() {
    let encoded = Frame::Data(b"hello".to_vec().into()).encode();

    for partial in 0..encoded.len() {
        let mut buffer = BytesMut::from(&encoded[..partial]);
        assert_eq!(h3::Frame::parse(&mut buffer).ok().flatten(), None, "{partial} octets should not parse");
        assert_eq!(buffer.len(), partial, "an incomplete frame must stay in the buffer");
    }
}

#[test]
fn an_unknown_frame_type_is_skipped() {
    let mut buffer = BytesMut::new();

    quic::Varint::encode(&mut buffer, 0x21);
    quic::Varint::encode(&mut buffer, 3);
    buffer.extend_from_slice(b"abc");
    buffer.extend_from_slice(&Frame::Data(b"hello".to_vec().into()).encode());

    assert_eq!(h3::Frame::parse(&mut buffer).ok().flatten(), Some(Frame::Data(b"hello".to_vec().into())));
}

/// Every piece a reader hands on from `wire`, fed one octet at a time.
fn read_by_octet(wire: &[u8], max_frame_size: u64) -> Vec<h3::FramePiece> {
    let mut reader = h3::FrameReader::new(max_frame_size);
    let mut pieces = Vec::new();

    for octet in wire {
        reader.feed(&[*octet]);
        while let Some(piece) = reader.next_piece().expect("a well-formed stream was refused") {
            pieces.push(piece);
        }
    }

    assert!(reader.at_boundary(), "the reader did not end between frames");
    pieces
}

/// RFC 9114 §7.1: frames are a type and a length followed by the payload,
/// and may be split anywhere across reads. A reader hands DATA on as it
/// arrives, a known frame once it is whole, and nothing of an unknown one
/// but its type (§9).
#[test]
fn a_frame_reader_takes_frames_split_anywhere() {
    let mut wire = Frame::Headers(vec![0x00, 0x00, 0xd1].into()).encode();
    wire.extend_from_slice(&[0x21, 0x03, 0xaa, 0xbb, 0xcc]);
    wire.extend_from_slice(&Frame::Data(b"abc".to_vec().into()).encode());
    wire.extend_from_slice(&Frame::Data(Vec::new().into()).encode());

    let pieces = read_by_octet(&wire, 64);

    let data: Vec<u8> = pieces
        .iter()
        .filter_map(|piece| match piece {
            h3::FramePiece::Data(data) => Some(data.to_vec()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(data, b"abc", "DATA payload was lost or invented");

    let others: Vec<&h3::FramePiece> = pieces.iter().filter(|piece| !matches!(piece, h3::FramePiece::Data(_))).collect();
    assert_eq!(others, [&h3::FramePiece::Frame(Frame::Headers(vec![0x00, 0x00, 0xd1].into())), &h3::FramePiece::Unknown(0x21)]);

    // One piece as each DATA header arrives, empty since nothing of its
    // payload has; then one per payload octet. The empty frame still shows.
    let empty = pieces.iter().filter(|piece| matches!(piece, h3::FramePiece::Data(data) if data.is_empty())).count();
    assert_eq!(empty, 2, "a DATA frame went unannounced, or a piece carried nothing for no reason");
}

/// A reader holds a frame whole only when it must, and never past the
/// ceiling it was given: such a frame is refused from its header.
#[test]
fn a_frame_reader_refuses_a_frame_too_long_to_hold_from_its_header() {
    let mut reader = h3::FrameReader::new(16);

    let mut head = BytesMut::new();
    quic::Varint::encode(&mut head, FrameType::Settings.code());
    quic::Varint::encode(&mut head, 17);
    reader.feed(&head);

    let error = reader.next_piece().expect_err("a frame past the ceiling was awaited");
    assert_eq!(error.code, h3::Code::EXCESSIVE_LOAD);

    // DATA and unknown frames are never held whole, so the ceiling does
    // not apply to them.
    let mut reader = h3::FrameReader::new(16);
    let mut wire = BytesMut::new();
    for code in [FrameType::Data.code(), 0x21] {
        quic::Varint::encode(&mut wire, code);
        quic::Varint::encode(&mut wire, 1024);
        wire.extend_from_slice(&[0u8; 1024]);
    }
    reader.feed(&wire);

    while reader.next_piece().expect("a long DATA or unknown frame was refused").is_some() {}
    assert!(reader.at_boundary());
    assert_eq!(reader.buffered(), 0);
}

/// RFC 9114 §7.2.8: the frame types HTTP/2 used are refused from the header,
/// whether or not the rest of the frame follows.
#[test]
fn a_frame_reader_refuses_a_reserved_frame_type() {
    for code in h3::FrameType::RESERVED {
        let mut reader = h3::FrameReader::new(64);
        let mut head = BytesMut::new();
        quic::Varint::encode(&mut head, *code);
        quic::Varint::encode(&mut head, 1 << 20);
        reader.feed(&head);

        let error = reader.next_piece().expect_err("a reserved frame type was accepted");
        assert_eq!(error.code, h3::Code::FRAME_UNEXPECTED, "{code:#x}");
    }
}

/// RFC 9114 §7.1: a stream that ends inside a frame is malformed, so a reader
/// part way through one says it is not between frames.
#[test]
fn a_frame_reader_knows_when_it_is_inside_a_frame() {
    let encoded = Frame::Data(b"hello".to_vec().into()).encode();

    for partial in 1..encoded.len() {
        let mut reader = h3::FrameReader::new(64);
        reader.feed(&encoded[..partial]);
        while reader.next_piece().expect("a partial frame was refused").is_some() {}
        assert!(!reader.at_boundary(), "{partial} octets of a frame look like a whole one");
    }
}

#[test]
fn a_reserved_frame_type_is_refused() {
    for code in h3::FrameType::RESERVED {
        let mut buffer = BytesMut::new();
        quic::Varint::encode(&mut buffer, *code);
        quic::Varint::encode(&mut buffer, 0);

        assert!(h3::Frame::parse(&mut buffer).is_err(), "frame type {code:#x} should be refused");
    }
}

#[test]
fn refuses_a_frame_whose_payload_is_not_what_it_claims() {
    for kind in [FrameType::CancelPush, FrameType::MaxPushID, FrameType::GoAway] {
        assert!(Frame::decode(kind, &[]).is_err(), "{kind:?} accepted an empty payload");
        assert!(Frame::decode(kind, &[0x01, 0x02]).is_err(), "{kind:?} accepted two varints");
    }

    assert!(Frame::decode(FrameType::Settings, &[0x01]).is_err());

    assert!(Frame::decode(FrameType::PushPromise, &[]).is_err());
}

#[test]
fn refuses_a_repeated_setting() {
    let mut payload = BytesMut::new();
    quic::Varint::encode(&mut payload, h3::Settings::QPACK_BLOCKED_STREAMS);
    quic::Varint::encode(&mut payload, 0);
    quic::Varint::encode(&mut payload, h3::Settings::QPACK_BLOCKED_STREAMS);
    quic::Varint::encode(&mut payload, 1);

    assert!(Frame::decode(FrameType::Settings, &payload).is_err());
}

#[test]
fn parsing_arbitrary_octets_never_panics() {
    for first in 0..=255u8 {
        for second in 0..=255u8 {
            let mut buffer = BytesMut::from(&[first, second, 0xff, 0x00][..]);
            let _ = h3::Frame::parse(&mut buffer);
        }
    }
}

#[test]
fn settings_carry_the_parameters_that_are_set() {
    let settings = Settings::default();
    let params = settings.parameters();

    assert!(params.iter().any(|(id, _)| *id == h3::Settings::QPACK_MAX_TABLE_CAPACITY));
    assert!(!params.iter().any(|(id, _)| *id == h3::Settings::MAX_FIELD_SECTION_SIZE));

    let bounded = Settings { max_field_section_size: Some(65_536), ..settings };
    assert!(bounded.parameters().iter().any(|(id, value)| (*id, *value) == (h3::Settings::MAX_FIELD_SECTION_SIZE, 65_536)));
}

#[test]
fn refuses_a_reserved_or_out_of_range_setting() {
    let mut settings = Settings::default();

    for id in h3::Settings::RESERVED {
        assert!(settings.apply(*id, 0).is_err(), "setting {id:#x} should be refused");
    }

    assert!(settings.apply(h3::Settings::ENABLE_CONNECT_PROTOCOL, 2).is_err());

    assert!(settings.apply(0x4242, 1).is_ok());
}

#[test]
fn stream_kinds_map_to_and_from_their_codes() {
    for kind in [StreamKind::Control, StreamKind::Push, StreamKind::QPACKEncoder, StreamKind::QPACKDecoder] {
        let code = kind.code().expect("a unidirectional stream kind has a code");
        assert_eq!(StreamKind::from_code(code), Some(kind));
    }

    assert_eq!(StreamKind::Request.code(), None, "a request stream carries no type prefix");
    assert_eq!(StreamKind::from_code(0x21), None);
}

fn section(encoder: &mut Encoder, stream_id: u64, fields: &[HeaderField]) -> (Vec<u8>, Vec<u8>) {
    let block = encoder.encode(stream_id, fields);
    (block, encoder.take_encoder_stream())
}

/// An encoder the peer has granted a table, with the Set Dynamic Table
/// Capacity that RFC 9204 §3.2.2 requires before any insertion queued first.
fn permitted() -> Encoder {
    let mut encoder = Encoder::new();
    if let Some(update) = encoder.set_max_capacity(qpack::Decoder::DEFAULT_MAX_CAPACITY) {
        encoder.queue(&[update]);
    }
    encoder
}

fn request_fields() -> Vec<HeaderField> {
    vec![
        HeaderField::new(":method", "GET"),
        HeaderField::new(":scheme", "https"),
        HeaderField::new(":authority", "example.test"),
        HeaderField::new(":path", "/index.html"),
    ]
}

#[test]
fn a_request_arrives_on_a_request_stream() {
    let mut session = server();
    let mut encoder = Encoder::new();

    let (block, _) = section(&mut encoder, 0, &request_fields());
    let frame = Frame::Headers(block.into()).encode();

    session.on_stream_bytes(StreamID(0), &frame, true).expect("the request was refused");

    let message = session.take_ready().expect("no request arrived");
    assert_eq!(message.method, Some(Method::GET));
    assert_eq!(message.target.as_deref(), Some("/index.html"));
    assert_eq!(message.stream_id, Some(StreamID(0)));
    assert!(message.security.quic && message.security.secure, "HTTP/3 always runs over a secure transport");
}

/// RFC 9114 §4.3.1: `:method` carries the method of RFC 9110 §9.1, any
/// token, read exactly as written.
#[test]
fn an_extension_method_arrives_on_a_request_stream() {
    let mut session = server();
    let mut encoder = Encoder::new();

    let mut fields = request_fields();
    fields[0] = HeaderField::new(":method", "PROPFIND");
    let (block, _) = section(&mut encoder, 0, &fields);
    session.on_stream_bytes(StreamID(0), &Frame::Headers(block.into()).encode(), true).expect("the request was refused");

    let message = session.take_ready().expect("no request arrived");
    assert_eq!(message.method.map(|method| method.to_string()).as_deref(), Some("PROPFIND"));
    assert!(matches!(message.method, Some(Method::Other(_))));
}

#[test]
fn a_method_that_is_not_a_token_is_refused() {
    let longer = "M".repeat(soyokaze::ExtensionMethod::CAPACITY + 1);
    for name in ["G T", "GET/", longer.as_str()] {
        let mut session = server();
        let mut encoder = Encoder::new();

        let mut fields = request_fields();
        fields[0] = HeaderField::new(":method", name);
        let (block, _) = section(&mut encoder, 0, &fields);
        let refused = session.on_stream_bytes(StreamID(0), &Frame::Headers(block.into()).encode(), true).is_err() || session.take_ready().is_none();
        assert!(refused, "{name:?} was taken for a method");
    }
}

#[test]
fn a_finished_exchange_leaves_nothing_behind() {
    let mut session = server();
    let mut encoder = Encoder::new();

    let mut response = Message::response(200, Version::V3_0);
    response.body = Some(Body::Text("hello".to_owned()));

    for index in 0..64u64 {
        let stream = StreamID(index * 4);

        let (block, _) = section(&mut encoder, stream.0, &request_fields());
        session.on_stream_bytes(stream, &Frame::Headers(block.into()).encode(), true).expect("the request was refused");
        session.take_ready().expect("no request arrived");

        let (_, fin) = session.encode_message(stream, &mut response).expect("the response did not encode");
        assert!(fin, "an ordinary response ends its stream");

        session.retire(stream);
    }

    assert!(session.stream_count() == 0, "a connection that answered 64 requests still holds their streams");
    assert!(session.blocked_count() == 0, "nothing was ever blocked");
}

#[test]
fn a_stream_is_kept_until_both_directions_have_finished() {
    let mut session = server();
    let mut encoder = Encoder::new();

    let (block, _) = section(&mut encoder, 0, &request_fields());

    session.on_stream_bytes(StreamID(0), &Frame::Headers(block.into()).encode(), false).expect("the request was refused");
    session.retire(StreamID(0));
    assert!(session.stream(StreamID(0)).is_some(), "the peer has not finished sending");

    session.on_stream_bytes(StreamID(0), &[], true).expect("the end of the request was refused");
    session.take_ready().expect("no request arrived");
    session.retire(StreamID(0));
    assert!(session.stream(StreamID(0)).is_some(), "no response has gone out");

    let mut response = Message::response(200, Version::V3_0);
    response.body = Some(Body::Text("hello".to_owned()));
    session.encode_message(StreamID(0), &mut response).expect("the response did not encode");

    session.retire(StreamID(0));
    assert!(!session.stream(StreamID(0)).is_some(), "both directions finished");
}

#[test]
fn a_tunnelled_stream_is_never_retired() {
    let mut session = server();
    let mut encoder = Encoder::new();

    let fields = vec![HeaderField::new(":method", "CONNECT"), HeaderField::new(":authority", "example.test:443")];
    let (block, _) = section(&mut encoder, 0, &fields);
    session.on_stream_bytes(StreamID(0), &Frame::Headers(block.into()).encode(), true).expect("the request was refused");
    session.take_ready().expect("no request arrived");

    let mut response = Message::response(200, Version::V3_0);
    let (_, fin) = session.encode_message(StreamID(0), &mut response).expect("the response did not encode");
    assert!(!fin, "an accepted CONNECT keeps its stream open");

    session.retire(StreamID(0));
    assert!(session.stream(StreamID(0)).is_some(), "a tunnel outlives the exchange that opened it");
}

#[test]
fn a_body_and_its_trailers_arrive_with_the_request() {
    let mut session = server();
    let mut encoder = Encoder::new();

    let (block, _) = section(&mut encoder, 0, &request_fields());
    let (trailers, _) = section(&mut encoder, 0, &[HeaderField::new("x-checksum", "deadbeef")]);

    let mut stream = BytesMut::new();
    stream.extend_from_slice(&Frame::Headers(block.into()).encode());
    stream.extend_from_slice(&Frame::Data(b"hello".to_vec().into()).encode());
    stream.extend_from_slice(&Frame::Headers(trailers.into()).encode());

    session.on_stream_bytes(StreamID(0), &stream, true).expect("the request was refused");

    let message = session.take_ready().expect("no request arrived");
    assert_eq!(message.body, Some(Body::Data(bytes::Bytes::from_static(b"hello"))));
    assert_eq!(message.trailers.as_ref().and_then(|trailers| trailers.get("x-checksum")), Some("deadbeef"),);
}

#[test]
fn a_stream_delivered_one_octet_at_a_time_still_arrives() {
    let mut session = server();
    let mut encoder = Encoder::new();

    let (block, _) = section(&mut encoder, 0, &request_fields());
    let mut stream = BytesMut::new();
    stream.extend_from_slice(&Frame::Headers(block.into()).encode());
    stream.extend_from_slice(&Frame::Data(b"hello".to_vec().into()).encode());

    for (index, octet) in stream.iter().enumerate() {
        let last = index == stream.len() - 1;
        session.on_stream_bytes(StreamID(0), &[*octet], last).expect("the request was refused");
    }

    let message = session.take_ready().expect("no request arrived");
    assert_eq!(message.body, Some(Body::Data(bytes::Bytes::from_static(b"hello"))));
}

#[test]
fn a_section_that_needs_the_dynamic_table_waits_for_the_encoder_stream() {
    let mut session = server();
    let mut encoder = permitted();

    let mut fields = request_fields();
    fields.push(HeaderField::new("x-custom", "value"));

    let (_, stream) = section(&mut encoder, 0, &fields);
    assert!(!stream.is_empty(), "nothing was inserted into the peer's dynamic table");
    encoder
        .on_decoder_instruction(DecoderInstruction::InsertCountIncrement { increment: encoder.dynamic_table().inserted_count() })
        .expect("the increment was refused");

    let (block, _) = section(&mut encoder, 4, &fields);
    session.on_stream_bytes(StreamID(4), &Frame::Headers(block.into()).encode(), true).expect("the stream was refused");

    assert!(session.take_ready().is_none(), "a blocked section must not be delivered");

    session.on_encoder_bytes(&stream).expect("the encoder instructions were refused");

    assert!(session.take_ready().is_some(), "the section did not unblock once the inserts arrived");
}

#[test]
fn a_response_is_framed_for_its_stream() {
    let mut session = H3Session::new(Role::Origin, id(), limits());

    let mut response = Message::response(200, Version::V3_0);
    response.body = Some(Body::Text("hello".to_owned()));

    let (bytes, fin) = session.encode_message(StreamID(0), &mut response).expect("the response did not encode");
    assert!(fin, "an ordinary response ends its stream");

    let mut buffer = BytesMut::from(&bytes[..]);
    assert!(matches!(h3::Frame::parse(&mut buffer).ok().flatten(), Some(Frame::Headers(_))));
    assert_eq!(h3::Frame::parse(&mut buffer).ok().flatten(), Some(Frame::Data(b"hello".to_vec().into())));
}

#[test]
fn an_open_stream_names_the_next_identifier_of_its_role() {
    let mut client = H3Session::new(Role::UserAgent, id(), limits());
    assert_eq!(client.open(), StreamID(0));
    assert_eq!(client.open(), StreamID(4));

    let mut server = H3Session::new(Role::Origin, id(), limits());
    assert_eq!(server.open(), StreamID(1));
    assert_eq!(server.open(), StreamID(5));
}

#[test]
fn the_peers_settings_open_the_encoders_table() {
    let mut session = H3Session::new(Role::Origin, id(), limits());
    assert!(session.take_encoder_out().is_empty(), "the table was sized before the peer permitted one");

    let settings = Frame::Settings(Settings::default().parameters()).encode();
    session.on_control_bytes(&settings).expect("the peer settings were refused");

    let update = EncoderInstruction::SetDynamicTableCapacity { capacity: qpack::Decoder::DEFAULT_MAX_CAPACITY };
    let queued = session.take_encoder_out();
    assert!(queued.starts_with(&update.encode()), "the capacity update must reach the peer before anything is inserted",);
}

#[test]
fn settings_that_name_no_table_capacity_leave_the_encoder_shut() {
    let mut session = H3Session::new(Role::Origin, id(), limits());

    let settings = Frame::Settings(vec![(h3::Settings::QPACK_BLOCKED_STREAMS, 16)]).encode();
    session.on_control_bytes(&settings).expect("the peer settings were refused");

    assert!(session.take_encoder_out().is_empty(), "a silent peer permits no dynamic table");

    let mut response = Message::response(200, Version::V3_0);
    response.headers.set("x-request-id", "0123456789abcdef");
    session.encode_message(StreamID(0), &mut response).expect("the response did not encode");

    assert!(session.take_encoder_out().is_empty(), "the encoder inserted into a table it was never granted");
}

/// RFC 9114 §7.2.4: a second SETTINGS is a connection error of type
/// H3_FRAME_UNEXPECTED.
#[test]
fn refuses_a_second_settings_frame_on_the_control_stream() {
    let mut session = server();

    let settings = Frame::Settings(Settings::default().parameters()).encode();
    assert!(matches!(session.on_control_bytes(&settings), Err(Error::Protocol(_))));
    assert_eq!(session.closing(), Some(h3::Code::FRAME_UNEXPECTED));
}

/// RFC 9114 §6.2.1: a control stream that does not open with SETTINGS is a
/// connection error of type H3_MISSING_SETTINGS.
#[test]
fn refuses_a_request_frame_on_the_control_stream() {
    let mut session = H3Session::new(Role::Origin, id(), limits());
    let headers = Frame::Headers(vec![0x00, 0x00].into()).encode();

    assert!(matches!(session.on_control_bytes(&headers), Err(Error::Protocol(_))));
    assert_eq!(session.closing(), Some(h3::Code::MISSING_SETTINGS));
}

/// RFC 9114 §7.2.4, §7.2.6: SETTINGS and GOAWAY on a request stream are a
/// connection error of type H3_FRAME_UNEXPECTED.
#[test]
fn refuses_a_control_frame_on_a_request_stream() {
    for frame in [Frame::Settings(Vec::new()), Frame::GoAway { id: 0 }, Frame::MaxPushID { push_id: 0 }, Frame::CancelPush { push_id: 0 }] {
        let mut session = server();

        assert!(matches!(session.on_stream_bytes(StreamID(0), &frame.encode(), false), Err(Error::Protocol(_))));
        assert_eq!(session.closing(), Some(h3::Code::FRAME_UNEXPECTED), "{frame:?}");
    }
}

/// RFC 9114 §4.1: DATA before any HEADERS is a connection error of type
/// H3_FRAME_UNEXPECTED.
#[test]
fn refuses_data_that_arrives_before_a_field_section() {
    let mut session = server();
    let data = Frame::Data(b"hello".to_vec().into()).encode();

    assert!(matches!(session.on_stream_bytes(StreamID(0), &data, false), Err(Error::Protocol(_))));
    assert_eq!(session.closing(), Some(h3::Code::FRAME_UNEXPECTED));
}

/// RFC 9114 §7.2.5: a server receiving PUSH_PROMISE closes with
/// H3_FRAME_UNEXPECTED; §4.6: a client that never sent MAX_PUSH_ID treats any
/// push identifier as H3_ID_ERROR.
#[test]
fn refuses_a_push_promise_with_push_disabled() {
    let promise = Frame::PushPromise { push_id: 1, block: vec![0xd1].into() }.encode();

    let mut session = server();
    assert!(matches!(session.on_stream_bytes(StreamID(0), &promise, false), Err(Error::Protocol(_))));
    assert_eq!(session.closing(), Some(h3::Code::FRAME_UNEXPECTED));

    let mut session = client();
    let stream_id = session.open();
    assert!(matches!(session.on_stream_bytes(stream_id, &promise, false), Err(Error::Protocol(_))));
    assert_eq!(session.closing(), Some(h3::Code::ID_ERROR));
}

#[test]
fn refuses_a_stream_that_ends_with_no_field_section() {
    let mut session = server();

    let failure = session.on_stream_bytes(StreamID(0), &[], true);
    assert!(matches!(failure, Err(Error::Stream { code, .. }) if code == h3::Code::REQUEST_INCOMPLETE));
}

#[test]
fn a_field_section_past_the_limit_resets_the_stream() {
    let mut session = H3Session::new(Role::Origin, id(), Limits { max_headers_size: 64, ..limits() });

    let settings = Frame::Settings(Settings::default().parameters()).encode();
    session.on_control_bytes(&settings).expect("the peer settings were refused");

    let block = Frame::Headers(vec![0u8; 128].into()).encode();
    let failure = session.on_stream_bytes(StreamID(0), &block, false);

    assert!(matches!(failure, Err(Error::Stream { code, .. }) if code == h3::Code::EXCESSIVE_LOAD));
}

#[test]
fn a_body_past_the_limit_resets_the_stream() {
    let mut session = H3Session::new(Role::Origin, id(), Limits { max_message_body_size: 8, ..limits() });

    let settings = Frame::Settings(Settings::default().parameters()).encode();
    session.on_control_bytes(&settings).expect("the peer settings were refused");

    let mut encoder = Encoder::new();
    let (block, _) = section(&mut encoder, 0, &request_fields());

    let mut stream = BytesMut::new();
    stream.extend_from_slice(&Frame::Headers(block.into()).encode());
    stream.extend_from_slice(&Frame::Data(vec![b'x'; 64].into()).encode());

    let failure = session.on_stream_bytes(StreamID(0), &stream, false);
    assert!(matches!(failure, Err(Error::Stream { code, .. }) if code == h3::Code::EXCESSIVE_LOAD));
}

#[test]
fn an_oversized_encoder_stream_is_refused() {
    let mut session = H3Session::new(Role::Origin, id(), Limits { max_headers_size: 32, ..limits() });

    // Insert With Literal Name whose name claims 1000 octets: the instruction
    // never completes, so what is held of it is what the ceiling bounds.
    let mut partial = vec![0x5f, 0xc9, 0x07];
    partial.extend_from_slice(&[b'a'; 128]);

    assert!(matches!(session.on_encoder_bytes(&partial), Err(Error::Limit(_))));
}

/// The ceiling bounds one instruction, not one read: many small whole
/// instructions arriving together are taken in.
#[test]
fn a_burst_of_small_encoder_instructions_is_not_mistaken_for_one_large_one() {
    let mut session = H3Session::new(Role::Origin, id(), Limits { max_headers_size: 64, ..limits() });

    let mut burst = EncoderInstruction::SetDynamicTableCapacity { capacity: 4096 }.encode();
    for _ in 0..64 {
        burst.extend_from_slice(&EncoderInstruction::InsertWithLiteralName { name: b"x".to_vec(), value: b"y".to_vec() }.encode());
    }
    assert!(burst.len() > 64);

    session.on_encoder_bytes(&burst).expect("a burst of whole instructions was refused");
    assert_eq!(session.decoder().dynamic_table().inserted_count(), 64);
}

fn connect_fields() -> Vec<HeaderField> {
    vec![HeaderField::new(":method", "CONNECT"), HeaderField::new(":authority", "example.test:443")]
}

/// RFC 9114 §4.4: once CONNECT has completed, the stream carries DATA frames,
/// and the tunnel's octets are their payloads.
#[test]
fn a_connect_request_turns_its_stream_into_a_tunnel_of_data_frames() {
    let mut session = server();
    let mut encoder = Encoder::new();

    let (block, _) = section(&mut encoder, 0, &connect_fields());
    session.on_stream_bytes(StreamID(0), &Frame::Headers(block.into()).encode(), false).expect("the CONNECT was refused");

    let message = session.take_ready().expect("no request arrived");
    assert_eq!(message.method, Some(Method::CONNECT));

    let mut wire = Frame::Data(b"hello ".to_vec().into()).encode();
    wire.extend_from_slice(&[0x21, 0x02, 0xaa, 0xbb]); // a frame of unknown type, skipped (§9)
    wire.extend_from_slice(&Frame::Data(b"world".to_vec().into()).encode());

    session.on_stream_bytes(StreamID(0), &wire, false).expect("tunnelled DATA was refused");

    let state = session.stream_mut(StreamID(0)).expect("the tunnel was forgotten");
    assert_eq!(&state.take_body()[..], b"hello world", "only DATA payloads are tunnelled octets");
}

/// RFC 9114 §4.4: any known frame but DATA on a tunnel is a connection error
/// of type H3_FRAME_UNEXPECTED.
#[test]
fn a_tunnel_refuses_any_frame_but_data() {
    let mut session = server();
    let mut encoder = Encoder::new();

    let (block, _) = section(&mut encoder, 0, &connect_fields());
    session.on_stream_bytes(StreamID(0), &Frame::Headers(block.into()).encode(), false).expect("the CONNECT was refused");

    let (trailers, _) = section(&mut encoder, 0, &[HeaderField::new("x-trailer", "1")]);
    let refused = session.on_stream_bytes(StreamID(0), &Frame::Headers(trailers.into()).encode(), false);

    assert!(matches!(refused, Err(Error::Protocol(_))));
    assert_eq!(session.closing(), Some(h3::Code::FRAME_UNEXPECTED));
}

#[test]
fn the_control_frame_advertises_the_local_settings() {
    let session = H3Session::new(Role::Origin, id(), limits());

    let mut buffer = BytesMut::from(&session.control_frame()[..]);
    let frame = h3::Frame::parse(&mut buffer).ok().flatten().expect("the control frame did not parse");

    let Frame::Settings(params) = frame else {
        panic!("the control stream must open with SETTINGS");
    };

    assert!(params.iter().any(|(id, _)| *id == h3::Settings::QPACK_MAX_TABLE_CAPACITY));
}

#[test]
fn the_number_of_tracked_streams_has_a_ceiling() {
    let mut session = server();
    let ceiling = session.stream_ceiling();

    let mut refused = None;
    for index in 0..(ceiling as u64 + 8) {
        if let Err(error) = session.on_stream_bytes(StreamID(index * 4), b"\x01", false) {
            refused = Some(error);
            break;
        }
    }

    assert!(refused.is_some(), "a peer opened streams without ever meeting a limit");
    assert!(session.stream_count() <= ceiling, "{} streams are tracked at once", session.stream_count());
}

/// A server whose last response on `stream` referenced its dynamic table.
fn referencing(stream: StreamID) -> H3Session {
    let mut session = server();

    let mut response = Message::response(200, Version::V3_0);
    response.headers.append("x-trace", "abc");

    session.encode_message(stream, &mut response).expect("the response did not encode");
    let inserted = session.encoder().dynamic_table().inserted_count();
    session.on_decoder_bytes(&DecoderInstruction::InsertCountIncrement { increment: inserted }.encode()).expect("the increment was refused");

    session.encode_message(stream, &mut response).expect("the second response did not encode");
    assert!(session.encoder().outstanding() > 0, "nothing referenced the dynamic table");

    session
}

/// RFC 9204 §2.1.1: a section's entries stay unevictable until the peer
/// acknowledges or cancels it — finishing with the stream here says nothing
/// of whether the peer has decoded what was sent on it.
#[test]
fn a_forgotten_stream_keeps_its_qpack_sections_until_the_peer_releases_them() {
    let stream = StreamID(0);

    let mut session = referencing(stream);
    session.forget(stream);
    assert!(session.encoder().outstanding() > 0, "forgetting a stream released sections the peer may not have decoded");

    let acknowledgment = DecoderInstruction::SectionAcknowledgment { stream_id: stream.0 }.encode();
    session.on_decoder_bytes(&acknowledgment).expect("the acknowledgement was refused");
    assert_eq!(session.encoder().outstanding(), 0, "a Section Acknowledgment releases the section");

    let mut session = referencing(stream);
    session.forget(stream);
    let cancellation = DecoderInstruction::StreamCancellation { stream_id: stream.0 }.encode();
    session.on_decoder_bytes(&cancellation).expect("the cancellation was refused");
    assert_eq!(session.encoder().outstanding(), 0, "a Stream Cancellation releases the section");
}

/// RFC 9204 §4.4.1: a Section Acknowledgment for a stream with nothing
/// outstanding, and §4.4.3: an Insert Count Increment of zero or past the
/// insertions made, are connection errors of type QPACK_DECODER_STREAM_ERROR.
#[test]
fn a_decoder_instruction_no_working_decoder_could_send_is_refused() {
    for instruction in [
        DecoderInstruction::SectionAcknowledgment { stream_id: 8 },
        DecoderInstruction::InsertCountIncrement { increment: 0 },
        DecoderInstruction::InsertCountIncrement { increment: 1 },
    ] {
        let mut session = server();
        assert!(session.on_decoder_bytes(&instruction.encode()).is_err(), "{instruction:?} was accepted");
        assert_eq!(session.closing(), Some(h3::Code::QPACK_DECODER_STREAM_ERROR), "{instruction:?}");
    }
}

/// RFC 9204 §4.4.2: a stream reset or abandoned before it was read through
/// is cancelled towards the peer's encoder; one read to its end is not.
#[test]
fn an_abandoned_stream_is_cancelled_towards_the_peers_encoder() {
    let mut session = server();
    let mut encoder = Encoder::new();

    let (block, _) = section(&mut encoder, 0, &request_fields());
    session.on_stream_bytes(StreamID(0), &Frame::Headers(block.into()).encode(), false).expect("the request was refused");
    session.take_decoder_out();

    session.abandon(StreamID(0));
    let cancellation = DecoderInstruction::StreamCancellation { stream_id: 0 }.encode();
    assert_eq!(&session.take_decoder_out()[..], &cancellation[..]);

    let (block, _) = section(&mut encoder, 4, &request_fields());
    session.on_stream_bytes(StreamID(4), &Frame::Headers(block.into()).encode(), true).expect("the request was refused");
    session.take_decoder_out();

    session.abandon(StreamID(4));
    assert!(session.take_decoder_out().is_empty(), "a stream read to its end has nothing left to cancel");
}

fn worker() -> H3Worker {
    let (_connection, worker) = H3Connection::pair(server());
    worker
}

/// A transport that takes every write and delivers nothing, for driving a
/// worker without a QUIC connection underneath.
struct NullTransport;

impl quic::QUICTransport for NullTransport {
    fn send(&mut self, _stream_id: u64, data: &[u8], _fin: bool) -> Result<quic::StreamWrite, Error> {
        Ok(quic::StreamWrite::Sent(data.len()))
    }

    fn receive(&mut self, _stream_id: u64, _out: &mut [u8]) -> Result<quic::StreamRead, Error> {
        Ok(quic::StreamRead::Done)
    }

    fn shutdown_read(&mut self, _stream_id: u64, _code: u64) -> Result<(), Error> {
        Ok(())
    }

    fn shutdown_write(&mut self, _stream_id: u64, _code: u64) -> Result<(), Error> {
        Ok(())
    }

    fn readable(&self) -> impl Iterator<Item = u64> {
        std::iter::empty()
    }

    fn close(&mut self, _code: u64, _reason: &[u8]) -> Result<(), Error> {
        Ok(())
    }

    fn application_protocol(&self) -> &[u8] {
        b"h3"
    }

    fn version(&self) -> u32 {
        1
    }
}

#[test]
fn a_finished_unidirectional_stream_is_forgotten() {
    let mut worker = worker();

    for index in 0..1024u64 {
        worker.feed_uni(&mut NullTransport, index * 4 + 3, &[0x21], true).expect("a greased stream type was refused");
    }

    assert!(worker.peer_uni_count() == 0, "{} finished streams are still remembered", worker.peer_uni_count());
}

#[test]
fn open_unidirectional_streams_have_a_ceiling() {
    let mut worker = worker();

    let ceiling = worker.session_mut().limits().max_peer_uni_streams as usize;

    // The first octet of a two-octet type: each stream stays open and unread.
    let mut refused = None;
    for index in 0..(ceiling as u64 + 8) {
        if let Err(error) = worker.feed_uni(&mut NullTransport, index * 4 + 3, &[0x40], false) {
            refused = Some(error);
            break;
        }
    }

    assert!(refused.is_some(), "a peer opened unidirectional streams without ever meeting a limit");
    assert!(worker.peer_uni_count() <= ceiling, "{} streams are tracked", worker.peer_uni_count());
}

#[test]
fn a_stream_type_that_dribbles_in_is_never_buffered_beyond_a_varint() {
    let mut worker = worker();

    for _ in 0..64 {
        worker.feed_uni(&mut NullTransport, 3, &[0xff], false).expect("a dribbled stream type was refused");

        let held = worker.peer_uni(3).map_or(0, |uni| uni.held());
        assert!(held <= quic::Varint::MAX_SIZE, "{held} octets are held while a stream type is awaited");
    }
}

/// A field section is only useful whole, so it is held until it is; one
/// longer than the ceiling on field sections is refused from its frame
/// header, before any of it is held, and costs only its stream.
#[test]
fn a_field_section_past_its_ceiling_is_refused_from_its_header() {
    let mut session = H3Session::new(Role::Origin, id(), Limits { max_headers_size: 1024, ..limits() });

    let mut head = BytesMut::new();
    quic::Varint::encode(&mut head, FrameType::Headers.code());
    quic::Varint::encode(&mut head, 1 << 30);

    let refused = session.on_stream_bytes(StreamID(0), &head, false).expect_err("a field section of 2^30 octets was awaited");
    assert!(matches!(refused, Error::Stream { id: StreamID(0), code: h3::Code::EXCESSIVE_LOAD, .. }), "the stream was not the one refused: {refused:?}");
    assert_eq!(session.closing(), None, "a limit of this end's is no violation of the peer's");
}

/// A DATA frame that never completes is not held until it does: its payload
/// is taken in as it arrives, so the body's own ceiling is what stops it.
#[test]
fn a_data_frame_that_never_completes_is_not_buffered_without_limit() {
    let ceiling = 8 * 1024u64;
    let mut session = H3Session::new(Role::Origin, id(), Limits { max_message_body_size: ceiling, ..limits() });
    opened(&mut session, StreamID(0), "POST");

    let mut head = BytesMut::new();
    quic::Varint::encode(&mut head, FrameType::Data.code());
    quic::Varint::encode(&mut head, 1 << 30);
    session.on_stream_bytes(StreamID(0), &head, false).expect("the frame head was refused");

    let chunk = vec![0u8; 512];
    let mut refused = None;

    for _ in 0..((ceiling as usize / 512) * 4) {
        assert!(session.stream(StreamID(0)).map_or(0, |state| state.unparsed()) <= 512, "DATA was held back until its frame completes");

        if let Err(error) = session.on_stream_bytes(StreamID(0), &chunk, false) {
            refused = Some(error);
            break;
        }
    }

    let refused = refused.expect("a frame that never completes was buffered without limit");
    assert!(matches!(refused, Error::Stream { .. }), "the stream was not the one refused: {refused:?}");
}

/// RFC 9114 §9: frame types this end does not know MUST be ignored, however
/// long they are, on a request stream and on the control stream alike. Their
/// octets are let go as they arrive rather than held until the frame ends.
#[test]
fn an_unknown_frame_of_any_length_is_skipped_as_it_arrives() {
    let mut session = H3Session::new(Role::Origin, id(), Limits { max_headers_size: 256, ..limits() });
    session.on_control_bytes(&Frame::Settings(Settings::default().parameters()).encode()).expect("the peer settings were refused");

    // 0x21 is reserved for greasing (§7.2.8), so no extension will claim it.
    let mut head = BytesMut::new();
    quic::Varint::encode(&mut head, 0x21);
    quic::Varint::encode(&mut head, 1 << 20);

    session.on_control_bytes(&head).expect("an unknown frame on the control stream was refused");
    opened(&mut session, StreamID(0), "POST");
    session.on_stream_bytes(StreamID(0), &head, false).expect("an unknown frame on a request stream was refused");

    let chunk = vec![0xaau8; 4096];
    for _ in 0..(1 << 20) / chunk.len() {
        session.on_control_bytes(&chunk).expect("an unknown frame's payload was refused on the control stream");
        session.on_stream_bytes(StreamID(0), &chunk, false).expect("an unknown frame's payload was refused on a request stream");
        assert_eq!(session.buffered(), 0, "an unknown frame's payload was held");
    }

    // Both streams carry on past it.
    session.on_control_bytes(&Frame::GoAway { id: 0 }.encode()).expect("the control stream did not carry on");
    assert_eq!(session.goaway_received(), Some(0));

    session.on_stream_bytes(StreamID(0), &Frame::Data(b"body".to_vec().into()).encode(), true).expect("the request stream did not carry on");
    let message = session.take_ready().expect("the request was lost");
    assert_eq!(message.body.and_then(|body| body.inline()).as_deref(), Some(&b"body"[..]));
    assert_eq!(session.closing(), None);
}

/// RFC 9114 §6.2.1: a control stream whose first frame is not SETTINGS is a
/// connection error of type H3_MISSING_SETTINGS — a frame of unknown type
/// included, which may not be skipped to reach a SETTINGS behind it.
#[test]
fn an_unknown_frame_ahead_of_settings_is_a_missing_settings() {
    let mut session = H3Session::new(Role::Origin, id(), limits());

    let mut wire = vec![0x21, 0x00];
    wire.extend_from_slice(&Frame::Settings(Settings::default().parameters()).encode());

    assert!(matches!(session.on_control_bytes(&wire), Err(Error::Protocol(_))));
    assert_eq!(session.closing(), Some(h3::Code::MISSING_SETTINGS));
}

/// A body arrives as its octets do: a DATA frame cut short across reads
/// hands over what has arrived of it, and the whole body is intact at the end.
#[test]
fn a_body_split_inside_its_data_frames_arrives_whole() {
    let mut session = server();
    opened(&mut session, StreamID(0), "POST");

    let mut wire = Frame::Data(b"hello ".to_vec().into()).encode();
    wire.extend_from_slice(&[0x21, 0x01, 0xff]);
    wire.extend_from_slice(&Frame::Data(b"world".to_vec().into()).encode());

    for (index, octet) in wire.iter().enumerate() {
        session.on_stream_bytes(StreamID(0), &[*octet], index + 1 == wire.len()).expect("a piece of the body was refused");
        let unparsed = session.stream(StreamID(0)).map_or(0, |state| state.unparsed());
        assert!(unparsed < 2, "{unparsed} octets were held back");
    }

    let message = session.take_ready().expect("the request was lost");
    assert_eq!(message.body.and_then(|body| body.inline()).as_deref(), Some(&b"hello world"[..]));
}

#[test]
fn a_tunnel_nobody_claims_is_not_buffered_without_limit() {
    let ceiling = 8 * 1024u64;
    let mut session = H3Session::new(Role::Origin, id(), Limits { max_message_body_size: ceiling, ..limits() });
    session.on_control_bytes(&Frame::Settings(Settings::default().parameters()).encode()).expect("the peer settings were refused");

    let mut encoder = Encoder::new();
    let fields = vec![
        HeaderField::new(":method", "CONNECT"),
        HeaderField::new(":protocol", "websocket"),
        HeaderField::new(":scheme", "https"),
        HeaderField::new(":path", "/chat"),
        HeaderField::new(":authority", "example.test"),
    ];

    let (block, _) = section(&mut encoder, 0, &fields);
    session.on_stream_bytes(StreamID(0), &Frame::Headers(block.into()).encode(), false).expect("the CONNECT was refused");
    session.take_ready().expect("no request arrived");

    let chunk = Frame::Data(vec![0u8; 512].into()).encode();
    let mut refused = None;

    for _ in 0..((ceiling as usize / 512) * 4) {
        if let Err(error) = session.on_stream_bytes(StreamID(0), &chunk, false) {
            refused = Some(error);
            break;
        }
    }

    assert!(matches!(refused, Some(Error::Stream { .. })), "an unclaimed tunnel buffered octets without limit");
}

#[test]
fn unread_data_is_bounded_across_every_stream_together() {
    let ceiling = 4 * 1024u64;

    let mut bounded = limits();
    bounded.max_connection_buffer_size = ceiling;

    let mut session = H3Session::new(Role::Origin, id(), bounded);
    let settings = Frame::Settings(Settings::default().parameters()).encode();
    session.on_control_bytes(&settings).expect("the peer settings were refused");

    let mut head = BytesMut::new();
    quic::Varint::encode(&mut head, FrameType::Data.code());
    quic::Varint::encode(&mut head, 1 << 20);
    head.extend_from_slice(&[0u8; 512]);

    let mut encoder = Encoder::new();
    let mut streams = 0u64;

    loop {
        // A request whose body is still arriving. The read is judged as it
        // was taken in, before any of it is parsed; once parsed, what the
        // stream holds is the 512 octets of body that came with the frame
        // head.
        let (block, _) = section(&mut encoder, streams * 4, &request_fields());
        let mut chunk = Frame::Headers(block.into()).encode();
        chunk.extend_from_slice(&head);

        let held = session.buffered();
        let outcome = session.on_stream_bytes(StreamID(streams * 4), &chunk, false);
        let after = held + chunk.len() as u64;

        if after <= ceiling {
            outcome.unwrap_or_else(|error| panic!("{after} octets were refused below the {ceiling} ceiling: {error:?}"));
            assert_eq!(session.buffered(), held + 512, "the connection lost track of what it is holding");
            streams += 1;
            continue;
        }

        let error = outcome.expect_err(&format!("{after} octets passed the {ceiling} ceiling"));
        assert!(matches!(error, Error::Limit(_)), "the ceiling refused with {error:?}");
        break;
    }

    assert!(streams > 1, "the ceiling should be reached across several streams, not one");
}

#[test]
fn the_encoder_table_is_held_to_this_ends_own_ceiling() {
    // RFC 9204 §3.2.3: the encoder sets its capacity to at most what the peer
    // permits. Limits::max_encoder_table_size is this end's own ceiling on top
    // of that, and it must apply here exactly as it applies to HPACK.
    let capped = Limits { max_encoder_table_size: 512, ..limits() };
    let mut session = H3Session::new(Role::Origin, id(), capped);

    let permitted = 64 * 1024;
    let settings = Frame::Settings(vec![(h3::Settings::QPACK_MAX_TABLE_CAPACITY, permitted)]).encode();
    session.on_control_bytes(&settings).expect("the peer settings were refused");

    let update = EncoderInstruction::SetDynamicTableCapacity { capacity: 512 };
    assert!(session.take_encoder_out().starts_with(&update.encode()), "the encoder announced a capacity above the one it was configured to keep",);

    // A peer that permits less than the ceiling still wins: the capacity is the
    // smaller of the two, never the larger.
    let mut modest = H3Session::new(Role::Origin, id(), capped);
    let settings = Frame::Settings(vec![(h3::Settings::QPACK_MAX_TABLE_CAPACITY, 128)]).encode();
    modest.on_control_bytes(&settings).expect("the peer settings were refused");

    let update = EncoderInstruction::SetDynamicTableCapacity { capacity: 128 };
    assert!(modest.take_encoder_out().starts_with(&update.encode()), "the encoder must not keep more than the peer permits",);
}

#[test]
fn a_connection_reports_the_settings_it_advertised() {
    let session = H3Session::new(Role::Origin, id(), Limits { max_blocked_streams: 7, ..limits() });
    let advertised = *session.settings_local();
    let (connection, _worker) = H3Connection::pair(session);

    assert_eq!(*connection.settings_local(), advertised, "the handle must report what its session advertised");
    assert_eq!(connection.settings_local().qpack_blocked_streams, 7, "the advertised blocked-stream ceiling did not follow the limits");
}

#[test]
fn goaway_on_the_control_stream_is_recorded_and_never_grows() {
    // At a server, a client's GOAWAY carries a push identifier (RFC 9114
    // §5.2). Push is never enabled, so it winds nothing down, but it is still
    // held to never growing.
    let mut session = server();
    assert_eq!(session.goaway_received(), None, "no GOAWAY has arrived yet");

    session.on_control_bytes(&Frame::GoAway { id: 64 }.encode()).expect("GOAWAY was refused");
    assert_eq!(session.goaway_received(), Some(64));
    assert_eq!(session.goaway(), None, "a client's GOAWAY says nothing about the requests a server answers");

    // RFC 9114 §5.2: an endpoint may send several GOAWAYs with shrinking
    // identifiers, and one larger than before is a connection error of type
    // H3_ID_ERROR.
    session.on_control_bytes(&Frame::GoAway { id: 32 }.encode()).expect("a shrinking GOAWAY was refused");
    assert_eq!(session.goaway_received(), Some(32));

    assert!(session.on_control_bytes(&Frame::GoAway { id: 128 }.encode()).is_err(), "a growing GOAWAY was accepted");
    assert_eq!(session.goaway_received(), Some(32), "a growing identifier must not widen what the peer already gave up");
    assert_eq!(session.closing(), Some(h3::Code::ID_ERROR));
}

/// RFC 9114 §7.2.6: a client receiving a GOAWAY that names anything but a
/// client-initiated bidirectional stream closes with H3_ID_ERROR.
#[test]
fn a_client_refuses_a_goaway_naming_no_request_stream() {
    for id in [1u64, 2, 3, 5] {
        let mut session = client();
        assert!(session.on_control_bytes(&Frame::GoAway { id }.encode()).is_err(), "GOAWAY {id} was accepted");
        assert_eq!(session.closing(), Some(h3::Code::ID_ERROR));
    }

    let mut session = client();
    session.on_control_bytes(&Frame::GoAway { id: 8 }.encode()).expect("a GOAWAY naming a request stream was refused");
}

#[test]
fn request_streams_are_counted_once_over_the_connections_lifetime() {
    let mut session = server();
    let mut encoder = Encoder::new();

    let (block, _) = section(&mut encoder, 0, &request_fields());
    let frame = Frame::Headers(block.into()).encode();

    session.on_stream_bytes(StreamID(0), &frame[..1], false).expect("the first octet was refused");
    session.on_stream_bytes(StreamID(0), &frame[1..], true).expect("the rest of the request was refused");
    session.take_ready().expect("no request arrived");

    assert_eq!(session.total_streams(), 1, "several reads of one stream must count it once");
    assert_eq!(session.highest_peer_stream_id(), 0);

    let (block, _) = section(&mut encoder, 4, &request_fields());
    session.on_stream_bytes(StreamID(4), &Frame::Headers(block.into()).encode(), true).expect("the second request was refused");
    session.take_ready().expect("no second request arrived");

    assert_eq!(session.total_streams(), 2, "the count is the connection's lifetime total");
    assert_eq!(session.highest_peer_stream_id(), 4);
}

/// The address the fixtures pretend a peer dialled from.
fn peer() -> std::net::SocketAddr {
    "203.0.113.7:54321".parse().expect("the fixture address did not parse")
}

fn payload() -> bytes::Bytes {
    bytes::Bytes::from(vec![b'a'; 8192])
}

/// A server session that has already taken a request accepting `accept`.
fn asked(accept: Option<&str>) -> H3Session {
    let mut session = server().with_client(Some(peer()));
    let mut encoder = Encoder::new();

    let mut fields = request_fields();
    if let Some(accept) = accept {
        fields.push(HeaderField::new("accept-encoding", accept));
    }

    let (block, _) = section(&mut encoder, 0, &fields);
    session.on_stream_bytes(StreamID(0), &Frame::Headers(block.into()).encode(), true).expect("the request was refused");
    session.take_ready().expect("no request arrived");

    session
}

/// Frames a response coded as `compression` asks, and returns what it settled on.
fn answered(accept: Option<&str>, compression: Option<Compression>) -> (Message, BytesMut) {
    let mut session = asked(accept);

    let mut response = Message::response(200, Version::V3_0);
    response.body = Some(Body::Data(payload()));
    response.compression = compression;

    let mut out = BytesMut::new();
    session.encode_message_into(StreamID(0), &mut response, &mut out).expect("the response did not encode");

    (response, out)
}

/// RFC 9110 §12.5.3: a server codes a response in something the request said it
/// would take, and in nothing else.
#[test]
fn a_server_compresses_a_response_in_the_coding_the_request_accepted() {
    for (accept, expected) in [("gzip", Compression::Gzip), ("br, gzip", Compression::Brotli), ("*", Compression::Zstd)] {
        let (response, wire) = answered(Some(accept), Some(Compression::Auto));

        assert_eq!(response.compression, Some(expected), "{accept:?} must be answered with {expected}");
        assert!(response.is_compressed(), "the response that goes out names its coding");
        assert!(wire.len() < 8192, "{accept:?} framed {} octets, which is the identity body", wire.len());

        let encoded = response.body.as_ref().and_then(Body::inline).expect("the body went missing");
        assert_eq!(expected.decode(&encoded, 1 << 20).as_deref(), Ok(&payload()[..]));
    }
}

#[test]
fn a_server_sends_the_body_as_it_stands_when_the_request_accepted_nothing() {
    for accept in [None, Some("identity"), Some("*;q=0")] {
        let (response, _) = answered(accept, Some(Compression::Auto));

        assert_eq!(response.compression, None, "{accept:?} permits no coding");
        assert!(!response.is_compressed());
        assert_eq!(response.body, Some(Body::Data(payload())));
    }
}

#[test]
fn an_explicit_coding_is_applied_whatever_the_peer_accepts() {
    let (response, _) = answered(Some("gzip"), Some(Compression::Brotli));

    assert_eq!(response.compression, Some(Compression::Brotli), "a caller that named a coding gets it");
    assert_eq!(response.headers.get("content-encoding"), Some("br"));
}

/// RFC 9110 §12.5.5: a response that varies on Accept-Encoding must say so.
#[test]
fn a_response_coded_from_accept_encoding_carries_vary() {
    let (response, _) = answered(Some("zstd"), Some(Compression::Auto));

    assert_eq!(response.headers.get("vary"), Some("Accept-Encoding"));
}

#[test]
fn a_received_request_carries_the_address_it_came_from() {
    let mut session = server().with_client(Some(peer()));
    let mut encoder = Encoder::new();

    let (block, _) = section(&mut encoder, 0, &request_fields());
    session.on_stream_bytes(StreamID(0), &Frame::Headers(block.into()).encode(), true).expect("the request was refused");

    let message = session.take_ready().expect("no request arrived");
    assert_eq!(message.client, Some(peer()), "a server must be told where the request came from");

    use soyokaze::versions::connection::Connection;

    let (connection, _worker) = H3Connection::pair(server().with_client(Some(peer())));
    assert_eq!(connection.client(), Some(peer()), "the handle must report what its session was told");

    let (bare, _worker) = H3Connection::pair(server());
    assert_eq!(bare.client(), None, "a connection told no address reports none");
}

/// The wire for a response on a client's first stream, carrying `body` as
/// DATA under `fields` after `:status: 200`.
fn response_wire(fields: &[HeaderField], body: &[u8]) -> Vec<u8> {
    let mut encoder = Encoder::new();
    let mut all = vec![HeaderField::new(":status", "200")];
    all.extend_from_slice(fields);

    let (block, _) = section(&mut encoder, 0, &all);
    let mut wire = Frame::Headers(block.into()).encode().to_vec();
    wire.extend_from_slice(&Frame::Data(body.to_vec().into()).encode());
    wire
}

/// A message only reaches the caller through the handle, which is where a
/// client has the content coding taken off a response.
#[tokio::test]
async fn a_received_body_arrives_decoded_with_no_content_encoding_left() {
    let (connection, mut worker) = H3Connection::pair(client());
    let stream_id = worker.session_mut().open();

    let coded = Compression::Gzip.encode(&payload()).expect("the fixture did not encode");
    let fields = [HeaderField::new("content-encoding", "gzip"), HeaderField::new("content-length", coded.len().to_string())];

    worker.session_mut().on_stream_bytes(stream_id, &response_wire(&fields, &coded), true).expect("the response was refused");
    worker.deliver_ready();

    let message = connection.receive_message().await.expect("the response did not arrive");

    assert_eq!(message.compression, Some(Compression::Gzip), "the handle must say what came off the body");
    assert!(!message.is_compressed(), "a decoded body must carry no Content-Encoding");
    assert_eq!(message.body, Some(Body::Data(payload())));
    assert_eq!(message.headers.get("content-length"), Some("8192"));
}

/// With `Limits::content_codings` off a client hands a coded response over
/// as it was sent.
#[tokio::test]
async fn a_client_that_negotiates_no_codings_leaves_a_response_coded() {
    let mut session = H3Session::new(Role::UserAgent, id(), Limits { content_codings: false, ..limits() });
    session.on_control_bytes(&Frame::Settings(Settings::default().parameters()).encode()).expect("the peer settings were refused");

    let (connection, mut worker) = H3Connection::pair(session);
    let stream_id = worker.session_mut().open();

    let coded = Compression::Gzip.encode(&payload()).expect("the fixture did not encode");
    let fields = [HeaderField::new("content-encoding", "gzip"), HeaderField::new("content-length", coded.len().to_string())];

    worker.session_mut().on_stream_bytes(stream_id, &response_wire(&fields, &coded), true).expect("the response was refused");
    worker.deliver_ready();

    let message = connection.receive_message().await.expect("the response did not arrive");
    assert!(message.is_compressed(), "the response still names its coding");
    assert_eq!(message.headers.get("content-encoding"), Some("gzip"));
    assert_eq!(message.body, Some(Body::Data(coded)));
}

#[tokio::test]
async fn a_received_body_past_the_decoded_ceiling_is_refused() {
    let ceiling = Limits { max_decompressed_body_size: 1024, ..limits() };
    let mut session = H3Session::new(Role::UserAgent, id(), ceiling);
    session.on_control_bytes(&Frame::Settings(Settings::default().parameters()).encode()).expect("the peer settings were refused");

    let (connection, mut worker) = H3Connection::pair(session);
    let stream_id = worker.session_mut().open();

    let bomb = Compression::Gzip.encode(&vec![0u8; 1024 * 1024]).expect("the fixture did not encode");
    let fields = [HeaderField::new("content-encoding", "gzip")];

    worker.session_mut().on_stream_bytes(stream_id, &response_wire(&fields, &bomb), true).expect("the response was refused");
    worker.deliver_ready();

    let failure = connection.receive_message().await.expect_err("a body past the ceiling was accepted");
    assert!(matches!(failure, Error::Limit(_)), "a body past the ceiling must be a limit failure, not {failure}");
}

/// A server is handed a request body as it arrived: decoding it unasked would
/// let every client make the server inflate a small body into a large one.
#[tokio::test]
async fn a_server_leaves_a_request_body_coded() {
    let (connection, mut worker) = H3Connection::pair(server());
    let mut encoder = Encoder::new();

    let coded = Compression::Gzip.encode(&payload()).expect("the fixture did not encode");

    let mut fields = request_fields();
    fields.push(HeaderField::new("content-encoding", "gzip"));

    let (block, _) = section(&mut encoder, 0, &fields);
    let mut wire = Frame::Headers(block.into()).encode().to_vec();
    wire.extend_from_slice(&Frame::Data(coded.to_vec().into()).encode());

    worker.session_mut().on_stream_bytes(StreamID(0), &wire, true).expect("the request was refused");
    worker.deliver_ready();

    let message = connection.receive_message().await.expect("the request did not arrive");
    assert!(message.is_compressed(), "the request still names its coding");
    assert_eq!(message.body, Some(Body::Data(coded)));
}

/// A client cannot know what an origin decodes, so `Auto` on a request sends
/// the body as it stands; a coding the caller named is applied all the same.
#[test]
fn auto_never_compresses_a_client_request() {
    let mut session = H3Session::new(Role::UserAgent, id(), limits());

    let mut automatic = Message::request(Method::POST, "/submit", Version::V3_0);
    automatic.headers = Headers::new();
    automatic.body = Some(Body::Data(payload()));
    automatic.compression = Some(Compression::Auto);

    session.encode_message(StreamID(0), &mut automatic).expect("the request did not encode");
    assert_eq!(automatic.compression, None, "a client has nothing to settle Auto against");
    assert_eq!(automatic.body, Some(Body::Data(payload())));

    let mut named = Message::request(Method::POST, "/submit", Version::V3_0);
    named.headers = Headers::new();
    named.body = Some(Body::Data(payload()));
    named.compression = Some(Compression::Zstd);

    session.encode_message(StreamID(4), &mut named).expect("the request did not encode");
    assert_eq!(named.compression, Some(Compression::Zstd), "a request coding the caller named is applied");
}

// ---------------------------------------------------------------- conformance

fn requested(session: &mut H3Session, stream_id: StreamID, method: &str) {
    let mut encoder = Encoder::new();
    let fields = vec![
        HeaderField::new(":method", method),
        HeaderField::new(":scheme", "https"),
        HeaderField::new(":authority", "example.test"),
        HeaderField::new(":path", "/"),
    ];

    let block = encoder.encode(stream_id.0, &fields);
    session.on_stream_bytes(stream_id, &Frame::Headers(block.into()).encode(), true).expect("the request was refused");
}

/// A request whose field section has arrived on `stream_id` and whose body
/// is still to come.
fn opened(session: &mut H3Session, stream_id: StreamID, method: &str) {
    let fields = vec![
        HeaderField::new(":method", method),
        HeaderField::new(":scheme", "https"),
        HeaderField::new(":authority", "example.test"),
        HeaderField::new(":path", "/"),
    ];

    let block = Encoder::new().encode(stream_id.0, &fields);
    session.on_stream_bytes(stream_id, &Frame::Headers(block.into()).encode(), false).expect("the request was refused");
}

fn framed(method: &str, status_code: u16, attach: impl FnOnce(&mut Message)) -> BytesMut {
    let mut session = server();
    let stream_id = StreamID(0);
    requested(&mut session, stream_id, method);

    let mut response = Message::response(status_code, Version::V3_0);
    response.stream_id = Some(stream_id);
    attach(&mut response);

    let mut out = BytesMut::new();
    session.encode_message_into(stream_id, &mut response, &mut out).expect("the response did not frame");
    out
}

#[test]
fn a_message_that_ends_at_its_field_section_frames_no_data() {
    for (method, status_code) in [("GET", 204u16), ("GET", 304), ("HEAD", 200)] {
        let wire = framed(method, status_code, |response| {
            response.body = Some(Body::Data(bytes::Bytes::from_static(b"UNFRAMED-CONTENT")));
        });

        assert!(
            !wire.windows(16).any(|window| window == b"UNFRAMED-CONTENT"),
            "a {status_code} answering {method} carries no content, so no DATA frame may go out"
        );
    }
}

#[test]
fn a_message_that_ends_at_its_field_section_frames_no_trailers() {
    let wire = framed("HEAD", 200, |response| {
        let mut trailers = Headers::new();
        trailers.append("x-trailer", "UNFRAMED-TRAILER");
        response.trailers = Some(trailers);
    });

    assert!(!wire.windows(16).any(|window| window == b"UNFRAMED-TRAILER"), "RFC 9112 6.3: a response to HEAD carries no trailer section either");
}

#[test]
fn a_trailer_section_may_not_frame_or_route_the_message() {
    for (name, value) in [("content-length", "0"), ("transfer-encoding", "chunked"), ("host", "elsewhere.test"), ("te", "trailers")] {
        let mut session = server();
        let stream_id = StreamID(0);
        requested(&mut session, stream_id, "POST");

        let refused = session.absorb_headers(stream_id, vec![HeaderField::new(name, value)]);
        assert!(refused.is_err(), "RFC 9110 6.5.1: {name:?} arrives after the message has been framed and routed, so it may not appear in a trailer");
    }
}

#[test]
fn a_field_a_binary_version_may_not_carry_is_refused() {
    for (name, value) in [("x-evil", "a\r\nInjected: yes"), ("bad name", "v"), ("", "v"), ("x", "\0nul"), ("x", " leading")] {
        let mut session = server();

        let fields =
            vec![HeaderField::new(":method", "GET"), HeaderField::new(":scheme", "https"), HeaderField::new(":path", "/"), HeaderField::new(name, value)];

        assert!(session.absorb_headers(StreamID(0), fields).is_err(), "RFC 9114 4.2: a field of {name:?}: {value:?} is malformed and must be refused");
    }
}

#[test]
fn a_path_that_would_write_a_second_request_line_is_refused() {
    let mut session = server();

    let fields = vec![
        HeaderField::new(":method", "GET"),
        HeaderField::new(":scheme", "https"),
        HeaderField::new(":path", "/x HTTP/1.1\r\nX-Smuggled: 1\r\n\r\nGET /admin"),
    ];

    assert!(
        session.absorb_headers(StreamID(0), fields).is_err(),
        "a path carrying a space or a CRLF would frame a request of its own if this message were forwarded over HTTP/1.1"
    );
}

#[test]
fn only_the_commands_that_frame_octets_wait_for_room() {
    use soyokaze::versions::h3::H3Command;

    assert!(H3Command::Send(Message::response(200, Version::V3_0)).buffers());
    assert!(H3Command::WriteEncoder(bytes::Bytes::from_static(b"x")).buffers());

    assert!(
        !H3Command::Reset(StreamID(0), h3::Code::REQUEST_CANCELLED).buffers(),
        "a reset frees room, so holding it back would leave a stalled connection no way out"
    );
    assert!(!H3Command::Close.buffers(), "and neither may a close be held back");
}

// ------------------------------------------------------------ RFC 9114 / 9204

/// What one read of a scripted stream gives back: octets and FIN, or a
/// reset code.
type ScriptedRead = Result<(Vec<u8>, bool), u64>;

/// A transport that records what is done to it and reads back what a test
/// scripted, for driving a worker without a QUIC connection underneath.
#[derive(Default)]
struct Wire {
    /// Every write QUIC took: stream, octets, and whether it ended the stream.
    sent: Vec<(u64, Vec<u8>, bool)>,
    /// The code the connection was first closed with, once it was.
    closed: Option<u64>,
    /// How many times the connection was closed.
    closes: usize,
    /// Streams this end stopped reading, with the code.
    stopped: Vec<(u64, u64)>,
    /// What each stream reads back: octets and FIN, or a reset code.
    reads: std::collections::HashMap<u64, std::collections::VecDeque<ScriptedRead>>,
    /// Whether QUIC refuses to take any write, as a peer granting no credit makes it.
    blocked: bool,
    /// QUIC DATAGRAM frames the peer sent, waiting to be read.
    datagrams: std::collections::VecDeque<Vec<u8>>,
    /// QUIC DATAGRAM frames this end sent.
    datagrams_sent: Vec<Vec<u8>>,
    /// The peer's max_datagram_frame_size, as room for one DATAGRAM
    /// payload; `None` when it did not advertise one.
    datagram_room: Option<usize>,
    /// Streams the peer sent STOP_SENDING for, with the code.
    stopped_by_peer: std::collections::HashMap<u64, u64>,
    /// Streams this end reset, with the code.
    resets: Vec<(u64, u64)>,
    /// Whether a stream this end stopped reading fails a later read, as a
    /// QUIC stack that has let the stream go may (RFC 9000 §3.5 lets it
    /// discard whatever else arrives).
    gone_after_stop: bool,
    /// Streams whose octets the peer has not acknowledged.
    unacknowledged: std::collections::HashSet<u64>,
}

impl quic::QUICTransport for Wire {
    fn send(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<quic::StreamWrite, Error> {
        if let Some(code) = self.stopped_by_peer.get(&stream_id) {
            return Ok(quic::StreamWrite::Stopped(*code));
        }

        if self.blocked {
            return Ok(quic::StreamWrite::Blocked);
        }

        self.sent.push((stream_id, data.to_vec(), fin));
        Ok(quic::StreamWrite::Sent(data.len()))
    }

    fn receive(&mut self, stream_id: u64, out: &mut [u8]) -> Result<quic::StreamRead, Error> {
        if self.gone_after_stop && self.stopped.iter().any(|(stopped, _)| *stopped == stream_id) {
            return Err(Error::Protocol(format!("stream {stream_id} was read after this end stopped reading it")));
        }

        match self.reads.get_mut(&stream_id).and_then(|reads| reads.pop_front()) {
            Some(Ok((data, fin))) => {
                out[..data.len()].copy_from_slice(&data);
                Ok(quic::StreamRead::Data { len: data.len(), fin })
            }
            Some(Err(code)) => Ok(quic::StreamRead::Reset(code)),
            None => Ok(quic::StreamRead::Done),
        }
    }

    fn shutdown_read(&mut self, stream_id: u64, code: u64) -> Result<(), Error> {
        self.stopped.push((stream_id, code));
        Ok(())
    }

    fn shutdown_write(&mut self, stream_id: u64, code: u64) -> Result<(), Error> {
        self.resets.push((stream_id, code));
        Ok(())
    }

    fn readable(&self) -> impl Iterator<Item = u64> {
        self.reads.keys().copied().collect::<Vec<_>>().into_iter()
    }

    fn stopped(&mut self, stream_id: u64) -> Option<u64> {
        self.stopped_by_peer.get(&stream_id).copied()
    }

    fn delivered(&mut self, stream_id: u64) -> bool {
        !self.unacknowledged.contains(&stream_id)
    }

    fn close(&mut self, code: u64, _reason: &[u8]) -> Result<(), Error> {
        self.closed.get_or_insert(code);
        self.closes += 1;
        Ok(())
    }

    fn application_protocol(&self) -> &[u8] {
        b"h3"
    }

    fn version(&self) -> u32 {
        1
    }

    fn send_datagram(&mut self, data: &[u8]) -> Result<bool, Error> {
        self.datagrams_sent.push(data.to_vec());
        Ok(true)
    }

    fn receive_datagram(&mut self, out: &mut [u8]) -> Result<Option<usize>, Error> {
        Ok(self.datagrams.pop_front().map(|datagram| {
            out[..datagram.len()].copy_from_slice(&datagram);
            datagram.len()
        }))
    }

    fn datagram_room(&self) -> Option<usize> {
        self.datagram_room
    }
}

/// A worker whose peer has sent nothing yet, not even its SETTINGS.
fn fresh(role: Role) -> (H3Connection, H3Worker) {
    H3Connection::pair(H3Session::new(role, id(), limits()))
}

/// The opening of a peer's unidirectional stream of `kind`.
fn uni(kind: StreamKind) -> Vec<u8> {
    let mut prefix = BytesMut::new();
    quic::Varint::encode(&mut prefix, kind.code().expect("not a unidirectional kind"));
    prefix.to_vec()
}

/// RFC 9114 §4.4: a tunnel's octets travel as DATA payloads both ways — what
/// arrives is unwrapped before the tunnel sees it, octets received before the
/// tunnel was claimed included, and what the tunnel writes goes out framed.
#[test]
fn a_claimed_tunnel_relays_data_payloads_and_frames_what_it_writes() {
    use soyokaze::versions::h3::H3Command;

    let (_connection, mut worker) = H3Connection::pair(server());
    let mut wire = Wire::default();
    let mut encoder = Encoder::new();

    let (block, _) = section(&mut encoder, 0, &connect_fields());
    worker.dispatch(&mut wire, 0, &Frame::Headers(block.into()).encode(), false).expect("the CONNECT was refused");
    worker.dispatch(&mut wire, 0, &Frame::Data(b"early".to_vec().into()).encode(), false).expect("early DATA was refused");

    let (sink, mut reads) = tokio::sync::mpsc::channel(8);
    worker.execute(&mut wire, H3Command::Tunnel(StreamID(0), sink)).expect("the tunnel was refused");
    worker.dispatch(&mut wire, 0, &Frame::Data(b" late".to_vec().into()).encode(), true).expect("late DATA was refused");

    let (first, fin) = reads.try_recv().expect("the octets that came before the tunnel were lost");
    assert_eq!((&first[..], fin), (&b"early"[..], false));

    let (second, fin) = reads.try_recv().expect("the octets that came after the tunnel were lost");
    assert_eq!((&second[..], fin), (&b" late"[..], true));

    worker.write_data(&mut wire, 0, b"reply", true).expect("the tunnel write was refused");
    let (stream, data, fin) = wire.sent.last().expect("nothing was written");
    assert_eq!((*stream, &data[..], *fin), (0, &Frame::Data(b"reply".to_vec().into()).encode()[..], true));
}

/// A request carrying `fields` on top of the ordinary ones, then `body` as
/// DATA, ending the stream when `fin` says so.
fn sent_with(fields: &[HeaderField], body: &[u8], fin: bool) -> (H3Session, Result<(), Error>) {
    let mut session = server();
    let mut encoder = Encoder::new();

    let mut all = request_fields();
    all.extend_from_slice(fields);

    let (block, _) = section(&mut encoder, 0, &all);
    let mut wire = Frame::Headers(block.into()).encode().to_vec();
    if !body.is_empty() {
        wire.extend_from_slice(&Frame::Data(body.to_vec().into()).encode());
    }

    let outcome = session.on_stream_bytes(StreamID(0), &wire, fin);
    (session, outcome)
}

fn length(value: &str) -> HeaderField {
    HeaderField::new("content-length", value)
}

fn malformed(outcome: &Result<(), Error>) -> bool {
    matches!(outcome, Err(Error::Stream { code, .. }) if *code == h3::Code::MESSAGE_ERROR)
}

/// RFC 9114 §4.1.2: a message whose Content-Length differs from the sum of
/// its DATA frames is malformed, a stream error of type H3_MESSAGE_ERROR.
#[test]
fn a_body_must_carry_out_its_content_length() {
    let (mut session, outcome) = sent_with(&[length("5")], b"hello", true);
    outcome.expect("a body matching its Content-Length was refused");
    assert_eq!(session.take_ready().and_then(|message| message.body), Some(Body::Data(bytes::Bytes::from_static(b"hello"))));

    let (_, outcome) = sent_with(&[length("3")], b"hello", false);
    assert!(malformed(&outcome), "DATA past the declared length must be refused as soon as it arrives: {outcome:?}");

    let (_, outcome) = sent_with(&[length("10")], b"hello", true);
    assert!(malformed(&outcome), "a stream ending short of the declared length was accepted: {outcome:?}");
}

/// RFC 9110 §8.6: repeated identical values stand for one; differing or
/// non-numeric ones are malformed.
#[test]
fn a_content_length_must_name_one_length() {
    // RFC 9110 §8.6 lets a recipient either fold "5, 5" into 5 or refuse it,
    // so only identical repeated fields are required to be accepted here.
    let fields = vec![length("5"), length("5")];
    let (_, outcome) = sent_with(&fields, b"hello", true);
    outcome.unwrap_or_else(|error| panic!("{fields:?} names one length, but was refused: {error:?}"));

    for fields in [vec![length("5, 6")], vec![length("5"), length("6")], vec![length("five")], vec![length("-5")], vec![length("")]] {
        let (_, outcome) = sent_with(&fields, b"hello", true);
        assert!(malformed(&outcome), "{fields:?} was accepted: {outcome:?}");
    }
}

/// A client that sent `method` on a fresh stream, and the stream.
fn asking(method: Method) -> (H3Session, StreamID) {
    let mut session = client();
    let stream_id = session.open();

    let mut request = Message::request(method, "/", Version::V3_0);
    request.headers.set("host", "example.test");
    session.encode_message(stream_id, &mut request).expect("the request did not encode");

    (session, stream_id)
}

/// A client whose request on a fresh stream has sent its field section and
/// is sending its body a piece at a time, with the stream that carries it.
async fn uploading(worker: &mut H3Worker, wire: &mut Wire) -> StreamID {
    use soyokaze::types::BodyStream;
    use soyokaze::versions::h3::H3Command;

    let stream_id = worker.session_mut().open();
    let (_sender, stream) = BodyStream::channel(1, None);
    let mut request = Message::request(Method::POST, "/", Version::V3_0);
    request.headers.set("host", "example.test");
    request.stream_id = Some(stream_id);
    request.body = Some(Body::Stream(stream));

    let (reply, replied) = tokio::sync::oneshot::channel();
    worker.execute(wire, H3Command::SendHead(request, reply)).expect("the field section failed the connection");
    let body = replied.await.expect("no reply").expect("the field section was refused");
    assert!(body.is_some(), "the body is not being sent a piece at a time");
    stream_id
}

/// RFC 9114 §4.1: "Clients MUST NOT discard complete responses as a result
/// of having their request terminated abruptly", and H3_NO_ERROR is how a
/// server asks for no more of a request it has answered. A write of the
/// request body that meets that stop ends the body; the response that
/// follows is delivered whole, and neither side of the stream is reset.
#[tokio::test]
async fn a_write_that_meets_stop_sending_with_no_error_leaves_the_response() {
    use soyokaze::versions::h3::H3Command;

    let (_connection, mut worker) = H3Connection::pair(client());
    let mut wire = Wire::default();
    let stream_id = uploading(&mut worker, &mut wire).await;

    let (responder, mut response) = tokio::sync::oneshot::channel();
    worker.execute(&mut wire, H3Command::Expect(stream_id, responder, None)).expect("the responder was refused");

    wire.stopped_by_peer.insert(stream_id.0, h3::Code::NO_ERROR);
    let (reply, _taken) = tokio::sync::oneshot::channel();
    worker.execute(&mut wire, H3Command::Data(stream_id, bytes::Bytes::from_static(b"more"), reply)).expect("the stop failed the connection");
    assert!(response.try_recv().is_err(), "the caller was told of a failure before any response");

    wire.reads.entry(stream_id.0).or_default().push_back(Ok((response_wire(&[], b"whole"), true)));
    let mut read = vec![0u8; 65_536];
    worker.drain_reads(&mut wire, &[stream_id.0], &mut read).expect("the connection failed");
    worker.deliver_ready();

    let response = response.try_recv().expect("no response was delivered").expect("the response was discarded");
    assert_eq!(response.body, Some(Body::Data(bytes::Bytes::from_static(b"whole"))));
    assert!(wire.stopped.is_empty(), "the response side was stopped: {:?}", wire.stopped);
    assert!(wire.resets.is_empty(), "the stream was reset: {:?}", wire.resets);
    assert!(worker.session().stream(stream_id).is_none(), "a finished exchange left its stream's state behind");
}

/// A stop with any other code is a failure the client reports (RFC 9114
/// §4.1.1 leaves H3_NO_ERROR alone as the clean one).
#[tokio::test]
async fn a_write_that_meets_stop_sending_with_an_error_fails_the_exchange() {
    use soyokaze::versions::h3::H3Command;

    let (_connection, mut worker) = H3Connection::pair(client());
    let mut wire = Wire::default();
    let stream_id = uploading(&mut worker, &mut wire).await;

    let (responder, mut response) = tokio::sync::oneshot::channel();
    worker.execute(&mut wire, H3Command::Expect(stream_id, responder, None)).expect("the responder was refused");

    wire.stopped_by_peer.insert(stream_id.0, h3::Code::REQUEST_REJECTED);
    let (reply, _taken) = tokio::sync::oneshot::channel();
    worker.execute(&mut wire, H3Command::Data(stream_id, bytes::Bytes::from_static(b"more"), reply)).expect("the stop failed the connection");

    let failure = response.try_recv().expect("the caller was not told").expect_err("a rejected request was answered");
    assert!(matches!(failure, Error::Stream { code, .. } if code == h3::Code::REQUEST_REJECTED), "{failure}");
}

/// Only a server's H3_NO_ERROR is clean (RFC 9114 §4.1): a client that stops
/// a response it asked for has cut it short, and the server is told.
#[tokio::test]
async fn a_clients_stop_sending_with_no_error_still_fails_a_response() {
    use soyokaze::types::BodyStream;
    use soyokaze::versions::h3::H3Command;

    let (connection, mut worker) = H3Connection::pair(server());
    let mut wire = Wire::default();
    requested(worker.session_mut(), StreamID(0), "GET");

    let (_sender, stream) = BodyStream::channel(1, None);
    let mut response = Message::response(200, Version::V3_0);
    response.stream_id = Some(StreamID(0));
    response.body = Some(Body::Stream(stream));
    let (reply, replied) = tokio::sync::oneshot::channel();
    worker.execute(&mut wire, H3Command::SendHead(response, reply)).expect("the field section failed the connection");
    assert!(replied.await.expect("no reply").expect("the field section was refused").is_some(), "the body is not being sent a piece at a time");

    wire.stopped_by_peer.insert(0, h3::Code::NO_ERROR);
    let (reply, _taken) = tokio::sync::oneshot::channel();
    worker.execute(&mut wire, H3Command::Data(StreamID(0), bytes::Bytes::from_static(b"more"), reply)).expect("the stop failed the connection");

    let told = told(&connection).await;
    assert!(matches!(told, Some(Err(Error::Stream { id: StreamID(0), .. }))), "the server was not told its response was stopped: {told:?}");
}

/// A stop that arrived before a streamed body was watched, while nothing was
/// being written, still lets the body go: no later read will bring it up.
#[tokio::test]
async fn a_stop_that_came_before_the_watch_is_seen_by_it() {
    use soyokaze::versions::h3::H3Command;

    let (_connection, mut worker) = H3Connection::pair(client());
    let mut wire = Wire::default();
    let stream_id = uploading(&mut worker, &mut wire).await;

    wire.stopped_by_peer.insert(stream_id.0, h3::Code::NO_ERROR);
    let (watcher, mut gone) = tokio::sync::oneshot::channel();
    worker.execute(&mut wire, H3Command::Watch(stream_id, watcher)).expect("the watch was refused");

    let told = gone.try_recv().expect("the body was not let go");
    assert!(matches!(told, Error::Stream { code, .. } if code == h3::Code::NO_ERROR), "{told}");
    assert!(wire.resets.is_empty() && wire.stopped.is_empty(), "the stream was reset");
}

/// RFC 9114 §4.1.2: a response that never has content — to HEAD, or a 304 —
/// may carry a Content-Length it does not carry out.
#[test]
fn a_response_without_content_may_declare_a_length_it_does_not_carry() {
    for (method, status) in [(Method::HEAD, "200"), (Method::GET, "304"), (Method::GET, "204")] {
        let (mut session, stream_id) = asking(method);
        let mut encoder = Encoder::new();

        let (block, _) = section(&mut encoder, stream_id.0, &[HeaderField::new(":status", status), length("100")]);
        session
            .on_stream_bytes(stream_id, &Frame::Headers(block.into()).encode(), true)
            .unwrap_or_else(|error| panic!("a {status} answering {method:?} was refused: {error:?}"));

        assert!(session.take_ready().is_some(), "a {status} answering {method:?} was not delivered");
    }
}

/// RFC 9114 §7.1: a stream that ends inside a frame is a connection error of
/// type H3_FRAME_ERROR.
#[test]
fn a_stream_that_ends_inside_a_frame_is_refused() {
    let mut session = server();
    let mut encoder = Encoder::new();

    let (block, _) = section(&mut encoder, 0, &request_fields());
    let mut wire = Frame::Headers(block.into()).encode().to_vec();
    wire.extend_from_slice(&[0x00, 0x05, b'h', b'e']);

    let outcome = session.on_stream_bytes(StreamID(0), &wire, true);
    assert!(matches!(outcome, Err(Error::Protocol(_))), "a truncated frame was accepted: {outcome:?}");
    assert_eq!(session.closing(), Some(h3::Code::FRAME_ERROR));
    assert!(session.take_ready().is_none());
}

/// RFC 9114 §4.1: HEADERS or DATA after the trailer section is a connection
/// error of type H3_FRAME_UNEXPECTED.
#[test]
fn nothing_may_follow_the_trailer_section() {
    for after in [Frame::Data(b"late".to_vec().into()), Frame::Headers(vec![0x00, 0x00].into())] {
        let mut session = server();
        let mut encoder = Encoder::new();

        let (block, _) = section(&mut encoder, 0, &request_fields());
        let (trailers, _) = section(&mut encoder, 0, &[HeaderField::new("x-checksum", "1")]);

        let mut wire = Frame::Headers(block.into()).encode().to_vec();
        wire.extend_from_slice(&Frame::Data(b"body".to_vec().into()).encode());
        wire.extend_from_slice(&Frame::Headers(trailers.into()).encode());
        wire.extend_from_slice(&after.encode());

        assert!(session.on_stream_bytes(StreamID(0), &wire, false).is_err(), "{after:?} after the trailers was accepted");
        assert_eq!(session.closing(), Some(h3::Code::FRAME_UNEXPECTED));
    }
}

/// RFC 9114 §4.1: interim responses precede the final one on the same
/// stream. Each is delivered as it arrives, and the final response is still
/// a response, not a trailer section.
#[test]
fn an_interim_response_leaves_the_stream_waiting_for_the_final_one() {
    let (mut session, stream_id) = asking(Method::GET);
    let mut encoder = Encoder::new();

    let (early, _) = section(&mut encoder, stream_id.0, &[HeaderField::new(":status", "103"), HeaderField::new("link", "</a.css>; rel=preload")]);
    let (last, _) = section(&mut encoder, stream_id.0, &[HeaderField::new(":status", "200")]);

    let mut wire = Frame::Headers(early.into()).encode().to_vec();
    wire.extend_from_slice(&Frame::Headers(last.into()).encode());
    wire.extend_from_slice(&Frame::Data(b"hi".to_vec().into()).encode());

    session.on_stream_bytes(stream_id, &wire, true).expect("an interim response was refused");

    let interim = session.take_ready().expect("the interim response was not delivered");
    assert_eq!(interim.status_code, Some(103));

    let last = session.take_ready().expect("the final response was not delivered");
    assert_eq!(last.status_code, Some(200));
    assert_eq!(last.body, Some(Body::Data(bytes::Bytes::from_static(b"hi"))));
}

/// The sending side of the same rule: an interim response does not end the
/// stream, and the final one after it does.
#[test]
fn an_interim_response_does_not_end_the_stream() {
    let mut session = server();
    requested(&mut session, StreamID(0), "GET");

    let (_, fin) = session.encode_message(StreamID(0), &mut Message::response(103, Version::V3_0)).expect("the interim response did not encode");
    assert!(!fin, "an interim response ended its stream before the final one");

    let (_, fin) = session.encode_message(StreamID(0), &mut Message::response(200, Version::V3_0)).expect("the final response did not encode");
    assert!(fin, "the final response must end the stream");
}

/// RFC 8470 §5.1: a request that arrived in early data may be a replay, and
/// the application must be able to tell.
#[test]
fn a_request_that_arrived_in_early_data_says_so() {
    for early in [true, false] {
        let mut session = server();
        if early {
            session.arrived_early([0u64].into_iter());
        }

        let mut encoder = Encoder::new();
        let (block, _) = section(&mut encoder, 0, &request_fields());
        session.on_stream_bytes(StreamID(0), &Frame::Headers(block.into()).encode(), true).expect("the request was refused");

        let message = session.take_ready().expect("no request arrived");
        assert_eq!(message.security.early_data, early);
    }
}

/// RFC 9114 §7.2.7: a client receiving MAX_PUSH_ID closes with
/// H3_FRAME_UNEXPECTED; §7.2.3: CANCEL_PUSH for a push never allowed or
/// promised is H3_ID_ERROR.
#[test]
fn push_frames_on_the_control_stream_are_held_to_their_roles() {
    let mut session = client();
    assert!(session.on_control_bytes(&Frame::MaxPushID { push_id: 4 }.encode()).is_err());
    assert_eq!(session.closing(), Some(h3::Code::FRAME_UNEXPECTED));

    let mut session = server();
    session.on_control_bytes(&Frame::MaxPushID { push_id: 4 }.encode()).expect("a server refused MAX_PUSH_ID");

    for mut session in [client(), server()] {
        assert!(session.on_control_bytes(&Frame::CancelPush { push_id: 0 }.encode()).is_err());
        assert_eq!(session.closing(), Some(h3::Code::ID_ERROR));
    }
}

/// RFC 9114 §6.2.1: a control stream led by any frame but SETTINGS — one of
/// unknown type included — closes with H3_MISSING_SETTINGS. Unknown frames
/// after SETTINGS are ignored (§9).
#[test]
fn the_control_stream_must_open_with_settings() {
    let mut session = H3Session::new(Role::Origin, id(), limits());
    assert!(session.on_control_bytes(&[0x21, 0x00]).is_err(), "a greased frame was accepted in place of SETTINGS");
    assert_eq!(session.closing(), Some(h3::Code::MISSING_SETTINGS));

    let mut session = server();
    session.on_control_bytes(&[0x21, 0x01, 0xff]).expect("a greased frame after SETTINGS was refused");
}

/// RFC 9114 §7.2.4: a repeated setting, and §7.2.4.1: an HTTP/2 setting,
/// close the connection with H3_SETTINGS_ERROR.
#[test]
fn settings_that_break_the_rules_close_with_settings_error() {
    for parameters in [vec![(0x21, 1), (0x21, 1)], vec![(0x02, 1)], vec![(h3::Settings::ENABLE_CONNECT_PROTOCOL, 2)]] {
        let mut session = H3Session::new(Role::Origin, id(), limits());
        assert!(session.on_control_bytes(&Frame::Settings(parameters.clone()).encode()).is_err(), "{parameters:?} was accepted");
        assert_eq!(session.closing(), Some(h3::Code::SETTINGS_ERROR), "{parameters:?}");
    }
}

/// A SETTINGS frame of many parameters is checked for repeats without a
/// pairwise comparison, and a repeat among them is still found.
#[test]
fn a_large_settings_frame_is_checked_for_repeats() {
    let mut parameters: Vec<(u64, u64)> = (0..20_000u64).map(|index| (0x100 + index, index)).collect();
    let frame = Frame::Settings(parameters.clone()).encode();
    assert!(matches!(Frame::take(&mut BytesMut::from(&frame[..])), Ok(Some(Frame::Settings(_)))));

    parameters.push((0x100, 7));
    let frame = Frame::Settings(parameters).encode();
    let refused = Frame::take(&mut BytesMut::from(&frame[..])).expect_err("a repeated setting was accepted");
    assert_eq!(refused.code, h3::Code::SETTINGS_ERROR);
}

/// RFC 9114 §7.2.8: a frame type HTTP/2 reserved closes with
/// H3_FRAME_UNEXPECTED; §7.1: a malformed payload with H3_FRAME_ERROR.
#[test]
fn a_refused_frame_names_the_code_to_close_with() {
    for code in h3::FrameType::RESERVED {
        let mut buffer = BytesMut::from(&[*code as u8, 0x00][..]);
        assert_eq!(Frame::take(&mut buffer).expect_err("a reserved frame was accepted").code, h3::Code::FRAME_UNEXPECTED);
    }

    let mut buffer = BytesMut::from(&[0x07, 0x02, 0x01, 0x02][..]);
    assert_eq!(Frame::take(&mut buffer).expect_err("a malformed GOAWAY was accepted").code, h3::Code::FRAME_ERROR);
}

/// RFC 9114 §6.2.1, RFC 9204 §4.2: the peer's control and QPACK streams may
/// not end, and may not be opened twice.
#[test]
fn critical_streams_may_be_neither_closed_nor_repeated() {
    let settings = Frame::Settings(Settings::default().parameters()).encode();

    for kind in [StreamKind::Control, StreamKind::QPACKEncoder, StreamKind::QPACKDecoder] {
        let mut opening = uni(kind);
        if kind == StreamKind::Control {
            opening.extend_from_slice(&settings);
        }

        let (_connection, mut worker) = fresh(Role::Origin);
        worker.feed_uni(&mut NullTransport, 3, &opening, false).expect("the stream was refused");
        assert!(worker.feed_uni(&mut NullTransport, 3, &[], true).is_err(), "the peer closed its {kind:?} stream");
        assert_eq!(worker.session_mut().closing(), Some(h3::Code::CLOSED_CRITICAL_STREAM));

        let (_connection, mut worker) = fresh(Role::Origin);
        worker.feed_uni(&mut NullTransport, 3, &opening, false).expect("the stream was refused");
        assert!(worker.feed_uni(&mut NullTransport, 7, &uni(kind), false).is_err(), "a second {kind:?} stream was accepted");
        assert_eq!(worker.session_mut().closing(), Some(h3::Code::STREAM_CREATION_ERROR));
    }
}

/// RFC 9114 §6.2.1: a reset of the control stream is closing it, and the
/// connection goes with the specific code.
#[test]
fn a_reset_control_stream_closes_the_connection_with_its_code() {
    let (_connection, mut worker) = fresh(Role::Origin);
    let mut wire = Wire::default();

    let mut opening = uni(StreamKind::Control);
    opening.extend_from_slice(&Frame::Settings(Settings::default().parameters()).encode());
    wire.reads.entry(3).or_default().extend([Ok((opening, false)), Err(h3::Code::NO_ERROR)]);

    let mut read = vec![0u8; 4096];
    assert!(worker.drain_reads(&mut wire, &[3], &mut read).is_err(), "a reset control stream was accepted");
    assert_eq!(wire.closed, Some(h3::Code::CLOSED_CRITICAL_STREAM));
}

/// Streams reset before any response was sent cost the server work for
/// nothing, so past `max_premature_resets` the connection is closed with
/// H3_EXCESSIVE_LOAD — once, with that one code.
#[test]
fn too_many_premature_resets_close_the_connection_once() {
    let session = H3Session::new(Role::Origin, id(), Limits { max_premature_resets: 2, ..limits() });
    let (_connection, mut worker) = H3Connection::pair(session);
    let mut wire = Wire::default();
    let mut read = vec![0u8; 4096];
    let mut encoder = Encoder::new();

    let mut outcome = Ok(());
    for stream_id in (0..4u64).map(|index| index * 4) {
        let (block, _) = section(&mut encoder, stream_id, &request_fields());
        wire.reads.entry(stream_id).or_default().extend([Ok((Frame::Headers(block.into()).encode(), false)), Err(h3::Code::REQUEST_CANCELLED)]);

        outcome = worker.drain_reads(&mut wire, &[stream_id], &mut read);
        if outcome.is_err() {
            break;
        }
    }

    assert!(outcome.is_err(), "resets past the ceiling were accepted");
    assert_eq!(wire.closed, Some(h3::Code::EXCESSIVE_LOAD));
    assert_eq!(wire.closes, 1, "the connection was closed more than once");
}

/// RFC 9114 §4.1.2: a request whose content does not match its
/// `content-length` is malformed, and is treated as a stream error of type
/// H3_MESSAGE_ERROR. The request was already handed over by then, so each
/// such reset costs this end what a reset the peer sends would — the HTTP/3
/// form of MadeYouReset (CVE-2025-8671) — and draws on the same
/// `max_premature_resets` budget: past it the connection is closed with
/// H3_EXCESSIVE_LOAD, once.
#[test]
fn resets_the_peer_provokes_draw_on_the_premature_reset_budget() {
    let session = H3Session::new(Role::Origin, id(), Limits { max_premature_resets: 2, ..limits() });
    let (_connection, mut worker) = H3Connection::pair(session);
    let mut wire = Wire::default();
    let mut read = vec![0u8; 4096];
    let mut encoder = Encoder::new();

    let mut fields = request_fields();
    fields[0] = HeaderField::new(":method", "POST");
    fields.push(HeaderField::new("content-length", "1"));

    let mut outcome = Ok(());
    let mut provoked = 0;
    for stream_id in (0..8u64).map(|index| index * 4) {
        let (block, _) = section(&mut encoder, stream_id, &fields);
        let mut octets = Frame::Headers(block.into()).encode().to_vec();
        octets.extend_from_slice(&Frame::Data(b"xx".to_vec().into()).encode());
        wire.reads.entry(stream_id).or_default().push_back(Ok((octets, true)));

        outcome = worker.drain_reads(&mut wire, &[stream_id], &mut read);
        if outcome.is_err() {
            break;
        }

        assert!(
            wire.stopped.iter().any(|(stream, code)| *stream == stream_id && *code == h3::Code::MESSAGE_ERROR),
            "stream {stream_id} was not reset with H3_MESSAGE_ERROR"
        );
        provoked += 1;
    }

    assert!(outcome.is_err(), "resets past the ceiling were accepted");
    assert_eq!(provoked, 2, "the connection was not closed at the first reset past the ceiling");
    assert_eq!(wire.closed, Some(h3::Code::EXCESSIVE_LOAD));
    assert_eq!(wire.closes, 1, "the connection was closed more than once");
}

/// RFC 9114 §5.2: streams opened past the GOAWAY this end sent are refused
/// with H3_REQUEST_REJECTED; a peer that keeps opening them is cut off with
/// H3_EXCESSIVE_LOAD — once, with that one code.
#[test]
fn a_peer_ignoring_goaway_is_cut_off_once() {
    let session = H3Session::new(Role::Origin, id(), Limits { max_requests_per_connection: 1, max_concurrent_streams: 1, ..limits() });
    let (_connection, mut worker) = H3Connection::pair(session);
    worker.open_streams(&mut Wire::default()).expect("the streams did not open");

    let mut wire = Wire::default();
    let mut read = vec![0u8; 4096];
    let mut encoder = Encoder::new();

    let mut outcome = Ok(());
    for stream_id in (0..16u64).map(|index| index * 4) {
        let (block, _) = section(&mut encoder, stream_id, &request_fields());
        wire.reads.entry(stream_id).or_default().push_back(Ok((Frame::Headers(block.into()).encode(), true)));

        outcome = worker.drain_reads(&mut wire, &[stream_id], &mut read);
        if outcome.is_err() {
            break;
        }
    }

    assert_eq!(worker.session().goaway_sent(), Some(4), "GOAWAY did not name the first stream left unserved");
    assert!(wire.stopped.iter().any(|(stream, code)| *stream == 4 && *code == h3::Code::REQUEST_REJECTED), "a stream past GOAWAY was not rejected");
    assert!(outcome.is_err(), "a peer ignoring GOAWAY was let go on");
    assert_eq!(wire.closed, Some(h3::Code::EXCESSIVE_LOAD));
    assert_eq!(wire.closes, 1, "the connection was closed more than once");
}

/// RFC 9114 §6.2.2: a push stream from a client closes with
/// H3_STREAM_CREATION_ERROR; §4.6: one reaching a client that allowed no
/// push closes with H3_ID_ERROR.
#[test]
fn a_push_stream_is_refused_where_push_was_never_allowed() {
    let (_connection, mut worker) = fresh(Role::Origin);
    assert!(worker.feed_uni(&mut NullTransport, 3, &uni(StreamKind::Push), false).is_err());
    assert_eq!(worker.session_mut().closing(), Some(h3::Code::STREAM_CREATION_ERROR));

    let (_connection, mut worker) = fresh(Role::UserAgent);
    assert!(worker.feed_uni(&mut NullTransport, 2, &uni(StreamKind::Push), false).is_err());
    assert_eq!(worker.session_mut().closing(), Some(h3::Code::ID_ERROR));
}

/// RFC 9114 §6.2: an unknown stream type is abandoned with
/// H3_STREAM_CREATION_ERROR, and leaves nothing behind to count towards the
/// open-stream ceiling.
#[test]
fn an_abandoned_unidirectional_stream_is_forgotten_at_once() {
    let (_connection, mut worker) = fresh(Role::Origin);
    let mut wire = Wire::default();

    for index in 0..1024u64 {
        worker.feed_uni(&mut wire, index * 4 + 3, &[0x21, 0xff], false).expect("a greased stream type was refused");
    }

    assert!(worker.peer_uni_count() == 0, "{} abandoned streams are still remembered", worker.peer_uni_count());
    assert_eq!(wire.stopped.first(), Some(&(3, h3::Code::STREAM_CREATION_ERROR)));
}

/// RFC 9114 §6.1: a client receiving a server-initiated bidirectional stream
/// closes the connection with H3_STREAM_CREATION_ERROR.
#[test]
fn a_client_refuses_a_bidirectional_stream_from_the_server() {
    let (_connection, mut worker) = H3Connection::pair(client());
    let mut wire = Wire::default();
    wire.reads.entry(1).or_default().push_back(Ok((vec![0x01, 0x00], false)));

    let mut read = vec![0u8; 4096];
    assert!(worker.drain_reads(&mut wire, &[1], &mut read).is_err(), "a server-initiated stream was accepted");
    assert_eq!(wire.closed, Some(h3::Code::STREAM_CREATION_ERROR));
    assert!(worker.session_mut().stream_count() == 0, "the stream left state behind");
}

/// A reset gives back what was waiting to be sent on the stream, and the
/// stream's state, so a connection whose peer stalled one stream is not left
/// believing its buffer is full.
#[test]
fn a_reset_stream_gives_back_its_unsent_octets() {
    use soyokaze::versions::h3::H3Command;

    let (_connection, mut worker) = H3Connection::pair(server());
    let mut wire = Wire { blocked: true, ..Wire::default() };
    requested(worker.session_mut(), StreamID(0), "GET");

    let mut response = Message::response(200, Version::V3_0);
    response.stream_id = Some(StreamID(0));
    response.body = Some(Body::Data(payload()));
    worker.execute(&mut wire, H3Command::Send(response)).expect("the response was refused");
    assert!(worker.outbound_bytes() > 0, "nothing is waiting to be sent");

    worker.execute(&mut wire, H3Command::Reset(StreamID(0), h3::Code::REQUEST_CANCELLED)).expect("the reset was refused");
    assert_eq!(worker.outbound_bytes(), 0, "a reset stream still counts against the connection's buffer");
    assert!(!worker.has_outbound());
    assert!(worker.session_mut().stream_count() == 0, "a reset stream left its state behind");
}

/// What the worker has told the handle so far, if anything.
async fn told(connection: &H3Connection) -> Option<Result<Message, Error>> {
    tokio::time::timeout(std::time::Duration::from_millis(100), connection.receive_message()).await.ok()
}

/// A message for a stream that is gone is reported and dropped, and does not
/// bring the stream's state back.
#[tokio::test]
async fn a_message_for_a_stream_that_is_gone_is_dropped() {
    use soyokaze::versions::h3::H3Command;

    let (connection, mut worker) = H3Connection::pair(server());
    let mut wire = Wire::default();

    let mut response = Message::response(200, Version::V3_0);
    response.stream_id = Some(StreamID(8));
    worker.execute(&mut wire, H3Command::Send(response)).expect("the send failed the connection");

    assert!(worker.session_mut().stream_count() == 0, "the stream was brought back");
    assert!(wire.sent.is_empty() && !worker.has_outbound(), "octets were framed for a stream that is gone");
    let told = told(&connection).await;
    assert!(matches!(told, Some(Err(Error::Stream { .. }))), "the caller was not told");
}

/// RFC 9114 §4.2: a connection-specific field makes a message malformed.
/// One response carrying one concerns its own stream alone, so that stream is
/// reset and reported while the connection, and every other stream on it,
/// carries on.
#[tokio::test]
async fn a_response_that_will_not_frame_resets_only_its_own_stream() {
    use soyokaze::versions::h3::H3Command;

    let (connection, mut worker) = H3Connection::pair(server());
    let mut wire = Wire::default();
    requested(worker.session_mut(), StreamID(0), "GET");
    requested(worker.session_mut(), StreamID(4), "GET");

    let mut refused = Message::response(200, Version::V3_0);
    refused.stream_id = Some(StreamID(0));
    refused.headers.append("connection", "close");
    worker.execute(&mut wire, H3Command::Send(refused)).expect("one malformed response failed the connection");

    assert_eq!(wire.closed, None, "the connection was closed");
    assert!(wire.sent.iter().all(|(stream, _, _)| *stream != 0), "octets were framed for the refused response");
    let told = told(&connection).await;
    assert!(matches!(told, Some(Err(Error::Stream { id: StreamID(0), .. }))), "the caller was not told about the stream");

    let mut answered = Message::response(200, Version::V3_0);
    answered.stream_id = Some(StreamID(4));
    worker.execute(&mut wire, H3Command::Send(answered)).expect("the second response was refused");
    assert!(wire.sent.iter().any(|(stream, _, _)| *stream == 4), "the other stream got no response");
}

/// Bodies that have completed but not been handed over still count against
/// the connection's ceiling: a caller that stops receiving must not let the
/// connection keep taking them in.
#[test]
fn completed_bodies_count_against_the_connection_ceiling() {
    let mut session = H3Session::new(Role::Origin, id(), Limits { max_connection_buffer_size: 4096, ..limits() });
    session.on_control_bytes(&Frame::Settings(Settings::default().parameters()).encode()).expect("the peer settings were refused");

    let mut encoder = Encoder::new();
    let mut refused = None;

    for index in 0..16u64 {
        let (block, _) = section(&mut encoder, index * 4, &request_fields());
        let mut wire = Frame::Headers(block.into()).encode().to_vec();
        wire.extend_from_slice(&Frame::Data(vec![0u8; 1024].into()).encode());

        if let Err(error) = session.on_stream_bytes(StreamID(index * 4), &wire, true) {
            refused = Some(error);
            break;
        }
    }

    assert!(matches!(refused, Some(Error::Limit(_))), "completed bodies were held without limit: {refused:?}");
}

/// A peer that never reads this end's QPACK streams while making it write to
/// them closes the connection with H3_EXCESSIVE_LOAD rather than growing the
/// backlog without bound.
#[test]
fn an_unread_qpack_stream_is_not_buffered_without_limit() {
    let (_connection, mut worker) = H3Connection::pair(H3Session::new(Role::Origin, id(), Limits { max_connection_buffer_size: 64, ..limits() }));
    let mut wire = Wire { blocked: true, ..Wire::default() };

    for stream_id in 0..128u64 {
        worker.session_mut().decoder_mut().queue(&[DecoderInstruction::StreamCancellation { stream_id: stream_id * 4 }]);
    }

    let error = worker.drain_side_channels(&mut wire).expect_err("an unread QPACK stream grew without bound");
    assert!(matches!(error, Error::Limit(_)), "{error:?}");

    // The write pass hands a connection error to `abort`, which closes the
    // connection once, with the code the error calls for.
    worker.abort(&mut wire, error);
    assert_eq!(wire.closed, Some(h3::Code::EXCESSIVE_LOAD));
    assert_eq!(wire.closes, 1, "the connection was closed more than once");
}

#[test]
fn a_forbidden_trailer_is_refused_before_anything_is_encoded() {
    // RFC 9110 §6.5.1: framing and routing fields may not travel as trailers.
    let mut session = client();
    let stream_id = session.open();

    let mut request = Message::request(Method::POST, "/", Version::V3_0);
    request.headers.set("host", "example.test");
    request.body = Some(Body::Data(bytes::Bytes::from_static(b"x")));
    let mut trailers = Headers::new();
    trailers.set("content-length", "1");
    request.trailers = Some(trailers);

    let mut out = BytesMut::new();
    assert!(session.encode_message_into(stream_id, &mut request, &mut out).is_err());
    assert!(out.is_empty(), "nothing may be written for a refused message");
}

/// A worker whose peer's last request referenced its dynamic table, so its
/// decoder owes a Section Acknowledgment (RFC 9204 §2.2.2.1), under `limits`.
///
/// Returns the worker and the octets its decoder stream owes the peer.
fn acknowledging(limits: Limits) -> (H3Worker, Vec<u8>) {
    let mut session = H3Session::new(Role::Origin, id(), limits);
    let settings = Frame::Settings(Settings::default().parameters()).encode();
    session.on_control_bytes(&settings).expect("the peer settings were refused");

    let (_connection, mut worker) = H3Connection::pair(session);
    worker.open_streams(&mut Wire::default()).expect("the streams did not open");

    let mut encoder = permitted();
    let mut fields = request_fields();
    fields.push(HeaderField::new("x-custom", "value"));

    // The encoder only references entries the peer has acknowledged, so the
    // insertions are made and acknowledged before the section that uses them.
    let (_, inserts) = section(&mut encoder, 0, &fields);
    encoder
        .on_decoder_instruction(DecoderInstruction::InsertCountIncrement { increment: encoder.dynamic_table().inserted_count() })
        .expect("the increment was refused");
    let (block, _) = section(&mut encoder, 4, &fields);

    worker.session_mut().on_encoder_bytes(&inserts).expect("the encoder instructions were refused");
    worker.session_mut().on_stream_bytes(StreamID(4), &Frame::Headers(block.into()).encode(), true).expect("the request was refused");

    let owed = worker.session().decoder().decoder_stream().to_vec();
    let acknowledgment = DecoderInstruction::SectionAcknowledgment { stream_id: 4 }.encode();
    assert!(
        owed.ends_with(&acknowledgment),
        "decoding a section that references the dynamic table owes no Section Acknowledgment: {owed:02x?} {acknowledgment:02x?}"
    );

    (worker, owed)
}

/// What a worker wrote to one stream, in order.
fn written(wire: &Wire, stream_id: u64) -> Vec<u8> {
    wire.sent.iter().filter(|(id, _, _)| *id == stream_id).flat_map(|(_, data, _)| data.iter().copied()).collect()
}

/// RFC 9204 §2.2.2.1: the decoder MUST emit a Section Acknowledgment after
/// decoding a section that references the dynamic table. With no batching
/// asked for, it goes out on the very pass that decoded the section.
#[test]
fn feedback_goes_out_at_once_when_no_delay_is_asked_for() {
    let (mut worker, owed) = acknowledging(Limits { qpack_feedback_delay: 0.0, ..limits() });
    let mut wire = Wire::default();

    worker.drain_side_channels(&mut wire).expect("the side channels failed");

    assert_eq!(written(&wire, 11), owed);
    assert!(worker.session().decoder().decoder_stream().is_empty());
    assert_eq!(worker.feedback_deadline(), None, "nothing is held, so nothing is waiting");
}

/// RFC 9204 §2.2.2: the decoder chooses when to send its instructions, but
/// what it owes must still go out. Held for batching, the acknowledgement is
/// sent unchanged once the longest hold passes, even with no stream data to
/// carry it.
#[test]
fn held_feedback_still_goes_out_once_its_deadline_passes() {
    let (mut worker, owed) = acknowledging(Limits { qpack_feedback_delay: 0.001, qpack_feedback_timeout: 0.005, ..limits() });
    let mut wire = Wire::default();

    worker.drain_side_channels(&mut wire).expect("the side channels failed");
    assert!(written(&wire, 11).is_empty(), "feedback was not held for batching");

    let deadline = worker.feedback_deadline().expect("held feedback has no deadline to wake the worker");
    assert!(deadline <= std::time::Instant::now() + std::time::Duration::from_millis(5));

    std::thread::sleep(deadline.saturating_duration_since(std::time::Instant::now()) + std::time::Duration::from_millis(1));
    worker.drain_side_channels(&mut wire).expect("the side channels failed");

    assert_eq!(written(&wire, 11), owed, "the owed feedback was not sent intact");
    assert_eq!(worker.feedback_deadline(), None);
}

/// Held feedback rides on the first pass that read stream data once the
/// batching delay has passed, rather than waiting for the longest hold.
#[test]
fn held_feedback_rides_on_a_pass_that_read_stream_data() {
    let (mut worker, owed) = acknowledging(Limits { qpack_feedback_delay: 0.001, qpack_feedback_timeout: 60.0, ..limits() });
    let mut wire = Wire::default();

    worker.drain_side_channels(&mut wire).expect("the side channels failed");
    std::thread::sleep(std::time::Duration::from_millis(2));

    worker.drain_side_channels(&mut wire).expect("the side channels failed");
    assert!(written(&wire, 11).is_empty(), "feedback went out on its own before its deadline");

    // A stream of a type this end does not speak, read and abandoned: stream
    // data all the same (RFC 9114 §6.2).
    wire.reads.entry(2).or_default().push_back(Ok((vec![0x21], false)));
    worker.drain_reads(&mut wire, &[2], &mut [0u8; 64]).expect("reading failed the connection");
    worker.drain_side_channels(&mut wire).expect("the side channels failed");
    assert_eq!(written(&wire, 11), owed);
}

/// Feedback is held whatever it amounts to only while it stays small: past
/// the connection's buffer limit it is written at once, so the bound on an
/// unread QPACK stream still applies.
#[test]
fn held_feedback_never_outgrows_the_connection_buffer() {
    let (_connection, mut worker) =
        H3Connection::pair(H3Session::new(Role::Origin, id(), Limits { max_connection_buffer_size: 64, qpack_feedback_timeout: 60.0, ..limits() }));
    worker.open_streams(&mut Wire::default()).expect("the streams did not open");
    let mut wire = Wire::default();

    for stream_id in 0..128u64 {
        worker.session_mut().decoder_mut().queue(&[DecoderInstruction::StreamCancellation { stream_id: stream_id * 4 }]);
    }

    worker.drain_side_channels(&mut wire).expect("the side channels failed");
    assert!(worker.session().decoder().decoder_stream().is_empty(), "feedback past the buffer limit was held");
    assert!(!written(&wire, 11).is_empty());
}

// ------------------------------------------- the request's authority (§4.3.1)

/// Fields beyond the pseudo-headers, and the `:authority`, if any.
type Authored<'a> = (&'a [(&'a str, &'a str)], Option<&'a str>);

fn request_with(extra: &[(&str, &str)], authority: Option<&str>) -> Vec<HeaderField> {
    let mut fields = vec![HeaderField::new(":method", "GET"), HeaderField::new(":scheme", "https"), HeaderField::new(":path", "/")];
    if let Some(authority) = authority {
        fields.push(HeaderField::new(":authority", authority));
    }
    fields.extend(extra.iter().map(|(name, value)| HeaderField::new(*name, *value)));
    fields
}

/// Whether a request arriving on a fresh server session is refused.
fn refused_by_a_session(fields: &[HeaderField]) -> bool {
    let mut session = server();
    let mut encoder = Encoder::new();
    let (block, _) = section(&mut encoder, 0, fields);
    session.on_stream_bytes(StreamID(0), &Frame::Headers(block.into()).encode(), true).is_err() || session.take_ready().is_none()
}

/// RFC 9114 §4.3.1 (and RFC 9113 §8.3.1 alike, which shares the rule through
/// `Fields::into_message`): an `https` request carries `:authority` or
/// `Host`; when both are present they name the same authority; neither may
/// be empty.
#[test]
fn a_request_holds_host_to_its_authority() {
    use soyokaze::versions::common::Fields;

    let accepted: &[Authored] = &[
        (&[], Some("example.test")),
        (&[("host", "example.test")], None),
        (&[("host", "example.test")], Some("example.test")),
        (&[("host", "EXAMPLE.test")], Some("example.test")),
        (&[("host", "example.test:443")], Some("example.test")),
    ];
    let refused: &[Authored] = &[
        (&[], None),
        (&[("host", "other.test")], Some("example.test")),
        (&[("host", "example.test:8443")], Some("example.test")),
        (&[("host", "example.test"), ("host", "example.test")], None),
        (&[("host", "example.test"), ("host", "other.test")], None),
        (&[("host", "")], None),
    ];

    for version in [Version::V2_0, Version::V3_0] {
        for (extra, authority) in accepted {
            let message = Fields::into_message(request_with(extra, *authority), version)
                .unwrap_or_else(|error| panic!("{version}: {extra:?} with {authority:?} was refused: {error}"));
            assert_eq!(message.headers.get_all("host").count(), 1, "{version}: one Host is kept");
        }
        for (extra, authority) in refused {
            assert!(Fields::into_message(request_with(extra, *authority), version).is_err(), "{version}: {extra:?} with {authority:?}");
        }
    }

    assert!(!refused_by_a_session(&request_with(&[("host", "example.test")], Some("example.test"))));
    assert!(refused_by_a_session(&request_with(&[("host", "other.test")], Some("example.test"))));
    assert!(refused_by_a_session(&request_with(&[], None)));
}

/// RFC 9110 §8.6: identical Content-Length values in a list, or across
/// repeated lines, are that one value; differing ones are an error. RFC 9114
/// §4.1.2 then holds the body to it.
#[test]
fn a_content_length_list_of_one_value_frames_the_body() {
    use soyokaze::versions::common::Fields;

    for version in [Version::V2_0, Version::V3_0] {
        let listed = request_with(&[("content-length", "5, 5")], Some("example.test"));
        let message = Fields::into_message(listed, version).expect("a list of one value must be accepted");
        assert_eq!(Fields::content_length(&message.headers).ok(), Some(Some(5)));

        let repeated = request_with(&[("content-length", "5"), ("content-length", "5")], Some("example.test"));
        let message = Fields::into_message(repeated, version).expect("repeats of one value must be accepted");
        assert_eq!(Fields::content_length(&message.headers).ok(), Some(Some(5)));

        let differing = request_with(&[("content-length", "5, 6")], Some("example.test"));
        let message = Fields::into_message(differing, version).expect("the section itself is well formed");
        assert!(Fields::content_length(&message.headers).is_err());
    }

    let mut session = server();
    let mut encoder = Encoder::new();
    let mut fields = request_with(&[("content-length", "5, 5")], Some("example.test"));
    fields[0] = HeaderField::new(":method", "POST");
    let (block, _) = section(&mut encoder, 0, &fields);
    let mut bytes = Frame::Headers(block.into()).encode();
    bytes.extend_from_slice(&Frame::Data(bytes::Bytes::from_static(b"hello")).encode());
    session.on_stream_bytes(StreamID(0), &bytes, true).expect("a body of the declared length must be accepted");
    assert!(session.take_ready().is_some());
}

// ----------------------------------------------------------- the handle side

/// RFC 9114 §6.1: HTTP/3 has no server-initiated bidirectional streams, so a
/// server's message that names no stream is the caller's mistake, refused
/// before it reaches the wire.
#[tokio::test]
async fn a_server_refuses_to_send_on_a_stream_it_would_have_to_open() {
    let (connection, _worker) = H3Connection::pair(server());

    let sent = connection.send_message(Message::response(200, Version::V3_0)).await;
    assert!(matches!(sent, Err(Error::Invalid(_))), "got {sent:?}");
    assert!(matches!(connection.open().await, Err(Error::Invalid(_))));
}

/// RFC 9220 §3 has a client wait for the server's SETTINGS before an
/// extended CONNECT, so the handle learns them as they arrive.
#[tokio::test]
async fn a_handle_learns_the_peer_settings_as_they_arrive() {
    let mut session = H3Session::new(Role::UserAgent, id(), limits());
    let (connection, _worker) = H3Connection::pair(H3Session::new(Role::UserAgent, id(), limits()));
    let pending = tokio::time::timeout(std::time::Duration::from_millis(50), connection.settings_remote()).await;
    assert!(pending.is_err(), "nothing has arrived yet");

    let announced = session.announced_settings();
    let advertised = Settings { enable_connect_protocol: true, ..Settings::default() };
    session.on_control_bytes(&Frame::Settings(advertised.parameters()).encode()).expect("the peer settings were refused");
    assert!(announced.borrow().is_some_and(|settings| settings.enable_connect_protocol));

    let (connection, _worker) = H3Connection::pair(session);
    let settings = connection.settings_remote().await.expect("the settings already arrived");
    assert!(settings.enable_connect_protocol);
}

/// RFC 9114 §5.2: once a client has a server's GOAWAY it sends no new
/// requests on the connection, so a handle stops reporting the connection
/// reusable the moment the GOAWAY arrives, not once its streams drain.
#[test]
fn a_servers_goaway_makes_the_connection_unfit_for_new_requests() {
    use soyokaze::versions::connection::Connection;

    let (connection, mut worker) = H3Connection::pair(client());
    assert!(connection.reusable(), "a fresh connection carries requests");

    worker.session_mut().on_control_bytes(&Frame::GoAway { id: 8 }.encode()).expect("the GOAWAY was refused");
    assert!(!connection.reusable(), "a connection the server is winding down must not be lent another request");

    // A client's GOAWAY, at a server, speaks of pushes only and winds
    // nothing down.
    let (connection, mut worker) = H3Connection::pair(server());
    worker.session_mut().on_control_bytes(&Frame::GoAway { id: 64 }.encode()).expect("the GOAWAY was refused");
    assert!(connection.reusable());
}

/// RFC 8470, RFC 9114 §10.9: a request whose octets arrived in 0-RTT can be
/// replayed, so it reports early data even when it is read after the
/// handshake has completed — the QUIC driver marks the streams that held
/// octets when 0-RTT packets were taken in — and only those streams do.
#[test]
fn a_stream_that_held_0_rtt_octets_reports_early_data_whenever_it_is_read() {
    let mut session = server();
    let mut encoder = Encoder::new();
    session.arrived_early([0u64, 2, 3].into_iter());

    for (stream, early) in [(0u64, true), (4, false)] {
        let (block, _) = section(&mut encoder, stream, &request_fields());
        session.on_stream_bytes(StreamID(stream), &Frame::Headers(block.into()).encode(), true).expect("the request was refused");

        let message = session.take_ready().expect("no request arrived");
        assert_eq!(message.security.early_data, early, "stream {stream}");
    }

    assert!(!session.arrived_early_on(StreamID(2)) && !session.arrived_early_on(StreamID(3)), "a unidirectional stream carries no message to stamp");
}

// ------------------------------------------------- extensible priorities

/// RFC 9218 §7.2: PRIORITY_UPDATE is type 0xF0700 for a request stream and
/// 0xF0701 for a push, carrying the element's identifier and the Priority
/// field value.
#[test]
fn a_priority_update_frame_has_the_layout_rfc_9218_gives_it() {
    for (push, code) in [(false, 0xf0700u64), (true, 0xf0701)] {
        let frame = Frame::PriorityUpdate { push, id: 8, value: bytes::Bytes::from_static(b"u=2") };
        let encoded = frame.encode();

        let mut prefix = BytesMut::new();
        soyokaze::codecs::varint::Varint::encode(&mut prefix, code);
        soyokaze::codecs::varint::Varint::encode(&mut prefix, 4);
        prefix.extend_from_slice(&[0x08]);
        prefix.extend_from_slice(b"u=2");
        assert_eq!(encoded, prefix.to_vec(), "push {push}");

        assert_eq!(parse_one(&encoded).as_ref(), Some(&frame));
    }
}

/// RFC 9114 §7.1: a frame whose payload does not hold what its type
/// requires is a connection error of type H3_FRAME_ERROR.
#[test]
fn a_priority_update_without_an_element_is_refused() {
    let mut empty = BytesMut::new();
    soyokaze::codecs::varint::Varint::encode(&mut empty, 0xf0700);
    soyokaze::codecs::varint::Varint::encode(&mut empty, 0);
    assert!(h3::Frame::parse(&mut empty).is_err());
}

/// A server whose peer settings are in, its control stream open.
fn prioritizing_server() -> H3Session {
    server()
}

fn priority_update(push: bool, id: u64, value: &'static [u8]) -> Vec<u8> {
    Frame::PriorityUpdate { push, id, value: bytes::Bytes::from_static(value) }.encode()
}

fn open_request(session: &mut H3Session, stream_id: u64, extra: &[HeaderField]) {
    let mut encoder = Encoder::new();
    let mut fields = request_fields();
    fields.extend_from_slice(extra);
    let (block, _) = section(&mut encoder, stream_id, &fields);
    session.on_stream_bytes(StreamID(stream_id), &Frame::Headers(block.into()).encode(), false).expect("the request was refused");
}

/// RFC 9218 §5, §4: a request's Priority field sets its response's place in
/// line; without one the defaults apply.
#[test]
fn a_requests_priority_field_sets_its_responses_priority() {
    let mut session = prioritizing_server();
    open_request(&mut session, 0, &[HeaderField::new("priority", "u=1, i")]);
    open_request(&mut session, 4, &[]);

    assert_eq!(session.stream(StreamID(0)).map(|stream| stream.priority()), Some(soyokaze::Priority::new(1, true)));
    assert_eq!(session.stream(StreamID(4)).map(|stream| stream.priority()), Some(soyokaze::Priority::DEFAULT));
}

/// RFC 9218 §7.2: a PRIORITY_UPDATE on the client's control stream
/// reprioritizes an open request stream.
#[test]
fn a_priority_update_reprioritizes_an_open_stream() {
    let mut session = prioritizing_server();
    open_request(&mut session, 0, &[]);
    session.take_reprioritized();

    session.on_control_bytes(&priority_update(false, 0, b"u=6")).expect("the update was refused");

    assert_eq!(session.stream(StreamID(0)).map(|stream| stream.priority()), Some(soyokaze::Priority::new(6, false)));
    assert_eq!(session.take_reprioritized(), vec![(StreamID(0), soyokaze::Priority::new(6, false))]);
}

/// RFC 9218 §7: an update for a stream not yet open is buffered and applied
/// once it opens, the most recent one overriding any other signal.
#[test]
fn an_early_priority_update_overrides_the_requests_own_field() {
    let mut session = prioritizing_server();
    session.on_control_bytes(&priority_update(false, 8, b"u=2")).expect("the update was refused");
    session.on_control_bytes(&priority_update(false, 8, b"u=0, i")).expect("the update was refused");

    open_request(&mut session, 8, &[HeaderField::new("priority", "u=7")]);
    assert_eq!(session.stream(StreamID(8)).map(|stream| stream.priority()), Some(soyokaze::Priority::new(0, true)));
}

/// RFC 9218 §7.2: an update naming a stream that is not a client-initiated
/// bidirectional one is a connection error of type H3_ID_ERROR.
#[test]
fn a_priority_update_for_a_stream_that_is_not_a_request_stream_is_refused() {
    for id in [1, 2, 3] {
        let mut session = prioritizing_server();
        assert!(session.on_control_bytes(&priority_update(false, id, b"u=1")).is_err(), "{id}");
        assert_eq!(session.closing(), Some(h3::Code::ID_ERROR), "{id}");
    }
}

/// RFC 9218 §7.2: an update for a push that was never promised is a
/// connection error of type H3_ID_ERROR; this server promises none.
#[test]
fn a_priority_update_for_an_unpromised_push_is_refused() {
    let mut session = prioritizing_server();
    assert!(session.on_control_bytes(&priority_update(true, 0, b"u=1")).is_err());
    assert_eq!(session.closing(), Some(h3::Code::ID_ERROR));
}

/// RFC 9218 §7.2: a client receiving PRIORITY_UPDATE treats it as a
/// connection error of type H3_FRAME_UNEXPECTED.
#[test]
fn a_client_refuses_a_priority_update() {
    let mut session = client();
    assert!(session.on_control_bytes(&priority_update(false, 0, b"u=1")).is_err());
    assert_eq!(session.closing(), Some(h3::Code::FRAME_UNEXPECTED));
}

/// RFC 9218 §7.2: PRIORITY_UPDATE anywhere but the client's control stream
/// is a connection error of type H3_FRAME_UNEXPECTED.
#[test]
fn a_priority_update_on_a_request_stream_is_refused() {
    let mut session = prioritizing_server();
    assert!(session.on_stream_bytes(StreamID(0), &priority_update(false, 0, b"u=1"), false).is_err());
    assert_eq!(session.closing(), Some(h3::Code::FRAME_UNEXPECTED));
}

/// RFC 9218 §4: a value that does not parse is ignored, leaving the
/// defaults, and is no error.
#[test]
fn a_priority_update_that_does_not_parse_is_ignored() {
    let mut session = prioritizing_server();
    open_request(&mut session, 0, &[HeaderField::new("priority", "u=1")]);

    session.on_control_bytes(&priority_update(false, 0, b"u=(")).expect("the update was refused");
    assert_eq!(session.closing(), None);
}

/// RFC 9218 §7: what a server holds for streams not yet open is bounded by
/// local policy; past it, updates are dropped as the hints they are rather
/// than held without end.
#[test]
fn early_priority_updates_are_bounded() {
    let mut session = prioritizing_server();
    let ceiling = session.stream_ceiling() as u64;

    for index in 0..ceiling + 16 {
        session.on_control_bytes(&priority_update(false, index * 4, b"u=1")).expect("an update was refused");
    }
    assert_eq!(session.closing(), None);
}

/// A server may override the client's signal (RFC 9218 §8).
#[test]
fn a_server_reprioritizes_a_stream_of_its_own_accord() {
    let mut session = prioritizing_server();
    open_request(&mut session, 0, &[]);
    session.take_reprioritized();

    assert!(session.prioritize(StreamID(0), soyokaze::Priority::new(2, true)));
    assert!(!session.prioritize(StreamID(40), soyokaze::Priority::new(2, true)), "a stream that is not there");
    assert_eq!(session.take_reprioritized(), vec![(StreamID(0), soyokaze::Priority::new(2, true))]);
}

// ---------------------------------------------------------- HTTP datagrams

/// RFC 9297 §2.1.1: SETTINGS_H3_DATAGRAM is 0x33, and this end announces it.
#[test]
fn h3_datagram_is_announced() {
    assert_eq!(h3::Settings::H3_DATAGRAM, 0x33);
    assert!(Settings::default().parameters().contains(&(h3::Settings::H3_DATAGRAM, 1)));
    assert!(!Settings::peer().h3_datagram, "a peer that says nothing has not allowed them");
}

/// RFC 9297 §2.1.1: any value but 0 or 1 is a connection error of type
/// H3_SETTINGS_ERROR.
#[test]
fn h3_datagram_is_a_flag() {
    let mut settings = Settings::default();
    assert!(settings.apply(h3::Settings::H3_DATAGRAM, 0).is_ok());
    assert!(settings.apply(h3::Settings::H3_DATAGRAM, 1).is_ok());
    assert!(settings.apply(h3::Settings::H3_DATAGRAM, 2).is_err());

    let mut session = H3Session::new(Role::Origin, id(), limits());
    let settings = Frame::Settings(vec![(h3::Settings::H3_DATAGRAM, 2)]).encode();
    assert!(session.on_control_bytes(&settings).is_err());
    assert_eq!(session.closing(), Some(h3::Code::SETTINGS_ERROR));
}

/// RFC 9297 §2.1: H3_DATAGRAM_ERROR is 0x33.
#[test]
fn the_datagram_error_code_is_registered() {
    assert_eq!(h3::Code::DATAGRAM_ERROR, 0x33);
}

// ------------------------------------------- HTTP datagrams on request streams

/// A wire whose peer advertised QUIC datagrams, as SETTINGS_H3_DATAGRAM of
/// 1 requires (RFC 9297 §2.1.1).
fn datagram_wire() -> Wire {
    Wire { datagram_room: Some(1200), ..Wire::default() }
}

/// An extended CONNECT for `connect-udp` (RFC 9298 §3.4), which has
/// semantics for HTTP Datagrams.
fn connect_udp_fields() -> Vec<HeaderField> {
    vec![
        HeaderField::new(":method", "CONNECT"),
        HeaderField::new(":protocol", "connect-udp"),
        HeaderField::new(":scheme", "https"),
        HeaderField::new(":authority", "example.test"),
        HeaderField::new(":path", "/.well-known/masque/udp/192.0.2.6/443/"),
        HeaderField::new("capsule-protocol", "?1"),
    ]
}

/// An HTTP/3 Datagram for request stream `stream_id` (RFC 9297 §2.1).
fn h3_datagram(stream_id: u64, payload: &[u8]) -> Vec<u8> {
    let mut datagram = BytesMut::new();
    quic::Varint::encode(&mut datagram, stream_id / 4);
    datagram.extend_from_slice(payload);
    datagram.to_vec()
}

fn open_stream(worker: &mut H3Worker, wire: &mut Wire, stream_id: u64, fields: &[HeaderField]) {
    let (block, _) = section(&mut Encoder::new(), stream_id, fields);
    worker.dispatch(wire, stream_id, &Frame::Headers(block.into()).encode(), false).expect("the request was refused");
}

/// RFC 9297 §2: a datagram associated with a request that has no semantics
/// for HTTP Datagrams — a GET — makes the receiver abort that request
/// stream with H3_DATAGRAM_ERROR, and leaves the connection alone.
#[test]
fn a_datagram_for_a_request_without_datagram_semantics_aborts_its_stream() {
    let (_connection, mut worker) = H3Connection::pair(server());
    let mut wire = datagram_wire();
    open_stream(&mut worker, &mut wire, 0, &request_fields());

    wire.datagrams.push_back(h3_datagram(0, b"x"));
    worker.drain_datagrams(&mut wire, &mut [0; 1500]).expect("the connection failed");

    assert!(wire.stopped.contains(&(0, h3::Code::DATAGRAM_ERROR)), "stream 0 was not aborted with H3_DATAGRAM_ERROR: {:?}", wire.stopped);
    assert_eq!(wire.closed, None, "a stream error, not a connection error");
}

/// RFC 9297 §2.1: a datagram for a stream not yet created may be dropped,
/// and one for an extended CONNECT stream is delivered; once the stream's
/// receiving side has closed, datagrams for it are silently dropped.
#[test]
fn datagrams_reach_an_open_extended_connect_stream_and_no_other() {
    use soyokaze::versions::h3::H3Command;

    let (_connection, mut worker) = H3Connection::pair(server());
    let mut wire = datagram_wire();

    wire.datagrams.push_back(h3_datagram(8, b"early"));
    worker.drain_datagrams(&mut wire, &mut [0; 1500]).expect("a datagram for an unopened stream failed the connection");
    assert!(wire.stopped.is_empty(), "a stream not yet created is not aborted");

    open_stream(&mut worker, &mut wire, 0, &connect_udp_fields());
    let (sink, mut datagrams) = tokio::sync::mpsc::channel(8);
    worker.execute(&mut wire, H3Command::Datagrams(StreamID(0), sink)).expect("the sink was refused");

    wire.datagrams.push_back(h3_datagram(0, b"one"));
    worker.drain_datagrams(&mut wire, &mut [0; 1500]).expect("the connection failed");
    assert_eq!(datagrams.try_recv().ok().as_deref(), Some(&b"one"[..]));

    worker.dispatch(&mut wire, 0, &[], true).expect("the end of the stream was refused");
    wire.datagrams.push_back(h3_datagram(0, b"late"));
    worker.drain_datagrams(&mut wire, &mut [0; 1500]).expect("the connection failed");
    assert!(datagrams.try_recv().is_err(), "a datagram arrived after the receiving side closed");
    assert!(wire.stopped.is_empty(), "silently dropped, not aborted");
}

/// The sink a stream's datagrams go to is let go once the stream is: on a
/// long-lived connection one held per finished tunnel would only grow.
#[test]
fn a_finished_streams_datagram_sink_is_let_go() {
    use soyokaze::versions::h3::H3Command;

    let (_connection, mut worker) = H3Connection::pair(server());
    let mut wire = datagram_wire();

    open_stream(&mut worker, &mut wire, 0, &connect_udp_fields());
    let (sink, mut first) = tokio::sync::mpsc::channel(8);
    worker.execute(&mut wire, H3Command::Datagrams(StreamID(0), sink)).expect("the sink was refused");
    worker.execute(&mut wire, H3Command::Reset(StreamID(0), h3::Code::REQUEST_CANCELLED)).expect("the reset was refused");
    assert!(matches!(first.try_recv(), Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)), "a reset stream's sink was kept");

    open_stream(&mut worker, &mut wire, 4, &connect_udp_fields());
    let (sink, mut second) = tokio::sync::mpsc::channel(8);
    let (tunnel, _reads) = tokio::sync::mpsc::channel(8);
    worker.execute(&mut wire, H3Command::Datagrams(StreamID(4), sink)).expect("the sink was refused");
    worker.execute(&mut wire, H3Command::Tunnel(StreamID(4), tunnel)).expect("the tunnel was refused");
    worker.dispatch(&mut wire, 4, &[], true).expect("the end of the stream was refused");
    worker.drain_datagrams(&mut wire, &mut [0; 1500]).expect("the connection failed");
    assert!(matches!(second.try_recv(), Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)), "a finished tunnel's sink was kept");
}

/// RFC 9297 §2.1: "HTTP/3 Datagrams MUST NOT be sent unless the
/// corresponding stream's send side is open." The peer finishing its side
/// leaves this end's open; this end finishing or resetting its side, or a
/// stream it never had, leaves nothing to send for.
#[test]
fn no_datagram_is_sent_for_a_stream_whose_send_side_is_not_open() {
    use soyokaze::versions::h3::H3Command;

    let (_connection, mut worker) = H3Connection::pair(server());
    let mut wire = datagram_wire();

    open_stream(&mut worker, &mut wire, 0, &connect_udp_fields());
    let (tunnel, _reads) = tokio::sync::mpsc::channel(8);
    worker.execute(&mut wire, H3Command::Tunnel(StreamID(0), tunnel)).expect("the tunnel was refused");
    assert_eq!(worker.send_datagram(&mut wire, StreamID(0), b"open").ok(), Some(true));

    // The peer's side ends; this end's stays open.
    worker.dispatch(&mut wire, 0, &[], true).expect("the end of the stream was refused");
    assert_eq!(worker.send_datagram(&mut wire, StreamID(0), b"half-closed").ok(), Some(true));

    // This end finishes its side.
    worker.write_data(&mut wire, 0, b"", true).expect("the end was not written");
    assert!(matches!(worker.send_datagram(&mut wire, StreamID(0), b"after the end"), Err(Error::Closed)));
    assert_eq!(wire.datagrams_sent.len(), 2, "a datagram went out after the send side closed");

    // This end resets the stream.
    open_stream(&mut worker, &mut wire, 4, &connect_udp_fields());
    assert_eq!(worker.send_datagram(&mut wire, StreamID(4), b"open").ok(), Some(true));
    worker.execute(&mut wire, H3Command::Reset(StreamID(4), h3::Code::REQUEST_CANCELLED)).expect("the reset was refused");
    assert!(matches!(worker.send_datagram(&mut wire, StreamID(4), b"after the reset"), Err(Error::Closed)));

    // A stream never opened has no send side.
    assert!(matches!(worker.send_datagram(&mut wire, StreamID(8), b"nowhere"), Err(Error::Closed)));
    assert_eq!(wire.datagrams_sent.len(), 3);
}

/// RFC 9297 §2.1.1: SETTINGS_H3_DATAGRAM of 1 says the end takes HTTP/3
/// Datagrams, which it can only do with QUIC datagrams on; an end without
/// them says 0, and sends no QUIC DATAGRAM frame, which needs the setting
/// both sent and received as 1.
#[test]
fn an_end_without_quic_datagrams_neither_announces_nor_sends_them() {
    let session = H3Session::new(Role::Origin, id(), limits()).with_datagrams(false);
    let mut control = BytesMut::from(&session.control_frame()[..]);
    let frame = Frame::parse(&mut control).expect("the SETTINGS did not parse");
    let Some(Frame::Settings(parameters)) = frame else { panic!("the control stream does not open with SETTINGS") };
    assert!(parameters.contains(&(h3::Settings::H3_DATAGRAM, 0)), "{parameters:?}");

    let mut session = H3Session::new(Role::Origin, id(), limits()).with_datagrams(false);
    let settings = Frame::Settings(Settings::default().parameters()).encode();
    session.on_control_bytes(&settings).expect("the peer settings were refused");
    let (_connection, mut worker) = H3Connection::pair(session);
    let mut wire = datagram_wire();
    open_stream(&mut worker, &mut wire, 0, &connect_udp_fields());
    assert_eq!(worker.send_datagram(&mut wire, StreamID(0), b"x").ok(), Some(false));
    assert!(wire.datagrams_sent.is_empty());

    assert!(H3Session::new(Role::Origin, id(), limits()).settings_local().h3_datagram, "on by default, as QUIC datagrams are");
}

/// RFC 9218 §11, §10: a CONNECT stream is scheduled as incremental, so its
/// tunnel shares bandwidth with the rest of its urgency, and stays so when a
/// PRIORITY_UPDATE or the server reprioritizes it, as HTTP/2 does.
#[test]
fn a_tunnel_stays_incremental_after_it_is_reprioritized() {
    let mut session = server();
    let (block, _) = section(&mut Encoder::new(), 0, &connect_fields());
    session.on_stream_bytes(StreamID(0), &Frame::Headers(block.into()).encode(), false).expect("the CONNECT was refused");
    assert!(session.take_reprioritized().iter().all(|(_, priority)| priority.incremental));

    session.on_control_bytes(&priority_update(false, 0, b"u=2")).expect("the update was refused");
    assert_eq!(session.take_reprioritized(), vec![(StreamID(0), soyokaze::Priority::new(2, true))]);

    assert!(session.prioritize(StreamID(0), soyokaze::Priority::new(5, false)));
    assert_eq!(session.take_reprioritized(), vec![(StreamID(0), soyokaze::Priority::new(5, true))]);
}

/// RFC 9204 §4.2 and RFC 9114 §4.1.2: a request stream that turns out
/// malformed once the encoder stream unblocks it is reset alone. The
/// encoder stream is critical and must not be the one stopped, and every
/// other stream the same insertions unblocked still advances.
#[test]
fn a_stream_failing_as_the_encoder_stream_unblocks_it_is_reset_alone() {
    let mut session = H3Session::new(Role::Origin, id(), Limits::default());
    session.on_control_bytes(&Frame::Settings(Settings::default().parameters()).encode()).expect("the peer settings were refused");
    let (_connection, mut worker) = H3Connection::pair(session);
    let mut wire = Wire::default();

    // Stream 8 names only dynamic entry 0 (":method: GET"), so it is
    // malformed once decoded; stream 4 is a whole request on the same entry.
    worker.dispatch(&mut wire, 8, &Frame::Headers(vec![0x02u8, 0x00, 0x80].into()).encode(), false).expect("a blocked stream was refused");
    let mut good = vec![0x02u8, 0x00, 0x80, 0xc0 | 23, 0xc1, 0x50, 0x01, b'a'];
    good.shrink_to_fit();
    worker.dispatch(&mut wire, 4, &Frame::Headers(good.into()).encode(), true).expect("a blocked stream was refused");
    assert_eq!(worker.session().blocked_count(), 2);

    let mut prefix = BytesMut::new();
    quic::Varint::encode(&mut prefix, StreamKind::QPACKEncoder.code().expect("the encoder stream has a code"));
    let mut encoder_stream = prefix.to_vec();
    encoder_stream.extend(EncoderInstruction::SetDynamicTableCapacity { capacity: 4096 }.encode());
    encoder_stream.extend(EncoderInstruction::InsertWithNameReference { from_static: true, name_index: 17, value: b"GET".to_vec() }.encode());
    wire.reads.entry(2).or_default().push_back(Ok((encoder_stream, false)));

    let mut read = vec![0u8; 65_536];
    worker.drain_reads(&mut wire, &[2], &mut read).expect("the connection failed");

    assert_eq!(wire.closed, None, "the connection goes on");
    assert!(wire.stopped.iter().all(|(stream_id, _)| *stream_id != 2), "the encoder stream was stopped: {:?}", wire.stopped);
    assert!(wire.stopped.iter().any(|(stream_id, _)| *stream_id == 8), "the malformed stream was not reset: {:?}", wire.stopped);
    assert!(worker.session().stream(StreamID(8)).is_none(), "the malformed stream's state is kept");
    assert!(worker.peer_uni(2).is_some(), "the encoder stream was forgotten");
    assert_eq!(worker.session().blocked_count(), 0, "a stream the insertion unblocked was left blocked");
}

mod stop_sending {
    //! RFC 9114 §4.1 over a real QUIC connection: a server that needs no
    //! more of a request answers it whole and asks the client to stop
    //! sending with `H3_NO_ERROR`. "Clients MUST NOT discard complete
    //! responses as a result of having their request terminated abruptly."
    //!
    //! The server here is a bare QUIC application, since doing exactly that
    //! is the point: it reads nothing of the request, sends the response in
    //! two parts with STOP_SENDING after the first, and ends the stream.

    use std::time::{Duration, Instant};

    use bytes::Bytes;

    use soyokaze::codecs::fields::HeaderField;
    use soyokaze::codecs::qpack::Encoder;
    use soyokaze::types::{Body, BodyStream, Method, Version};
    use soyokaze::versions::h3::{Frame, Settings, StreamKind};
    use soyokaze::versions::quic::{self, QUICApplication, QUICConfig, QUICConnection, QUICHandshake, QUICListener, QUICOutcome, QUICServerTLS};
    use soyokaze::{Client, ClientConfig, Identity, Request};

    /// RFC 9114 §8.1.
    const H3_NO_ERROR: u64 = 0x0100;

    /// The first request stream a client opens (RFC 9000 §2.1).
    const REQUEST: u64 = 0;

    /// What the server answers with, split where STOP_SENDING goes out.
    const FIRST: &[u8] = b"a complete ";
    const SECOND: &[u8] = b"response";

    /// A server that answers the first request at once, without reading it.
    struct EarlyStop {
        /// When the rest of the response goes out, once the first part has.
        rest_due: Option<Instant>,
        /// Whether the response has ended.
        done: bool,
    }

    impl EarlyStop {
        fn new() -> Self {
            Self { rest_due: None, done: false }
        }

        /// The DATA frame carrying `payload`.
        fn data(payload: &[u8]) -> Vec<u8> {
            Frame::Data(payload.to_vec().into()).encode().to_vec()
        }
    }

    impl QUICApplication for EarlyStop {
        fn on_conn_established(&mut self, qconn: &mut QUICConnection, _handshake: &QUICHandshake) -> QUICOutcome<()> {
            // RFC 9114 §6.2.1: the control stream, SETTINGS first.
            let mut control = bytes::BytesMut::new();
            quic::Varint::encode(&mut control, StreamKind::Control.code().expect("the control stream has a code"));
            control.extend_from_slice(&Frame::Settings(Settings::default().parameters()).encode());
            let _ = qconn.stream_send(3, &control, false);
            Ok(())
        }

        fn should_act(&self) -> bool {
            true
        }

        async fn wait_for_data(&mut self, _qconn: &mut QUICConnection) -> QUICOutcome<()> {
            match (self.rest_due, self.done) {
                (Some(due), false) => tokio::time::sleep_until(due.into()).await,
                _ => std::future::pending().await,
            }
            Ok(())
        }

        fn process_reads(&mut self, qconn: &mut QUICConnection) -> QUICOutcome<()> {
            let mut discard = vec![0u8; 65_536];
            let readable: Vec<u64> = qconn.readable().collect();
            for stream_id in readable {
                while qconn.stream_recv(stream_id, &mut discard).is_ok() {}
            }

            // The request has opened its stream: answer it.
            if self.rest_due.is_none() && qconn.stream_capacity(REQUEST).is_ok() {
                let mut encoder = Encoder::new();
                let block = encoder.encode(REQUEST, &[HeaderField::new(":status", "200")]);
                let mut head = Frame::Headers(block.into()).encode().to_vec();
                head.extend_from_slice(&Self::data(FIRST));

                let _ = qconn.stream_send(REQUEST, &head, false);
                let _ = qconn.stream_shutdown(REQUEST, quiche::Shutdown::Read, H3_NO_ERROR);
                self.rest_due = Some(Instant::now() + Duration::from_millis(300));
            }
            Ok(())
        }

        fn process_writes(&mut self, qconn: &mut QUICConnection) -> QUICOutcome<()> {
            if let Some(due) = self.rest_due
                && !self.done
                && Instant::now() >= due
            {
                let _ = qconn.stream_send(REQUEST, &Self::data(SECOND), true);
                self.done = true;
            }
            Ok(())
        }
    }

    /// A client trusting a QUIC listener on 127.0.0.1 that runs [`EarlyStop`]
    /// for its first connection, and the listener's port.
    async fn early_stop_server() -> (Client, u16) {
        let issued = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).expect("no certificate");
        let der = issued.cert.der().to_vec();
        let tls = QUICServerTLS {
            identity: Identity::new(vec![der.clone()], issued.signing_key.serialize_der()),
            ech: None,
            tls: soyokaze::tls::TLSConfig::default(),
            tickets: None,
            client_auth: None,
            identities: None,
        };

        let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("no UDP socket");
        let (mut incoming, address) = QUICListener::bind(udp, &QUICConfig::default(), &tls).expect("the listener did not bind");
        tokio::spawn(async move {
            if let Some(arrived) = incoming.recv().await {
                arrived.start(EarlyStop::new());
            }
        });

        let client = Client::new(ClientConfig { versions: vec![Version::V3_0], roots: Some(vec![der]), ..ClientConfig::default() });
        (client, address.port())
    }

    /// The response stands, and is read to its end, though the request body
    /// was still being sent — and is written to after the stop arrived.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_complete_response_survives_stop_sending_with_no_error() {
        let (client, port) = early_stop_server().await;

        let (sender, stream) = BodyStream::channel(1, None);
        sender.send(Bytes::from_static(b"the first piece")).await.expect("the body did not take its first piece");
        let request = Request::new(Method::POST, format!("https://127.0.0.1:{port}/upload")).with_body(Body::Stream(stream));

        let exchange = async {
            let mut response = client.send(request).await?;

            // More of the request after the server asked for no more: a
            // write that meets the stop must not take the response with it.
            let _ = sender.send(Bytes::from_static(b"a piece the server did not want")).await;

            let text = response.text().await?;
            Ok::<_, soyokaze::Error>((response.status_code, text))
        };

        let answered = tokio::time::timeout(Duration::from_secs(5), exchange).await.expect("the exchange did not finish");
        let (status, text) = answered.expect("the response was discarded");
        assert_eq!(status, 200);
        assert_eq!(text.as_bytes(), [FIRST, SECOND].concat(), "the response was cut short");
    }

    /// A request body whose source has nothing more to give is let go of as
    /// soon as the server stops the stream, not at the send deadline
    /// (30 minutes by default).
    #[tokio::test(flavor = "multi_thread")]
    async fn an_idle_request_body_is_let_go_once_the_server_stops_it() {
        let (client, port) = early_stop_server().await;

        let (sender, stream) = BodyStream::channel(1, None);
        sender.send(Bytes::from_static(b"the first piece")).await.expect("the body did not take its first piece");
        let request = Request::new(Method::POST, format!("https://127.0.0.1:{port}/upload")).with_body(Body::Stream(stream));

        let mut response = tokio::time::timeout(Duration::from_secs(5), client.send(request)).await.expect("no response").expect("the response was discarded");

        let deadline = Instant::now() + Duration::from_secs(2);
        while !sender.is_closed() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(sender.is_closed(), "the request body was held after the server stopped the stream");

        let text = tokio::time::timeout(Duration::from_secs(5), response.text()).await.expect("the response did not end").expect("the response was discarded");
        assert_eq!(text.as_bytes(), [FIRST, SECOND].concat(), "the response was cut short");
    }
}

// ------------------------------------------------- unknown and critical streams

/// RFC 9114 §6.2: a recipient of a unidirectional stream of unknown type
/// MUST either abort reading it or discard its data, SHOULD abort with
/// H3_STREAM_CREATION_ERROR, and MUST NOT consider it a connection error.
/// Once reading is aborted nothing more is read from it (RFC 9000 §3.5), so
/// what else arrived on it cannot fail the connection either.
#[test]
fn a_stream_of_unknown_type_is_abandoned_without_failing_the_connection() {
    let (_connection, mut worker) = H3Connection::pair(server());
    let mut wire = Wire { gone_after_stop: true, ..Wire::default() };

    // 0x21 is a reserved stream type (RFC 9114 §6.2.3), and so unknown.
    wire.reads.entry(2).or_default().extend([Ok((vec![0x21, 1, 2, 3], false)), Ok((vec![4, 5, 6], false))]);
    worker.drain_reads(&mut wire, &[2], &mut [0u8; 64]).expect("a stream of unknown type failed the connection");

    assert!(wire.stopped.contains(&(2, h3::Code::STREAM_CREATION_ERROR)), "reading was not aborted with H3_STREAM_CREATION_ERROR: {:?}", wire.stopped);
    assert_eq!(wire.closed, None, "a connection error");
    assert_eq!(worker.session().closing(), None, "a connection error was decided");
}

/// RFC 9000 §3.5 and RFC 9114 §6.2: a QUIC stream this end stopped reading
/// is gone, and reading it again finds nothing rather than failing.
#[test]
fn a_quic_stream_that_is_gone_reads_as_done() {
    use quic::StreamRead;

    let gone = StreamRead::from_quiche(2, true, Err(quiche::Error::InvalidStreamState(2))).expect("a gone peer stream failed the read");
    assert_eq!(gone, StreamRead::Done);
    let gone = StreamRead::from_quiche(0, true, Err(quiche::Error::InvalidStreamState(0))).expect("a gone request stream failed the read");
    assert_eq!(gone, StreamRead::Done);

    // A unidirectional stream this end opened has no receiving side at all.
    assert!(StreamRead::from_quiche(3, true, Err(quiche::Error::InvalidStreamState(3))).is_err());
    assert!(StreamRead::from_quiche(2, false, Err(quiche::Error::InvalidStreamState(2))).is_err());
}

/// The first write on each stream `open_streams` opened is its type, so
/// the stream of `kind` is the one whose first write is that code.
fn opened_uni(wire: &Wire, kind: StreamKind) -> u64 {
    let code = kind.code().expect("not a unidirectional kind") as u8;
    let mut seen = std::collections::HashSet::new();
    wire.sent
        .iter()
        .filter(|(stream_id, _, _)| seen.insert(*stream_id))
        .find(|(_, data, _)| data.first() == Some(&code))
        .map(|(stream_id, _, _)| *stream_id)
        .unwrap_or_else(|| panic!("no {kind:?} stream was opened"))
}

/// RFC 9114 §6.2.1 and RFC 9204 §4.2: the control stream and the QPACK
/// streams MUST NOT be closed, and their closure is a connection error of
/// type H3_CLOSED_CRITICAL_STREAM. A peer's STOP_SENDING closes the sending
/// side as surely, whether a write meets it or it is noticed first.
#[test]
fn stop_sending_on_a_critical_stream_closes_the_connection() {
    for kind in [StreamKind::Control, StreamKind::QPACKEncoder, StreamKind::QPACKDecoder] {
        let (_connection, mut worker) = H3Connection::pair(server());
        let mut wire = Wire::default();
        worker.open_streams(&mut wire).expect("the streams did not open");
        let stream_id = opened_uni(&wire, kind);

        wire.stopped_by_peer.insert(stream_id, h3::Code::NO_ERROR);
        let noticed = worker.notice_stops(&mut wire);
        assert!(matches!(noticed, Err(Error::Protocol(_))), "{kind:?}: {noticed:?}");
        assert_eq!(worker.session().closing(), Some(h3::Code::CLOSED_CRITICAL_STREAM), "{kind:?}");

        let (_connection, mut worker) = H3Connection::pair(server());
        let mut wire = Wire::default();
        worker.open_streams(&mut wire).expect("the streams did not open");
        let stream_id = opened_uni(&wire, kind);

        wire.stopped_by_peer.insert(stream_id, h3::Code::REQUEST_CANCELLED);
        let written = worker.write(&mut wire, stream_id, b"x", false);
        assert!(matches!(written, Err(Error::Protocol(_))), "{kind:?}: {written:?}");
        assert_eq!(worker.session().closing(), Some(h3::Code::CLOSED_CRITICAL_STREAM), "{kind:?}");
    }
}

/// A STOP_SENDING on a request stream is that stream's alone.
#[test]
fn stop_sending_on_a_request_stream_leaves_the_connection() {
    let (_connection, mut worker) = H3Connection::pair(server());
    let mut wire = Wire::default();
    worker.open_streams(&mut wire).expect("the streams did not open");
    open_stream(&mut worker, &mut wire, 0, &request_fields());

    wire.stopped_by_peer.insert(0, h3::Code::REQUEST_CANCELLED);
    worker.write(&mut wire, 0, b"x", false).expect("a stopped request stream failed the connection");
    worker.notice_stops(&mut wire).expect("a stopped request stream failed the connection");
    assert_eq!(worker.session().closing(), None);
}

// ------------------------------------------------------------------ GOAWAY

/// RFC 9114 §5.2: once a client has received GOAWAY it MUST NOT send new
/// requests on the connection. No request stream is opened for one, and
/// nothing goes out on the network.
#[tokio::test]
async fn a_client_opens_no_request_after_goaway() {
    use soyokaze::versions::h3::H3Command;

    let mut session = client();
    assert_eq!(session.open_request().ok(), Some(StreamID(0)), "a request may be opened before GOAWAY");

    session.on_control_bytes(&Frame::GoAway { id: 4 }.encode()).expect("the GOAWAY was refused");
    assert!(
        matches!(session.open_request(), Err(Error::Stream { code: h3::Code::REQUEST_REJECTED, .. })),
        "RFC 9114 §5.2: not sent, so safe to send elsewhere"
    );

    let (connection, mut worker) = H3Connection::pair(session);
    let mut wire = Wire::default();

    let (reply, mut opened) = tokio::sync::oneshot::channel();
    worker.execute(&mut wire, H3Command::Open(reply)).expect("the refusal failed the connection");
    assert!(matches!(opened.try_recv(), Ok(Err(Error::Stream { code: h3::Code::REQUEST_REJECTED, .. }))));

    let request = Message::request(Method::GET, "/", Version::V3_0);
    worker.execute(&mut wire, H3Command::Send(request)).expect("the refusal failed the connection");
    assert!(wire.sent.iter().all(|(stream_id, _, _)| !quic::QUICStreamID::is_bidi(*stream_id)), "a request went out after GOAWAY: {:?}", wire.sent);

    assert!(matches!(connection.open().await, Err(Error::Stream { code: h3::Code::REQUEST_REJECTED, .. })), "the handle opened a stream after GOAWAY");
}

// ---------------------------------------------------------------- MAX_PUSH_ID

/// RFC 9114 §7.2.7: a MAX_PUSH_ID frame cannot reduce the maximum push ID;
/// one smaller than received before is a connection error of type
/// H3_ID_ERROR. The same value again, or a larger one, is not.
#[test]
fn a_shrinking_max_push_id_is_an_id_error() {
    let mut session = server();

    session.on_control_bytes(&Frame::MaxPushID { push_id: 8 }.encode()).expect("MAX_PUSH_ID was refused");
    session.on_control_bytes(&Frame::MaxPushID { push_id: 8 }.encode()).expect("the same MAX_PUSH_ID is no reduction");
    session.on_control_bytes(&Frame::MaxPushID { push_id: 9 }.encode()).expect("a larger MAX_PUSH_ID was refused");
    assert_eq!(session.closing(), None);

    assert!(session.on_control_bytes(&Frame::MaxPushID { push_id: 3 }.encode()).is_err(), "a smaller MAX_PUSH_ID was accepted");
    assert_eq!(session.closing(), Some(h3::Code::ID_ERROR));
}

// ---------------------------------------------------------------- greasing

/// The parameters a session's SETTINGS frame carries.
fn sent_settings(session: &H3Session) -> Vec<(u64, u64)> {
    let mut control = BytesMut::from(&session.control_frame()[..]);
    match Frame::parse(&mut control) {
        Ok(Some(Frame::Settings(parameters))) => parameters,
        other => panic!("the control stream does not open with SETTINGS: {other:?}"),
    }
}

/// RFC 9114 §7.2.4.1: identifiers of the form 0x1f * N + 0x21 are reserved
/// to exercise the requirement that unknown identifiers be ignored.
#[test]
fn reserved_setting_identifiers_follow_the_formula() {
    assert_eq!(Settings::grease(0), 0x21);
    assert_eq!(Settings::grease(1), 0x40);
    assert_eq!(Settings::grease(2), 0x5f);
    assert_eq!(Settings::grease(u32::MAX), 0x1f * u64::from(u32::MAX) + 0x21);
    assert!(Settings::grease(u32::MAX) < 1 << 62, "every reserved identifier must fit a QUIC integer");

    for n in [0u32, 1, 2, 1000, u32::MAX] {
        assert!(Settings::is_grease(Settings::grease(n)));
    }
    for id in [0x00u64, 0x01, 0x06, 0x07, 0x08, 0x20, 0x22, 0x33, 0x3f, 0x41] {
        assert!(!Settings::is_grease(id), "{id:#x} is not reserved for greasing");
    }
}

/// RFC 9114 §7.2.4.1: endpoints SHOULD include at least one reserved
/// setting in their SETTINGS frame; this end does so unless told not to,
/// and none of the settings it gives meaning to is one.
#[test]
fn settings_carry_a_reserved_setting_unless_told_not_to() {
    let session = H3Session::new(Role::Origin, id(), limits());
    let reserved = sent_settings(&session).iter().filter(|(id, _)| Settings::is_grease(*id)).count();
    assert_eq!(reserved, 1, "{:?}", sent_settings(&session));
    assert!(Settings::default().parameters().iter().all(|(id, _)| !Settings::is_grease(*id)));

    let client = H3Session::new(Role::UserAgent, id(), limits());
    assert!(sent_settings(&client).iter().any(|(id, _)| Settings::is_grease(*id)), "a client SHOULD grease too");

    let quiet = H3Session::new(Role::Origin, id(), Limits { grease: false, ..limits() });
    assert!(sent_settings(&quiet).iter().all(|(id, _)| !Settings::is_grease(*id)));
    assert_eq!(
        sent_settings(&quiet),
        Settings {
            max_field_section_size: Some(limits().max_headers_size),
            qpack_blocked_streams: u64::from(limits().max_blocked_streams),
            ..Settings::default()
        }
        .parameters()
    );
}

/// RFC 9114 §7.2.4.1: endpoints MUST NOT consider reserved settings to have
/// any meaning upon receipt.
#[test]
fn a_reserved_setting_received_means_nothing() {
    let mut session = H3Session::new(Role::Origin, id(), limits());
    let mut parameters = Settings::default().parameters();
    parameters.push((Settings::grease(12_345), 0xdead_beef));
    session.on_control_bytes(&Frame::Settings(parameters).encode()).expect("a reserved setting was refused");

    let mut plain = H3Session::new(Role::Origin, id(), limits());
    plain.on_control_bytes(&Frame::Settings(Settings::default().parameters()).encode()).expect("the settings were refused");
    assert_eq!(session.settings_remote(), plain.settings_remote());
}

// -------------------------------------------------------- HTTP/3 Datagrams

/// RFC 9297 §2.1.1 asks nothing of a peer that sends SETTINGS_H3_DATAGRAM
/// of 1 without the QUIC max_datagram_frame_size transport parameter: the
/// connection goes on, and HTTP/3 Datagrams are only unavailable, since
/// QUIC DATAGRAM frames cannot be sent (RFC 9221 §3).
#[test]
fn h3_datagram_without_quic_datagrams_is_not_a_connection_error() {
    let (_connection, mut worker) = H3Connection::pair(server());
    let mut wire = Wire::default();
    assert!(worker.session().settings_remote().is_some_and(|settings| settings.h3_datagram), "the peer must have said 1");

    open_stream(&mut worker, &mut wire, 0, &connect_udp_fields());
    worker.drain_datagrams(&mut wire, &mut [0; 1500]).expect("the connection failed");
    assert_eq!(worker.session().closing(), None);
    assert_eq!(wire.closed, None);

    assert_eq!(worker.send_datagram(&mut wire, StreamID(0), b"x").ok(), Some(false), "a datagram was queued with no QUIC datagrams");
    assert!(wire.datagrams_sent.is_empty());
}

// ------------------------------------------------------ buffering and reads

/// What `max_connection_buffer_size` bounds includes a complete message's
/// body handed to the connection handle and not yet taken by the caller,
/// so a caller that stops receiving cannot have the connection hold more.
#[tokio::test]
async fn a_body_handed_over_counts_until_it_is_taken() {
    let (connection, mut worker) = H3Connection::pair(server());
    let mut wire = Wire::default();

    let (block, _) = section(&mut Encoder::new(), 0, &[request_fields(), vec![length("12")]].concat());
    let mut request = Frame::Headers(block.into()).encode().to_vec();
    request.extend_from_slice(&Frame::Data(b"twelve octet".to_vec().into()).encode());
    wire.reads.entry(0).or_default().push_back(Ok((request, true)));

    let before = worker.session().buffered();
    worker.drain_reads(&mut wire, &[0], &mut [0u8; 4096]).expect("the request was refused");
    worker.deliver_ready();
    assert!(worker.session().buffered() >= before + 12, "a body handed over and not taken was not counted");

    let message = connection.receive_message().await.expect("the request did not arrive");
    assert_eq!(message.body, Some(Body::Data(bytes::Bytes::from_static(b"twelve octet"))));
    assert_eq!(worker.session().buffered(), before, "a body taken was still counted");
}

/// A request whose octets arrive over several reads is assembled the same
/// whichever way each read reaches its stream.
#[tokio::test]
async fn a_request_read_in_pieces_arrives_whole() {
    let (connection, mut worker) = H3Connection::pair(server());
    let mut wire = Wire::default();

    let (block, _) = section(&mut Encoder::new(), 0, &request_fields());
    let mut request = Frame::Headers(block.into()).encode().to_vec();
    request.extend_from_slice(&Frame::Data(b"hello ".to_vec().into()).encode());
    request.extend_from_slice(&Frame::Data(b"world".to_vec().into()).encode());

    let pieces: Vec<Vec<u8>> = request.chunks(5).map(<[u8]>::to_vec).collect();
    let last = pieces.len() - 1;
    for (index, piece) in pieces.into_iter().enumerate() {
        wire.reads.entry(0).or_default().push_back(Ok((piece, index == last)));
    }

    worker.drain_reads(&mut wire, &[0], &mut [0u8; 4096]).expect("the request was refused");
    worker.deliver_ready();

    let mut message = connection.receive_message().await.expect("the request did not arrive");
    message.collect_body(1 << 20).await.expect("the body did not arrive");
    assert_eq!(message.body, Some(Body::Data(bytes::Bytes::from_static(b"hello world"))));
}

/// RFC 9110 §6.4.1 and RFC 9114 §4.1.2. Metadata can describe a
/// representation, but the response itself has no content.
#[test]
fn a_bodyless_response_refuses_nonempty_data() {
    for (method, status) in [(Method::HEAD, "200"), (Method::GET, "304"), (Method::GET, "204")] {
        let (mut session, stream) = asking(method);
        let (block, _) = section(&mut Encoder::new(), stream.0, &[HeaderField::new(":status", status)]);
        session.on_stream_bytes(stream, &Frame::Headers(block.into()).encode(), false).unwrap();
        session.on_stream_bytes(stream, &[0, 0], false).unwrap();
        let result = session.on_stream_bytes(stream, &[0, 1, b'x'], true);
        assert!(malformed(&result), "{method:?} {status}: {result:?}");
        assert!(session.take_ready().is_none());
    }
}

#[tokio::test]
async fn a_piece_past_the_limit_never_reaches_an_active_reader() {
    let stream = StreamID(0);
    for (declared, code) in [(true, h3::Code::MESSAGE_ERROR), (false, h3::Code::EXCESSIVE_LOAD)] {
        let mut fields = request_fields();
        let mut limits = limits();
        if declared {
            fields.push(length("3"));
        } else {
            limits.max_message_body_size = 3;
        }
        let mut session = H3Session::new(Role::Origin, id(), limits);
        let (block, _) = section(&mut Encoder::new(), 0, &fields);
        session.on_stream_bytes(stream, &Frame::Headers(block.into()).encode(), false).unwrap();
        session.deliver();
        let Some(Body::Stream(body)) = session.take_ready().unwrap().body else { panic!("expected a stream") };
        let mut reader = body.into_incoming().unwrap();
        session.on_stream_bytes(stream, &[0, 3, b'a', b'b', b'c'], false).unwrap();
        let error = session.on_stream_bytes(stream, &[0, 1, b'd'], true).unwrap_err();
        session.fail_body(stream, &error);
        assert_eq!(reader.progress().received(), 3);
        assert_eq!(reader.next().await.unwrap().unwrap(), &b"abc"[..]);
        assert!(matches!(reader.next().await, Some(Err(Error::Stream { code: got, .. })) if got == code));
        assert!(reader.next().await.is_none());
    }
}

#[test]
fn the_message_limit_counts_field_blocks_and_data_across_reads() {
    let (block, _) = section(&mut Encoder::new(), 0, &request_fields());
    let limit = block.len() as u64 + 32;
    let mut session = H3Session::new(Role::Origin, id(), Limits { max_message_size: limit, ..limits() });
    let stream = StreamID(0);
    session.on_stream_bytes(stream, &Frame::Headers(block.into()).encode(), false).unwrap();
    for _ in 0..32 {
        session.on_stream_bytes(stream, &[0, 1, 42], false).unwrap();
    }
    let result = session.on_stream_bytes(stream, &[0, 1, 42], true);
    assert!(matches!(result, Err(Error::Stream { code, .. }) if code == h3::Code::EXCESSIVE_LOAD), "{result:?}");
    assert!(session.take_ready().is_none());
}

#[tokio::test]
async fn queued_body_octets_count_even_after_the_stream_is_gone() {
    for finish in [false, true] {
        let (mut session, result) = sent_with(&[], b"", false);
        result.unwrap();
        let stream = StreamID(0);
        session.deliver();
        let mut message = session.take_ready().unwrap();
        session.on_stream_bytes(stream, &[0, 2, 1, 2], false).unwrap();
        assert_eq!(session.buffered(), 2);
        session.on_stream_bytes(stream, &[0, 1, 3], finish).unwrap();
        session.forget(stream);
        assert_eq!(session.buffered(), 3);
        assert_eq!(message.next_body_piece().await.unwrap().unwrap(), &[1, 2][..]);
        assert_eq!(session.buffered(), 1);
        drop(message);
        assert_eq!(session.buffered(), 0);
    }
}

#[test]
fn a_blocked_field_section_counts_once_until_the_decoder_catches_up() {
    let mut encoder = permitted();
    let mut fields = request_fields();
    fields.push(HeaderField::new("x-example", "value"));
    let (_, instructions) = section(&mut encoder, 0, &fields);
    encoder.on_decoder_instruction(DecoderInstruction::InsertCountIncrement { increment: encoder.dynamic_table().inserted_count() }).unwrap();
    let (block, _) = section(&mut encoder, 4, &fields);
    let limit = block.len() as u64;
    let mut session = H3Session::new(Role::Origin, id(), Limits { max_message_size: limit, ..limits() });
    session.on_control_bytes(&Frame::Settings(Settings::default().parameters()).encode()).unwrap();
    session.on_stream_bytes(StreamID(4), &Frame::Headers(block.into()).encode(), true).unwrap();
    assert_eq!(session.blocked_count(), 1);
    assert_eq!(session.buffered(), limit);
    session.on_encoder_bytes(&instructions).unwrap();
    assert_eq!(session.buffered(), 0);
    assert!(session.take_ready().is_some());
}

#[test]
fn the_message_limit_is_independent_of_read_boundaries_and_includes_trailers() {
    let mut encoder = Encoder::new();
    let (head, _) = section(&mut encoder, 0, &request_fields());
    let (trailers, _) = section(&mut encoder, 0, &[HeaderField::new("x-end", "yes")]);
    let size = (head.len() + 3 + trailers.len()) as u64;
    let mut wire = Frame::Headers(head.into()).encode();
    wire.extend_from_slice(&[0, 3, b'a', b'b', b'c']);
    wire.extend_from_slice(&Frame::Headers(trailers.into()).encode());
    for split in 0..=wire.len() {
        for limit in [size - 1, size] {
            let mut session = H3Session::new(Role::Origin, id(), Limits { max_message_size: limit, ..limits() });
            let result = session.on_stream_bytes(StreamID(0), &wire[..split], false).and_then(|()| session.on_stream_bytes(StreamID(0), &wire[split..], true));
            if limit == size {
                result.unwrap();
                let message = session.take_ready().unwrap();
                assert_eq!(message.trailers.unwrap().get("x-end"), Some("yes"));
                assert_eq!(message.body.unwrap().inline().unwrap(), &b"abc"[..]);
            } else {
                assert!(matches!(result, Err(Error::Stream { code, .. }) if code == h3::Code::EXCESSIVE_LOAD), "split at {split}");
                assert!(session.take_ready().is_none());
            }
        }
    }
}

// ------------------------------------------------------- the life of a stream

/// A worker reading `octets` of a stream, as one read pass would.
fn arrive(worker: &mut H3Worker, wire: &mut Wire, stream_id: u64, octets: Vec<u8>, fin: bool) {
    wire.reads.entry(stream_id).or_default().push_back(Ok((octets, fin)));
    let mut read = vec![0u8; 65_536];
    worker.drain_reads(wire, &[stream_id], &mut read).expect("the connection failed");
    worker.deliver_ready();
}

fn request_wire() -> Vec<u8> {
    let (block, _) = section(&mut Encoder::new(), 0, &request_fields());
    Frame::Headers(block.into()).encode()
}

/// Runs what the handles asked for, taking whatever they have queued.
async fn run(worker: &mut H3Worker, wire: &mut Wire) {
    tokio::task::yield_now().await;
    worker.run_commands(wire).expect("a command failed the connection");
}

fn get(target: &str) -> Message {
    let mut request = Message::request(Method::GET, target.to_owned(), Version::V3_0);
    request.headers.set("host", "example.test");
    request
}

/// RFC 9114 §5.2: a server closing refuses every request it did not process,
/// in whatever order the streams are found, and keeps none of them, or it
/// would wait on them for as long as the peer stayed.
#[test]
fn every_request_past_a_goaway_is_let_go() {
    let mut worker = worker();
    let mut wire = Wire::default();
    for stream_id in (0..40).map(|number| number * 4) {
        arrive(&mut worker, &mut wire, stream_id, request_wire(), true);
    }

    for stream_id in [36, 8, 152, 0, 40].into_iter().chain((0..40).map(|number| number * 4)) {
        worker.reject(&mut wire, stream_id).expect("the streams were refused as a flood");
    }
    assert_eq!(worker.session().stream_count(), 0);
}

/// Resetting a stream fails the request waiting on it, as
/// [`H3Connection::reset`] says.
#[tokio::test]
async fn a_reset_fails_the_request_waiting_on_the_stream() {
    let (connection, mut worker) = H3Connection::pair(client());
    let mut wire = Wire::default();

    let requesting = connection.clone();
    let asked = tokio::spawn(async move { requesting.request(get("/")).await });
    run(&mut worker, &mut wire).await;

    connection.reset(StreamID(0), h3::Code::REQUEST_CANCELLED).await;
    run(&mut worker, &mut wire).await;

    let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), asked).await.expect("the request still waits").unwrap();
    assert!(matches!(outcome, Err(Error::Stream { id: StreamID(0), .. })), "{outcome:?}");
}

/// RFC 9114 §4.1.1: a client that no longer wants a response cancels the
/// request, in both directions. One whose caller stopped waiting is one.
#[tokio::test]
async fn a_request_nobody_waits_for_is_cancelled() {
    let (connection, mut worker) = H3Connection::pair(client());
    let mut wire = Wire::default();

    let requesting = connection.clone();
    let asked = tokio::spawn(async move { requesting.request(get("/")).await });
    run(&mut worker, &mut wire).await;
    assert_eq!(worker.session().stream_count(), 1);

    asked.abort();
    let _ = asked.await;
    run(&mut worker, &mut wire).await;

    assert_eq!(wire.resets, [(0, h3::Code::REQUEST_CANCELLED)]);
    assert_eq!(wire.stopped, [(0, h3::Code::REQUEST_CANCELLED)]);
    assert_eq!(worker.session().stream_count(), 0);

    // Given up before it was sent at all: nothing of it is.
    let sent = wire.sent.len();
    let requesting = connection.clone();
    let asked = tokio::spawn(async move { requesting.request(get("/")).await });
    tokio::task::yield_now().await;
    asked.abort();
    let _ = asked.await;
    worker.run_commands(&mut wire).unwrap();
    assert_eq!(wire.sent.len(), sent, "a request nobody waited for was sent");
}

/// A response whose body is let go of is one the client no longer wants
/// (RFC 9114 §4.1.1), so the server is not left to send the rest of it.
#[tokio::test]
async fn letting_go_of_a_response_body_cancels_the_request() {
    let (connection, mut worker) = H3Connection::pair(client());
    let mut wire = Wire::default();

    let asked = tokio::spawn(async move { connection.request(get("/")).await });
    run(&mut worker, &mut wire).await;
    arrive(&mut worker, &mut wire, 0, response_wire(&[], b"part"), false);

    drop(asked.await.unwrap().expect("no response"));
    worker.take_marked(&mut wire);
    assert_eq!(wire.stopped, [(0, h3::Code::REQUEST_CANCELLED)]);
    assert_eq!(worker.session().stream_count(), 0);
}

/// RFC 9114 §4.1: a server that has sent its response without needing the
/// rest of the request MAY ask the client to stop sending it, with
/// H3_NO_ERROR — and not before the response is complete.
#[tokio::test]
async fn an_unread_request_body_is_stopped_once_the_response_is_complete() {
    use soyokaze::versions::h3::H3Command;

    let (connection, mut worker) = H3Connection::pair(server());
    let mut wire = Wire::default();
    arrive(&mut worker, &mut wire, 0, request_wire(), false);

    drop(connection.receive_message().await.expect("no request"));
    worker.take_marked(&mut wire);
    assert!(wire.stopped.is_empty(), "the client was stopped before it was answered");

    let mut response = Message::response(204, Version::V3_0);
    response.stream_id = Some(StreamID(0));
    worker.execute(&mut wire, H3Command::Send(response)).unwrap();

    assert_eq!(wire.stopped, [(0, h3::Code::NO_ERROR)]);
    assert!(wire.resets.is_empty(), "the response was reset with it");
    assert_eq!(worker.session().stream_count(), 0);
}

/// RFC 9114 §5.2: requests at or above the identifier in a server's GOAWAY
/// were not processed, and may be retried; those below it still may be.
#[tokio::test]
async fn a_goaway_fails_the_requests_it_left_unprocessed() {
    let (connection, mut worker) = H3Connection::pair(client());
    let mut wire = Wire::default();

    let mut asked = Vec::new();
    for target in ["/first", "/second"] {
        let connection = connection.clone();
        asked.push(tokio::spawn(async move { connection.request(get(target)).await }));
        run(&mut worker, &mut wire).await;
    }

    worker.feed_uni_kind(&mut wire, StreamKind::Control, &Frame::GoAway { id: 4 }.encode()).unwrap();

    let second = tokio::time::timeout(std::time::Duration::from_secs(5), asked.remove(1)).await.expect("the request still waits").unwrap();
    assert!(matches!(second, Err(Error::Stream { id: StreamID(4), code, .. }) if code == h3::Code::REQUEST_REJECTED), "{second:?}");
    assert_eq!(worker.session().stream_count(), 1, "a request the server may still answer was given up");
}

/// RFC 9114 §4.1 allows any number of interim responses, each of which costs
/// this end work and advances nothing, so they draw on a budget that what
/// does advance a stream buys back.
#[test]
fn interim_responses_are_bounded_by_what_advances_a_stream() {
    let (block, _) = section(&mut Encoder::new(), 0, &[HeaderField::new(":status", "103")]);
    let interim = Frame::Headers(block.into()).encode();

    let mut session = H3Session::new(Role::UserAgent, id(), Limits { max_idle_frames: 5, ..limits() });
    let stream_id = session.open();
    session.encode_message(stream_id, &mut get("/")).unwrap();
    for _ in 0..5 {
        session.on_stream_bytes(stream_id, &interim, false).expect("an interim response within the budget was refused");
    }
    let refused = session.on_stream_bytes(stream_id, &interim, false);
    assert!(matches!(refused, Err(Error::Limit(_))), "{refused:?}");

    // One interim response to every final one, for as long as it likes.
    let mut session = H3Session::new(Role::UserAgent, id(), Limits { max_idle_frames: 5, ..limits() });
    for _ in 0..100 {
        let stream_id = session.open();
        session.encode_message(stream_id, &mut get("/")).unwrap();
        session.on_stream_bytes(stream_id, &interim, false).expect("early hints on every response were refused");
        session.on_stream_bytes(stream_id, &response_wire(&[], b""), true).unwrap();
    }
}

/// What a tunnel's reader has not taken counts against the connection's
/// buffer like any other unread data, and the stream is read no further
/// than it may hold, so QUIC's flow control slows the peer (RFC 9000 §4.1).
#[tokio::test]
async fn a_tunnel_nobody_reads_is_counted_and_not_read_on() {
    use tokio::io::AsyncReadExt;

    let session = H3Session::new(Role::Origin, id(), Limits { stream_chunk_size: 1000, ..limits() });
    let (connection, mut worker) = H3Connection::pair(session);
    let mut wire = Wire::default();
    let (block, _) = section(&mut Encoder::new(), 0, &connect_fields());
    arrive(&mut worker, &mut wire, 0, Frame::Headers(block.into()).encode(), false);

    let mut tunnel = connection.tunnel(StreamID(0)).unwrap();
    run(&mut worker, &mut wire).await;

    let piece = Frame::Data(vec![7u8; 1000].into()).encode();
    wire.reads.insert(0, std::iter::repeat_with(|| Ok((piece.clone(), false))).take(10).collect());
    let mut read = vec![0u8; 65_536];
    worker.drain_reads(&mut wire, &[0], &mut read).unwrap();

    assert_eq!(wire.reads[&0].len(), 8, "the stream was read past what its reader may leave waiting");
    assert_eq!(worker.session().buffered(), 2000);

    let mut taken = [0u8; 1000];
    tunnel.read_exact(&mut taken).await.unwrap();
    assert_eq!(worker.session().buffered(), 1000);
    drop(tunnel);
    assert_eq!(worker.session().buffered(), 0, "octets nobody will read still count");
}

/// A backlog of nothing would never carry anything; it is read as one.
#[test]
fn a_tunnel_backlog_of_zero_is_read_as_one() {
    let (connection, _worker) = H3Connection::pair(H3Session::new(Role::Origin, id(), Limits { tunnel_backlog: 0, ..limits() }));
    assert!(connection.tunnel(StreamID(0)).is_ok());
}

/// RFC 9114 §4.1.2: a body that runs past its Content-Length is malformed.
/// Its reader is told that, not merely that the connection has gone.
#[tokio::test]
async fn a_bodys_reader_learns_why_its_stream_was_refused() {
    let (connection, mut worker) = H3Connection::pair(server());
    let mut wire = Wire::default();
    let mut fields = request_fields();
    fields.push(HeaderField::new("content-length", "3"));
    let (block, _) = section(&mut Encoder::new(), 0, &fields);
    arrive(&mut worker, &mut wire, 0, Frame::Headers(block.into()).encode(), false);
    let mut request = connection.receive_message().await.unwrap();

    arrive(&mut worker, &mut wire, 0, Frame::Data(b"four".to_vec().into()).encode(), false);
    let refused = request.next_body_piece().await;
    assert!(matches!(refused, Err(Error::Stream { code, .. }) if code == h3::Code::MESSAGE_ERROR), "{refused:?}");
}

/// RFC 9114 §4.2.2: a section past the peer's
/// SETTINGS_MAX_FIELD_SECTION_SIZE should not be sent. A message refused for
/// its trailers is refused before its header section is encoded, or the
/// QPACK encoder would wait on a section never sent (RFC 9204 §2.1.1).
#[test]
fn trailers_the_peer_would_refuse_leave_the_compression_state_alone() {
    let mut session = H3Session::new(Role::Origin, id(), limits());
    session.on_control_bytes(&Frame::Settings(Settings { max_field_section_size: Some(200), ..Settings::default() }.parameters()).encode()).unwrap();

    let answer = |stream_id: StreamID| {
        let mut response = Message::response(200, Version::V3_0);
        response.stream_id = Some(stream_id);
        response.headers.set("x-kept", "in the table");
        response
    };
    requested(&mut session, StreamID(0), "GET");
    session.encode_message(StreamID(0), &mut answer(StreamID(0))).unwrap();
    session.on_decoder_bytes(&DecoderInstruction::InsertCountIncrement { increment: 1 }.encode()).unwrap();

    requested(&mut session, StreamID(4), "GET");
    let mut refused = answer(StreamID(4));
    let mut trailers = Headers::new();
    trailers.set("x-large", "x".repeat(500));
    refused.trailers = Some(trailers);
    refused.body = Some(Body::Data(bytes::Bytes::from_static(b"body")));
    let mut out = BytesMut::new();
    assert!(session.encode_message_into(StreamID(4), &mut refused, &mut out).is_err());
    assert!(out.is_empty());
    assert_eq!(session.encoder().outstanding(), 0, "a section never sent is waited on");
}

/// A stream that finishes gives one back to the budget for those that end
/// early, so a connection that serves more than it has cancelled goes on.
#[test]
fn finished_streams_buy_back_premature_resets() {
    let (_connection, mut worker) = H3Connection::pair(H3Session::new(Role::Origin, id(), Limits { max_premature_resets: 2, ..limits() }));
    let mut wire = Wire::default();
    let mut read = vec![0u8; 65_536];

    for round in 0..20u64 {
        let (cancelled, served) = (round * 8, round * 8 + 4);

        arrive(&mut worker, &mut wire, cancelled, request_wire(), false);
        wire.reads.insert(cancelled, [Err(h3::Code::REQUEST_CANCELLED)].into());
        worker.drain_reads(&mut wire, &[cancelled], &mut read).expect("a client that cancels now and then was cut off");

        arrive(&mut worker, &mut wire, served, request_wire(), true);
        let mut response = Message::response(204, Version::V3_0);
        response.stream_id = Some(StreamID(served));
        worker.execute(&mut wire, h3::H3Command::Send(response)).unwrap();
    }
}

/// RFC 9114 §4.1: a server sends one final response on a stream. A second
/// is the caller's mistake, and nothing of it follows the first.
#[tokio::test]
async fn a_second_final_response_is_refused() {
    let (connection, mut worker) = H3Connection::pair(server());
    let mut wire = Wire::default();
    arrive(&mut worker, &mut wire, 0, request_wire(), false);
    connection.receive_message().await.unwrap();

    for status in [103, 200, 200] {
        let mut response = Message::response(status, Version::V3_0);
        response.stream_id = Some(StreamID(0));
        worker.execute(&mut wire, h3::H3Command::Send(response)).unwrap();
    }

    assert_eq!(wire.sent.iter().filter(|(stream_id, ..)| *stream_id == 0).count(), 2);
    assert!(matches!(connection.receive_message().await, Err(Error::Stream { id: StreamID(0), .. })));
}

/// RFC 9000 §10.2: nothing but the close is sent once a connection closes, so
/// a server waits for its responses to be acknowledged first — but not for a
/// peer that takes nothing.
#[tokio::test]
async fn a_close_waits_for_what_was_sent_to_be_acknowledged() {
    for patience in [30.0, 0.05] {
        let (_connection, mut worker) = H3Connection::pair(H3Session::new(Role::Origin, id(), Limits { write_timeout: patience, ..limits() }));
        let mut wire = Wire::default();
        wire.unacknowledged.insert(0);
        arrive(&mut worker, &mut wire, 0, request_wire(), true);

        worker.execute(&mut wire, h3::H3Command::Close).unwrap();
        let mut response = Message::response(200, Version::V3_0);
        response.stream_id = Some(StreamID(0));
        worker.execute(&mut wire, h3::H3Command::Send(response)).unwrap();
        worker.wind_down(&mut wire);
        assert_eq!(wire.closed, None, "the connection closed over a response still on its way");

        match patience > 1.0 {
            true => wire.unacknowledged.clear(),
            false => tokio::time::sleep(std::time::Duration::from_millis(80)).await,
        }
        worker.wind_down(&mut wire);
        assert_eq!(wire.closed, Some(h3::Code::NO_ERROR));
    }
}

/// RFC 9000 §2.1: opening a stream opens every lower one of its kind, and
/// each counts against MAX_STREAMS (§4.6) until it closes. A stream given up
/// before anything went out on it is opened for a reset to close.
#[tokio::test]
async fn a_stream_given_up_unsent_is_still_closed() {
    let (connection, mut worker) = H3Connection::pair(client());
    let mut wire = Wire { blocked: true, ..Wire::default() };

    let asked = tokio::spawn(async move { connection.request(get("/")).await });
    run(&mut worker, &mut wire).await;
    asked.abort();
    let _ = asked.await;
    run(&mut worker, &mut wire).await;
    assert!(wire.resets.is_empty(), "a stream the peer has not allowed was reset");

    wire.blocked = false;
    worker.session_mut().open();
    worker.reset_stream(&mut wire, 4, &Error::stream(StreamID(4), h3::Code::REQUEST_CANCELLED, "given up"));
    assert_eq!(wire.sent, [(0, vec![], false), (4, vec![], false)]);
    assert_eq!(wire.resets, [(0, h3::Code::REQUEST_CANCELLED), (4, h3::Code::REQUEST_CANCELLED)]);
}

/// RFC 9114 §4.1.1: a client cancels a request it has sent whole by aborting
/// the reading of its response, and the STOP_SENDING may arrive with the
/// request or ahead of it. Nothing was processed, so nothing is; and a peer
/// that does it over and over is cut off as one that resets streams is
/// (CVE-2023-44487).
#[tokio::test]
async fn a_request_cancelled_before_it_was_read_is_never_handed_over() {
    let limits = Limits { max_premature_resets: 3, ..limits() };
    let (connection, mut worker) = H3Connection::pair(H3Session::new(Role::Origin, id(), limits));
    let mut wire = Wire::default();

    for stream_id in [0, 4, 8] {
        wire.stopped_by_peer.insert(stream_id, h3::Code::REQUEST_CANCELLED);
        arrive(&mut worker, &mut wire, stream_id, request_wire(), true);
    }
    assert!(told(&connection).await.is_none(), "a cancelled request was handed over");
    assert_eq!(wire.stopped, [0, 4, 8].map(|stream_id| (stream_id, h3::Code::REQUEST_REJECTED)));
    assert!(wire.resets.is_empty(), "RFC 9000 §13.3: QUIC reset the stream already, and that may not change");
    assert_eq!(worker.session().stream_count(), 0);

    arrive(&mut worker, &mut wire, 12, request_wire(), true);
    assert!(matches!(told(&connection).await, Some(Ok(_))), "the next request was not served");

    wire.stopped_by_peer.insert(16, h3::Code::REQUEST_CANCELLED);
    wire.reads.entry(16).or_default().push_back(Ok((request_wire(), true)));
    assert!(worker.drain_reads(&mut wire, &[16], &mut vec![0u8; 65_536]).is_err(), "cancelling without end cost the peer nothing");
    assert_eq!(wire.closed, Some(h3::Code::EXCESSIVE_LOAD));
}

/// A tunnel reset while the worker is too busy to be told is still reset,
/// with the code it was given, once it is dropped: RFC 9000 §2.4 leaves no
/// other way to end it short, and a stream that never ends holds the
/// connection open.
#[tokio::test]
async fn a_reset_given_up_part_way_still_resets_the_stream() {
    use soyokaze::versions::connection::Stream;

    let (connection, mut worker) = H3Connection::pair(H3Session::new(Role::Origin, id(), Limits { command_backlog: 1, ..limits() }));
    let mut wire = Wire::default();
    let (block, _) = section(&mut Encoder::new(), 0, &connect_fields());
    arrive(&mut worker, &mut wire, 0, Frame::Headers(block.into()).encode(), false);
    let mut response = Message::response(200, Version::V3_0);
    response.stream_id = Some(StreamID(0));
    connection.send_message(response).await.expect("the response was refused");
    run(&mut worker, &mut wire).await;

    // Claiming the tunnel fills the queue, so the reset has to wait.
    let mut tunnel = connection.tunnel(StreamID(0)).expect("no tunnel");
    assert!(tokio::time::timeout(std::time::Duration::from_millis(10), tunnel.reset(h3::Code::CONNECT_ERROR)).await.is_err());
    run(&mut worker, &mut wire).await;
    drop(tunnel);
    run(&mut worker, &mut wire).await;

    assert_eq!(wire.resets, [(0, h3::Code::CONNECT_ERROR)]);
    assert!(!worker.in_use(), "the stream is still held");
}

/// RFC 9114 §4.1.2: a message whose body is not the length it declares is
/// malformed, and this end generates none; HTTP/2 and HTTP/1.1 refuse the
/// same. RFC 9110 §8.6 lets a response to HEAD, and a 304, declare the
/// length they leave out.
#[test]
fn a_body_that_is_not_its_declared_length_is_not_sent() {
    for (method, status, body, sent) in [("GET", 200, 3, false), ("GET", 200, 10, true), ("GET", 200, 0, false), ("HEAD", 200, 0, true), ("GET", 304, 0, true)]
    {
        let mut session = server();
        requested(&mut session, StreamID(0), method);
        let mut response = Message::response(status, Version::V3_0);
        response.stream_id = Some(StreamID(0));
        response.headers.append("content-length", "10");
        response.body = (body > 0).then(|| Body::Data(vec![1; body].into()));
        assert_eq!(session.encode_message_into(StreamID(0), &mut response, &mut BytesMut::new()).is_ok(), sent, "{status} to {method} with {body} octets");
    }
}
