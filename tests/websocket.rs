use soyokaze::Error;
use soyokaze::types::Limits;
use soyokaze::types::{ConnectionID, Headers, Message, Method, Role, Version};
use soyokaze::versions::common::Fields;
use soyokaze::websocket::{self, CloseCode, Frame, Opcode, WebSocketConnection};

fn limits() -> Limits {
    Limits { read_timeout: 5.0, write_timeout: 5.0, receive_timeout: 5.0, send_timeout: 5.0, websocket_linger_timeout: 0.0, ..Limits::default() }
}

fn id() -> ConnectionID {
    ConnectionID(bytes::Bytes::from_static(b"test"))
}

/// Reads one frame from `data` with [`Frame::take`], returning how many
/// octets it took.
fn decode(data: &[u8]) -> Result<Option<(usize, Frame)>, Error> {
    let mut buffer = bytes::BytesMut::from(data);
    let frame = Frame::take(&mut buffer)?;
    Ok(frame.map(|frame| (data.len() - buffer.len(), frame)))
}

fn masked(opcode: Opcode, payload: &[u8]) -> Vec<u8> {
    let mut frame = Frame::new(opcode, payload.to_vec());
    frame.mask = Some([0xa1, 0xb2, 0xc3, 0xd4]);
    frame.encode()
}

#[test]
fn opcodes_map_to_and_from_their_codes() {
    for opcode in [Opcode::Continuation, Opcode::Text, Opcode::Binary, Opcode::Close, Opcode::Ping, Opcode::Pong] {
        assert_eq!(Opcode::from_code(opcode.code()), Some(opcode));
    }

    for code in [0x3u8, 0x7, 0xb, 0xf] {
        assert_eq!(Opcode::from_code(code), None);
    }
}

#[test]
fn control_opcodes_are_recognised() {
    assert!(Opcode::Close.control() && Opcode::Ping.control() && Opcode::Pong.control());
    assert!(!Opcode::Text.control() && !Opcode::Binary.control() && !Opcode::Continuation.control());
}

#[test]
fn close_codes_map_to_and_from_their_numbers() {
    for code in [
        CloseCode::Normal,
        CloseCode::GoingAway,
        CloseCode::ProtocolError,
        CloseCode::UnsupportedData,
        CloseCode::InvalidPayload,
        CloseCode::PolicyViolation,
        CloseCode::MessageTooBig,
        CloseCode::MandatoryExtension,
        CloseCode::InternalError,
    ] {
        assert_eq!(CloseCode::from_code(code.code()), Some(code));
        assert!(CloseCode::permitted(code.code()));
    }

    assert!(CloseCode::permitted(3000) && CloseCode::permitted(4999));
    assert!(!CloseCode::permitted(1005), "1005 must not appear on the wire");
    assert!(!CloseCode::permitted(1006), "1006 must not appear on the wire");
    assert!(!CloseCode::permitted(2999) && !CloseCode::permitted(5000));
}

#[test]
fn frames_round_trip_at_every_length_form() {
    for length in [0usize, 1, 125, 126, 127, 65_535, 65_536] {
        let payload = vec![b'x'; length];

        for mask in [None, Some([1u8, 2, 3, 4])] {
            let frame = Frame { fin: true, reserved: 0, opcode: Opcode::Binary, mask, payload: payload.clone().into() };
            let encoded = frame.encode();

            let decoded = decode(&encoded).ok().flatten().expect("a frame did not decode");
            assert_eq!(decoded, (encoded.len(), frame), "length {length} did not survive");
        }
    }
}

#[test]
fn masking_is_its_own_inverse() {
    let mask = [0xde, 0xad, 0xbe, 0xef];

    let mut payload = b"the quick brown fox".to_vec();
    let original = payload.clone();

    Frame::apply_mask(mask, &mut payload);
    assert_ne!(payload, original, "masking did nothing");

    Frame::apply_mask(mask, &mut payload);
    assert_eq!(payload, original);
}

#[test]
fn a_frame_that_has_not_fully_arrived_yields_nothing() {
    let encoded = masked(Opcode::Text, b"hello there");

    for partial in 0..encoded.len() {
        assert_eq!(decode(&encoded[..partial]).ok().flatten(), None, "{partial} octets should not decode");
    }
}

#[test]
fn refuses_a_reserved_bit_with_no_extension() {
    for reserved in [0x40u8, 0x20, 0x10] {
        let frame = [0x81 | reserved, 0x00];
        assert!(decode(&frame).is_err(), "reserved bit {reserved:#x} should be refused");
    }
}

#[test]
fn refuses_a_reserved_opcode() {
    assert!(decode(&[0x83, 0x00]).is_err());
    assert!(decode(&[0x8f, 0x00]).is_err());
}

#[test]
fn refuses_a_control_frame_that_is_too_large_or_fragmented() {
    let oversized = [0x89, 0x7e, 0x00, 0xff];
    assert!(decode(&oversized).is_err());

    let fragmented = [0x08, 0x00];
    assert!(decode(&fragmented).is_err());
}

#[test]
fn refuses_a_payload_length_with_its_high_bit_set() {
    let frame = [0x82, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert!(decode(&frame).is_err());
}

#[test]
fn a_length_that_cannot_be_addressed_waits_rather_than_decoding() {
    let frame = [0x82, 0x7f, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert_eq!(decode(&frame).ok().flatten(), None);
}

#[test]
fn decoding_arbitrary_octets_never_panics() {
    for first in 0..=255u8 {
        for second in 0..=255u8 {
            let _ = decode(&[first, second]);
            let _ = decode(&[first, second, 0xff, 0xff, 0xff, 0xff]);
        }
    }
}

#[test]
fn the_accept_key_matches_the_specification_example() {
    assert_eq!(websocket::Upgrade::accept_key("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
}

#[test]
fn a_nonce_is_sixteen_octets_of_base64() {
    let nonce = websocket::Upgrade::nonce().expect("no randomness was available");
    assert_eq!(soyokaze::codecs::base64::Base64::decode(&nonce).map(|key| key.len()), Ok(16));
}

#[test]
fn a_handshake_request_and_response_verify_against_each_other() {
    let key = websocket::Upgrade::nonce().expect("no randomness was available");

    let request = websocket::Upgrade::request("example.test", "/chat", &key, Version::V1_1);
    assert_eq!(websocket::Upgrade::verify_request(&request).ok(), Some(key.clone()));
    assert!(websocket::Handshake::requested(&request));

    let response = websocket::Upgrade::response(&key, Version::V1_1);
    assert_eq!(response.status_code, Some(101));
    assert!(websocket::Upgrade::verify_response(&response, &key, &[]).is_ok());
}

#[test]
fn refuses_a_handshake_request_that_is_missing_something() {
    let key = "dGhlIHNhbXBsZSBub25jZQ==";

    let strip = |name: &str| {
        let mut request = websocket::Upgrade::request("example.test", "/chat", key, Version::V1_1);
        request.headers.remove(name);
        request
    };

    for name in ["upgrade", "connection", "sec-websocket-version", "sec-websocket-key"] {
        assert!(websocket::Upgrade::verify_request(&strip(name)).is_err(), "a request with no {name} should be refused");
    }

    let mut short = websocket::Upgrade::request("example.test", "/chat", "c2hvcnQ=", Version::V1_1);
    assert!(websocket::Upgrade::verify_request(&short).is_err());

    short.method = Some(Method::POST);
    assert!(websocket::Upgrade::verify_request(&short).is_err());

    let bare = Message::request(Method::GET, "/chat", Version::V1_1);
    assert!(websocket::Upgrade::verify_request(&bare).is_err());
}

#[test]
fn refuses_a_response_that_does_not_confirm_the_upgrade() {
    let key = "dGhlIHNhbXBsZSBub25jZQ==";

    let mut wrong_status = websocket::Upgrade::response(key, Version::V1_1);
    wrong_status.status_code = Some(200);
    assert!(websocket::Upgrade::verify_response(&wrong_status, key, &[]).is_err());

    let mismatched = websocket::Upgrade::response("YW5vdGhlciBub25jZSEh", Version::V1_1);
    assert!(websocket::Upgrade::verify_response(&mismatched, key, &[]).is_err());

    let mut without_upgrade = websocket::Upgrade::response(key, Version::V1_1);
    without_upgrade.headers.remove("upgrade");
    assert!(websocket::Upgrade::verify_response(&without_upgrade, key, &[]).is_err());
}

// RFC 6455 §11.3.1 and §11.3.5: Sec-WebSocket-Key and Sec-WebSocket-Version
// MUST NOT appear more than once in a request, even with equal values.
#[test]
fn refuses_a_handshake_request_that_repeats_a_field_said_to_appear_once() {
    let key = "dGhlIHNhbXBsZSBub25jZQ==";

    for (name, value) in [("sec-websocket-key", key), ("sec-websocket-key", "YW5vdGhlciBub25jZSEh"), ("sec-websocket-version", "13")] {
        let mut request = websocket::Upgrade::request("example.test", "/chat", key, Version::V1_1);
        request.headers.append(name, value);
        assert!(websocket::Upgrade::verify_request(&request).is_err(), "a request with two {name} was accepted");
        assert!(websocket::Handshake::verify(&request).is_err(), "a request with two {name} was accepted");
    }

    // RFC 8441 §5 carries Sec-WebSocket-Version over unchanged.
    for version in [Version::V2_0, Version::V3_0] {
        let mut request = websocket::Connect::request("example.test", "/chat", version);
        request.headers.append("sec-websocket-version", "13");
        assert!(websocket::Connect::verify_request(&request).is_err(), "an extended CONNECT with two Sec-WebSocket-Version was accepted");
    }
}

// RFC 6455 §11.3.3: Sec-WebSocket-Accept MUST NOT appear more than once in a
// response.
#[test]
fn refuses_a_response_that_repeats_sec_websocket_accept() {
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let accept = websocket::Upgrade::accept_key(key);

    let mut twice = websocket::Upgrade::response(key, Version::V1_1);
    twice.headers.append("sec-websocket-accept", accept.as_str());
    assert!(websocket::Upgrade::verify_response(&twice, key, &[]).is_err());
}

#[test]
fn a_field_said_to_appear_once_is_read_only_when_it_does() {
    let mut headers = Headers::new();
    assert_eq!(websocket::Handshake::single(&headers, "sec-websocket-key"), None);
    headers.append("sec-websocket-key", "a");
    assert_eq!(websocket::Handshake::single(&headers, "sec-websocket-key"), Some("a"));
    headers.append("Sec-WebSocket-Key", "a");
    assert_eq!(websocket::Handshake::single(&headers, "sec-websocket-key"), None);
}

#[test]
fn an_extended_connect_carries_the_protocol() {
    for version in [Version::V2_0, Version::V3_0] {
        let request = websocket::Connect::request("example.test", "/chat", version);

        assert_eq!(request.method, Some(Method::CONNECT));
        assert!(websocket::Handshake::requested(&request));
        assert!(websocket::Connect::verify_request(&request).is_ok());
        assert!(websocket::Handshake::verify(&request).is_ok());

        assert!(websocket::Connect::verify_response(&websocket::Connect::response(version), &[]).is_ok());
    }
}

#[test]
fn refuses_an_extended_connect_that_names_no_protocol() {
    let mut request = Message::request(Method::CONNECT, "/chat", Version::V2_0);
    request.headers = Headers::new();

    assert!(websocket::Connect::verify_request(&request).is_err());
    assert!(!websocket::Handshake::requested(&request));

    let mut refused = Message::response(403, Version::V2_0);
    refused.headers = Headers::new();
    assert!(websocket::Connect::verify_response(&refused, &[]).is_err());
}

#[test]
fn a_token_is_matched_case_insensitively_inside_a_list() {
    let mut headers = Headers::new();
    headers.append("connection", "keep-alive, Upgrade");

    assert!(websocket::Handshake::token_present(&headers, "connection", "upgrade"));
    assert!(!websocket::Handshake::token_present(&headers, "connection", "close"));
}

fn connection() -> (tokio::io::DuplexStream, WebSocketConnection<tokio::io::DuplexStream>) {
    let (peer, transport) = tokio::io::duplex(256 * 1024);
    (peer, WebSocketConnection::new(transport, Role::Origin, id(), limits()))
}

#[tokio::test]
async fn a_fragmented_message_is_reassembled() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, mut connection) = connection();

    let mut first = Frame::new(Opcode::Text, b"hello ".to_vec());
    first.fin = false;
    first.mask = Some([1, 2, 3, 4]);

    let mut last = Frame::new(Opcode::Continuation, b"world".to_vec());
    last.mask = Some([5, 6, 7, 8]);

    peer.write_all(&first.encode()).await.expect("the fixture did not write");
    peer.write_all(&last.encode()).await.expect("the fixture did not write");

    let (opcode, payload) = connection.receive_message().await.expect("no message arrived");
    assert_eq!(opcode, Opcode::Text);
    assert_eq!(payload, bytes::Bytes::from_static(b"hello world"));
}

#[tokio::test]
async fn a_ping_is_answered_between_fragments() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, mut connection) = connection();

    let mut first = Frame::new(Opcode::Text, b"hi".to_vec());
    first.fin = false;
    first.mask = Some([1, 2, 3, 4]);

    let mut ping = Frame::new(Opcode::Ping, b"are you there".to_vec());
    ping.mask = Some([1, 2, 3, 4]);

    let mut last = Frame::new(Opcode::Continuation, b"!".to_vec());
    last.mask = Some([1, 2, 3, 4]);

    peer.write_all(&first.encode()).await.expect("the fixture did not write");
    peer.write_all(&ping.encode()).await.expect("the fixture did not write");
    peer.write_all(&last.encode()).await.expect("the fixture did not write");

    let (_, payload) = connection.receive_message().await.expect("no message arrived");
    assert_eq!(payload, bytes::Bytes::from_static(b"hi!"));

    use tokio::io::AsyncReadExt;
    let mut scratch = [0u8; 64];
    let read = peer.read(&mut scratch).await.expect("nothing came back");

    let pong = decode(&scratch[..read]).ok().flatten().expect("the answer did not decode");
    assert_eq!(pong.1.opcode, Opcode::Pong);
    assert_eq!(pong.1.payload, b"are you there".as_slice());
}

#[tokio::test]
async fn a_close_is_echoed_once() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, mut connection) = connection();

    let mut close = Frame::new(Opcode::Close, 1000u16.to_be_bytes().to_vec());
    close.mask = Some([1, 2, 3, 4]);

    peer.write_all(&close.encode()).await.expect("the fixture did not write");

    let (opcode, _) = connection.receive_message().await.expect("no message arrived");
    assert_eq!(opcode, Opcode::Close);
    assert!(connection.closing(), "the connection should now be closing");
}

#[tokio::test]
async fn refuses_a_continuation_that_starts_a_message() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, mut connection) = connection();

    peer.write_all(&masked(Opcode::Continuation, b"orphan")).await.expect("the fixture did not write");

    assert!(matches!(connection.receive_message().await, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn refuses_a_message_that_begins_before_the_last_one_ends() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, mut connection) = connection();

    let mut first = Frame::new(Opcode::Text, b"one".to_vec());
    first.fin = false;
    first.mask = Some([1, 2, 3, 4]);

    peer.write_all(&first.encode()).await.expect("the fixture did not write");
    peer.write_all(&masked(Opcode::Text, b"two")).await.expect("the fixture did not write");

    assert!(matches!(connection.receive_message().await, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn refuses_an_unmasked_frame_from_a_client() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, mut connection) = connection();

    peer.write_all(&Frame::new(Opcode::Text, b"bare".to_vec()).encode()).await.expect("the fixture did not write");

    assert!(matches!(connection.receive().await, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn refuses_text_that_is_not_valid_utf8() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, mut connection) = connection();

    peer.write_all(&masked(Opcode::Text, &[0xff, 0xfe])).await.expect("the fixture did not write");

    assert!(matches!(connection.receive_message().await, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn refuses_a_message_past_the_size_limit() {
    use tokio::io::AsyncWriteExt;
    let (peer, transport) = tokio::io::duplex(256 * 1024);
    let mut connection = WebSocketConnection::new(transport, Role::Origin, id(), Limits { max_message_size: 16, ..limits() });

    let mut peer = peer;
    peer.write_all(&masked(Opcode::Binary, &[0u8; 64])).await.expect("the fixture did not write");

    assert!(matches!(connection.receive_message().await, Err(Error::Limit(_))));
}

#[tokio::test]
async fn refuses_a_message_spread_over_too_many_frames() {
    use tokio::io::AsyncWriteExt;
    let (peer, transport) = tokio::io::duplex(256 * 1024);
    let mut connection = WebSocketConnection::new(transport, Role::Origin, id(), Limits { websocket_max_fragments: 2, ..limits() });

    let mut peer = peer;
    let mut opening = Frame::new(Opcode::Text, b"a".to_vec());
    opening.fin = false;
    opening.mask = Some([1, 2, 3, 4]);
    peer.write_all(&opening.encode()).await.expect("the fixture did not write");

    for _ in 0..8 {
        let mut more = Frame::new(Opcode::Continuation, b"a".to_vec());
        more.fin = false;
        more.mask = Some([1, 2, 3, 4]);
        peer.write_all(&more.encode()).await.expect("the fixture did not write");
    }

    assert!(matches!(connection.receive_message().await, Err(Error::Limit(_))));
}

#[tokio::test]
async fn the_frame_limit_counts_each_message_afresh() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, transport) = tokio::io::duplex(256 * 1024);
    let mut connection = WebSocketConnection::new(transport, Role::Origin, id(), Limits { websocket_max_fragments: 3, ..limits() });

    // Two messages of exactly three frames each, a ping between fragments
    // (RFC 6455 §5.4: control frames may be interjected) that is not one of
    // them, then a single-frame message.
    let message = [
        masked_frame(false, Opcode::Binary, b"a"),
        masked_frame(false, Opcode::Continuation, b"b"),
        masked_frame(true, Opcode::Ping, b""),
        masked_frame(true, Opcode::Continuation, b"c"),
    ]
    .concat();
    peer.write_all(&message).await.expect("the fixture did not write");
    peer.write_all(&message).await.expect("the fixture did not write");
    peer.write_all(&masked_frame(true, Opcode::Text, b"d")).await.expect("the fixture did not write");

    for _ in 0..2 {
        let (opcode, payload) = connection.receive_message().await.expect("a message within the limit was refused");
        assert_eq!((opcode, &payload[..]), (Opcode::Binary, &b"abc"[..]));
    }

    let (opcode, payload) = connection.receive_message().await.expect("a single frame was refused");
    assert_eq!((opcode, &payload[..]), (Opcode::Text, &b"d"[..]));
}

#[tokio::test]
async fn refuses_a_close_payload_that_breaks_the_rules() {
    let (_, connection) = connection();

    let code = |payload: &[u8]| connection.verify_close(payload).err().map(|(code, _)| code);

    // RFC 6455 §5.5.1 and §7.4.1: broken framing of the close is a protocol
    // error (1002); a reason that is not UTF-8 is inconsistent data (1007,
    // §8.1).
    assert_eq!(code(&[0x03]), Some(CloseCode::ProtocolError));
    assert_eq!(code(&1006u16.to_be_bytes()), Some(CloseCode::ProtocolError));
    assert_eq!(code(&close_payload(1005, &[0xff])), Some(CloseCode::ProtocolError), "a code that may not be sent is the fault, whatever follows it");

    let mut invalid = 1000u16.to_be_bytes().to_vec();
    invalid.extend_from_slice(&[0xff, 0xfe]);
    assert_eq!(code(&invalid), Some(CloseCode::InvalidPayload));
    assert!(matches!(connection.verify_close(&invalid), Err((_, Error::Protocol(_)))));

    assert!(connection.verify_close(&[]).is_ok());

    let mut valid = 1000u16.to_be_bytes().to_vec();
    valid.extend_from_slice(b"bye");
    assert!(connection.verify_close(&valid).is_ok());
}

/// Each version's way in is enumerated, so neither is reached by default.
///
/// RFC 6455 §4.1 bootstraps WebSocket over HTTP/1.x with a `GET` carrying
/// `Upgrade: websocket`; RFC 8441 and RFC 9220 replace that with an extended
/// `CONNECT` for HTTP/2 and HTTP/3. Neither form may be accepted on a version
/// that does not define it, whichever way round.
#[test]
fn each_version_accepts_only_its_own_handshake() {
    let upgrade = websocket::Upgrade::request("example.test", "/chat", "dGhlIHNhbXBsZSBub25jZQ==", Version::V1_1);
    assert_eq!(upgrade.version, Version::V1_1);
    assert!(websocket::Handshake::requested(&upgrade), "HTTP/1.1 asks with the upgrade");

    // The same upgrade request, relabelled as HTTP/2 or HTTP/3, is not a handshake there.
    for version in [Version::V2_0, Version::V3_0] {
        let mut relabelled = websocket::Upgrade::request("example.test", "/chat", "dGhlIHNhbXBsZSBub25jZQ==", Version::V1_1);
        relabelled.version = version;

        assert!(!websocket::Handshake::requested(&relabelled), "{version} must not accept the RFC 6455 upgrade, which it does not define",);
        assert!(websocket::Handshake::verify(&relabelled).is_err(), "{version} must refuse it too");
    }

    // ...and the extended CONNECT is not a handshake over HTTP/1.x.
    for version in [Version::V1_0, Version::V1_1] {
        let mut relabelled = websocket::Connect::request("example.test", "/chat", Version::V2_0);
        relabelled.version = version;

        assert!(!websocket::Handshake::requested(&relabelled), "{version} must not accept the extended CONNECT, which it does not define",);
        assert!(websocket::Handshake::verify(&relabelled).is_err(), "{version} must refuse it too");
    }
}

#[test]
fn a_websocket_handshake_needs_http_1_1_or_later() {
    // RFC 6455 §1.7 and §4.1: the opening handshake is an HTTP/1.1 upgrade.
    // HTTP/1.0 has no Upgrade to build on, so a request that asks for one over
    // it must be turned away rather than taken for HTTP/1.1.
    let mut request = websocket::Upgrade::request("example.test", "/chat", "dGhlIHNhbXBsZSBub25jZQ==", Version::V1_0);
    request.version = Version::V1_0;

    assert!(!websocket::Handshake::requested(&request), "an HTTP/1.0 request must not be routed to the WebSocket handshake");
    assert!(websocket::Handshake::verify(&request).is_err(), "an HTTP/1.0 handshake must not verify");

    // The same request over HTTP/1.1 is the one the RFC describes.
    let mut later = websocket::Upgrade::request("example.test", "/chat", "dGhlIHNhbXBsZSBub25jZQ==", Version::V1_1);
    later.version = Version::V1_1;

    assert!(websocket::Handshake::requested(&later), "a well-formed HTTP/1.1 upgrade must be recognised");
    assert!(websocket::Handshake::verify(&later).is_ok(), "a well-formed HTTP/1.1 upgrade must verify");
}

#[test]
fn the_handshake_is_framed_with_the_version_it_is_carried_over() {
    // Both halves of both handshakes take the version rather than assuming
    // one, so an upgrade and an extended CONNECT stay interchangeable.
    for version in [Version::V1_0, Version::V1_1] {
        assert_eq!(websocket::Upgrade::request("example.test", "/chat", "a2V5", version).version, version);
        assert_eq!(websocket::Upgrade::response("a2V5", version).version, version);
    }

    for version in [Version::V2_0, Version::V3_0] {
        assert_eq!(websocket::Connect::request("example.test", "/chat", version).version, version);
        assert_eq!(websocket::Connect::response(version).version, version);
    }
}

#[test]
fn an_extended_connect_does_not_assume_its_transport_was_secure() {
    // RFC 8441 §4 frames the request as an ordinary one, so :scheme follows
    // what the connection actually is. Assuming https would frame an h2c
    // WebSocket as though it had crossed TLS.
    let request = websocket::Connect::request("example.test", "/chat", Version::V2_0);
    assert!(!request.security.secure, "an extended CONNECT must not claim a secure transport of its own accord");

    let fields = Fields::of(&request).expect("a well-formed extended CONNECT did not frame");
    assert!(fields.iter().any(|field| field.name == ":scheme" && field.value == "http"), "over a plaintext connection the scheme must be http",);

    let mut secure = websocket::Connect::request("example.test", "/chat", Version::V2_0);
    secure.security.secure = true;

    let fields = Fields::of(&secure).expect("a well-formed extended CONNECT did not frame");
    assert!(fields.iter().any(|field| field.name == ":scheme" && field.value == "https"), "over a secure connection the scheme must be https",);
}

#[test]
fn taking_a_frame_matches_decoding_it_and_consumes_the_buffer() {
    let first = masked(Opcode::Text, b"hello");
    let second = masked(Opcode::Binary, &[0x00, 0xff, 0x7f]);

    let mut stream = first.clone();
    stream.extend_from_slice(&second);

    let mut buffer = bytes::BytesMut::from(&stream[..]);

    let taken = Frame::take(&mut buffer).expect("a whole frame must take").expect("a whole frame was buffered");
    let (consumed, decoded) = decode(&first).expect("a whole frame must decode").expect("a whole frame was given");

    assert_eq!(consumed, first.len());
    assert_eq!(taken, decoded, "taking and decoding must read one frame the same way");
    assert_eq!(taken.payload, b"hello".as_slice(), "the payload must come back unmasked");
    assert_eq!(buffer, second, "taking a frame must consume exactly that frame");

    let taken = Frame::take(&mut buffer).expect("the second frame must take").expect("the second frame was buffered");
    assert_eq!(taken.payload, [0x00, 0xff, 0x7f].as_slice());
    assert!(buffer.is_empty());
}

#[test]
fn taking_a_partial_frame_leaves_the_buffer_untouched() {
    let encoded = masked(Opcode::Binary, &[b'x'; 300]);

    for partial in 0..encoded.len() {
        let mut buffer = bytes::BytesMut::from(&encoded[..partial]);
        assert_eq!(Frame::take(&mut buffer).expect("a partial frame is not an error"), None);
        assert_eq!(buffer, encoded[..partial], "{partial} octets must be left where they were");
    }
}

// ---------------------------------------------------------------- conformance

#[test]
fn a_close_reason_is_cut_on_a_character_boundary() {
    use soyokaze::websocket::{MAXIMUM_CONTROL_PAYLOAD, WebSocketConnection};

    let room = MAXIMUM_CONTROL_PAYLOAD - size_of::<u16>();

    let plain = "a".repeat(200);
    assert_eq!(WebSocketConnection::<tokio::io::DuplexStream>::reason(&plain).len(), room, "the code takes the first two octets");

    // A reason whose cut would land inside a character: the multi-byte one
    // straddles the room the payload leaves.
    let straddling = format!("{}{}", "a".repeat(room - 1), "\u{3042}");
    let cut = WebSocketConnection::<tokio::io::DuplexStream>::reason(&straddling);

    assert!(cut.len() < room, "the cut moved back to a boundary rather than splitting the character");
    assert_eq!(cut, "a".repeat(room - 1));
    assert!(std::str::from_utf8(cut.as_bytes()).is_ok(), "RFC 6455 5.5.1: a close reason is valid UTF-8, and half a character is not");
}

#[test]
fn registered_close_codes_1012_to_1014_are_permitted() {
    // IANA WebSocket Close Code Number Registry: Service Restart, Try Again Later, Bad Gateway.
    for code in [1012u16, 1013, 1014] {
        assert!(CloseCode::permitted(code), "{code} is registered");
    }
    assert!(!CloseCode::permitted(1015), "1015 must not appear on the wire");
}

#[test]
fn a_handshake_answer_selecting_an_unoffered_extension_fails() {
    // RFC 6455 §4.1 step 5.
    let key = websocket::Upgrade::nonce().expect("no randomness was available");
    let mut response = websocket::Upgrade::response(&key, Version::V1_1);
    response.headers.append("sec-websocket-extensions", "permessage-deflate");
    assert!(websocket::Upgrade::verify_response(&response, &key, &[]).is_err());

    let mut connect = websocket::Connect::response(Version::V2_0);
    connect.headers.append("sec-websocket-extensions", "permessage-deflate");
    assert!(websocket::Connect::verify_response(&connect, &[]).is_err());
}

#[test]
fn a_handshake_request_without_host_is_refused() {
    // RFC 6455 §4.2.1 item 2.
    let key = websocket::Upgrade::nonce().expect("no randomness was available");
    let mut request = websocket::Upgrade::request("example.test", "/chat", &key, Version::V1_1);
    request.headers.remove("host");
    assert!(websocket::Upgrade::verify_request(&request).is_err());
}

#[test]
fn an_extended_connect_must_offer_version_13() {
    // RFC 8441 §5 keeps Sec-WebSocket-Version from RFC 6455.
    let mut request = websocket::Connect::request("example.test", "/chat", Version::V2_0);
    request.headers.remove("sec-websocket-version");
    assert!(websocket::Connect::verify_request(&request).is_err());
}

#[tokio::test]
async fn an_oversized_frame_is_refused_from_its_header_alone() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, transport) = tokio::io::duplex(256 * 1024);
    let mut connection = WebSocketConnection::new(transport, Role::Origin, id(), Limits { max_message_size: 16, ..limits() });

    // A header declaring a 1 MiB payload, followed by nothing: the limit has to
    // be enforced without waiting for (or buffering) the payload.
    peer.write_all(&[0x82, 0xff, 0, 0, 0, 0, 0, 0x10, 0, 0, 1, 2, 3, 4]).await.expect("the fixture did not write");

    let received = tokio::time::timeout(std::time::Duration::from_secs(2), connection.receive_message()).await;
    assert!(matches!(received, Ok(Err(Error::Limit(_)))), "{received:?}");
}

// RFC 6455 §5.2: the payload length counts payload octets only, so a frame
// whose payload is exactly at the limit is a message within it however the
// octets arrive; its header is not counted against the limit.
#[tokio::test]
async fn a_frame_at_the_limit_arriving_in_pieces_is_received() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, transport) = tokio::io::duplex(256 * 1024);
    let mut connection = WebSocketConnection::new(transport, Role::Origin, id(), Limits { max_message_size: 16, ..limits() });

    let wire = masked(Opcode::Binary, &[7u8; 16]);
    let sender = tokio::spawn(async move {
        for octet in wire {
            peer.write_all(&[octet]).await.expect("the fixture did not write");
            tokio::task::yield_now().await;
        }
        peer
    });

    let received = connection.receive_message().await;
    let _peer = sender.await.expect("the writer failed");
    let (opcode, payload) = received.expect("a message at the limit was refused");
    assert_eq!((opcode, &payload[..]), (Opcode::Binary, &[7u8; 16][..]));
}

#[tokio::test]
async fn a_ping_between_fragments_near_the_limit_is_answered() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut peer, transport) = tokio::io::duplex(256 * 1024);
    let mut connection = WebSocketConnection::new(transport, Role::Origin, id(), Limits { max_message_size: 16, ..limits() });

    // 15 of 16 allowed octets pending, then a 4-octet ping, then the last octet.
    let mut first = Frame::new(Opcode::Binary, vec![1u8; 15]);
    first.fin = false;
    first.mask = Some([1, 2, 3, 4]);
    let mut last = Frame::new(Opcode::Continuation, vec![2u8]);
    last.mask = Some([1, 2, 3, 4]);

    peer.write_all(&first.encode()).await.expect("the fixture did not write");
    peer.write_all(&masked(Opcode::Ping, b"ping")).await.expect("the fixture did not write");
    peer.write_all(&last.encode()).await.expect("the fixture did not write");

    let (opcode, payload) = connection.receive_message().await.expect("a message within the limit was refused");
    assert_eq!((opcode, payload.len()), (Opcode::Binary, 16));

    let mut pong = [0u8; 6];
    peer.read_exact(&mut pong).await.expect("no pong came back");
    assert_eq!(pong[0] & 0x0f, Opcode::Pong.code());
}

// ------------------------------------------------------------- full duplex

/// Reads one whole frame off the peer's end, as it went out on the wire.
async fn next_frame(peer: &mut tokio::io::DuplexStream, buffer: &mut bytes::BytesMut) -> Option<Frame> {
    use tokio::io::AsyncReadExt;

    loop {
        if let Some(frame) = Frame::take(buffer).expect("what went out must be well-formed frames") {
            return Some(frame);
        }

        if peer.read_buf(buffer).await.expect("the peer's end failed") == 0 {
            return None;
        }
    }
}

fn split_connection(
    capacity: usize,
    limits: Limits,
) -> (tokio::io::DuplexStream, websocket::WebSocketReader<tokio::io::DuplexStream>, websocket::WebSocketWriter<tokio::io::DuplexStream>) {
    let (peer, transport) = tokio::io::duplex(capacity);
    let (reader, writer) = WebSocketConnection::new(transport, Role::Origin, id(), limits).split();
    (peer, reader, writer)
}

#[tokio::test]
async fn a_writer_sends_while_the_reader_is_waiting() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, mut reader, writer) = split_connection(64 * 1024, limits());

    let waiting = tokio::spawn(async move { (reader.receive_message().await, reader) });

    // Nothing has arrived, so the reader is still waiting while these go out.
    for text in ["one", "two"] {
        tokio::time::timeout(std::time::Duration::from_secs(2), writer.send_message(Opcode::Text, text))
            .await
            .expect("a send must not wait for a receive in progress")
            .expect("the send failed");
    }

    let mut buffer = bytes::BytesMut::new();
    for text in ["one", "two"] {
        let frame = next_frame(&mut peer, &mut buffer).await.expect("the frame did not arrive");
        assert_eq!((frame.opcode, frame.payload.as_ref()), (Opcode::Text, text.as_bytes()));
        assert_eq!(frame.mask, None, "RFC 6455 §5.1: a server never masks");
    }

    assert!(!waiting.is_finished(), "the reader is still waiting for a message");

    peer.write_all(&masked(Opcode::Binary, b"in")).await.expect("the fixture did not write");
    let (received, _reader) = waiting.await.expect("the reader panicked");
    assert_eq!(received.expect("no message arrived"), (Opcode::Binary, bytes::Bytes::from_static(b"in")));
}

#[tokio::test]
async fn a_ping_is_answered_while_the_writer_is_busy_without_interleaving_frames() {
    use tokio::io::AsyncWriteExt;
    // A pipe far smaller than the message, so the send stays part-way
    // through its frame until the peer reads.
    let (mut peer, mut reader, writer) = split_connection(1024, limits());

    let message = vec![0x5a; 256 * 1024];
    let sending = {
        let writer = writer.clone();
        let message = message.clone();
        tokio::spawn(async move { writer.send_message(Opcode::Binary, message).await })
    };
    tokio::task::yield_now().await;

    let reading = tokio::spawn(async move { (reader.receive_message().await, reader) });
    peer.write_all(&masked(Opcode::Ping, b"still there?")).await.expect("the fixture did not write");

    // Both frames arrive whole, one after the other: whichever got the lock
    // first finished its frame before the other began (RFC 6455 §5.4).
    let mut buffer = bytes::BytesMut::new();
    let mut seen = Vec::new();
    for _ in 0..2 {
        let frame = next_frame(&mut peer, &mut buffer).await.expect("a frame went missing");
        seen.push((frame.opcode, frame.payload));
    }
    seen.sort_by_key(|(opcode, _)| opcode.code());

    assert_eq!(seen[0].0, Opcode::Binary);
    assert_eq!(seen[0].1.as_ref(), message.as_slice(), "the data frame arrived whole");
    assert_eq!(seen[1], (Opcode::Pong, bytes::Bytes::from_static(b"still there?")), "RFC 6455 §5.5.3: a pong echoes the ping's payload");

    sending.await.expect("the sender panicked").expect("the send failed");

    peer.write_all(&masked(Opcode::Text, b"done")).await.expect("the fixture did not write");
    let (received, _reader) = reading.await.expect("the reader panicked");
    assert_eq!(received.expect("no message arrived"), (Opcode::Text, bytes::Bytes::from_static(b"done")));
}

#[tokio::test]
async fn a_close_from_the_writer_is_answered_through_the_waiting_reader() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut peer, mut reader, writer) = split_connection(64 * 1024, limits());

    let waiting = tokio::spawn(async move { (reader.receive_message().await, reader) });

    assert!(writer.send_close(CloseCode::Normal, "bye").await.expect("the close failed"), "this call sent the close");
    assert!(writer.closing());
    assert!(!writer.send_close(CloseCode::Normal, "again").await.expect("a second close failed"), "RFC 6455 §5.5.1: only one close frame is sent");

    let mut buffer = bytes::BytesMut::new();
    let close = next_frame(&mut peer, &mut buffer).await.expect("the close did not arrive");
    assert_eq!(close.opcode, Opcode::Close);
    assert_eq!(close.payload.as_ref(), [&1000u16.to_be_bytes()[..], b"bye"].concat().as_slice());

    // RFC 6455 §5.5.1: after sending a close, no more data frames.
    assert!(matches!(writer.send_message(Opcode::Text, "late").await, Err(Error::Closed)));

    // A ping that crosses the close is not answered, and does not fail the reader.
    peer.write_all(&masked(Opcode::Ping, b"crossing")).await.expect("the fixture did not write");
    peer.write_all(&masked(Opcode::Close, &1000u16.to_be_bytes())).await.expect("the fixture did not write");

    let (received, reader) = waiting.await.expect("the reader panicked");
    let (opcode, payload) = received.expect("the answer to the close did not arrive");
    assert_eq!((opcode, payload.as_ref()), (Opcode::Close, &1000u16.to_be_bytes()[..]));
    assert!(reader.writer().close_state().sent() && reader.writer().close_state().received());

    // The answer is not echoed: this end's close already went out.
    writer.shutdown().await;
    let mut rest = Vec::new();
    peer.read_to_end(&mut rest).await.expect("the peer's end failed");
    assert!(rest.is_empty(), "nothing follows the close but the end of the stream, got {rest:?}");
}

#[tokio::test]
async fn a_close_from_the_peer_is_echoed_once_and_ends_sending() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, mut reader, writer) = split_connection(64 * 1024, limits());

    let mut payload = 1001u16.to_be_bytes().to_vec();
    payload.extend_from_slice(b"leaving");
    peer.write_all(&masked(Opcode::Close, &payload)).await.expect("the fixture did not write");

    let (opcode, received) = reader.receive_message().await.expect("the close did not arrive");
    assert_eq!((opcode, received.as_ref()), (Opcode::Close, payload.as_slice()));
    assert!(writer.closing(), "the writer sees the close the reader took");

    let mut buffer = bytes::BytesMut::new();
    let echo = next_frame(&mut peer, &mut buffer).await.expect("the echo did not arrive");
    assert_eq!((echo.opcode, echo.payload.as_ref()), (Opcode::Close, payload.as_slice()), "RFC 6455 §5.5.1: the close is echoed");

    assert!(matches!(writer.send_message(Opcode::Text, "late").await, Err(Error::Closed)));
    assert!(!writer.send_close(CloseCode::Normal, "").await.expect("the close failed"), "the echo was the one close this end sends");
}

#[tokio::test]
async fn the_reader_closes_through_its_own_writer() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, mut reader, _writer) = split_connection(64 * 1024, Limits { websocket_linger_timeout: 5.0, ..limits() });

    let answering = tokio::spawn(async move {
        let mut buffer = bytes::BytesMut::new();
        let close = next_frame(&mut peer, &mut buffer).await.expect("the close did not arrive");
        assert_eq!(close.opcode, Opcode::Close);
        peer.write_all(&masked(Opcode::Close, &close.payload)).await.expect("the fixture did not write");
        assert!(next_frame(&mut peer, &mut buffer).await.is_none(), "the stream ends after the handshake");
    });

    tokio::time::timeout(std::time::Duration::from_secs(4), reader.close(CloseCode::Normal, "done")).await.expect("the close waited past the peer's answer");
    answering.await.expect("the peer panicked");
}

/// Reads frames off the peer's end until `count` have arrived.
async fn frames_from(peer: &mut tokio::io::DuplexStream, count: usize) -> Vec<Frame> {
    let mut buffer = bytes::BytesMut::new();
    let mut frames = Vec::new();
    while frames.len() < count {
        frames.push(next_frame(peer, &mut buffer).await.expect("a frame went missing"));
    }
    assert!(buffer.is_empty(), "octets were left over after the frames: {buffer:?}");
    frames
}

#[tokio::test]
async fn a_send_cut_off_part_way_is_finished_before_the_next_frame() {
    // The peer does not read at first, so a large frame cannot go out whole.
    let (mut peer, _reader, writer) = split_connection(1024, limits());
    let message = vec![0x42u8; 64 * 1024];

    let cut = tokio::time::timeout(std::time::Duration::from_millis(50), writer.send_message(Opcode::Binary, message.clone())).await;
    assert!(cut.is_err(), "the send was expected to be still waiting");

    // RFC 6455 §5.4: frames are never interleaved, so the rest of the cut
    // frame goes out before the next one begins.
    let reading = tokio::spawn(async move { frames_from(&mut peer, 2).await });
    writer.send_message(Opcode::Text, "next").await.expect("the next send failed");

    let frames = reading.await.expect("the peer panicked");
    assert_eq!((frames[0].opcode, frames[0].payload.as_ref()), (Opcode::Binary, message.as_slice()));
    assert_eq!((frames[1].opcode, frames[1].payload.as_ref()), (Opcode::Text, b"next".as_slice()));
}

#[tokio::test]
async fn a_send_is_held_to_the_write_timeout() {
    let (mut peer, _reader, writer) = split_connection(1024, Limits { write_timeout: 0.05, ..limits() });
    let message = vec![0x42u8; 64 * 1024];

    let sent = tokio::time::timeout(std::time::Duration::from_secs(2), writer.send_message(Opcode::Binary, message.clone()))
        .await
        .expect("the write timeout did not bound the send");
    assert!(matches!(sent, Err(Error::Timeout(_))), "{sent:?}");

    // Still nobody reading: the next send is held to the timeout too, while
    // finishing the frame before it.
    assert!(matches!(writer.send_message(Opcode::Text, "next").await, Err(Error::Timeout(_))));

    let reading = tokio::spawn(async move { frames_from(&mut peer, 2).await });
    writer.send_message(Opcode::Text, "again").await.expect("the send failed once the peer read");
    let frames = reading.await.expect("the peer panicked");
    assert_eq!(frames[0].payload.as_ref(), message.as_slice(), "the timed-out frame went out whole");
    assert_eq!(frames[1].payload.as_ref(), b"again");
}

#[tokio::test]
async fn frames_the_protocol_forbids_are_refused_on_the_way_out() {
    use tokio::io::AsyncReadExt;
    let (mut peer, _reader, writer) = split_connection(64 * 1024, limits());

    let mut fragmented_pong = Frame::new(Opcode::Pong, b"x".to_vec());
    fragmented_pong.fin = false;

    let forbidden = [
        ("a control frame over 125 octets (§5.5)", Frame::new(Opcode::Ping, vec![0u8; 200])),
        ("a fragmented control frame (§5.5)", fragmented_pong),
        ("close code 1005, which is never sent (§7.4.1)", Frame::new(Opcode::Close, 1005u16.to_be_bytes().to_vec())),
        ("a one-octet close payload (§5.5.1)", Frame::new(Opcode::Close, vec![0x03])),
        ("a close reason that is not UTF-8 (§5.5.1)", Frame::new(Opcode::Close, close_payload(1000, &[0xff]))),
        ("a text message that is not UTF-8 (§5.6)", Frame::new(Opcode::Text, vec![0xff, 0xfe])),
    ];

    for (name, frame) in forbidden {
        assert!(matches!(writer.send(frame).await, Err(Error::Protocol(_))), "{name} was sent");
    }
    assert!(!writer.closing(), "a refused close frame does not begin the closing handshake");

    // Nothing reached the wire, and the writer still works.
    writer.send_message(Opcode::Text, "fine").await.expect("a valid frame was refused");
    let mut first = [0u8; 2];
    peer.read_exact(&mut first).await.expect("the peer could not read");
    assert_eq!(first, [0x81, 4], "the first octets on the wire are the valid frame's");

    // A text frame that is one fragment of a message may end inside a code point.
    let mut fragment = Frame::new(Opcode::Text, vec![0xe2, 0x82]);
    fragment.fin = false;
    writer.send(fragment).await.expect("a text fragment ending inside a code point was refused");
}

/// The reviewer's repro for a pong cut off by a cancelled receive: a pipe of
/// 64 octets cannot take the 122-octet pong, the receive is cancelled while
/// writing it, and the next send must still go out — after the rest of the
/// pong, so the peer reads two whole frames.
#[tokio::test]
async fn a_pong_cut_off_by_a_cancelled_receive_is_finished_by_the_next_send() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, mut reader, writer) = split_connection(64, limits());

    let ping = vec![0x70u8; 120];
    let frame = masked(Opcode::Ping, &ping);

    // The ping itself does not fit the pipe either, so it is written while
    // the receive reads it.
    let (written, cut) = tokio::join!(peer.write_all(&frame), tokio::time::timeout(std::time::Duration::from_millis(200), reader.receive_message()));
    written.expect("the fixture did not write");
    assert!(cut.is_err(), "the receive was expected to be stuck writing the pong");

    let reading = tokio::spawn(async move { frames_from(&mut peer, 2).await });
    writer.send_message(Opcode::Text, "after").await.expect("a send after a cancelled receive failed");

    let frames = reading.await.expect("the peer panicked");
    assert_eq!((frames[0].opcode, frames[0].payload.as_ref()), (Opcode::Pong, ping.as_slice()), "RFC 6455 §5.5.3");
    assert_eq!((frames[1].opcode, frames[1].payload.as_ref()), (Opcode::Text, b"after".as_slice()));
    assert!(!writer.closing());
}

/// While a send holds the writer — stuck on a peer that is not reading — a
/// ping and a close arriving are not lost: the receive returns at once,
/// owing the pong and the echo, and the sender pays them as soon as its own
/// frame is out (RFC 6455 §5.5.2, §5.5.1).
#[tokio::test]
async fn replies_owed_while_another_task_sends_go_out_after_its_frame() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, mut reader, writer) = split_connection(1024, limits());
    let message = vec![0x42u8; 64 * 1024];

    let sending = {
        let writer = writer.clone();
        let message = message.clone();
        tokio::spawn(async move { writer.send_message(Opcode::Binary, message).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    peer.write_all(&masked(Opcode::Ping, b"owed")).await.expect("the fixture did not write");
    peer.write_all(&masked(Opcode::Close, &close_payload(1000, b"bye"))).await.expect("the fixture did not write");

    let (opcode, payload) = tokio::time::timeout(std::time::Duration::from_secs(2), reader.receive_message())
        .await
        .expect("the receive waited behind the stuck send")
        .expect("the close did not arrive");
    assert_eq!((opcode, payload.as_ref()), (Opcode::Close, close_payload(1000, b"bye").as_slice()));

    let frames = frames_from(&mut peer, 3).await;
    sending.await.expect("the sender panicked").expect("the send failed");

    assert_eq!((frames[0].opcode, frames[0].payload.as_ref()), (Opcode::Binary, message.as_slice()), "the frame in progress finishes first");
    assert_eq!((frames[1].opcode, frames[1].payload.as_ref()), (Opcode::Pong, b"owed".as_slice()));
    assert_eq!((frames[2].opcode, frames[2].payload.as_ref()), (Opcode::Close, close_payload(1000, b"bye").as_slice()), "the close is echoed");
    assert!(writer.close_state().sent());
}

/// A receive cancelled while it waits to send its answer loses nothing: the
/// answer stays owed and goes out with the next send or close.
#[tokio::test]
async fn a_close_echo_survives_a_cancelled_receive() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, mut reader, writer) = split_connection(1024, Limits { websocket_linger_timeout: 5.0, ..limits() });

    // Hold the writer so the echo cannot be sent while the receive runs.
    let sending = {
        let writer = writer.clone();
        tokio::spawn(async move { writer.send_message(Opcode::Binary, vec![0x42u8; 64 * 1024]).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    peer.write_all(&masked(Opcode::Close, &close_payload(1001, b""))).await.expect("the fixture did not write");
    let received = tokio::time::timeout(std::time::Duration::from_secs(2), reader.receive_message()).await.expect("the receive waited");
    assert_eq!(received.expect("the close did not arrive").0, Opcode::Close);

    // The sender is cancelled before it could pay what is owed.
    sending.abort();
    let _ = sending.await;
    assert!(writer.owes() || writer.close_state().sent());

    // The caller's close sends the echo — not a close of its own — and
    // finishes the handshake at once, the peer's close having arrived.
    let reading = tokio::spawn(async move { frames_from(&mut peer, 2).await });
    tokio::time::timeout(std::time::Duration::from_secs(2), reader.close(CloseCode::Normal, "")).await.expect("the close waited");

    let frames = reading.await.expect("the peer panicked");
    assert_eq!(frames[0].opcode, Opcode::Binary, "the cut frame went out whole first");
    assert_eq!(
        (frames[1].opcode, frames[1].payload.as_ref()),
        (Opcode::Close, close_payload(1001, b"").as_slice()),
        "RFC 6455 §5.5.1: the echo carries the peer's code"
    );
}

/// The reviewer's repro for a pong that cannot go out: a cut-off send leaves
/// a frame unfinished on a peer that is not reading; a ping then arrives,
/// and the message after it must still be received.
#[tokio::test]
async fn receiving_carries_on_when_a_pong_cannot_go_out() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, mut reader, writer) = split_connection(1024, Limits { write_timeout: 0.1, ..limits() });
    let message = vec![0x42u8; 64 * 1024];

    let cut = tokio::time::timeout(std::time::Duration::from_millis(50), writer.send_message(Opcode::Binary, message.clone())).await;
    assert!(cut.is_err(), "the send was expected to be still waiting");

    peer.write_all(&masked(Opcode::Ping, b"p")).await.expect("the fixture did not write");
    peer.write_all(&masked(Opcode::Text, b"still here")).await.expect("the fixture did not write");

    let received = tokio::time::timeout(std::time::Duration::from_secs(2), reader.receive_message()).await.expect("the receive stalled");
    assert_eq!(received.expect("the ping failed the receive"), (Opcode::Text, bytes::Bytes::from_static(b"still here")));

    peer.write_all(&masked(Opcode::Close, &close_payload(1000, b""))).await.expect("the fixture did not write");
    let (opcode, _) = reader.receive_message().await.expect("the close came back as an error");
    assert_eq!(opcode, Opcode::Close);

    // Once the peer reads, everything owed goes out whole and in order.
    let reading = tokio::spawn(async move { frames_from(&mut peer, 3).await });
    writer.flush_replies().await.expect("the owed replies did not go out");
    let frames = reading.await.expect("the peer panicked");
    assert_eq!(frames.iter().map(|frame| frame.opcode).collect::<Vec<_>>(), vec![Opcode::Binary, Opcode::Pong, Opcode::Close]);
    assert_eq!(frames[0].payload.as_ref(), message.as_slice());
}

#[tokio::test]
async fn an_unsplit_connection_still_runs_both_ways_and_closes() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, mut connection) = connection();

    connection.send_message(Opcode::Text, "out").await.expect("the send failed");
    let mut buffer = bytes::BytesMut::new();
    let frame = next_frame(&mut peer, &mut buffer).await.expect("the frame did not arrive");
    assert_eq!((frame.opcode, frame.payload.as_ref()), (Opcode::Text, b"out".as_slice()));

    peer.write_all(&masked(Opcode::Text, b"in")).await.expect("the fixture did not write");
    assert_eq!(connection.receive_message().await.expect("no message arrived"), (Opcode::Text, bytes::Bytes::from_static(b"in")));

    connection.close(CloseCode::Normal, "").await;
    assert!(connection.closing());
    let close = next_frame(&mut peer, &mut buffer).await.expect("the close did not arrive");
    assert_eq!(close.opcode, Opcode::Close);
    assert!(matches!(connection.send_message(Opcode::Text, "late").await, Err(Error::Closed)));
}

#[test]
fn a_close_payload_carries_the_code_then_the_reason_cut_to_fit() {
    let payload = Frame::close_payload(CloseCode::GoingAway, "bye");
    assert_eq!(payload.as_ref(), [&1001u16.to_be_bytes()[..], b"bye"].concat().as_slice());

    let long = Frame::close_payload(CloseCode::Normal, &"x".repeat(500));
    assert_eq!(long.len(), websocket::MAXIMUM_CONTROL_PAYLOAD, "RFC 6455 §5.5: a control payload is at most 125 octets");
    assert!(Frame::verify_close(&long).is_ok());
}

// ------------------------------------------------------------------ origin

fn handshake_from(origins: &[&str]) -> Message {
    let key = websocket::Upgrade::nonce().expect("no randomness was available");
    let mut request = websocket::Upgrade::request("example.test", "/chat", &key, Version::V1_1);
    for origin in origins {
        request.headers.append("origin", *origin);
    }
    request
}

#[test]
fn an_origin_is_matched_against_the_allowed_list() {
    let allowed = ["https://app.example", "http://localhost:8080"];

    assert!(websocket::Handshake::origin_allowed(&handshake_from(&["https://app.example"]).headers, &allowed, false));
    assert!(
        websocket::Handshake::origin_allowed(&handshake_from(&["HTTPS://APP.EXAMPLE"]).headers, &allowed, false),
        "RFC 6454 §4: scheme and host compare without case"
    );
    assert!(websocket::Handshake::origin_allowed(&handshake_from(&["http://localhost:8080"]).headers, &allowed, false));

    assert!(!websocket::Handshake::origin_allowed(&handshake_from(&["https://evil.example"]).headers, &allowed, true));
    assert!(
        !websocket::Handshake::origin_allowed(&handshake_from(&["http://app.example"]).headers, &allowed, true),
        "a different scheme is a different origin"
    );
    assert!(
        !websocket::Handshake::origin_allowed(&handshake_from(&["https://app.example:8443"]).headers, &allowed, true),
        "a different port is a different origin"
    );
    assert!(!websocket::Handshake::origin_allowed(&handshake_from(&["https://app.example.evil"]).headers, &allowed, true), "a prefix is not a match");
    assert!(!websocket::Handshake::origin_allowed(&handshake_from(&["null"]).headers, &allowed, true), "the opaque origin is refused unless listed");
    assert!(websocket::Handshake::origin_allowed(&handshake_from(&["null"]).headers, &["null"], false));
}

#[test]
fn a_missing_or_repeated_origin_follows_the_policy() {
    let allowed = ["https://app.example"];

    assert!(websocket::Handshake::origin_allowed(&handshake_from(&[]).headers, &allowed, true));
    assert!(!websocket::Handshake::origin_allowed(&handshake_from(&[]).headers, &allowed, false));

    // RFC 6454 §7.3: a user agent sends at most one Origin.
    let repeated = handshake_from(&["https://app.example", "https://evil.example"]);
    assert!(!websocket::Handshake::origin_allowed(&repeated.headers, &allowed, true));
    let doubled = handshake_from(&["https://app.example", "https://app.example"]);
    assert!(!websocket::Handshake::origin_allowed(&doubled.headers, &allowed, true));
}

#[test]
fn origins_default_to_the_same_origin() {
    assert_eq!(websocket::WebSocketLimits::default().origins, Some(websocket::Origins::SAME_ORIGIN));
    assert_eq!(websocket::WebSocketLimits::from(soyokaze::types::Limits::default()).origins, Some(websocket::Origins::SAME_ORIGIN));

    let default = websocket::Origins::SAME_ORIGIN;
    assert!(default.permits(&handshake_from(&["http://example.test"])), "a page from the host the request was sent to");
    assert!(!default.permits(&handshake_from(&["https://evil.example"])), "RFC 6455 §10.2: another site's page must not reach the server");
    assert!(default.permits(&handshake_from(&[])), "a client that sends no Origin is not a browser");

    let origins = websocket::Origins::new(&["https://app.example"]);
    assert!(origins.absent, "a policy built from a list accepts non-browser clients");
    assert!(origins.permits(&handshake_from(&["https://app.example"])));
    assert!(!origins.permits(&handshake_from(&["https://evil.example"])));
    assert!(!origins.permits(&handshake_from(&["http://example.test"])), "a list alone admits only what it lists");

    let both = websocket::Origins::with_same_origin(&["https://app.example"]);
    assert!(both.permits(&handshake_from(&["https://app.example"])));
    assert!(both.permits(&handshake_from(&["http://example.test"])));
    assert!(!both.permits(&handshake_from(&["https://evil.example"])));
}

/// A handshake to `host`, from `origins`, that arrived over TLS when `secure`.
fn handshake_to(host: &str, origins: &[&str], secure: bool) -> Message {
    let key = websocket::Upgrade::nonce().expect("no randomness was available");
    let mut request = websocket::Upgrade::request(host, "/chat", &key, Version::V1_1);
    for origin in origins {
        request.headers.append("origin", *origin);
    }
    request.security.secure = secure;
    request
}

fn same_origin(host: &str, origin: &str, secure: bool) -> bool {
    websocket::Handshake::same_origin(&handshake_to(host, &[origin], secure).headers, secure)
}

#[test]
fn the_same_origin_is_the_host_and_port_the_request_was_sent_to() {
    // RFC 6454 §5: two origins are the same when scheme, host and port are.
    assert!(same_origin("example.test", "https://example.test", true));
    assert!(same_origin("example.test", "HTTPS://EXAMPLE.TEST", true), "RFC 6454 §4: scheme and host compare without case");
    assert!(same_origin("example.test:8443", "https://example.test:8443", true));
    assert!(same_origin("[::1]:8080", "http://[::1]:8080", false));

    // RFC 6454 §6.2 omits the scheme's default port; the Host may carry it.
    assert!(same_origin("example.test:443", "https://example.test", true));
    assert!(same_origin("example.test", "https://example.test:443", true));
    assert!(same_origin("example.test:80", "http://example.test", false));

    assert!(!same_origin("example.test", "https://example.test:8443", true), "a different port is a different origin");
    assert!(!same_origin("example.test:8443", "https://example.test", true));
    assert!(!same_origin("example.test", "https://evil.example", true));
    assert!(!same_origin("example.test", "https://sub.example.test", true), "a subdomain is another origin");
    assert!(!same_origin("example.test", "https://example.test.evil", true), "a prefix is not a match");
    assert!(!same_origin("sub.example.test", "https://example.test", true));
}

#[test]
fn over_tls_the_same_origin_must_be_https() {
    // RFC 6454 §5: a different scheme is a different origin.
    assert!(!same_origin("example.test", "http://example.test", true), "a plaintext page is another origin than the TLS server");
    assert!(same_origin("example.test", "http://example.test", false));
}

/// Not RFC 6454, which would call the two different origins: the crate's
/// policy for plaintext requests, which a TLS-terminating proxy produces from
/// an https page, documented in `.docs/security/websocket.md`.
#[test]
fn in_plaintext_an_https_page_on_the_same_host_is_accepted_by_policy() {
    assert!(same_origin("example.test", "https://example.test", false), "behind a TLS-terminating proxy the page is https while the request is not");
    assert!(same_origin("example.test:443", "https://example.test", false), "a proxy may forward the public port with the Host");
    assert!(!same_origin("example.test:80", "https://example.test", false), "port 80 is not where an https page lives");
    assert!(!same_origin("example.test:443", "http://example.test", false), "port 443 is not where an http page lives");
}

#[test]
fn an_origin_that_is_not_a_plain_http_origin_is_never_the_same() {
    for origin in [
        "null",
        "",
        "example.test",
        "ws://example.test",
        "wss://example.test",
        "file://example.test",
        "https://",
        "https://example.test/",
        "https://example.test/chat",
        "https://user@example.test",
        "https://example.test?x",
        "https://example.test#x",
    ] {
        assert!(!same_origin("example.test", origin, true), "{origin:?} is not the serialised origin of the request's host");
    }

    let absent = handshake_to("example.test", &[], true);
    assert!(!websocket::Handshake::same_origin(&absent.headers, true), "an absent Origin is decided by `absent`, not by this check");

    let repeated = handshake_to("example.test", &["https://example.test", "https://example.test"], true);
    assert!(!websocket::Handshake::same_origin(&repeated.headers, true), "RFC 6454 §7.3: a user agent sends at most one Origin");

    let mut two_hosts = handshake_to("example.test", &["https://example.test"], true);
    two_hosts.headers.append("host", "evil.example");
    assert!(!websocket::Handshake::same_origin(&two_hosts.headers, true), "RFC 9112 §3.2: a request with more than one Host is invalid");
}

#[test]
fn a_forbidden_origin_is_answered_with_403_on_the_request_stream() {
    let mut request = websocket::Connect::request("example.test", "/chat", Version::V2_0);
    request.stream_id = Some(soyokaze::types::StreamID(7));

    let response = websocket::Handshake::forbidden(&request, Version::V2_0);
    assert_eq!(response.status_code, Some(403), "RFC 6455 §4.2.2: a server refusing the origin answers 403");
    assert_eq!(response.stream_id, Some(soyokaze::types::StreamID(7)));
}

const UPGRADE_FROM: &str = "GET /chat HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nOrigin: ";

/// A server connection that has read an upgrade request from `origin`, and
/// the peer's end of it.
async fn upgrade_from(origin: &str) -> (tokio::io::DuplexStream, soyokaze::versions::connection::AnyConnection, Message) {
    use soyokaze::versions::connection::{AnyConnection, Connection, Transport};
    use soyokaze::versions::h1::H1Connection;
    use tokio::io::AsyncWriteExt;

    let (mut peer, transport) = tokio::io::duplex(64 * 1024);
    let transport: Box<dyn Transport> = Box::new(transport);
    let mut connection = AnyConnection::H1(H1Connection::new(transport, Role::Origin, id(), limits()));

    peer.write_all(format!("{UPGRADE_FROM}{origin}\r\n\r\n").as_bytes()).await.expect("the fixture did not write");
    let request = connection.receive().await.expect("the upgrade request did not arrive");
    (peer, connection, request)
}

async fn status_line(peer: &mut tokio::io::DuplexStream) -> String {
    use tokio::io::AsyncReadExt;

    let mut head = Vec::new();
    while !head.ends_with(b"\r\n") {
        let mut octet = [0u8; 1];
        peer.read_exact(&mut octet).await.expect("no answer came back");
        head.push(octet[0]);
    }
    String::from_utf8(head).expect("the status line is text")
}

fn guarded() -> websocket::WebSocketLimits {
    websocket::WebSocketLimits { origins: Some(websocket::Origins::new(&["https://app.example"])), ..limits().into() }
}

#[tokio::test]
async fn a_server_answers_a_foreign_origin_with_403_and_keeps_serving() {
    let (mut peer, connection, mut request) = upgrade_from("https://evil.example").await;

    let answer = websocket::Handshake::answer(connection, &mut request, guarded()).await;
    assert!(matches!(answer, websocket::Answer::Refused(_)), "the connection is handed back to keep serving");
    assert!(status_line(&mut peer).await.starts_with("HTTP/1.1 403"));
}

#[tokio::test]
async fn a_server_accepts_an_allowed_origin() {
    let (mut peer, connection, mut request) = upgrade_from("https://app.example").await;

    let answer = websocket::Handshake::answer(connection, &mut request, guarded()).await;
    assert!(matches!(answer, websocket::Answer::Accepted(_)));
    assert!(status_line(&mut peer).await.starts_with("HTTP/1.1 101"));
}

#[tokio::test]
async fn accept_websocket_refuses_a_foreign_origin_with_403() {
    let (mut peer, connection, mut request) = upgrade_from("https://evil.example").await;

    let accepted = connection.accept_websocket(&mut request, guarded()).await;
    assert!(matches!(accepted, Err(Error::Protocol(_))));
    assert!(status_line(&mut peer).await.starts_with("HTTP/1.1 403"));
}

#[tokio::test]
async fn without_an_allowlist_any_origin_is_accepted() {
    let (mut peer, connection, mut request) = upgrade_from("https://anywhere.example").await;

    let open = websocket::WebSocketLimits { origins: None, ..limits().into() };
    let accepted = connection.accept_websocket(&mut request, open).await;
    assert!(accepted.is_ok());
    assert!(status_line(&mut peer).await.starts_with("HTTP/1.1 101"));
}

#[tokio::test]
async fn by_default_a_foreign_origin_is_answered_with_403() {
    let (mut peer, connection, mut request) = upgrade_from("https://evil.example").await;

    let answer = websocket::Handshake::answer(connection, &mut request, limits()).await;
    assert!(matches!(answer, websocket::Answer::Refused(_)), "RFC 6455 §10.2: cross-site WebSocket hijacking is refused without configuration");
    assert!(status_line(&mut peer).await.starts_with("HTTP/1.1 403"));
}

#[tokio::test]
async fn by_default_the_same_origin_is_accepted() {
    let (mut peer, connection, mut request) = upgrade_from("http://example.test").await;

    let accepted = connection.accept_websocket(&mut request, limits()).await;
    assert!(accepted.is_ok(), "a page from the host the request was sent to must reach it");
    assert!(status_line(&mut peer).await.starts_with("HTTP/1.1 101"));
}

// ------------------------------------------- failing the connection (§7.1.7)

fn masked_frame(fin: bool, opcode: Opcode, payload: &[u8]) -> Vec<u8> {
    let mut frame = Frame::new(opcode, payload.to_vec());
    frame.fin = fin;
    frame.mask = Some([0x37, 0xfa, 0x21, 0x3d]);
    frame.encode()
}

fn close_payload(code: u16, reason: &[u8]) -> Vec<u8> {
    [&code.to_be_bytes()[..], reason].concat()
}

/// Feeds `octets` to a server connection, and checks that receiving fails
/// with an error matching `expected`, that exactly one close frame carrying
/// `code` went out, and that the stream then ended — also after the caller
/// closes again, which must do nothing.
async fn fails_with(octets: Vec<u8>, limits: Limits, code: CloseCode, expected: fn(&Error) -> bool) {
    use tokio::io::AsyncWriteExt;
    let (mut peer, transport) = tokio::io::duplex(256 * 1024);
    let mut connection = WebSocketConnection::new(transport, Role::Origin, id(), Limits { websocket_linger_timeout: 5.0, ..limits });

    peer.write_all(&octets).await.expect("the fixture did not write");

    let received = tokio::time::timeout(std::time::Duration::from_secs(2), connection.receive_message()).await.expect("the violation was not noticed");
    let error = received.expect_err("the violation was accepted");
    assert!(expected(&error), "unexpected error {error:?}");

    tokio::time::timeout(std::time::Duration::from_secs(1), connection.close(CloseCode::Normal, ""))
        .await
        .expect("a close after failing must not wait for anything");

    let mut buffer = bytes::BytesMut::new();
    let close = next_frame(&mut peer, &mut buffer).await.expect("no close frame was sent");
    assert_eq!(close.opcode, Opcode::Close);
    assert_eq!(close.payload.get(..2), Some(&code.code().to_be_bytes()[..]), "RFC 6455 §7.4.1: the close names the fault");
    assert!(next_frame(&mut peer, &mut buffer).await.is_none(), "one close, then the end of the stream");
}

fn protocol(error: &Error) -> bool {
    matches!(error, Error::Protocol(_))
}

fn limit(error: &Error) -> bool {
    matches!(error, Error::Limit(_))
}

#[tokio::test]
async fn broken_framing_fails_the_connection_with_1002() {
    let mut reserved_bit = masked_frame(true, Opcode::Text, b"x");
    reserved_bit[0] |= 0x40;

    let violations: Vec<(&str, Vec<u8>)> = vec![
        ("a reserved bit (§5.2)", reserved_bit),
        ("a reserved opcode (§5.2)", vec![0x83, 0x80, 1, 2, 3, 4]),
        ("a control frame over 125 octets (§5.5)", masked_frame(true, Opcode::Ping, &[0u8; 126])),
        ("a fragmented control frame (§5.5)", masked_frame(false, Opcode::Ping, b"x")),
        ("a continuation with no message (§5.4)", masked_frame(true, Opcode::Continuation, b"x")),
        ("a message inside a message (§5.4)", [masked_frame(false, Opcode::Text, b"a"), masked_frame(true, Opcode::Text, b"b")].concat()),
        ("an unmasked frame from a client (§5.1)", Frame::new(Opcode::Text, b"bare".to_vec()).encode()),
        ("a one-octet close payload (§5.5.1)", masked_frame(true, Opcode::Close, &[0x03])),
    ];

    for (name, octets) in violations {
        eprintln!("{name}");
        fails_with(octets, limits(), CloseCode::ProtocolError, protocol).await;
    }
}

#[tokio::test]
async fn a_close_code_that_may_not_be_sent_fails_with_1002() {
    // RFC 6455 §7.4.1 and §7.4.2.
    for code in [0u16, 999, 1004, 1005, 1006, 1016, 1100, 2000, 2999, 5000, 65535] {
        eprintln!("close code {code}");
        fails_with(masked_frame(true, Opcode::Close, &close_payload(code, b"")), limits(), CloseCode::ProtocolError, protocol).await;
    }
}

#[tokio::test]
async fn text_that_is_not_utf8_fails_with_1007() {
    let violations: Vec<(&str, Vec<u8>)> = vec![
        ("a text message", masked_frame(true, Opcode::Text, &[0xce, 0xba, 0xff])),
        ("a fragmented text message", [masked_frame(false, Opcode::Text, b"ok"), masked_frame(true, Opcode::Continuation, &[0xed, 0xa0, 0x80])].concat()),
        (
            "text ending part-way through a code point",
            [masked_frame(false, Opcode::Text, b"ok"), masked_frame(true, Opcode::Continuation, &[0xe2, 0x82])].concat(),
        ),
        ("a close reason (§5.5.1)", masked_frame(true, Opcode::Close, &close_payload(1000, &[0xff]))),
    ];

    for (name, octets) in violations {
        eprintln!("{name}");
        fails_with(octets, limits(), CloseCode::InvalidPayload, protocol).await;
    }
}

#[tokio::test]
async fn a_message_past_the_limits_fails_with_1009() {
    fails_with(masked_frame(true, Opcode::Binary, &[0u8; 64]), Limits { max_message_size: 16, ..limits() }, CloseCode::MessageTooBig, limit).await;

    let fragments =
        [masked_frame(false, Opcode::Binary, b"a"), masked_frame(false, Opcode::Continuation, b"b"), masked_frame(true, Opcode::Continuation, b"c")].concat();
    fails_with(fragments, Limits { websocket_max_fragments: 2, ..limits() }, CloseCode::MessageTooBig, limit).await;
}

#[tokio::test]
async fn a_close_reason_of_123_octets_is_accepted_and_echoed() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, mut connection) = connection();

    let payload = close_payload(1000, &[b'a'; 123]);
    peer.write_all(&masked_frame(true, Opcode::Close, &payload)).await.expect("the fixture did not write");

    let (opcode, received) = connection.receive_message().await.expect("a close of 125 octets is within the limit");
    assert_eq!((opcode, received.as_ref()), (Opcode::Close, payload.as_slice()));
}

// --------------------------------------------- UTF-8, checked as it arrives

#[tokio::test]
async fn invalid_text_fails_at_the_fragment_that_breaks_it() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, mut connection) = connection();

    // κόσμε, then the start of an invalid sequence in the second fragment;
    // the third fragment is never sent, so only a check per fragment sees it.
    peer.write_all(&masked_frame(false, Opcode::Text, "κόσμε".as_bytes())).await.expect("the fixture did not write");
    peer.write_all(&masked_frame(false, Opcode::Continuation, &[0xf4, 0x90, 0x80])).await.expect("the fixture did not write");

    let received =
        tokio::time::timeout(std::time::Duration::from_secs(2), connection.receive_message()).await.expect("RFC 6455 §8.1: invalid text must fail at once");
    assert!(matches!(received, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn invalid_text_fails_while_its_frame_is_still_arriving() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, mut connection) = connection();

    // One frame declaring 20 octets, of which only the first, broken, few
    // are sent.
    let mut payload = "κόσμε".as_bytes().to_vec();
    payload.extend_from_slice(&[0xed, 0xa0, 0x80]);
    payload.resize(20, b'a');
    let frame = masked_frame(true, Opcode::Text, &payload);
    let head = 6;
    peer.write_all(&frame[..head + "κόσμε".len() + 2]).await.expect("the fixture did not write");

    let received =
        tokio::time::timeout(std::time::Duration::from_secs(2), connection.receive_message()).await.expect("invalid text must fail before the frame is whole");
    assert!(matches!(received, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn a_code_point_split_across_fragments_and_reads_is_accepted() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, mut connection) = connection();

    let text = "aé€𝄞z".as_bytes();
    // Every boundary, including inside each multi-octet code point.
    let pieces: Vec<&[u8]> = vec![&text[..2], &text[2..4], &text[4..6], &text[6..9], &text[9..]];
    let reader = tokio::spawn(async move { connection.receive_message().await });

    for (index, piece) in pieces.iter().enumerate() {
        let opcode = if index == 0 { Opcode::Text } else { Opcode::Continuation };
        let frame = masked_frame(index == pieces.len() - 1, opcode, piece);
        // A byte at a time, so each part of a frame is checked as it comes.
        for octet in frame {
            peer.write_all(&[octet]).await.expect("the fixture did not write");
            peer.flush().await.expect("the fixture did not flush");
            tokio::task::yield_now().await;
        }
    }

    let (opcode, payload) = reader.await.expect("the reader panicked").expect("valid text was refused");
    assert_eq!((opcode, payload.as_ref()), (Opcode::Text, text));
}

#[test]
fn the_utf8_validator_carries_partial_code_points() {
    let text = "aé€𝄞".as_bytes();
    for cut in 0..=text.len() {
        let mut validator = websocket::UTF8Validator::new();
        validator.feed(&text[..cut]).expect("a prefix of valid text is not invalid");
        validator.feed(&text[cut..]).expect("the rest completes it");
        validator.finish().expect("the text ended on a whole code point");
    }

    let mut validator = websocket::UTF8Validator::new();
    for octet in text {
        validator.feed(&[*octet]).expect("valid text fed an octet at a time");
    }
    validator.finish().expect("the text ended on a whole code point");

    let mut validator = websocket::UTF8Validator::new();
    validator.feed(&[0xe2, 0x82]).expect("an incomplete code point is not yet an error");
    assert!(validator.finish().is_err(), "but text may not end with one");
}

#[test]
fn the_utf8_validator_fails_at_the_first_impossible_octet() {
    let cases: [&[u8]; 6] = [
        &[0xff],       // never in UTF-8
        &[0xc0, 0x80], // overlong
        &[0xed, 0xa0], // a surrogate, known from its second octet
        &[0xf4, 0x90], // past U+10FFFF, known from its second octet
        &[0xe2, 0x28], // not a continuation
        &[0x80],       // a continuation with nothing to continue
    ];

    for case in cases {
        let mut whole = websocket::UTF8Validator::new();
        assert!(whole.feed(case).is_err(), "{case:x?} in one piece");

        let mut split = websocket::UTF8Validator::new();
        let failed = case.iter().any(|octet| split.feed(&[*octet]).is_err());
        assert!(failed, "{case:x?} an octet at a time");
    }
}

#[test]
fn a_mask_applied_part_way_matches_the_whole() {
    let mask = [0x11, 0x22, 0x33, 0x44];
    let payload: Vec<u8> = (0..23).collect();

    let mut whole = payload.clone();
    Frame::apply_mask(mask, &mut whole);

    for offset in 0..payload.len() {
        let mut part = payload[offset..].to_vec();
        Frame::apply_mask_at(mask, offset, &mut part);
        assert_eq!(part, whole[offset..], "offset {offset}");
    }
}

#[test]
fn a_frame_head_can_be_read_before_its_payload_arrives() {
    let frame = masked_frame(true, Opcode::Text, &[b'a'; 300]);

    assert_eq!(websocket::FrameHead::decode(&frame[..10]).expect("a partial frame is not an error"), None);
    let head = websocket::FrameHead::peek(&frame[..10]).expect("the header is valid").expect("the header has arrived");
    assert_eq!((head.opcode, head.start, head.length), (Opcode::Text, 8, 300));
    assert_eq!(websocket::FrameHead::peek(&frame[..7]).expect("a partial header is not an error"), None);
}

#[tokio::test]
async fn a_message_in_more_than_65535_fragments_is_reassembled_when_allowed() {
    // RFC 6455 §5.4 sets no limit on the number of fragments; the ceiling is
    // this end's own, and must reach past 16 bits (Autobahn 9.3.1 and 9.4.1
    // send 4 MiB in 65 536 fragments of 64 octets).
    use tokio::io::AsyncWriteExt;

    const FRAGMENTS: usize = 65_536;
    const SIZE: usize = 64;

    let (mut peer, transport) = tokio::io::duplex(1 << 20);
    let limits = Limits { max_message_size: (FRAGMENTS * SIZE) as u64, websocket_max_fragments: FRAGMENTS as u32, ..limits() };
    let mut connection = WebSocketConnection::new(transport, Role::Origin, id(), limits);

    let writer = tokio::spawn(async move {
        let mut wire = Vec::with_capacity(FRAGMENTS * (SIZE + 14));
        for index in 0..FRAGMENTS {
            let opcode = if index == 0 { Opcode::Binary } else { Opcode::Continuation };
            let mut frame = Frame::new(opcode, vec![(index % 251) as u8; SIZE]);
            frame.fin = index + 1 == FRAGMENTS;
            frame.mask = Some([1, 2, 3, 4]);
            wire.extend_from_slice(&frame.encode());
        }
        peer.write_all(&wire).await.expect("the fixture did not write");
        peer
    });

    let (opcode, payload) = connection.receive_message().await.expect("a message within both limits was refused");
    assert_eq!(opcode, Opcode::Binary);
    assert_eq!(payload.len(), FRAGMENTS * SIZE);
    assert!(payload.chunks(SIZE).enumerate().all(|(index, chunk)| chunk.iter().all(|octet| *octet == (index % 251) as u8)));

    drop(writer.await);
}

#[tokio::test]
async fn one_fragment_past_a_wide_limit_is_refused_with_1009() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const LIMIT: u32 = 70_000;

    let (mut peer, transport) = tokio::io::duplex(1 << 20);
    let mut connection = WebSocketConnection::new(transport, Role::Origin, id(), Limits { websocket_max_fragments: LIMIT, ..limits() });

    let writer = tokio::spawn(async move {
        let mut wire = Vec::new();
        for index in 0..=LIMIT {
            let opcode = if index == 0 { Opcode::Binary } else { Opcode::Continuation };
            let mut frame = Frame::new(opcode, vec![0u8; 1]);
            frame.fin = false;
            frame.mask = Some([1, 2, 3, 4]);
            wire.extend_from_slice(&frame.encode());
        }
        let _ = peer.write_all(&wire).await;
        let mut close = [0u8; 4];
        let _ = peer.read_exact(&mut close).await;
        close
    });

    assert!(matches!(connection.receive_message().await, Err(Error::Limit(_))));
    let close = writer.await.expect("the fixture task failed");
    assert_eq!(close[0] & 0x0f, Opcode::Close.code());
    assert_eq!(u16::from_be_bytes([close[2], close[3]]), 1009);
}

// ------------------------------------------------- handshake refusals (§4.2)

/// A server connection that has read `raw`, a whole request head, and the
/// peer's end of it.
async fn received(raw: &str) -> (tokio::io::DuplexStream, soyokaze::versions::connection::AnyConnection, Message) {
    use soyokaze::versions::connection::{AnyConnection, Connection, Transport};
    use soyokaze::versions::h1::H1Connection;
    use tokio::io::AsyncWriteExt;

    let (mut peer, transport) = tokio::io::duplex(64 * 1024);
    let transport: Box<dyn Transport> = Box::new(transport);
    let mut connection = AnyConnection::H1(H1Connection::new(transport, Role::Origin, id(), limits()));

    peer.write_all(raw.as_bytes()).await.expect("the fixture did not write");
    let request = connection.receive().await.expect("the request did not arrive");
    (peer, connection, request)
}

/// Reads a response head, up to and including its blank line.
async fn head(peer: &mut tokio::io::DuplexStream) -> String {
    use tokio::io::AsyncReadExt;

    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut octet = [0u8; 1];
        peer.read_exact(&mut octet).await.expect("no answer came back");
        head.push(octet[0]);
    }
    String::from_utf8(head).expect("the head is text").to_ascii_lowercase()
}

/// RFC 6455 §4.2.1 and §4.2.2: a handshake that does not match the
/// description — here, one without `Sec-WebSocket-Key` — is answered with an
/// error such as 400 Bad Request, not with a version negotiation.
#[tokio::test]
async fn a_handshake_without_a_key_is_answered_with_400() {
    let raw = "GET /chat HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n";
    let (mut peer, connection, mut request) = received(raw).await;

    let answer = websocket::Handshake::answer(connection, &mut request, limits()).await;
    assert!(matches!(answer, websocket::Answer::Refused(_)));
    assert!(head(&mut peer).await.starts_with("http/1.1 400"));
}

/// RFC 6455 §4.2.2 item 4 and §4.4: a handshake offering a version the
/// server does not understand, or none, is answered with 426 Upgrade
/// Required and a `Sec-WebSocket-Version` naming the versions it does.
#[tokio::test]
async fn a_handshake_of_another_version_is_answered_with_426_and_the_version() {
    for version in ["Sec-WebSocket-Version: 8\r\n", ""] {
        let raw = format!(
            "GET /chat HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{version}\r\n"
        );
        let (mut peer, connection, mut request) = received(&raw).await;

        let answer = websocket::Handshake::answer(connection, &mut request, limits()).await;
        assert!(matches!(answer, websocket::Answer::Refused(_)));

        let head = head(&mut peer).await;
        assert!(head.starts_with("http/1.1 426"), "{version:?}: {head:?}");
        assert!(head.contains("\r\nsec-websocket-version: 13\r\n"), "{version:?}: {head:?}");
    }
}

// ------------------------------------------------------ subprotocols (§4.1)

fn with_protocols(values: &[&str]) -> Headers {
    let mut headers = Headers::new();
    for value in values {
        headers.append("sec-websocket-protocol", *value);
    }
    headers
}

/// RFC 6455 §4.1 item 10: the client lists the subprotocols it wants in one
/// `Sec-WebSocket-Protocol`, ordered by preference; offering none leaves the
/// field out.
#[test]
fn a_client_offers_its_subprotocols_in_order() {
    let mut headers = Headers::new();
    websocket::Handshake::offer_subprotocols(&mut headers, &["chat", "superchat"]);
    assert_eq!(headers.get_all("sec-websocket-protocol").collect::<Vec<_>>(), ["chat, superchat"]);

    let mut headers = Headers::new();
    websocket::Handshake::offer_subprotocols(&mut headers, &[]);
    assert!(!headers.contains("sec-websocket-protocol"));
}

/// RFC 6455 §4.2.2 /subprotocol/: the server selects one of the values the
/// client offered, or none.
#[test]
fn a_server_selects_one_offered_subprotocol_or_none() {
    let offered = with_protocols(&["chat, superchat"]);
    assert_eq!(websocket::Handshake::select_subprotocol(&offered, &["superchat", "chat"]), Some("superchat"));
    assert_eq!(websocket::Handshake::select_subprotocol(&offered, &["chat"]), Some("chat"));
    assert_eq!(websocket::Handshake::select_subprotocol(&offered, &["mqtt"]), None);
    assert_eq!(websocket::Handshake::select_subprotocol(&offered, &[]), None);
    assert_eq!(websocket::Handshake::select_subprotocol(&with_protocols(&["chat", "mqtt"]), &["mqtt"]), Some("mqtt"));
    assert_eq!(websocket::Handshake::select_subprotocol(&Headers::new(), &["chat"]), None);
}

/// RFC 6455 §4.1 (the client's checks on the answer), item 6: a subprotocol
/// the client did not offer fails the connection; no field means none.
#[test]
fn a_client_refuses_a_subprotocol_it_did_not_offer() {
    let offered: &[&'static str] = &["chat", "superchat"];
    assert_eq!(websocket::Handshake::selected_subprotocol(&Headers::new(), offered).ok(), Some(None));
    assert_eq!(websocket::Handshake::selected_subprotocol(&with_protocols(&["superchat"]), offered).ok(), Some(Some("superchat")));
    assert!(websocket::Handshake::selected_subprotocol(&with_protocols(&["mqtt"]), offered).is_err());
    assert!(websocket::Handshake::selected_subprotocol(&with_protocols(&["chat, superchat"]), offered).is_err());
    assert!(websocket::Handshake::selected_subprotocol(&with_protocols(&["chat", "chat"]), offered).is_err());
    assert!(websocket::Handshake::selected_subprotocol(&with_protocols(&["chat"]), &[]).is_err());

    let key = websocket::Upgrade::nonce().expect("no randomness");
    let mut response = websocket::Upgrade::response(&key, Version::V1_1);
    response.headers.append("sec-websocket-protocol", "mqtt");
    assert!(websocket::Upgrade::verify_response(&response, &key, offered).is_err());

    let mut response = websocket::Connect::response(Version::V2_0);
    response.headers.append("sec-websocket-protocol", "chat");
    assert_eq!(websocket::Connect::verify_response(&response, offered).ok(), Some(Some("chat")));
    assert!(websocket::Connect::verify_response(&response, &[]).is_err());
}

/// A client and a server that share a subprotocol both end up reporting the
/// one the server selected.
#[tokio::test]
async fn both_ends_agree_on_the_subprotocol_the_server_selected() {
    use soyokaze::versions::connection::{AnyConnection, Connection, Transport};
    use soyokaze::versions::h1::H1Connection;

    let (near, far) = tokio::io::duplex(64 * 1024);
    let near: Box<dyn Transport> = Box::new(near);
    let far: Box<dyn Transport> = Box::new(far);
    let client = AnyConnection::H1(H1Connection::new(near, Role::UserAgent, id(), limits()));
    let mut server = AnyConnection::H1(H1Connection::new(far, Role::Origin, id(), limits()));

    let offering = websocket::WebSocketLimits { subprotocols: &["chat", "superchat"], ..limits().into() };
    let supporting = websocket::WebSocketLimits { subprotocols: &["superchat"], ..limits().into() };

    let opening = client.open_websocket("example.test", "/chat", offering);
    let accepting = async move {
        let mut request = server.receive().await.expect("the handshake did not arrive");
        server.accept_websocket(&mut request, supporting).await
    };

    let (opened, accepted) = tokio::join!(opening, accepting);
    assert_eq!(opened.expect("the client did not open").subprotocol(), Some("superchat"));
    assert_eq!(accepted.expect("the server did not accept").subprotocol(), Some("superchat"));
}

/// Opening a WebSocket or a tunnel can be handed to `tokio::spawn`, whichever
/// version carries it: every future a client awaits to open one is `Send`.
#[tokio::test]
async fn opening_can_run_on_a_task_of_its_own() {
    use soyokaze::versions::connection::{AnyConnection, Connection, Transport};
    use soyokaze::versions::h1::H1Connection;
    use soyokaze::versions::h2::H2Connection;

    fn sendable<T: Send>(future: T) -> T {
        future
    }

    for version in [Version::V1_1, Version::V2_0] {
        let (near, far) = tokio::io::duplex(64 * 1024);
        let open = |pipe: tokio::io::DuplexStream, role| match version {
            Version::V2_0 => AnyConnection::H2(H2Connection::new(pipe, role, id(), limits())),
            _ => AnyConnection::H1(H1Connection::new(Box::new(pipe) as Box<dyn Transport>, role, id(), limits())),
        };
        let client = open(near, Role::UserAgent);
        let mut server = open(far, Role::Origin);

        let opening = tokio::spawn(async move { client.open_websocket_with("example.test", "/chat", limits(), &Default::default()).await });
        let mut request = server.receive().await.expect("the handshake did not arrive");
        server.accept_websocket(&mut request, limits()).await.expect("the server did not accept");
        opening.await.expect("the task failed").expect("the client did not open");
    }

    let client = soyokaze::Client::default();
    drop(sendable(client.websocket("ws://example.test/")));

    let (near, _far) = tokio::io::duplex(1024);
    let connection = AnyConnection::H2(H2Connection::new(near, Role::UserAgent, id(), limits()));
    drop(sendable(connection.open_tunnel(Message::request(Method::CONNECT, "/", Version::V2_0), 1.0)));
}

// ------------------------------------------------ closing after the handler

struct Silent;

impl soyokaze::Handler for Silent {
    async fn on_request(&self, _request: soyokaze::Request) -> soyokaze::Response {
        soyokaze::Response::new(404)
    }

    async fn accept_websocket(&self, _request: &soyokaze::Request) -> bool {
        true
    }

    async fn on_websocket(&self, _socket: WebSocketConnection, _request: soyokaze::Request) {}
}

/// `Handler::on_websocket` promises the socket is closed when it returns:
/// RFC 6455 §7.1.2 starts the closing handshake with a close frame, here
/// `1000` since the handler finished.
#[tokio::test]
async fn a_socket_the_handler_left_open_is_closed_when_it_returns() {
    use soyokaze::Handler;
    use soyokaze::versions::connection::{AnyConnection, Transport};
    use soyokaze::versions::h1::H1Connection;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut peer, transport) = tokio::io::duplex(64 * 1024);
    let transport: Box<dyn Transport> = Box::new(transport);
    let connection = AnyConnection::H1(H1Connection::new(transport, Role::Origin, id(), limits()));

    peer.write_all(format!("{UPGRADE_FROM}http://example.test\r\n\r\n").as_bytes()).await.expect("the fixture did not write");
    let serving = tokio::spawn(std::sync::Arc::new(Silent).on_connection(connection));

    assert!(head(&mut peer).await.starts_with("http/1.1 101"));

    let mut frame = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(5), peer.read_to_end(&mut frame))
        .await
        .expect("the server never let go of the connection")
        .expect("reading the close failed");
    assert_eq!(frame, [0x88, 0x02, 0x03, 0xe8], "an unmasked close frame carrying 1000");

    serving.await.expect("the connection task failed");
}

/// A handler that accepts every upgrade, so whatever refuses one is the
/// origin policy below it.
#[tokio::test]
async fn a_handler_that_accepts_every_upgrade_still_refuses_a_foreign_origin_by_default() {
    use soyokaze::Handler;
    use soyokaze::versions::connection::{AnyConnection, Transport};
    use soyokaze::versions::h1::H1Connection;
    use tokio::io::AsyncWriteExt;

    let (mut peer, transport) = tokio::io::duplex(64 * 1024);
    let transport: Box<dyn Transport> = Box::new(transport);
    let connection = AnyConnection::H1(H1Connection::new(transport, Role::Origin, id(), limits()));

    peer.write_all(format!("{UPGRADE_FROM}https://evil.example\r\n\r\n").as_bytes()).await.expect("the fixture did not write");
    let serving = tokio::spawn(std::sync::Arc::new(Silent).on_connection(connection));

    assert!(head(&mut peer).await.starts_with("http/1.1 403"), "RFC 6455 §4.2.2: a refused origin is answered with 403");

    drop(peer);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), serving).await;
}

#[tokio::test]
async fn a_frame_sink_gives_back_the_memory_a_large_frame_needed() {
    let (peer, transport) = tokio::io::duplex(1024 * 1024);
    let mut sink = websocket::FrameSink::new(transport, Role::Origin, 5.0).with_idle_capacity(4096);

    let drain = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut peer = peer;
        let mut sink_hole = vec![0u8; 64 * 1024];
        while peer.read(&mut sink_hole).await.map(|count| count > 0).unwrap_or(false) {}
    });

    sink.send(Frame::new(Opcode::Binary, vec![7u8; 256 * 1024])).await.expect("the frame did not go out");
    assert!(!sink.pending());
    assert!(sink.buffered_capacity() <= 4096, "a fully written frame left {} octets of buffer behind", sink.buffered_capacity());

    sink.send(Frame::new(Opcode::Text, "again")).await.expect("the sink did not carry on after giving memory back");
    drop(sink);
    let _ = drain.await;
}

/// RFC 9110 §15.2: "A client MUST be able to parse one or more 1xx responses
/// received prior to a final response, even if the client does not expect
/// one." The 101 of a handshake may follow a 103.
#[tokio::test]
async fn a_handshake_reads_past_interim_responses() {
    use soyokaze::versions::connection::{AnyConnection, Transport};
    use soyokaze::versions::h1::H1Connection;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let mut seen = Vec::new();
        while !seen.ends_with(b"\r\n\r\n") {
            assert_ne!(server_pipe.read_buf(&mut seen).await.expect("the request did not arrive"), 0);
        }

        let head = String::from_utf8(seen).expect("the request is not text");
        let key = head
            .lines()
            .find_map(|line| line.split_once(": ").filter(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-key")))
            .expect("the request carries no key")
            .1;
        let answer = format!(
            "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            websocket::Upgrade::accept_key(key)
        );
        server_pipe.write_all(answer.as_bytes()).await.expect("the answer did not go out");
        server_pipe
    });

    let connection = AnyConnection::H1(H1Connection::new(Box::new(client_pipe) as Box<dyn Transport>, Role::UserAgent, id(), limits()));
    connection.open_websocket("example.test", "/", limits()).await.expect("an interim response failed the handshake");
    server.await.expect("the server failed");
}

/// `Limits::receive_timeout` is how long a message head may take to arrive,
/// the answer to an extended CONNECT (RFC 8441 §4) included: a server that
/// allows one and never answers it is given up on.
#[tokio::test]
async fn an_extended_connect_nobody_answers_times_out() {
    use soyokaze::tunnel::Tunnel;
    use soyokaze::versions::connection::AnyConnection;
    use soyokaze::versions::h2::H2Connection;
    use tokio::io::AsyncWriteExt;

    // SETTINGS with SETTINGS_ENABLE_CONNECT_PROTOCOL (0x8) of 1.
    let settings = [0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 1];
    let limits = Limits { receive_timeout: 0.2, ..limits() };

    for tunnel in [false, true] {
        let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
        server_pipe.write_all(&settings).await.expect("the settings did not go out");
        let connection = AnyConnection::H2(H2Connection::new(client_pipe, Role::UserAgent, id(), limits));

        let opening = async {
            if tunnel {
                let request = Tunnel::request("example", "example.test", "/", Version::V2_0).expect("the request was refused");
                connection.open_tunnel(request, 1.0).await.map(drop)
            } else {
                connection.open_websocket("example.test", "/", limits).await.map(drop)
            }
        };
        let opened = tokio::time::timeout(std::time::Duration::from_secs(3), opening).await.expect("the opening waited for ever");
        assert!(matches!(opened, Err(Error::Timeout(_))), "{:?}", opened.err());
    }
}

/// A transport that takes every write but never finishes shutting down, as
/// TLS does while its peer does not read (its close_notify cannot go out).
struct NeverShuts;

impl tokio::io::AsyncRead for NeverShuts {
    fn poll_read(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>, _: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
}

impl tokio::io::AsyncWrite for NeverShuts {
    fn poll_write(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>, data: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
}

/// RFC 6455 §7.1.1: a server may close the connection "by whatever means
/// necessary" when the peer does not cooperate. One that stops reading must
/// not hold a socket that is being closed for longer than the write timeout.
#[tokio::test(start_paused = true)]
async fn closing_does_not_wait_forever_on_a_transport_that_never_shuts_down() {
    let mut socket = WebSocketConnection::new(NeverShuts, Role::Origin, id(), limits());
    let closing = tokio::time::timeout(std::time::Duration::from_secs(60), socket.close(CloseCode::Normal, "")).await;
    assert!(closing.is_ok(), "the close is still waiting on the transport");
}
