use bytes::{Bytes, BytesMut};
use tokio::io::AsyncWriteExt;

use soyokaze::Error;
use soyokaze::codecs::compression::Compression;
use soyokaze::codecs::fields::HeaderField;
use soyokaze::hsts::HSTSPolicy;
use soyokaze::tls::Security;
use soyokaze::types::Limits;
use soyokaze::types::{Body, ConnectionID, Headers, Message, Method, Port, Role, StreamID, Version};
use soyokaze::versions::common;
use soyokaze::versions::connection::Connection;
use soyokaze::versions::h2::{self, Frame, FrameHeader, FrameType, H2Connection, Settings, StreamState};
use soyokaze::{Client, ClientConfig, Handler, Server, ServerConfig};

fn limits() -> Limits {
    Limits { read_timeout: 5.0, write_timeout: 5.0, receive_timeout: 5.0, send_timeout: 5.0, ..Limits::default() }
}

fn id() -> ConnectionID {
    ConnectionID(bytes::Bytes::from_static(b"test"))
}

fn split(encoded: &[u8]) -> (FrameHeader, &[u8]) {
    let octets = <[u8; h2::FrameHeader::SIZE]>::try_from(&encoded[..h2::FrameHeader::SIZE]).expect("an encoded frame is shorter than a frame header");

    let (_, header) = FrameHeader::decode(&octets);
    (header.expect("an encoded frame named a frame type that does not exist"), &encoded[h2::FrameHeader::SIZE..])
}

fn reencode(frame: &Frame) -> Option<Frame> {
    let encoded = frame.encode();
    let (header, payload) = split(&encoded);
    Frame::decode(header, Bytes::copy_from_slice(payload)).ok()
}

#[test]
fn a_frame_header_round_trips() {
    let header = FrameHeader { length: 1234, kind: FrameType::Headers, flags: 0x05, stream_id: StreamID(7) };

    let octets = header.encode();
    assert_eq!(octets.len(), h2::FrameHeader::SIZE);
    assert_eq!(FrameHeader::decode(&octets), (1234, Some(header)));
}

#[test]
fn a_frame_header_masks_off_the_reserved_bit() {
    let octets = [0, 0, 0, 0x04, 0, 0xff, 0xff, 0xff, 0xff];
    let (length, header) = FrameHeader::decode(&octets);

    assert_eq!(length, 0);
    assert_eq!(header.map(|header| header.stream_id), Some(StreamID(h2::Settings::MAXIMUM_WINDOW_SIZE as u64)));
}

#[test]
fn an_unknown_frame_type_is_reported_but_still_measured() {
    let octets = [0, 0, 8, 0xfe, 0, 0, 0, 0, 0];
    assert_eq!(FrameHeader::decode(&octets), (8, None), "an unknown type must still yield its length");

    for code in 0..=9u8 {
        assert_eq!(FrameType::from_code(code).map(|kind| kind.code()), Some(code));
    }
    assert_eq!(FrameType::from_code(10), None);
}

#[test]
fn frame_types_know_where_they_belong() {
    assert_eq!(FrameType::Data.streamed(), Some(true));
    assert_eq!(FrameType::Settings.streamed(), Some(false));
    assert_eq!(FrameType::WindowUpdate.streamed(), None, "WINDOW_UPDATE is valid either way");
}

#[test]
fn every_frame_round_trips() {
    let frames = [
        Frame::Data { stream_id: StreamID(1), end_stream: true, data: b"hello".to_vec().into() },
        Frame::Data { stream_id: StreamID(1), end_stream: false, data: Vec::new().into() },
        Frame::Headers { stream_id: StreamID(3), end_stream: false, end_headers: true, dependency: None, block: vec![0x82].into() },
        Frame::Priority { stream_id: StreamID(5), dependency: StreamID(3), exclusive: true, weight: 16 },
        Frame::RstStream { stream_id: StreamID(7), error_code: h2::Code::CANCEL },
        Frame::Settings { ack: false, params: vec![(h2::Settings::MAX_FRAME_SIZE, 16_384)] },
        Frame::Settings { ack: true, params: Vec::new() },
        Frame::Ping { ack: false, payload: [1, 2, 3, 4, 5, 6, 7, 8] },
        Frame::GoAway { last_stream_id: StreamID(9), error_code: h2::Code::NO_ERROR, debug_data: b"bye".to_vec() },
        Frame::WindowUpdate { stream_id: StreamID(0), increment: 65_535 },
        Frame::Continuation { stream_id: StreamID(3), end_headers: true, block: vec![0x86].into() },
    ];

    for frame in frames {
        assert_eq!(reencode(&frame).as_ref(), Some(&frame), "{frame:?} did not survive re-encoding");
    }
}

#[test]
fn a_push_promise_round_trips_with_its_promised_stream() {
    let frame = Frame::PushPromise { stream_id: StreamID(1), promised_stream_id: StreamID(2), block: vec![0x82, 0x86].into() };

    assert_eq!(reencode(&frame).as_ref(), Some(&frame));
}

#[test]
fn padding_is_stripped_from_the_payload() {
    let payload = [0x02, b'a', b'b', b'c', 0x00, 0x00];
    let header = FrameHeader { length: payload.len() as u32, kind: FrameType::Data, flags: h2::Flag::PADDED, stream_id: StreamID(1) };

    assert_eq!(
        Frame::decode(header, Bytes::copy_from_slice(&payload)).ok(),
        Some(Frame::Data { stream_id: StreamID(1), end_stream: false, data: b"abc".to_vec().into() }),
    );
}

#[test]
fn refuses_padding_longer_than_the_payload() {
    let payload = [0xff, b'a'];
    let header = FrameHeader { length: payload.len() as u32, kind: FrameType::Data, flags: h2::Flag::PADDED, stream_id: StreamID(1) };

    assert!(Frame::decode(header, Bytes::copy_from_slice(&payload)).is_err());

    let empty = FrameHeader { length: 0, kind: FrameType::Data, flags: h2::Flag::PADDED, stream_id: StreamID(1) };
    assert!(Frame::decode(empty, Bytes::copy_from_slice(&[])).is_err(), "a padded frame must carry at least the padding length");
}

#[test]
fn a_priority_prefix_is_stripped_from_a_header_block() {
    let payload = [0x00, 0x00, 0x00, 0x03, 0x10, 0x82];
    let header = FrameHeader { length: payload.len() as u32, kind: FrameType::Headers, flags: h2::Flag::PRIORITY, stream_id: StreamID(1) };

    assert_eq!(
        Frame::decode(header, Bytes::copy_from_slice(&payload)).ok(),
        Some(Frame::Headers { stream_id: StreamID(1), end_stream: false, end_headers: false, dependency: Some(StreamID(3)), block: vec![0x82].into() }),
    );
}

#[test]
fn refuses_a_frame_whose_length_does_not_match_its_payload() {
    let header = FrameHeader { length: 9, kind: FrameType::Data, flags: 0, stream_id: StreamID(1) };
    assert!(Frame::decode(header, Bytes::copy_from_slice(b"short")).is_err());
}

#[test]
fn refuses_a_frame_on_the_wrong_stream() {
    let on_connection = FrameHeader { length: 0, kind: FrameType::Data, flags: 0, stream_id: StreamID(0) };
    assert!(Frame::decode(on_connection, Bytes::copy_from_slice(&[])).is_err());

    let on_stream = FrameHeader { length: 0, kind: FrameType::Settings, flags: 0, stream_id: StreamID(1) };
    assert!(Frame::decode(on_stream, Bytes::copy_from_slice(&[])).is_err());
}

#[test]
fn refuses_frames_of_the_wrong_fixed_size() {
    for (kind, length) in [(FrameType::RstStream, 4usize), (FrameType::Ping, 8), (FrameType::WindowUpdate, 4)] {
        let stream_id = if kind == FrameType::Ping { StreamID(0) } else { StreamID(1) };

        for wrong in [length - 1, length + 1] {
            let payload = vec![1u8; wrong];
            let header = FrameHeader { length: wrong as u32, kind, flags: 0, stream_id };
            assert!(Frame::decode(header, Bytes::copy_from_slice(&payload)).is_err(), "{kind:?} accepted {wrong} octets");
        }
    }
}

#[test]
fn refuses_a_settings_frame_that_is_not_a_run_of_pairs() {
    let payload = [0u8; 7];
    let header = FrameHeader { length: 7, kind: FrameType::Settings, flags: 0, stream_id: StreamID(0) };
    assert!(Frame::decode(header, Bytes::copy_from_slice(&payload)).is_err());

    let acked = FrameHeader { length: 6, kind: FrameType::Settings, flags: h2::Flag::ACK, stream_id: StreamID(0) };
    assert!(Frame::decode(acked, Bytes::copy_from_slice(&[0u8; 6])).is_err());
}

#[test]
fn refuses_a_zero_window_update() {
    let header = FrameHeader { length: 4, kind: FrameType::WindowUpdate, flags: 0, stream_id: StreamID(1) };
    assert!(Frame::decode(header, Bytes::copy_from_slice(&[0, 0, 0, 0])).is_err());
}

#[test]
fn refuses_a_goaway_or_push_promise_that_is_too_short() {
    let goaway = FrameHeader { length: 7, kind: FrameType::GoAway, flags: 0, stream_id: StreamID(0) };
    assert!(Frame::decode(goaway, Bytes::copy_from_slice(&[0u8; 7])).is_err());

    let promise = FrameHeader { length: 3, kind: FrameType::PushPromise, flags: 0, stream_id: StreamID(1) };
    assert!(Frame::decode(promise, Bytes::copy_from_slice(&[0u8; 3])).is_err());
}

#[test]
fn decoding_arbitrary_payloads_never_panics() {
    for code in 0..=9u8 {
        let Some(kind) = FrameType::from_code(code) else {
            continue;
        };

        for length in 0..12usize {
            for flags in [0u8, h2::Flag::PADDED, h2::Flag::PRIORITY, h2::Flag::END_STREAM | h2::Flag::END_HEADERS, 0xff] {
                for stream_id in [StreamID(0), StreamID(1)] {
                    let payload = vec![0xffu8; length];
                    let header = FrameHeader { length: length as u32, kind, flags, stream_id };
                    let _ = Frame::decode(header, Bytes::copy_from_slice(&payload));
                }
            }
        }
    }
}

#[test]
fn settings_carry_the_parameters_that_are_set() {
    let settings = Settings::default();
    let params = settings.parameters();

    assert!(params.iter().any(|(id, _)| *id == h2::Settings::INITIAL_WINDOW_SIZE));
    assert!(!params.iter().any(|(id, _)| *id == h2::Settings::MAX_CONCURRENT_STREAMS), "an unset limit is not advertised");

    let bounded = Settings { max_concurrent_streams: Some(100), max_header_list_size: Some(4096), ..settings };
    let params = bounded.parameters();
    assert!(params.iter().any(|(id, value)| (*id, *value) == (h2::Settings::MAX_CONCURRENT_STREAMS, 100)));
    assert!(params.iter().any(|(id, value)| (*id, *value) == (h2::Settings::MAX_HEADER_LIST_SIZE, 4096)));
}

#[test]
fn applying_a_window_size_reports_the_change_to_apply_to_open_streams() {
    let mut settings = Settings::default();

    let change = settings.apply(h2::Settings::INITIAL_WINDOW_SIZE, 131_070);
    assert_eq!(change.ok(), Some(131_070 - h2::Settings::DEFAULT_INITIAL_WINDOW_SIZE as i64));

    let back = settings.apply(h2::Settings::INITIAL_WINDOW_SIZE, 0);
    assert_eq!(back.ok(), Some(-131_070));
}

#[test]
fn refuses_settings_outside_their_permitted_range() {
    let mut settings = Settings::default();

    assert!(settings.apply(h2::Settings::ENABLE_PUSH, 2).is_err());
    assert!(settings.apply(h2::Settings::ENABLE_CONNECT_PROTOCOL, 2).is_err());
    assert!(settings.apply(h2::Settings::INITIAL_WINDOW_SIZE, h2::Settings::MAXIMUM_WINDOW_SIZE + 1).is_err());
    assert!(settings.apply(h2::Settings::MAX_FRAME_SIZE, h2::Settings::DEFAULT_MAX_FRAME_SIZE - 1).is_err());
    assert!(settings.apply(h2::Settings::MAX_FRAME_SIZE, h2::Settings::MAXIMUM_FRAME_SIZE + 1).is_err());

    assert!(settings.apply(0xff, 1).is_ok());
}

#[test]
fn stream_states_close_from_each_side() {
    assert!(StreamState::Idle.receivable() && StreamState::Idle.sendable());
    assert!(StreamState::HalfClosedLocal.receivable() && !StreamState::HalfClosedLocal.sendable());
    assert!(!StreamState::HalfClosedRemote.receivable() && StreamState::HalfClosedRemote.sendable());
    assert!(!StreamState::Closed.receivable() && !StreamState::Closed.sendable());

    assert_eq!(StreamState::Open.close_local(), StreamState::HalfClosedLocal);
    assert_eq!(StreamState::HalfClosedRemote.close_local(), StreamState::Closed);
    assert_eq!(StreamState::Open.close_remote(), StreamState::HalfClosedRemote);
    assert_eq!(StreamState::HalfClosedLocal.close_remote(), StreamState::Closed);
}

#[test]
fn a_request_becomes_pseudo_headers_and_back() {
    let mut headers = Headers::new();
    headers.append("host", "example.test");
    headers.append("accept", "*/*");

    let mut request = Message::request(Method::GET, "/index.html", Version::V2_0);
    request.headers = headers;
    request.security.secure = true;

    let fields = common::Fields::of(&request).expect("a request did not become fields");
    assert_eq!(fields[0], HeaderField::new(":method", "GET"));
    assert_eq!(fields[1], HeaderField::new(":scheme", "https"));
    assert_eq!(fields[2], HeaderField::new(":authority", "example.test"));
    assert_eq!(fields[3], HeaderField::new(":path", "/index.html"));

    let back = common::Fields::message(&fields, Version::V2_0).expect("fields did not become a message");
    assert_eq!(back.method, Some(Method::GET));
    assert_eq!(back.target.as_deref(), Some("/index.html"));
    assert!(back.security.secure);
    assert_eq!(back.headers.get("host"), Some("example.test"));
}

/// RFC 9113 §8.3.1: `:method` carries the method of RFC 9110 §9.1, which
/// is any token, exactly as written.
#[test]
fn an_extension_method_becomes_pseudo_headers_and_back() {
    let method: Method = "PROPFIND".parse().expect("PROPFIND is a token");
    let mut request = Message::request(method, "/dav/", Version::V2_0);
    request.headers.append("host", "example.test");

    let fields = common::Fields::of(&request).expect("an extension method did not become fields");
    assert_eq!(fields[0], HeaderField::new(":method", "PROPFIND"));
    assert!(fields.contains(&HeaderField::new(":path", "/dav/")), "an extension method names a path as any request does");

    let back = common::Fields::message(&fields, Version::V2_0).expect("fields did not become a message");
    assert_eq!(back.method, Some(method));

    let lower = [
        HeaderField::new(":method", "get"),
        HeaderField::new(":scheme", "https"),
        HeaderField::new(":authority", "example.test"),
        HeaderField::new(":path", "/"),
    ];
    let back = common::Fields::message(&lower, Version::V2_0).expect("a lowercase method is a token");
    assert_ne!(back.method, Some(Method::GET), "a method is case-sensitive");
    assert_eq!(back.method.map(|method| method.to_string()).as_deref(), Some("get"));

    let longer = "M".repeat(soyokaze::ExtensionMethod::CAPACITY + 1);
    for name in ["G T", "GET/", "", longer.as_str()] {
        let fields = [
            HeaderField::new(":method", name),
            HeaderField::new(":scheme", "https"),
            HeaderField::new(":authority", "example.test"),
            HeaderField::new(":path", "/"),
        ];
        assert!(common::Fields::message(&fields, Version::V2_0).is_err(), "{name:?} is refused");
    }
}

#[tokio::test]
async fn an_extension_method_crosses_a_connection_with_a_body() {
    let (mut client, mut server) = pair().await;

    let method: Method = "REPORT".parse().expect("REPORT is a token");
    let mut request = Message::request(method, "/calendars/", Version::V2_0);
    request.headers = Headers::new();
    request.body = Some(Body::Text("<report/>".to_owned()));
    request.security.secure = true;
    client.send(request).await.expect("the request did not send");

    let mut received = server.receive().await.expect("the request did not arrive");
    received.collect_body(u64::MAX).await.expect("the request body did not arrive");
    assert_eq!(received.method, Some(method));
    assert_eq!(received.body, Some(Body::Data(bytes::Bytes::from_static(b"<report/>"))));

    let mut response = Message { version: Version::V2_0, ..Message::from(soyokaze::PlainTextResponse::new("done")) };
    response.stream_id = received.stream_id;
    server.send(response).await.expect("the response did not send");

    let mut answer = client.receive().await.expect("the response did not arrive");
    answer.collect_body(u64::MAX).await.expect("the response body did not arrive");
    assert_eq!(answer.body, Some(Body::Data(bytes::Bytes::from_static(b"done"))), "a response to an extension method carries its body");
}

/// With `Limits::content_codings` off, a client connection asks for no
/// coding and hands a coded response over as it came.
#[tokio::test]
async fn a_client_that_negotiates_no_codings_neither_asks_nor_decodes() {
    let (client_pipe, server_pipe) = tokio::io::duplex(256 * 1024);
    let off = Limits { content_codings: false, ..limits() };
    let mut client =
        H2Connection::new(client_pipe, Role::UserAgent, id(), off).with_request_finalizer(soyokaze::finalizer::RequestFinalizer::new(Some("example.test")));
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits());

    let mut request = Message::request(Method::GET, "/", Version::V2_0);
    request.security.secure = true;
    client.send(request).await.expect("the request did not send");

    let received = server.receive().await.expect("the request did not arrive");
    assert!(!received.headers.contains("accept-encoding"), "no Accept-Encoding is added");

    let coded = Compression::Gzip.encode(b"hello").expect("the fixture did not encode");
    let mut response = Message::response(200, Version::V2_0);
    response.headers.append("content-encoding", "gzip");
    response.body = Some(Body::Data(coded.clone()));
    response.stream_id = received.stream_id;
    server.send(response).await.expect("the response did not send");

    let mut answer = client.receive().await.expect("the response did not arrive");
    answer.collect_body(u64::MAX).await.expect("the response body did not arrive");
    assert_eq!(answer.headers.get("content-encoding"), Some("gzip"));
    assert_eq!(answer.body, Some(Body::Data(coded)), "the body is handed over coded");
}

#[test]
fn a_connect_request_carries_only_an_authority() {
    let request = Message::request(Method::CONNECT, "example.test:443", Version::V2_0);

    let fields = common::Fields::of(&request).expect("a CONNECT did not become fields");
    assert_eq!(fields, vec![HeaderField::new(":method", "CONNECT"), HeaderField::new(":authority", "example.test:443")]);

    let back = common::Fields::message(&fields, Version::V2_0).expect("fields did not become a message");
    assert_eq!(back.method, Some(Method::CONNECT));
    assert_eq!(back.target.as_deref(), Some("example.test:443"));
}

#[test]
fn refuses_a_field_section_that_breaks_the_rules() {
    let cases: &[(&str, Vec<HeaderField>)] = &[
        ("an uppercase field name", vec![HeaderField::new("Accept", "*/*")]),
        ("a connection-specific field", vec![HeaderField::new(":status", "200"), HeaderField::new("connection", "close")]),
        ("a TE that does not ask for trailers", vec![HeaderField::new(":status", "200"), HeaderField::new("te", "gzip")]),
        ("a pseudo-header after a regular field", vec![HeaderField::new("accept", "*/*"), HeaderField::new(":status", "200")]),
        ("a repeated pseudo-header", vec![HeaderField::new(":status", "200"), HeaderField::new(":status", "204")]),
        ("an undefined pseudo-header", vec![HeaderField::new(":nonsense", "1")]),
        ("a status that is not three digits", vec![HeaderField::new(":status", "20")]),
        // RFC 9110 §15: "All valid status codes are within the range of 100
        // to 599, inclusive."
        ("a status below 100", vec![HeaderField::new(":status", "099")]),
        ("a status above 599", vec![HeaderField::new(":status", "600")]),
        ("neither a method nor a status", vec![HeaderField::new("accept", "*/*")]),
        ("a request with no scheme", vec![HeaderField::new(":method", "GET"), HeaderField::new(":path", "/")]),
        ("a request with an empty path", vec![HeaderField::new(":method", "GET"), HeaderField::new(":scheme", "https"), HeaderField::new(":path", "")]),
        (
            "a response pseudo-header on a request",
            vec![HeaderField::new(":method", "GET"), HeaderField::new(":scheme", "https"), HeaderField::new(":path", "/"), HeaderField::new(":status", "200")],
        ),
    ];

    for (description, fields) in cases {
        assert!(common::Fields::message(fields, Version::V2_0).is_err(), "{description} should be refused");
    }
}

#[test]
fn refuses_to_frame_a_connection_specific_field() {
    let mut headers = Headers::new();
    headers.append("connection", "keep-alive");

    let mut response = Message::response(200, Version::V2_0);
    response.headers = headers;

    assert!(matches!(common::Fields::of(&response), Err(Error::Protocol(_))));
}

/// RFC 9110 §15: a status code is within 100 to 599, so none outside goes
/// on the wire.
#[test]
fn refuses_to_frame_a_status_outside_100_to_599() {
    for status_code in [0u16, 99, 600, 999] {
        let response = Message::response(status_code, Version::V2_0);
        assert!(matches!(common::Fields::of(&response), Err(Error::Protocol(_))), "{status_code} was framed");
    }

    for status_code in [100u16, 599] {
        let response = Message::response(status_code, Version::V2_0);
        assert!(common::Fields::of(&response).is_ok(), "{status_code} was refused");
    }
}

/// RFC 9110 §8.6: "A server MUST NOT send a Content-Length header field in
/// any response with a status code of 1xx (Informational) or 204 (No
/// Content)."
#[test]
fn refuses_to_frame_content_length_on_a_1xx_or_a_204() {
    for status_code in [100u16, 103, 204] {
        let mut response = Message::response(status_code, Version::V2_0);
        response.headers.append("content-length", "0");
        assert!(matches!(common::Fields::of(&response), Err(Error::Protocol(_))), "Content-Length went out on a {status_code}");
    }

    // A 304 may carry the length the representation would have had.
    let mut response = Message::response(304, Version::V2_0);
    response.headers.append("content-length", "10");
    assert!(common::Fields::of(&response).is_ok());
}

/// The address the loopback fixtures pretend a peer dialled from.
fn peer() -> std::net::SocketAddr {
    "203.0.113.7:54321".parse().expect("the fixture address did not parse")
}

async fn pair() -> (H2Connection, H2Connection) {
    let (client_pipe, server_pipe) = tokio::io::duplex(256 * 1024);

    // RFC 9113 §8.3.1: a request names its authority, which the client's
    // finalizer adds as it would for a connection it dialled.
    let client = H2Connection::new(client_pipe, Role::UserAgent, id(), limits())
        .with_request_finalizer(soyokaze::finalizer::RequestFinalizer::new(Some("example.test")));
    let server = H2Connection::new(server_pipe, Role::Origin, id(), limits()).with_client(Some(peer()));

    (client, server)
}

#[tokio::test]
async fn a_request_and_response_cross_a_connection() {
    let (mut client, mut server) = pair().await;

    let mut request = Message::request(Method::POST, "/submit", Version::V2_0);
    request.headers = Headers::new();
    request.body = Some(Body::Text("hello".to_owned()));
    request.security.secure = true;

    client.send(request).await.expect("the request did not send");

    let mut received = server.receive().await.expect("the request did not arrive");
    received.collect_body(u64::MAX).await.expect("the request body did not arrive");
    assert_eq!(received.method, Some(Method::POST));
    assert_eq!(received.target.as_deref(), Some("/submit"));
    assert_eq!(received.body, Some(Body::Data(bytes::Bytes::from_static(b"hello"))));

    let stream_id = received.stream_id.expect("the request named no stream");
    assert_eq!(stream_id, StreamID(1), "a client opens odd-numbered streams");

    let mut response = Message { version: Version::V2_0, ..Message::from(soyokaze::PlainTextResponse::new("thanks")) };
    response.stream_id = Some(stream_id);
    server.send(response).await.expect("the response did not send");

    let mut answer = client.receive().await.expect("the response did not arrive");
    answer.collect_body(u64::MAX).await.expect("the response body did not arrive");
    assert_eq!(answer.status_code, Some(200));
    assert_eq!(answer.body, Some(Body::Data(bytes::Bytes::from_static(b"thanks"))));
}

#[tokio::test]
async fn a_configured_hsts_policy_rides_only_on_a_secure_transport() {
    for secure in [false, true] {
        let (client_pipe, server_pipe) = tokio::io::duplex(256 * 1024);

        let mut client = H2Connection::new(client_pipe, Role::UserAgent, id(), limits())
            .with_request_finalizer(soyokaze::finalizer::RequestFinalizer::new(Some("example.test")));
        let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits())
            .with_response_finalizer(soyokaze::finalizer::ResponseFinalizer::new(Some(HSTSPolicy::new(600))))
            .with_security(Security { secure, ..Security::default() });

        let mut request = Message::request(Method::GET, "/", Version::V2_0);
        request.headers = Headers::new();
        request.security.secure = true;
        client.send(request).await.expect("the request did not send");

        let received = server.receive().await.expect("the request did not arrive");

        let mut response = Message { version: Version::V2_0, ..Message::from(soyokaze::PlainTextResponse::new("ok")) };
        response.stream_id = received.stream_id;
        server.send(response).await.expect("the response did not send");

        let answer = client.receive().await.expect("the response did not arrive");
        let policy = answer.headers.get("strict-transport-security");

        match secure {
            false => assert_eq!(policy, None, "a plaintext response must not advertise HSTS"),
            true => assert_eq!(policy, Some("max-age=600"), "a secure response must advertise the configured policy"),
        }
    }
}

#[tokio::test]
async fn trailers_arrive_after_the_body() {
    let (mut client, mut server) = pair().await;

    let mut trailers = Headers::new();
    trailers.append("x-checksum", "deadbeef");

    let mut request = Message::request(Method::POST, "/submit", Version::V2_0);
    request.headers = Headers::new();
    request.body = Some(Body::Text("hello".to_owned()));
    request.trailers = Some(trailers);

    client.send(request).await.expect("the request did not send");

    let mut received = server.receive().await.expect("the request did not arrive");
    received.collect_body(u64::MAX).await.expect("the request body did not arrive");
    assert_eq!(received.body, Some(Body::Data(bytes::Bytes::from_static(b"hello"))));
    assert_eq!(received.trailers.as_ref().and_then(|trailers| trailers.get("x-checksum")), Some("deadbeef"),);
}

#[tokio::test]
async fn a_field_block_spanning_continuation_frames_is_reassembled() {
    let (mut client, mut server) = pair().await;

    let mut headers = Headers::new();
    for index in 0..64 {
        headers.append(format!("x-field-{index}"), "x".repeat(512));
    }

    let mut request = Message::request(Method::GET, "/", Version::V2_0);
    request.headers = headers;

    let fields = common::Fields::of(&request).expect("the request did not become fields");
    let block = soyokaze::codecs::hpack::Encoder::new().encode(&fields);
    assert!(block.len() > h2::Settings::DEFAULT_MAX_FRAME_SIZE as usize, "the field section fits in one frame after all");

    client.send(request).await.expect("the request did not send");

    let received = server.receive().await.expect("the request did not arrive");
    let headers = &received.headers;
    assert_eq!(headers.get("x-field-63").map(str::len), Some(512));
}

/// RFC 9113 §6.7: "Receivers of a PING frame that does not include an ACK
/// flag MUST send a PING frame with the ACK flag set in response, with an
/// identical frame payload."
#[tokio::test]
async fn a_ping_is_answered_with_its_own_payload() {
    let (mut raw, _server) = facing(Role::Origin, limits(), Vec::new()).await;

    raw.send(&[Frame::Ping { ack: false, payload: [9; 8] }]).await;

    let frames = raw.until(|frame| matches!(frame, Frame::Ping { ack: true, .. })).await;
    let acknowledged = frames.iter().find_map(|frame| match frame {
        Frame::Ping { ack: true, payload } => Some(*payload),
        _ => None,
    });

    assert_eq!(acknowledged, Some([9; 8]), "a ping must come back with the payload it carried");
}

#[tokio::test]
async fn refuses_a_preface_that_is_not_the_preface() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits());

    client_pipe.write_all(b"GET / HTTP/1.1\r\n\r\nnot the preface").await.expect("the fixture did not write");

    assert!(matches!(server.receive().await, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn refuses_a_stream_the_peer_may_not_open() {
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    let block = Frame::Headers { stream_id: StreamID(2), end_stream: true, end_headers: true, dependency: None, block: vec![0x82, 0x86, 0x84].into() };
    raw.send(&[block]).await;

    assert!(matches!(server.receive().await, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn refuses_a_stream_identifier_that_goes_backwards() {
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    let request = |stream_id| Frame::Headers {
        stream_id,
        end_stream: true,
        end_headers: true,
        dependency: None,
        // :method GET, :scheme http, :path /, and a literal :authority
        // (RFC 7541 §6.2.2, name index 1), which RFC 9113 §8.3.1 requires.
        block: [&[0x82, 0x86, 0x84, 0x01, 0x0c][..], b"example.test"].concat().into(),
    };

    raw.send(&[request(StreamID(3))]).await;
    server.receive().await.expect("the first request did not arrive");

    raw.send(&[request(StreamID(1))]).await;
    assert!(matches!(server.receive().await, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn refuses_a_continuation_that_starts_a_block() {
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    let stray = Frame::Continuation { stream_id: StreamID(1), end_headers: true, block: vec![0x82].into() };
    raw.send(&[stray]).await;

    assert!(matches!(server.receive().await, Err(Error::Protocol(_))));
}

/// RFC 9113 §6.10 puts no bound on how many CONTINUATION frames a field
/// block may span, and §4.2 lets each carry any length up to the frame size,
/// one octet included. A block cut into many one-octet frames — more frames
/// than the block has fields — is still one well-formed request.
#[tokio::test]
async fn a_field_block_in_many_small_continuation_frames_is_reassembled() {
    let limits = Limits { max_header_count: 8, ..limits() };
    let (mut raw, server) = facing(Role::Origin, limits, Vec::new()).await;

    let pad = "p".repeat(600);
    let block = raw.block(&[GET[0], GET[1], GET[2], ("x-pad", &pad)]);
    assert!(block.len() > 200, "the block is too short to need many frames");

    let mut frames = vec![Frame::Headers { stream_id: StreamID(1), end_stream: true, end_headers: false, dependency: None, block: block.slice(..1) }];
    for index in 1..block.len() {
        frames.push(Frame::Continuation { stream_id: StreamID(1), end_headers: index + 1 == block.len(), block: block.slice(index..index + 1) });
    }
    raw.send(&frames).await;

    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].headers.get("x-pad"), Some(pad.as_str()));
}

/// A CONTINUATION frame may be empty, so the octet ceiling alone does not
/// end a block that never ends (the CONTINUATION flood, CVE-2024-27316):
/// such a block is cut off rather than gathered for as long as it is sent.
#[tokio::test]
async fn a_flood_of_empty_continuation_frames_is_refused() {
    let limits = Limits { max_headers_size: 16 * 1024, ..limits() };
    let (mut raw, server) = facing(Role::Origin, limits, Vec::new()).await;

    let block = raw.block(&GET);
    let mut frames = vec![Frame::Headers { stream_id: StreamID(1), end_stream: true, end_headers: false, dependency: None, block }];
    frames.extend((0..20_000).map(|_| Frame::Continuation { stream_id: StreamID(1), end_headers: false, block: bytes::Bytes::new() }));
    raw.send(&frames).await;

    let (delivered, error) = settle(&server).await;
    assert!(delivered.is_empty());
    assert!(matches!(error, Some(Error::Limit(_))), "an endless field block was gathered: {error:?}");
}

#[tokio::test]
async fn refuses_data_on_a_stream_that_was_never_opened() {
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    raw.send(&[Frame::Data { stream_id: StreamID(1), end_stream: false, data: b"x".to_vec().into() }]).await;

    assert!(matches!(server.receive().await, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn refuses_a_frame_larger_than_the_advertised_maximum() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(256 * 1024);
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits());

    let header = FrameHeader { length: h2::Settings::DEFAULT_MAX_FRAME_SIZE + 1, kind: FrameType::Data, flags: 0, stream_id: StreamID(1) };

    let mut out = BytesMut::from(h2::PREFACE);
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(&[0u8; 16]);

    client_pipe.write_all(&out).await.expect("the fixture did not write");

    assert!(matches!(server.receive().await, Err(Error::Limit(_))));
}

#[tokio::test]
async fn an_idle_frame_budget_is_enforced() {
    let (mut raw, server) = facing(Role::Origin, Limits { max_idle_frames: 4, ..limits() }, Vec::new()).await;

    let pings: Vec<Frame> = (0..32).map(|_| Frame::Ping { ack: false, payload: [0; 8] }).collect();
    raw.send(&pings).await;

    let (_, error) = settle(&server).await;
    assert!(matches!(error, Some(Error::Limit(_))), "a flood of frames that advance nothing must be refused: {error:?}");
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::ENHANCE_YOUR_CALM));
}

struct Counting<T> {
    inner: T,
    writes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Counting<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Counting<T> {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>, data: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        let written = std::pin::Pin::new(&mut self.inner).poll_write(context, data);

        if let std::task::Poll::Ready(Ok(_)) = written {
            self.writes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        written
    }

    fn poll_flush(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

#[tokio::test]
async fn a_field_block_and_its_data_leave_in_one_write() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(256 * 1024);
    let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

    // Only a client opens a stream, so the response below answers a request
    // rather than originating one: RFC 9113 §5.1 leaves a server nothing to
    // send HEADERS on until one has arrived.
    let block = soyokaze::codecs::hpack::Encoder::new().encode(&[
        HeaderField::new(":method", "GET"),
        HeaderField::new(":authority", "example.test"),
        HeaderField::new(":scheme", "http"),
        HeaderField::new(":path", "/"),
    ]);

    let mut opening = BytesMut::new();
    opening.extend_from_slice(h2::PREFACE);
    Frame::Settings { ack: false, params: Vec::new() }.encode_into(&mut opening);
    Frame::Headers { stream_id: StreamID(1), end_stream: true, end_headers: true, dependency: None, block: block.into() }.encode_into(&mut opening);
    client_pipe.write_all(&opening).await.expect("the request did not send");

    let transport = Counting { inner: server_pipe, writes: writes.clone() };
    let mut server = H2Connection::new(transport, Role::Origin, id(), limits());

    let request = server.receive().await.expect("the request did not arrive");

    // The connection writes on its own task: let what it owes for the
    // opening (SETTINGS acknowledgement, WINDOW_UPDATE) go out first, so only
    // the response's writes are counted.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    writes.store(0, std::sync::atomic::Ordering::Relaxed);

    let mut response = Message::response(200, Version::V2_0);
    response.stream_id = request.stream_id;
    response.body = Some(Body::Data(bytes::Bytes::from_static(b"hello")));

    server.send_message(response).await.expect("the response did not send");

    // A send returns once its frames are queued; give the driver its write.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    assert_eq!(writes.load(std::sync::atomic::Ordering::Relaxed), 1, "HEADERS and DATA for one message belong in the same write");

    drop(client_pipe);
}

#[tokio::test]
async fn a_response_to_a_stream_the_peer_reset_does_not_resurrect_it() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(256 * 1024);
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits());

    let mut encoder = soyokaze::codecs::hpack::Encoder::new();
    let block = encoder.encode(&[
        HeaderField::new(":method", "GET"),
        HeaderField::new(":authority", "example.test"),
        HeaderField::new(":scheme", "http"),
        HeaderField::new(":path", "/"),
    ]);

    let mut opening = BytesMut::new();
    opening.extend_from_slice(h2::PREFACE);
    Frame::Settings { ack: false, params: Vec::new() }.encode_into(&mut opening);

    let rounds = 8u64;
    for round in 0..rounds {
        let stream_id = StreamID(round * 2 + 1);
        Frame::Headers { stream_id, end_stream: true, end_headers: true, dependency: None, block: block.clone().into() }.encode_into(&mut opening);
    }
    client_pipe.write_all(&opening).await.expect("the requests did not send");

    let mut requests = Vec::new();
    for _ in 0..rounds {
        requests.push(server.receive().await.expect("a request did not arrive"));
    }

    // The peer resets every stream after the server has taken the requests
    // and before it gets round to answering them.
    let mut resets = BytesMut::new();
    for round in 0..rounds {
        Frame::RstStream { stream_id: StreamID(round * 2 + 1), error_code: h2::Code::CANCEL }.encode_into(&mut resets);
    }
    client_pipe.write_all(&resets).await.expect("the resets did not send");
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    for request in requests {
        let mut response = Message::response(200, Version::V2_0);
        response.stream_id = request.stream_id;

        let refused = server.send_message(response).await;
        assert!(matches!(refused, Err(Error::Stream { .. })), "answering a reset stream must fail on that stream alone");
    }

    let open = server.status().await.expect("the connection shut").streams;
    for round in 0..rounds {
        assert!(!open.contains(&StreamID(round * 2 + 1)), "a stream the peer reset must not come back when the answer to it does");
    }
}

#[tokio::test]
async fn opening_streams_without_reading_them_does_not_grow_without_limit() {
    let (client_pipe, _server_pipe) = tokio::io::duplex(4 * 1024 * 1024);
    let mut client = H2Connection::new(client_pipe, Role::UserAgent, id(), limits())
        .with_request_finalizer(soyokaze::finalizer::RequestFinalizer::new(Some("example.test")));

    // The peer has advertised nothing, so SETTINGS_MAX_CONCURRENT_STREAMS is
    // unbounded on its side (RFC 9113 §6.5.2); this end's own ceiling is what
    // stops it.
    let ceiling = client.limits().max_concurrent_streams as usize;
    let mut opened = 0usize;

    let refused = loop {
        let mut request = Message::request(Method::GET, "/", Version::V2_0);
        request.headers = Headers::new();

        match client.send(request).await {
            Ok(()) => opened += 1,
            Err(error) => break error,
        }

        assert!(opened <= ceiling, "{opened} streams are open with nothing read back");
    };

    assert!(matches!(refused, Error::Limit(_)), "an unanswered client was refused with {refused:?}");
    assert_eq!(opened, ceiling, "the client stopped opening streams at the wrong point");
}

/// Unread bodies are bounded across every stream together by flow control:
/// the connection window is held so that what is buffered and what the peer
/// may still send stay within `max_connection_buffer_size`. RFC 9113 §6.9.1
/// makes a peer that sends past the window it was given commit a connection
/// error of type FLOW_CONTROL_ERROR, so the ceiling holds without trusting it.
#[tokio::test]
async fn unread_bodies_are_bounded_across_every_stream_together() {
    const STREAMS: u64 = 4;
    const PER_STREAM: usize = 50_000;
    let ceiling = STREAMS * PER_STREAM as u64;

    let (mut raw, server) = facing(Role::Origin, Limits { max_connection_buffer_size: ceiling, ..limits() }, Vec::new()).await;

    // RFC 9113 §6.9.2: the connection window starts at 65,535 whatever
    // SETTINGS says; anything above that is granted with WINDOW_UPDATE.
    let granted = credit_on(&raw.frames().await, 0);
    assert_eq!(h2::Settings::DEFAULT_INITIAL_WINDOW_SIZE as u64 + granted, ceiling, "the connection window is not the ceiling");

    // Tunnels, whose bodies nobody reads, each well inside its own window.
    let mut opening = Vec::new();
    for stream in 0..STREAMS {
        opening.push(raw.headers(stream * 2 + 1, &[(":method", "CONNECT"), (":authority", "example.test:443")], false));
    }
    raw.send(&opening).await;
    let (tunnels, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    assert_eq!(tunnels.len(), STREAMS as usize);

    for stream in 0..STREAMS {
        let frames: Vec<Frame> = (0..4).map(|_| data_of(stream * 2 + 1, vec![0u8; PER_STREAM / 4], false)).collect();
        raw.send(&frames).await;
    }

    let after = raw.frames().await;
    assert!(!after.iter().any(|frame| matches!(frame, Frame::GoAway { .. })), "{after:?}");
    assert_eq!(credit_on(&after, 0), 0, "credit came back for octets nobody has read");
    assert_eq!(server.status().await.expect("the connection shut").buffered, ceiling, "the connection lost track of what it is holding");

    // One octet more than the window the peer was given.
    raw.send(&[data(1, b"x", false)]).await;
    let (_, error) = settle(&server).await;
    assert!(matches!(error, Some(Error::Protocol(_))), "{error:?}");
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::FLOW_CONTROL_ERROR));
    drop(tunnels);
}

#[tokio::test]
async fn the_assumed_peer_settings_are_the_ones_the_specification_names() {
    // RFC 9113 §6.5.2 and RFC 8441 §3 fix what a peer must be taken to have
    // advertised until its SETTINGS arrives. These are not the same as what
    // this end advertises, which is Settings::default.
    let peer = Settings::peer();

    assert_eq!(peer.header_table_size, 4096, "SETTINGS_HEADER_TABLE_SIZE starts at 4096");
    assert!(peer.enable_push, "SETTINGS_ENABLE_PUSH starts at 1");
    assert_eq!(peer.max_concurrent_streams, None, "SETTINGS_MAX_CONCURRENT_STREAMS starts unbounded");
    assert_eq!(peer.initial_window_size, 65_535, "SETTINGS_INITIAL_WINDOW_SIZE starts at 65535");
    assert_eq!(peer.max_frame_size, 16_384, "SETTINGS_MAX_FRAME_SIZE starts at 16384");
    assert_eq!(peer.max_header_list_size, None, "SETTINGS_MAX_HEADER_LIST_SIZE starts unbounded");
    assert!(!peer.enable_connect_protocol, "SETTINGS_ENABLE_CONNECT_PROTOCOL starts at 0");

    // A connection must not take its own advertisement for the peer's. The
    // far end stays open but silent, so no SETTINGS ever arrives.
    let (near, _far) = tokio::io::duplex(64 * 1024);
    let connection = H2Connection::new(near, Role::UserAgent, id(), limits());
    let status = connection.status().await.expect("the connection shut");
    assert_eq!(status.settings_remote, Settings::peer(), "the peer's settings start at the assumed ones");
    assert_ne!(status.settings_local, status.settings_remote, "what this end advertises differs from what a silent peer must be assumed to allow",);
}

#[test]
fn a_frame_is_taken_off_a_buffer_whole_or_not_at_all() {
    let frame = Frame::Ping { ack: false, payload: [7; 8] };
    let encoded = frame.encode();

    // A partial frame leaves the buffer untouched, so the call can be repeated
    // as more octets arrive.
    for split in 0..encoded.len() {
        let mut buffer = BytesMut::from(&encoded[..split]);
        assert!(
            h2::Frame::parse(&mut buffer, Settings::default().max_frame_size).expect("a partial frame must not fail").is_none(),
            "a frame cut at {split} octets was read as complete",
        );
        assert_eq!(buffer.len(), split, "a partial frame must leave the buffer as it found it");
    }

    let mut buffer = BytesMut::from(&encoded[..]);
    buffer.extend_from_slice(b"trailing");

    let parsed = h2::Frame::parse(&mut buffer, Settings::default().max_frame_size).expect("a whole frame did not parse");
    assert_eq!(parsed, Some(frame), "the frame did not come back as it went in");
    assert_eq!(&buffer[..], b"trailing", "parsing must consume the frame and nothing more");
}

#[test]
fn an_unknown_frame_type_is_read_past_rather_than_refused() {
    // RFC 9113 §4.1: "Implementations MUST ignore and discard frames of
    // unknown type."
    let mut buffer = BytesMut::new();
    FrameHeader::write(&mut buffer, FrameType::Ping, 0, StreamID(0), &[1, 2, 3]);
    buffer[3] = 0xef;

    let known = Frame::Ping { ack: false, payload: [3; 8] };
    buffer.extend_from_slice(&known.encode());

    let parsed = h2::Frame::parse(&mut buffer, Settings::default().max_frame_size).expect("an unknown frame must not fail");
    assert_eq!(parsed, Some(known), "an unknown frame must be skipped and the next one returned");
    assert!(buffer.is_empty(), "both frames must have been consumed");
}

#[test]
fn a_frame_larger_than_advertised_is_refused_before_it_is_read() {
    let mut buffer = BytesMut::new();
    FrameHeader::write(&mut buffer, FrameType::Data, 0, StreamID(1), &[0; 64]);
    buffer[0..3].copy_from_slice(&[0x00, 0xff, 0xff]);

    // RFC 9113 §4.2: a frame above SETTINGS_MAX_FRAME_SIZE is an error, and it
    // must be caught from the header rather than after buffering the payload.
    let error = h2::Frame::parse(&mut buffer, 16_384).expect_err("an oversized frame was accepted");
    assert!(matches!(error, Error::Limit(_)), "an oversized frame must be a limit failure, not {error:?}");
}

#[derive(Clone)]
struct Echo;

impl Handler for Echo {
    async fn on_request(&self, _request: soyokaze::Request) -> soyokaze::Response {
        soyokaze::Response::new(200).with_body(bytes::Bytes::from_static(b"Hello, World!"))
    }
}

#[test]
fn a_multiplexed_burst_is_answered_in_full() {
    const BURST: usize = 32;

    let server = Server::new(ServerConfig { versions: vec![Version::V2_0], ..ServerConfig::default() });
    let cluster = server.run(Echo, &[Port::TCP(0)], 1).expect("the TCP port did not open");
    let port = cluster.address().expect("the cluster has no address").port();

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");

    let answered = runtime.block_on(async move {
        let client = Client::new(ClientConfig { versions: vec![Version::V2_0], secure: false, ..ClientConfig::default() });

        let mut connection = client.connect("localhost", Port::TCP(port)).await.expect("the client could not reach the server");

        for index in 0..BURST {
            let request = Message::request(Method::GET, "/index.html", Version::V2_0);

            tokio::time::timeout(std::time::Duration::from_secs(5), connection.send(request))
                .await
                .unwrap_or_else(|_| panic!("request {index} never left the client"))
                .expect("the request did not send");
        }

        let mut answered = 0;
        for index in 0..BURST {
            let response = tokio::time::timeout(std::time::Duration::from_secs(5), connection.receive())
                .await
                .unwrap_or_else(|_| panic!("response {index} never arrived"))
                .expect("the exchange failed");

            assert_eq!(response.status_code, Some(200));
            assert_eq!(response.body.as_ref().and_then(Body::inline), Some(bytes::Bytes::from_static(b"Hello, World!")));
            answered += 1;
        }

        connection.close().await;
        answered
    });

    cluster.close(Some(1.0));
    assert_eq!(answered, BURST, "part of the burst was left unanswered");
}

fn payload() -> bytes::Bytes {
    bytes::Bytes::from(vec![b'a'; 8192])
}

/// A request with a body and the `Accept-Encoding` the caller chose.
fn request(accept: Option<&str>) -> Message {
    let mut request = Message::request(Method::POST, "/submit", Version::V2_0);
    request.headers = Headers::new();

    if let Some(accept) = accept {
        request.headers.append("accept-encoding", accept);
    }

    request
}

/// Answers `request` with a body coded as `compression` asks, and returns what
/// the client made of it.
async fn coded(accept: Option<&str>, compression: Option<Compression>) -> Message {
    let (mut client, mut server) = pair().await;

    client.send(request(accept)).await.expect("the request did not send");
    let received = server.receive().await.expect("the request did not arrive");

    let mut response = Message::response(200, Version::V2_0);
    response.stream_id = received.stream_id;
    response.body = Some(Body::Data(payload()));
    response.compression = compression;
    server.send(response).await.expect("the response did not send");

    let mut answer = client.receive().await.expect("the response did not arrive");
    answer.collect_body(u64::MAX).await.expect("the response body did not arrive");
    answer
}

/// RFC 9110 §12.5.3: a server codes a response in something the request said it
/// would take, and in nothing else.
#[tokio::test]
async fn a_server_compresses_a_response_in_the_coding_the_request_accepted() {
    for (accept, expected) in [("gzip", Compression::Gzip), ("br, gzip", Compression::Brotli), ("*", Compression::Zstd)] {
        let answer = coded(Some(accept), Some(Compression::Auto)).await;

        assert_eq!(answer.compression, Some(expected), "{accept:?} must be answered with {expected}");
        assert!(!answer.is_compressed(), "a decoded body must carry no Content-Encoding");
        assert_eq!(answer.body, Some(Body::Data(payload())), "the body must survive the round trip");
    }
}

#[tokio::test]
async fn a_server_sends_the_body_as_it_stands_when_the_request_accepted_nothing() {
    for accept in ["identity", "*;q=0", "gzip;q=0, br;q=0, zstd;q=0, deflate;q=0"] {
        let answer = coded(Some(accept), Some(Compression::Auto)).await;

        assert_eq!(answer.compression, None, "{accept:?} permits no coding");
        assert_eq!(answer.body, Some(Body::Data(payload())));
    }
}

#[tokio::test]
async fn an_explicit_coding_is_applied_whatever_the_peer_accepts() {
    let answer = coded(Some("gzip"), Some(Compression::Brotli)).await;
    assert_eq!(answer.compression, Some(Compression::Brotli), "a caller that named a coding gets it");
}

#[tokio::test]
async fn a_received_body_arrives_decoded_with_no_content_encoding_left() {
    let answer = coded(Some("zstd"), Some(Compression::Auto)).await;

    assert_eq!(answer.compression, Some(Compression::Zstd));
    assert!(!answer.is_compressed());
    assert!(!answer.headers.contains("content-encoding"));
    assert_eq!(answer.headers.get("vary"), Some("Accept-Encoding"));
}

/// A client cannot know what an origin decodes, so `Auto` on a request sends
/// the body as it stands; a coding the caller named is applied all the same.
#[tokio::test]
async fn auto_never_compresses_a_client_request() {
    let (mut client, mut server) = pair().await;

    let mut automatic = request(None);
    automatic.body = Some(Body::Data(payload()));
    automatic.compression = Some(Compression::Auto);
    client.send(automatic).await.expect("the request did not send");

    let mut received = server.receive().await.expect("the request did not arrive");
    received.collect_body(u64::MAX).await.expect("the request body did not arrive");
    assert_eq!(received.compression, None);
    assert_eq!(received.body, Some(Body::Data(payload())));

    let mut named = request(None);
    named.body = Some(Body::Data(payload()));
    named.compression = Some(Compression::Zstd);
    client.send(named).await.expect("the request did not send");

    // A server leaves a request body as it arrived, so the coding shows as
    // the `Content-Encoding` the client applied rather than being undone.
    let mut coded = server.receive().await.expect("the request did not arrive");
    coded.collect_body(u64::MAX).await.expect("the request body did not arrive");
    assert!(coded.is_compressed(), "a request coding the caller named is applied");
    assert_eq!(coded.headers.get("content-encoding"), Some("zstd"));
    assert_ne!(coded.body, Some(Body::Data(payload())), "the body went out uncoded");
}

/// The ceilings on a received message count the octets that crossed the wire,
/// so a body that only fits once it is coded proves the coded form is what went
/// out — and that decoding happens after the connection has stopped counting.
#[tokio::test]
async fn the_octets_that_go_out_are_the_coded_ones() {
    let (client_pipe, server_pipe) = tokio::io::duplex(4 * 1024 * 1024);
    let narrow = Limits { max_message_size: 128 * 1024, max_message_body_size: 64 * 1024, ..limits() };

    let mut client =
        H2Connection::new(client_pipe, Role::UserAgent, id(), narrow).with_request_finalizer(soyokaze::finalizer::RequestFinalizer::new(Some("example.test")));
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits());

    client.send(request(Some("gzip"))).await.expect("the request did not send");
    let received = server.receive().await.expect("the request did not arrive");

    let mut response = Message::response(200, Version::V2_0);
    response.stream_id = received.stream_id;
    response.body = Some(Body::Data(bytes::Bytes::from(vec![0u8; 1024 * 1024])));
    response.compression = Some(Compression::Auto);
    server.send(response).await.expect("the response did not send");

    let answer = client.receive().await.expect("a body that fits once coded was refused");

    assert_eq!(answer.compression, Some(Compression::Gzip));
    assert_eq!(answer.body.as_ref().and_then(Body::len), Some(1024 * 1024), "the decoded body is larger than the wire ceiling that admitted it");
}

#[tokio::test]
async fn a_received_request_carries_the_address_it_came_from() {
    let (mut client, mut server) = pair().await;

    client.send(request(None)).await.expect("the request did not send");

    let received = server.receive().await.expect("the request did not arrive");
    assert_eq!(received.client, Some(peer()), "a server must be told where the request came from");
    assert_eq!(server.client(), Some(peer()), "the connection must report the same address");
}

#[tokio::test]
async fn a_message_a_client_receives_carries_no_client_address() {
    let answer = coded(None, None).await;

    assert_eq!(answer.client, None, "a response names no access source");
}

#[tokio::test]
async fn a_received_body_past_the_decoded_ceiling_is_refused() {
    let (client_pipe, server_pipe) = tokio::io::duplex(1024 * 1024);
    let ceiling = Limits { max_decompressed_body_size: 1024, ..limits() };

    let mut client =
        H2Connection::new(client_pipe, Role::UserAgent, id(), ceiling).with_request_finalizer(soyokaze::finalizer::RequestFinalizer::new(Some("example.test")));
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits());

    client.send(request(Some("gzip"))).await.expect("the request did not send");
    let received = server.receive().await.expect("the request did not arrive");

    let mut response = Message::response(200, Version::V2_0);
    response.stream_id = received.stream_id;
    response.body = Some(Body::Data(bytes::Bytes::from(vec![0u8; 1024 * 1024])));
    response.compression = Some(Compression::Auto);
    server.send(response).await.expect("the response did not send");

    let failure = client.receive().await.expect_err("a body past the ceiling was accepted");
    assert!(matches!(failure, Error::Limit(_)), "a body past the ceiling must be a limit failure, not {failure}");
}

/// Answers with what the connection was told about its peer, coded as the
/// request asked.
#[derive(Clone)]
struct Reflector;

impl Handler for Reflector {
    async fn on_request(&self, request: soyokaze::Request) -> soyokaze::Response {
        let seen = request.client.map_or_else(|| "none".to_owned(), |client| client.to_string());

        soyokaze::Response::new(200).with_body(format!("{seen}|{}", "x".repeat(8192))).with_compression(Compression::Auto)
    }
}

/// The whole HTTP/2 path, over a real port: the address the listener accepted
/// reaches the handler, and the answer crosses coded and comes back decoded.
#[test]
fn an_http_2_exchange_is_compressed_and_names_the_peer() {
    let server = Server::new(ServerConfig { versions: vec![Version::V2_0], ..ServerConfig::default() });
    let cluster = server.run(Reflector, &[Port::TCP(0)], 1).expect("the TCP port did not open");
    let port = cluster.address().expect("the cluster has no address").port();

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");

    runtime.block_on(async move {
        let client = Client::new(ClientConfig { versions: vec![Version::V2_0], secure: false, ..ClientConfig::default() });
        let mut connection = client.connect("localhost", Port::TCP(port)).await.expect("the client could not reach the server");

        let request = Message::request(Method::GET, "/index.html", Version::V2_0);
        let response = tokio::time::timeout(std::time::Duration::from_secs(10), client.request(&mut connection, request))
            .await
            .expect("the server never answered")
            .expect("the exchange failed");

        assert_eq!(response.compression, Some(Compression::Zstd), "the answer must come back in the coding the request permitted");
        assert!(!response.is_compressed());
        assert_eq!(response.client, None, "a response names no access source");

        let body = response.body.as_ref().and_then(Body::inline).expect("the answer carried no body");
        let text = String::from_utf8_lossy(&body).into_owned();
        let (seen, padding) = text.split_once('|').expect("the answer did not name what the handler saw");

        assert_eq!(padding.len(), 8192, "the body must survive the round trip");
        assert!(seen.parse::<std::net::SocketAddr>().is_ok(), "the handler saw {seen:?} rather than the address the listener accepted");

        connection.close().await;
    });

    cluster.close(Some(1.0));
}

// ---------------------------------------------------------------- conformance

async fn h2_answered(method: &str, status_code: u16, attach: impl FnOnce(&mut Message)) -> Vec<u8> {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(256 * 1024);
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits());

    let block = soyokaze::codecs::hpack::Encoder::new().encode(&[
        HeaderField::new(":method", method),
        HeaderField::new(":authority", "example.test"),
        HeaderField::new(":scheme", "http"),
        HeaderField::new(":path", "/"),
    ]);

    let mut opening = BytesMut::new();
    opening.extend_from_slice(h2::PREFACE);
    Frame::Settings { ack: false, params: Vec::new() }.encode_into(&mut opening);
    Frame::Headers { stream_id: StreamID(1), end_stream: true, end_headers: true, dependency: None, block: block.into() }.encode_into(&mut opening);
    client_pipe.write_all(&opening).await.expect("the request did not send");

    let request = server.receive().await.expect("the request did not arrive");

    let mut response = Message::response(status_code, Version::V2_0);
    response.stream_id = request.stream_id;
    attach(&mut response);
    server.send(response).await.expect("the response did not send");

    let mut out = vec![0u8; 65536];
    let read = tokio::time::timeout(std::time::Duration::from_millis(300), tokio::io::AsyncReadExt::read(&mut client_pipe, &mut out))
        .await
        .map(|read| read.expect("the response could not be read"))
        .unwrap_or(0);

    out.truncate(read);
    out
}

#[tokio::test]
async fn a_message_that_ends_at_its_field_section_frames_no_data() {
    for (method, status_code) in [("GET", 204u16), ("GET", 304), ("HEAD", 200)] {
        let wire = h2_answered(method, status_code, |response| {
            response.body = Some(Body::Data(bytes::Bytes::from_static(b"UNFRAMED-CONTENT")));
        })
        .await;

        assert!(
            !wire.windows(16).any(|window| window == b"UNFRAMED-CONTENT"),
            "a {status_code} answering {method} carries no content, so no DATA frame may go out"
        );
    }
}

#[tokio::test]
async fn a_message_that_ends_at_its_field_section_frames_no_trailers() {
    let wire = h2_answered("HEAD", 200, |response| {
        let mut trailers = Headers::new();
        trailers.append("x-trailer", "UNFRAMED-TRAILER");
        response.trailers = Some(trailers);
    })
    .await;

    assert!(!wire.windows(16).any(|window| window == b"UNFRAMED-TRAILER"), "RFC 9112 6.3: a response to HEAD carries no trailer section either");
}

#[tokio::test]
async fn nothing_may_come_between_a_field_block_and_its_continuation() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(256 * 1024);
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits());

    let block = soyokaze::codecs::hpack::Encoder::new().encode(&[
        HeaderField::new(":method", "GET"),
        HeaderField::new(":authority", "example.test"),
        HeaderField::new(":scheme", "http"),
        HeaderField::new(":path", "/"),
    ]);
    let (first, rest) = block.split_at(2);

    let mut opening = BytesMut::new();
    opening.extend_from_slice(h2::PREFACE);
    Frame::Settings { ack: false, params: Vec::new() }.encode_into(&mut opening);
    Frame::Headers { stream_id: StreamID(1), end_stream: true, end_headers: false, dependency: None, block: bytes::Bytes::copy_from_slice(first) }
        .encode_into(&mut opening);

    // A frame of a type this end does not know, slipped in mid-block.
    opening.extend_from_slice(&[0, 0, 0, 0xfe, 0, 0, 0, 0, 0]);

    Frame::Continuation { stream_id: StreamID(1), end_headers: true, block: bytes::Bytes::copy_from_slice(rest) }.encode_into(&mut opening);
    client_pipe.write_all(&opening).await.expect("the probe did not send");

    assert!(
        matches!(server.receive().await, Err(Error::Protocol(_))),
        "RFC 9113 6.10: a frame of any other type between HEADERS and CONTINUATION is a connection error"
    );
}

#[tokio::test]
async fn a_trailer_section_may_not_frame_or_route_the_message() {
    for (name, value) in [
        ("content-length", "0"),
        ("transfer-encoding", "chunked"),
        ("host", "elsewhere.test"),
        ("te", "trailers"),
        ("authorization", "Bearer x"),
        ("cookie", "session=1"),
        ("content-encoding", "gzip"),
        ("content-type", "text/html"),
        ("if-match", "\"x\""),
        ("cache-control", "no-store"),
        ("location", "/elsewhere"),
        (":path", "/"),
    ] {
        let (mut client_pipe, server_pipe) = tokio::io::duplex(256 * 1024);
        let server = H2Connection::new(server_pipe, Role::Origin, id(), limits());

        let mut encoder = soyokaze::codecs::hpack::Encoder::new();
        let head = encoder.encode(&[
            HeaderField::new(":method", "POST"),
            HeaderField::new(":authority", "example.test"),
            HeaderField::new(":scheme", "http"),
            HeaderField::new(":path", "/"),
        ]);
        let trailers = encoder.encode(&[HeaderField::new(name, value)]);

        let mut opening = BytesMut::new();
        opening.extend_from_slice(h2::PREFACE);
        Frame::Settings { ack: false, params: Vec::new() }.encode_into(&mut opening);
        Frame::Headers { stream_id: StreamID(1), end_stream: false, end_headers: true, dependency: None, block: head.into() }.encode_into(&mut opening);
        Frame::Data { stream_id: StreamID(1), end_stream: false, data: bytes::Bytes::from_static(b"x") }.encode_into(&mut opening);
        Frame::Headers { stream_id: StreamID(1), end_stream: true, end_headers: true, dependency: None, block: trailers.into() }.encode_into(&mut opening);
        client_pipe.write_all(&opening).await.expect("the probe did not send");

        let (delivered, error) = settle(&server).await;
        assert!(error.is_none(), "{name:?}: a refused trailer is a stream error: {error:?}");
        assert!(delivered.is_empty(), "RFC 9110 6.5.1: {name:?} arrives after the message has been framed and routed, so it may not appear in a trailer");
        let mut tail = vec![0u8; 4096];
        let mut written = Vec::new();
        while let Ok(Ok(read)) = tokio::time::timeout(std::time::Duration::from_millis(100), tokio::io::AsyncReadExt::read(&mut client_pipe, &mut tail)).await {
            if read == 0 {
                break;
            }
            written.extend_from_slice(&tail[..read]);
        }
        let mut written = BytesMut::from(&written[..]);
        let mut frames = Vec::new();
        while let Ok(Some(frame)) = Frame::parse(&mut written, Settings::MAXIMUM_FRAME_SIZE) {
            frames.push(frame);
        }
        assert!(reset_with(&frames, 1, h2::Code::PROTOCOL_ERROR), "{name:?}: {frames:?}");
    }
}

/// Sends one request carrying `fields` on stream 1 and then a well-formed one
/// on stream 3, and checks RFC 9113 §8.1.1: the malformed request is "a stream
/// error (Section 5.4.2) of type PROTOCOL_ERROR" — stream 1 is reset, nothing
/// is delivered for it, no GOAWAY is sent, and stream 3 is still served.
async fn assert_malformed_alone(fields: &[(&str, &str)], why: &str) {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    let bad = raw.headers(1, fields, true);
    let good = raw.headers(3, &GET, true);
    raw.send(&[bad, good]).await;

    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "{why}: a malformed request is not a connection error: {error:?}");
    assert_eq!(delivered.len(), 1, "{why}: only the well-formed request is delivered");
    assert_eq!(delivered[0].stream_id, Some(StreamID(3)), "{why}");

    let frames = raw.frames().await;
    assert!(reset_with(&frames, 1, h2::Code::PROTOCOL_ERROR), "{why}: {frames:?}");
    assert!(goaway_of(&frames).is_none(), "{why}: {frames:?}");
}

#[tokio::test]
async fn a_field_a_binary_version_may_not_carry_is_refused() {
    for (name, value) in [
        ("x-evil", "a\r\nInjected: yes"),
        ("bad name", "v"),
        ("", "v"),
        ("x", "\0nul"),
        ("x", " leading"),
        ("x", "trailing "),
        ("X-Upper", "v"),
        ("connection", "close"),
        ("keep-alive", "1"),
        ("transfer-encoding", "chunked"),
        ("upgrade", "h2c"),
        ("te", "gzip"),
    ] {
        let fields = [GET[0], GET[1], GET[2], (name, value)];
        assert_malformed_alone(&fields, &format!("RFC 9113 8.2: a field of {name:?}: {value:?}")).await;
    }
}

/// RFC 9113 §8.3.1: pseudo-header rules, each a malformed request.
#[tokio::test]
async fn a_request_whose_pseudo_headers_break_the_rules_is_reset_alone() {
    let cases: &[(&[(&str, &str)], &str)] = &[
        (&[(":method", "GET"), (":scheme", "http")], "no :path"),
        (&[(":method", "GET"), (":path", "/")], "no :scheme"),
        (&[(":scheme", "http"), (":path", "/")], "no :method"),
        (&[(":method", "GET"), (":scheme", "http"), (":path", "/"), (":path", "/again")], "a repeated :path"),
        (&[(":method", "GET"), (":scheme", "http"), (":path", "/"), (":bogus", "x")], "an undefined pseudo-header"),
        (&[(":method", "GET"), ("x", "y"), (":scheme", "http"), (":path", "/")], "a pseudo-header after a regular field"),
        (&[(":method", "GET"), (":scheme", "http"), (":path", "/"), (":status", "200")], "a response pseudo-header on a request"),
        (&[(":method", "GET"), (":scheme", "http"), (":path", "")], "an empty :path"),
        (&[(":method", "GET"), (":scheme", "http"), (":path", "/"), (":protocol", "websocket")], ":protocol on GET"),
        (&[(":method", "CONNECT"), (":authority", "a.test:443"), (":path", "/")], "a plain CONNECT carrying :path"),
        (&[(":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "user@a.test")], "userinfo in :authority"),
    ];

    for (fields, why) in cases {
        assert_malformed_alone(fields, why).await;
    }
}

#[tokio::test]
async fn a_path_that_would_write_a_second_request_line_is_refused() {
    let fields = [(":method", "GET"), (":scheme", "http"), (":path", "/x HTTP/1.1\r\nX-Smuggled: 1\r\n\r\nGET /admin")];
    assert_malformed_alone(&fields, "a path carrying a space or a CRLF would frame a request of its own over HTTP/1.1").await;
}

/// RFC 9113 §8.1.1: resets this end is made to send for malformed requests
/// are the MadeYouReset (CVE-2025-8671) lever, so they are charged to the
/// same budget as resets the peer sends.
#[tokio::test]
async fn malformed_requests_spend_the_reset_budget() {
    let limits = Limits { max_premature_resets: 3, ..limits() };
    let (mut raw, server) = facing(Role::Origin, limits, Vec::new()).await;

    let mut frames = Vec::new();
    for stream_id in (1..=9).step_by(2) {
        frames.push(raw.headers(stream_id, &[(":method", "GET"), (":scheme", "http")], true));
    }
    raw.send(&frames).await;

    let (_, error) = settle(&server).await;
    assert!(matches!(error, Some(Error::Limit(_))), "{error:?}");
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::ENHANCE_YOUR_CALM));
}

/// RFC 9113 §8.1.1 and §4.3: the HPACK table outlives a malformed request,
/// so a field indexed in the malformed block is still found by the next one.
#[tokio::test]
async fn a_malformed_request_keeps_the_compression_state_in_step() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    // The raw encoder indexes `x-tag` while encoding the malformed block, and
    // refers to it by index in the next; a decoder that skipped the first
    // block would read the second wrongly or not at all.
    let bad = raw.headers(1, &[(":method", "GET"), (":scheme", "http"), ("x-tag", "indexed-value")], true);
    let good = raw.headers(3, &[GET[0], GET[1], GET[2], ("x-tag", "indexed-value")], true);
    raw.send(&[bad, good]).await;

    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].headers.get("x-tag"), Some("indexed-value"));
}

/// RFC 9113 §5.3.1: "A stream cannot depend on itself. An endpoint MUST treat
/// this as a stream error (Section 5.4.2) of type PROTOCOL_ERROR." For a
/// HEADERS frame, the block is still decoded so HPACK stays in step.
#[tokio::test]
async fn headers_that_depend_on_their_own_stream_are_reset() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    let block = raw.block(&[GET[0], GET[1], GET[2], ("x-tag", "kept")]);
    let mut payload = vec![0x00, 0x00, 0x00, 0x01, 0x0f];
    payload.extend_from_slice(&block);
    let mut octets = FrameHeader {
        length: payload.len() as u32,
        kind: FrameType::Headers,
        flags: h2::Flag::END_STREAM | h2::Flag::END_HEADERS | h2::Flag::PRIORITY,
        stream_id: StreamID(1),
    }
    .encode()
    .to_vec();
    octets.extend_from_slice(&payload);
    raw.send_octets(&octets).await;

    let good = raw.headers(3, &[GET[0], GET[1], GET[2], ("x-tag", "kept")], true);
    raw.send(&[good]).await;

    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    assert_eq!(delivered.len(), 1, "only the stream that does not depend on itself is served");
    assert_eq!(delivered[0].stream_id, Some(StreamID(3)));
    assert_eq!(delivered[0].headers.get("x-tag"), Some("kept"));

    let frames = raw.frames().await;
    assert!(reset_with(&frames, 1, h2::Code::PROTOCOL_ERROR), "{frames:?}");
    assert!(goaway_of(&frames).is_none(), "{frames:?}");
}

/// RFC 9113 §5.3.1 for a PRIORITY frame, which may name an idle stream
/// (§5.1). The stream error cannot be an RST_STREAM there — §6.4 forbids one
/// on an idle stream — so it is treated as a connection error (§5.4):
/// GOAWAY(PROTOCOL_ERROR). A PRIORITY that names another stream is a hint, and
/// is ignored.
#[tokio::test]
async fn a_priority_frame_that_depends_on_its_own_stream_is_refused() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    raw.send(&[Frame::Priority { stream_id: StreamID(5), dependency: StreamID(3), exclusive: false, weight: 16 }]).await;
    let (_, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    assert!(!reset_with(&raw.frames().await, 5, h2::Code::PROTOCOL_ERROR));

    raw.send(&[Frame::Priority { stream_id: StreamID(7), dependency: StreamID(7), exclusive: false, weight: 16 }]).await;
    let (_, error) = settle(&server).await;
    assert!(error.is_some(), "a self-dependent PRIORITY on an idle stream must fail the connection");
    let frames = raw.frames().await;
    assert!(!frames.iter().any(|frame| matches!(frame, Frame::RstStream { stream_id: StreamID(7), .. })), "{frames:?}");
    assert_eq!(goaway_of(&frames).map(|(_, code)| code), Some(h2::Code::PROTOCOL_ERROR), "{frames:?}");
}

/// RFC 9113 §6.2: with PADDED and PRIORITY both set, the payload is the Pad
/// Length, then the Exclusive bit and 31-bit Stream Dependency, the Weight,
/// the field block, and the padding.
#[test]
fn the_dependency_of_a_headers_frame_is_read_past_its_padding() {
    let payload = [0x01, 0x80, 0x00, 0x00, 0x03, 0x0f, 0x82, 0x00];
    let header = FrameHeader { length: 8, kind: FrameType::Headers, flags: h2::Flag::PRIORITY | h2::Flag::PADDED, stream_id: StreamID(3) };

    assert_eq!(
        Frame::decode(header, Bytes::copy_from_slice(&payload)).ok(),
        Some(Frame::Headers { stream_id: StreamID(3), end_stream: false, end_headers: false, dependency: Some(StreamID(3)), block: vec![0x82].into() }),
        "the exclusive bit is not part of the stream identifier",
    );

    let plain = FrameHeader { length: 1, kind: FrameType::Headers, flags: 0, stream_id: StreamID(3) };
    assert!(matches!(Frame::decode(plain, Bytes::from_static(&[0x82])), Ok(Frame::Headers { dependency: None, .. })));
}

/// RFC 9113 §6.2: a HEADERS frame with PRIORITY set carries five octets of
/// priority before its block; one too short to hold them is malformed.
#[test]
fn a_headers_frame_too_short_for_its_priority_is_refused() {
    for length in 0..5usize {
        let header = FrameHeader { length: length as u32, kind: FrameType::Headers, flags: h2::Flag::PRIORITY, stream_id: StreamID(1) };
        assert!(Frame::decode(header, Bytes::from(vec![0u8; length])).is_err(), "{length} octets were taken for a priority");
    }
}

/// A dependency written out is read back, with the PRIORITY flag set and the
/// five priority octets in front of the block (RFC 9113 §6.2).
#[test]
fn a_headers_frame_with_a_dependency_round_trips() {
    let frame = Frame::Headers { stream_id: StreamID(5), end_stream: true, end_headers: true, dependency: Some(StreamID(3)), block: vec![0x82].into() };
    let encoded = frame.encode();

    assert_ne!(encoded[4] & h2::Flag::PRIORITY, 0, "the PRIORITY flag is not set");
    assert_eq!(&encoded[h2::FrameHeader::SIZE..], &[0x00, 0x00, 0x00, 0x03, 15, 0x82], "a non-exclusive dependency with the default weight of 16");
    assert_eq!(reencode(&frame).as_ref(), Some(&frame));
}

/// RFC 9113 §5.3.1 when the self-dependency is announced by a HEADERS frame
/// that is padded and continued, so the dependency must be read where §6.2
/// puts it rather than at a fixed offset.
#[tokio::test]
async fn padded_headers_that_depend_on_their_own_stream_are_reset() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    let block = raw.block(&[GET[0], GET[1], GET[2]]);
    let (first, rest) = block.split_at(1);
    let mut payload = vec![0x02, 0x00, 0x00, 0x00, 0x01, 0x0f];
    payload.extend_from_slice(first);
    payload.extend_from_slice(&[0, 0]);
    let mut octets = FrameHeader {
        length: payload.len() as u32,
        kind: FrameType::Headers,
        flags: h2::Flag::END_STREAM | h2::Flag::PADDED | h2::Flag::PRIORITY,
        stream_id: StreamID(1),
    }
    .encode()
    .to_vec();
    octets.extend_from_slice(&payload);
    let mut continuation = BytesMut::new();
    Frame::Continuation { stream_id: StreamID(1), end_headers: true, block: Bytes::copy_from_slice(rest) }.encode_into(&mut continuation);
    octets.extend_from_slice(&continuation);
    raw.send_octets(&octets).await;

    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    assert!(delivered.is_empty(), "a stream that depends on itself was served");
    assert!(reset_with(&raw.frames().await, 1, h2::Code::PROTOCOL_ERROR));
}

/// RFC 9113 §3.4: a preface that is not the preface is a connection error of
/// type PROTOCOL_ERROR — refused as soon as it diverges, not after waiting
/// for twenty-four octets that may never come.
#[tokio::test]
async fn a_short_wrong_preface_is_refused_without_waiting() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits());

    client_pipe.write_all(b"PRI * HTTP/1.1\r\n").await.expect("the fixture did not write");

    let received = tokio::time::timeout(std::time::Duration::from_secs(1), server.receive()).await.expect("the server waited for the rest of a wrong preface");
    assert!(matches!(received, Err(Error::Protocol(_))), "{received:?}");

    let mut written = vec![0u8; 256];
    let read = tokio::time::timeout(std::time::Duration::from_secs(1), tokio::io::AsyncReadExt::read(&mut client_pipe, &mut written))
        .await
        .expect("nothing was written")
        .expect("the pipe failed");
    let mut written = BytesMut::from(&written[..read]);
    let mut frames = Vec::new();
    while let Ok(Some(frame)) = Frame::parse(&mut written, Settings::MAXIMUM_FRAME_SIZE) {
        frames.push(frame);
    }
    assert_eq!(goaway_of(&frames), Some((StreamID(0), h2::Code::PROTOCOL_ERROR)), "{frames:?}");
}

/// RFC 9113 §6.8: a GOAWAY from the client stops new streams, not the
/// connection; frames it sends afterwards, a PING among them, are still
/// answered (h2spec 7/1 sends GOAWAY with an unknown code, then PING).
#[tokio::test]
async fn a_server_keeps_answering_after_the_peers_goaway() {
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    raw.send(&[Frame::GoAway { last_stream_id: StreamID(0), error_code: 0xff, debug_data: Vec::new() }]).await;
    let (_, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");

    raw.send(&[Frame::Ping { ack: false, payload: [7; 8] }]).await;
    let (_, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");

    let acknowledged = raw.frames().await.into_iter().any(|frame| matches!(frame, Frame::Ping { ack: true, payload } if payload == [7; 8]));
    assert!(acknowledged, "the PING after GOAWAY was not answered");

    drop(raw);
    let received = tokio::time::timeout(std::time::Duration::from_secs(1), server.receive()).await.expect("the server did not notice the peer leave");
    assert!(matches!(received, Err(Error::Closed)), "{received:?}");
}

/// Closing after a connection error reads what the peer still sends rather
/// than leaving it unread, for no longer than `linger_timeout`.
#[tokio::test]
async fn closing_after_an_error_drains_for_at_most_the_linger_timeout() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), h2::H2Limits { linger_timeout: 1.0, ..h2::H2Limits::from(limits()) });

    client_pipe.write_all(b"PRI * HTTP/1.1\r\n\r\nmore octets the server will not read").await.expect("the fixture did not write");
    assert!(server.receive().await.is_err());

    // The transport takes what the peer sends until it is let go of.
    let started = std::time::Instant::now();
    while client_pipe.write_all(b"x").await.is_ok() {
        assert!(started.elapsed() < std::time::Duration::from_secs(3), "lingered past the timeout");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(started.elapsed() >= std::time::Duration::from_millis(900), "closed after {:?}, without lingering", started.elapsed());

    let (_client_pipe2, server_pipe) = tokio::io::duplex(64 * 1024);
    let mut quiet = H2Connection::new(server_pipe, Role::Origin, id(), h2::H2Limits { linger_timeout: 0.0, ..h2::H2Limits::from(limits()) });
    let _ = tokio::time::timeout(std::time::Duration::from_millis(100), quiet.receive()).await;
    let started = std::time::Instant::now();
    quiet.close().await;
    assert!(started.elapsed() < std::time::Duration::from_millis(500), "a zero linger_timeout must not linger");
}

// ------------------------------------------------------- hand-played peers

/// The other end of a connection, played frame by frame: a plain transport
/// and a read buffer, nothing of the implementation under test but its frame
/// codec and HPACK encoder.
struct Raw {
    pipe: tokio::io::DuplexStream,
    encoder: soyokaze::codecs::hpack::Encoder,
    inbox: common::Buffer,
}

impl Raw {
    async fn send(&mut self, frames: &[Frame]) {
        let mut out = BytesMut::new();
        for frame in frames {
            frame.encode_into(&mut out);
        }
        self.pipe.write_all(&out).await.expect("the peer could not write");
    }

    async fn send_octets(&mut self, octets: &[u8]) {
        self.pipe.write_all(octets).await.expect("the peer could not write");
    }

    /// Encodes a field block. A request block that names no authority is
    /// given one, right after `:method`, since RFC 9113 §8.3.1 has a server
    /// refuse an http or https request without it; tests about the authority
    /// itself carry their own.
    fn block(&mut self, fields: &[(&str, &str)]) -> bytes::Bytes {
        let mut fields: Vec<HeaderField> = fields.iter().map(|(name, value)| HeaderField::new(*name, *value)).collect();

        let request = fields.iter().any(|field| &*field.name == ":method");
        let named = fields.iter().any(|field| &*field.name == ":authority" || &*field.name == "host");
        if request && !named {
            let at = usize::from(fields.first().is_some_and(|field| &*field.name == ":method"));
            fields.insert(at, HeaderField::new(":authority", "example.test"));
        }

        self.encoder.encode(&fields).into()
    }

    fn headers(&mut self, stream_id: u64, fields: &[(&str, &str)], end_stream: bool) -> Frame {
        Frame::Headers { stream_id: StreamID(stream_id), end_stream, end_headers: true, dependency: None, block: self.block(fields) }
    }

    /// Takes every whole frame the inbox holds; frames of unknown type are
    /// stepped over, as RFC 9113 §4.1 has a receiver do.
    fn take(&mut self) -> Vec<Frame> {
        let mut frames = Vec::new();
        while let Ok(Some((frame, _))) = Frame::take(self.inbox.as_bytes_mut(), Settings::MAXIMUM_FRAME_SIZE) {
            if let Ok(frame) = frame {
                frames.push(frame);
            }
        }
        frames
    }

    /// Every frame the connection has written since the last call, once it
    /// has gone quiet for a moment.
    async fn frames(&mut self) -> Vec<Frame> {
        while let Ok(Ok(true)) = tokio::time::timeout(std::time::Duration::from_millis(100), self.inbox.fill(&mut self.pipe, 0.0)).await {}
        self.take()
    }

    /// Every frame the connection writes up to and including the first that
    /// `wanted` picks out, waiting at most two seconds for it.
    async fn until(&mut self, wanted: impl Fn(&Frame) -> bool) -> Vec<Frame> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut frames = Vec::new();

        loop {
            frames.extend(self.take());
            if frames.iter().any(&wanted) {
                return frames;
            }

            match tokio::time::timeout_at(deadline, self.inbox.fill(&mut self.pipe, 0.0)).await {
                Ok(Ok(true)) => {}
                _ => return frames,
            }
        }
    }
}

const GET: [(&str, &str); 3] = [(":method", "GET"), (":scheme", "http"), (":path", "/")];
const POST: [(&str, &str); 3] = [(":method", "POST"), (":scheme", "http"), (":path", "/")];

/// A connection playing `role` against a [`Raw`] peer, the peer's preface
/// and opening SETTINGS (carrying `opening`) already sent.
async fn facing(role: Role, limits: Limits, opening: Vec<(u16, u32)>) -> (Raw, H2Connection) {
    let (near, far) = tokio::io::duplex(4 * 1024 * 1024);
    let mut raw = Raw { pipe: far, encoder: soyokaze::codecs::hpack::Encoder::new(), inbox: common::Buffer::new() };

    if !role.is_client() {
        raw.send_octets(h2::PREFACE).await;
    }
    raw.send(&[Frame::Settings { ack: false, params: opening }]).await;

    let connection = H2Connection::new(near, role, id(), limits);

    if role.is_client() {
        let mut preface = vec![0u8; h2::PREFACE.len()];
        tokio::io::AsyncReadExt::read_exact(&mut raw.pipe, &mut preface).await.expect("the client preface did not arrive");
        assert_eq!(preface, h2::PREFACE);
    }

    (raw, connection)
}

/// Receives on a connection until it goes quiet, returning what it delivered
/// and the connection error it stopped on, if it stopped on one.
///
/// A message is delivered as soon as its field section arrives, so each
/// body is read in here (a CONNECT's excepted: a tunnel's octets are not a
/// body that ends). A message whose stream failed before its body ended —
/// reset as malformed, say — was never delivered whole, and is left out, as
/// is the stream failure a client receiving in line is told of.
async fn settle(connection: &H2Connection) -> (Vec<Message>, Option<Error>) {
    let mut delivered = Vec::new();

    loop {
        let mut message = match tokio::time::timeout(std::time::Duration::from_millis(200), connection.receive_message()).await {
            Err(_) => return (delivered, None),
            Ok(Err(Error::Stream { .. })) => continue,
            Ok(Err(error)) => return (delivered, Some(error)),
            Ok(Ok(message)) => message,
        };

        if message.method != Some(Method::CONNECT) {
            match tokio::time::timeout(std::time::Duration::from_secs(2), message.collect_body(u64::MAX)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => continue,
                Err(_) => panic!("the body on {:?} never ended", message.stream_id),
            }
        }

        delivered.push(message);
    }
}

/// The `:status` of the first field section on `stream_id` in `frames`, and
/// whether it ended the stream. Decoded with a table of its own, so only
/// for the first section the connection sent.
fn status_on(frames: &[Frame], stream_id: u64) -> Option<(String, bool)> {
    frames.iter().find_map(|frame| match frame {
        Frame::Headers { stream_id: id, end_stream, block, .. } if *id == StreamID(stream_id) => {
            let fields = soyokaze::codecs::hpack::Decoder::new().decode(block).expect("the section did not decode");
            let status = fields.iter().find(|field| &*field.name == ":status")?;
            Some((String::from_utf8_lossy(status.value.as_bytes()).into_owned(), *end_stream))
        }
        _ => None,
    })
}

fn reset_with(frames: &[Frame], stream_id: u64, code: u32) -> bool {
    frames.iter().any(|frame| matches!(frame, Frame::RstStream { stream_id: id, error_code } if *id == StreamID(stream_id) && *error_code == code))
}

fn goaway_of(frames: &[Frame]) -> Option<(StreamID, u32)> {
    frames.iter().find_map(|frame| match frame {
        Frame::GoAway { last_stream_id, error_code, .. } => Some((*last_stream_id, *error_code)),
        _ => None,
    })
}

/// The flow control credit `frames` gave on one stream (0 for the connection).
fn credit_on(frames: &[Frame], stream_id: u64) -> u64 {
    frames
        .iter()
        .filter_map(|frame| match frame {
            Frame::WindowUpdate { stream_id: id, increment } if *id == StreamID(stream_id) => Some(*increment as u64),
            _ => None,
        })
        .sum()
}

fn data(stream_id: u64, octets: &'static [u8], end_stream: bool) -> Frame {
    Frame::Data { stream_id: StreamID(stream_id), end_stream, data: bytes::Bytes::from_static(octets) }
}

fn data_of(stream_id: u64, octets: Vec<u8>, end_stream: bool) -> Frame {
    Frame::Data { stream_id: StreamID(stream_id), end_stream, data: octets.into() }
}

// ------------------------------------------------------ content-length

/// RFC 9113 §8.1.1: "A request or response is also malformed if the value of a
/// content-length header field does not equal the sum of the DATA frame
/// payload lengths", and a malformed message is a stream error of type
/// PROTOCOL_ERROR. Short, long, unparsable and disagreeing lengths alike.
#[tokio::test]
async fn a_body_that_does_not_add_up_to_its_content_length_is_refused() {
    type Case<'a> = (&'a str, &'a [&'a str], &'a [&'static [u8]]);
    let cases: &[Case] = &[
        ("short", &["5"], &[b"abc"]),
        ("long", &["2"], &[b"abc"]),
        ("long across frames", &["4"], &[b"abc", b"de"]),
        ("not a number", &["abc"], &[b"abc"]),
        // RFC 9110 §8.6 lets a recipient take a list of one value repeated as
        // that value, so only a list that disagrees is refused.
        ("a list that disagrees", &["3, 4"], &[b"abc"]),
        ("repeats that disagree", &["3", "4"], &[b"abc"]),
    ];

    for (description, lengths, chunks) in cases {
        let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

        let mut fields = POST.to_vec();
        fields.extend(lengths.iter().map(|length| ("content-length", *length)));
        let headers = raw.headers(1, &fields, false);

        let mut frames = vec![headers];
        for (index, chunk) in chunks.iter().enumerate() {
            frames.push(data(1, chunk, index + 1 == chunks.len()));
        }
        raw.send(&frames).await;

        let (delivered, error) = settle(&server).await;
        assert!(delivered.is_empty(), "a {description} content-length was delivered");
        assert!(error.is_none(), "a {description} content-length failed the connection with {error:?} rather than the stream");
        assert!(reset_with(&raw.frames().await, 1, h2::Code::PROTOCOL_ERROR), "a {description} content-length did not reset the stream");
    }
}

/// A section with more fields than this end takes has already been decoded,
/// so the HPACK tables are in step and only its own stream is refused — on a
/// server with 431 (RFC 6585 §5, RFC 9113 §10.5.1); a second request on the
/// same connection is still delivered.
#[tokio::test]
async fn a_section_past_the_field_count_refuses_only_its_own_stream() {
    let narrow = Limits { max_header_count: 8, ..limits() };
    let (mut raw, server) = facing(Role::Origin, narrow, Vec::new()).await;

    let mut fields = GET.to_vec();
    fields.extend(std::iter::repeat_n(("x-many", "a"), 16));
    let refused = raw.headers(1, &fields, true);
    let accepted = raw.headers(3, &GET, true);
    raw.send(&[refused, accepted]).await;

    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "too many fields on one stream failed the connection with {error:?}");
    assert_eq!(status_on(&raw.frames().await, 1), Some(("431".to_string(), true)), "the stream with too many fields was not answered 431");
    assert_eq!(delivered.iter().map(|message| message.stream_id).collect::<Vec<_>>(), [Some(StreamID(3))]);
}

#[tokio::test]
async fn a_body_that_adds_up_to_its_content_length_is_delivered() {
    for lengths in [&["3"][..], &["3", "3"][..]] {
        let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

        let mut fields = POST.to_vec();
        fields.extend(lengths.iter().map(|length| ("content-length", *length)));
        let headers = raw.headers(1, &fields, false);
        raw.send(&[headers, data(1, b"ab", false), data(1, b"c", true)]).await;

        let (delivered, error) = settle(&server).await;
        assert!(error.is_none(), "{lengths:?} failed with {error:?}");
        assert_eq!(delivered.len(), 1, "{lengths:?} was not delivered");
        assert_eq!(delivered[0].body, Some(Body::Data(bytes::Bytes::from_static(b"abc"))));
    }
}

/// RFC 9113 §8.1.1: "A response that is defined to have no content ... can
/// have a non-zero content-length header field, even though no content is
/// included in DATA frames."
#[tokio::test]
async fn a_response_to_head_may_declare_a_length_it_does_not_carry() {
    let (mut raw, client) = facing(Role::UserAgent, limits(), Vec::new()).await;

    let mut request = Message::request(Method::HEAD, "/", Version::V2_0);
    request.headers = Headers::new();
    client.send_message(request).await.expect("the request did not send");

    let response = raw.headers(1, &[(":status", "200"), ("content-length", "100")], true);
    raw.send(&[response]).await;

    let (delivered, error) = settle(&client).await;
    assert!(error.is_none(), "{error:?}");
    assert_eq!(delivered.len(), 1, "a HEAD response declaring a length was refused");
    assert_eq!(delivered[0].status_code, Some(200));
}

/// RFC 9113 §5.1.2: "Endpoints MUST NOT exceed the limit set by their peer",
/// zero included, so a peer that allows no streams gets no request.
#[tokio::test]
async fn a_peer_that_allows_no_streams_is_sent_none() {
    let (mut raw, client) = facing(Role::UserAgent, limits(), vec![(h2::Settings::MAX_CONCURRENT_STREAMS, 0)]).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let mut request = Message::request(Method::GET, "/", Version::V2_0);
    request.headers = Headers::new();
    let sent = client.send_message(request).await;

    assert!(matches!(sent, Err(Error::Limit(_))), "a stream was opened past a ceiling of zero: {sent:?}");
    assert!(!raw.frames().await.iter().any(|frame| matches!(frame, Frame::Headers { .. })), "a request went out");
}

#[tokio::test]
async fn a_response_body_that_does_not_add_up_is_refused_by_a_client() {
    let (mut raw, client) = facing(Role::UserAgent, limits(), Vec::new()).await;

    let mut request = Message::request(Method::GET, "/", Version::V2_0);
    request.headers = Headers::new();
    client.send_message(request).await.expect("the request did not send");

    let response = raw.headers(1, &[(":status", "200"), ("content-length", "10")], false);
    raw.send(&[response, data(1, b"abc", true)]).await;

    let (delivered, error) = settle(&client).await;
    assert!(error.is_none(), "{error:?}");
    assert!(delivered.is_empty(), "a short response body was delivered");
    assert!(reset_with(&raw.frames().await, 1, h2::Code::PROTOCOL_ERROR));
}

// ------------------------------------------------------ stream states

/// RFC 9113 §5.1: a stream the peer has ended is half-closed (remote), and
/// anything but WINDOW_UPDATE, PRIORITY or RST_STREAM on it is a stream error
/// of type STREAM_CLOSED — not a second request on the same stream.
#[tokio::test]
async fn headers_on_a_stream_the_peer_already_ended_do_not_make_a_second_request() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    let first = raw.headers(1, &GET, true);
    raw.send(&[first]).await;
    let (delivered, _) = settle(&server).await;
    assert_eq!(delivered.len(), 1);

    let again = raw.headers(1, &[(":method", "DELETE"), (":scheme", "http"), (":path", "/admin")], true);
    raw.send(&[again]).await;

    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    assert!(delivered.is_empty(), "a second field section became a second request");
    assert!(reset_with(&raw.frames().await, 1, h2::Code::STREAM_CLOSED));
}

/// RFC 9113 §8.1: a trailer section ends the stream; "an endpoint that
/// receives a HEADERS frame without the END_STREAM flag set after receiving
/// the HEADERS frame that opens a request ... MUST treat the corresponding
/// request or response as malformed".
#[tokio::test]
async fn a_trailer_section_that_does_not_end_the_stream_is_malformed() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    let head = raw.headers(1, &POST, false);
    let trailers = raw.headers(1, &[("x-checksum", "1")], false);
    raw.send(&[head, data(1, b"a", false), trailers, data(1, b"smuggled", true)]).await;

    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    assert!(delivered.is_empty(), "a body continued past its trailers was delivered");
    assert!(reset_with(&raw.frames().await, 1, h2::Code::PROTOCOL_ERROR));
}

/// RFC 9113 §8.5: once CONNECT has opened a tunnel, only DATA and stream
/// management frames may follow on it; another field section is a stream
/// error, and certainly not a new request on the stream.
#[tokio::test]
async fn a_field_section_on_a_tunnel_is_refused() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    let connect = raw.headers(1, &[(":method", "CONNECT"), (":authority", "example.test:443")], false);
    raw.send(&[connect]).await;
    let (delivered, _) = settle(&server).await;
    assert_eq!(delivered.len(), 1, "the tunnel did not open");

    let again = raw.headers(1, &GET, false);
    raw.send(&[again]).await;

    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    assert!(delivered.is_empty(), "a field section on a tunnel became a request");
    assert!(reset_with(&raw.frames().await, 1, h2::Code::PROTOCOL_ERROR));
}

/// A tunnel is a byte stream both ways at once (RFC 9113 §8.5), so the relay
/// must carry each direction on its own. Here the application writes more
/// than the relay's buffer holds before it reads anything, while the peer has
/// already sent more than that buffer holds: a relay that waits for the
/// application to read before it takes the application's writes deadlocks.
#[tokio::test]
async fn a_tunnel_relays_each_direction_without_waiting_for_the_other() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const SIZE: usize = 4096;

    let (mut raw, mut server) = facing(Role::Origin, Limits { read_chunk_size: 64, ..limits() }, Vec::new()).await;

    let connect = raw.headers(1, &[(":method", "CONNECT"), (":authority", "example.test:443")], false);
    raw.send(&[connect]).await;
    let (mut delivered, _) = settle(&server).await;
    assert_eq!(delivered.len(), 1, "the tunnel did not open");

    // The octets the peer sends on the tunnel arrive as the CONNECT's body.
    let inbound = match delivered.remove(0).body {
        Some(Body::Stream(stream)) => stream.into_incoming().ok(),
        _ => None,
    };
    assert!(inbound.is_some(), "the tunnel's inbound octets have no reader");

    let mut response = Message::response(200, Version::V2_0);
    response.stream_id = Some(StreamID(1));
    response.headers = Headers::new();
    server.send(response).await.expect("the response did not go out");

    let (mut application_read, mut application_write) = tokio::io::split(server.tunnel(StreamID(1), inbound));

    raw.send(&[Frame::Data { stream_id: StreamID(1), end_stream: false, data: vec![b'p'; SIZE].into() }]).await;

    // The peer keeps reading, so the relay's writes to it never stall.
    let mut pipe = raw.pipe;
    let draining = tokio::spawn(async move {
        let mut seen = 0;
        let mut chunk = vec![0u8; 16 * 1024];
        while seen < SIZE {
            let read = pipe.read(&mut chunk).await.expect("the peer could not read");
            if read == 0 {
                break;
            }
            seen += read;
        }
        pipe
    });

    let exchange = async {
        application_write.write_all(&vec![b'a'; SIZE]).await.expect("the application could not write");
        application_write.flush().await.expect("the application could not flush");

        let mut received = vec![0u8; SIZE];
        application_read.read_exact(&mut received).await.expect("the application could not read");
        received
    };

    let received = tokio::time::timeout(std::time::Duration::from_secs(5), exchange).await.expect("the relay deadlocked");
    assert!(received.iter().all(|octet| *octet == b'p'));
    let _pipe = tokio::time::timeout(std::time::Duration::from_secs(5), draining)
        .await
        .expect("the application's octets did not reach the peer")
        .expect("the peer panicked");
}

/// RFC 9113 §5.1: "An endpoint MUST ignore frames that it receives on closed
/// streams after it has sent a RST_STREAM frame." The connection carries on.
#[tokio::test]
async fn frames_in_flight_on_a_stream_this_end_reset_are_ignored() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    let mut fields = POST.to_vec();
    fields.push(("content-length", "1"));
    let head = raw.headers(1, &fields, false);
    let trailers = raw.headers(1, &[("x-late", "1")], true);
    let next = raw.headers(3, &GET, true);
    raw.send(&[head, data(1, b"too long", false), data(1, b"more", false), trailers, next]).await;

    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "frames after a reset failed the connection with {error:?}");
    assert_eq!(delivered.iter().map(|message| message.stream_id).collect::<Vec<_>>(), vec![Some(StreamID(3))]);
    assert!(reset_with(&raw.frames().await, 1, h2::Code::PROTOCOL_ERROR));
}

/// RFC 9113 §5.1: a stream that closed with END_STREAM both ways takes no more
/// frames, and DATA on one is a connection error of type STREAM_CLOSED.
#[tokio::test]
async fn data_on_a_stream_that_closed_is_a_connection_error() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    let request = raw.headers(1, &GET, true);
    raw.send(&[request]).await;
    let (delivered, _) = settle(&server).await;

    let mut response = Message::response(204, Version::V2_0);
    response.stream_id = delivered[0].stream_id;
    server.send_message(response).await.expect("the response did not send");

    raw.send(&[data(1, b"x", true)]).await;

    let (_, error) = settle(&server).await;
    assert!(matches!(error, Some(Error::Protocol(_))), "{error:?}");
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::STREAM_CLOSED));
}

/// RFC 9113 §5.1: only HEADERS and PRIORITY may arrive on an idle stream.
#[tokio::test]
async fn reset_and_credit_on_an_idle_stream_are_connection_errors() {
    for frame in [Frame::RstStream { stream_id: StreamID(1), error_code: h2::Code::CANCEL }, Frame::WindowUpdate { stream_id: StreamID(1), increment: 1 }] {
        let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;
        let kind = frame.kind();
        raw.send(&[frame]).await;

        let (_, error) = settle(&server).await;
        assert!(matches!(error, Some(Error::Protocol(_))), "{kind:?} on an idle stream was accepted: {error:?}");
        assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::PROTOCOL_ERROR));
    }
}

/// RFC 9113 §3.4: the client connection preface is the magic octets "followed
/// by a SETTINGS frame".
#[tokio::test]
async fn the_first_frame_after_the_preface_must_be_settings() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(256 * 1024);
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits());

    let mut opening = BytesMut::from(h2::PREFACE);
    Frame::Ping { ack: false, payload: [0; 8] }.encode_into(&mut opening);
    client_pipe.write_all(&opening).await.expect("the probe did not send");

    assert!(matches!(server.receive().await, Err(Error::Protocol(_))));
}

// ------------------------------------------------------ roles

/// RFC 9113 §8.1 and §8.3: requests go from client to server, responses back.
/// A section of the wrong shape is malformed, and §8.1.1 makes a malformed
/// request or response "a stream error (Section 5.4.2) of type
/// PROTOCOL_ERROR", not a connection error.
#[tokio::test]
async fn a_message_of_the_wrong_shape_for_the_role_is_refused() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;
    let response = raw.headers(1, &[(":status", "200")], true);
    raw.send(&[response]).await;
    let (delivered, error) = settle(&server).await;
    assert!(delivered.is_empty(), "a server took a response as a request");
    assert!(error.is_none(), "a malformed request is a stream error, not a connection error: {error:?}");
    let frames = raw.frames().await;
    assert!(reset_with(&frames, 1, h2::Code::PROTOCOL_ERROR), "{frames:?}");
    assert!(goaway_of(&frames).is_none(), "{frames:?}");

    let (mut raw, client) = facing(Role::UserAgent, limits(), Vec::new()).await;
    let mut request = Message::request(Method::GET, "/", Version::V2_0);
    request.headers = Headers::new();
    client.send_message(request).await.expect("the request did not send");

    let answer = raw.headers(1, &GET, true);
    raw.send(&[answer]).await;
    let received = tokio::time::timeout(std::time::Duration::from_secs(2), client.receive_message()).await.expect("the client waited out its deadline");
    assert!(
        matches!(received, Err(Error::Stream { id: StreamID(1), code, .. }) if code == h2::Code::PROTOCOL_ERROR as u64),
        "a client must learn its response was malformed: {received:?}"
    );
    let frames = raw.frames().await;
    assert!(reset_with(&frames, 1, h2::Code::PROTOCOL_ERROR), "{frames:?}");
    assert!(goaway_of(&frames).is_none(), "{frames:?}");
    assert!(client.reusable(), "a stream error leaves the connection usable");
}

/// RFC 9113 §8.1: an informational response is followed by the final one, so
/// one carrying END_STREAM is malformed.
#[tokio::test]
async fn an_informational_response_that_ends_the_stream_is_malformed() {
    let (mut raw, client) = facing(Role::UserAgent, limits(), Vec::new()).await;

    let mut request = Message::request(Method::GET, "/", Version::V2_0);
    request.headers = Headers::new();
    client.send_message(request).await.expect("the request did not send");

    let early = raw.headers(1, &[(":status", "103")], true);
    raw.send(&[early]).await;

    let (delivered, error) = settle(&client).await;
    assert!(error.is_none(), "{error:?}");
    assert!(delivered.is_empty(), "an informational response that ended the stream was delivered");
    assert!(reset_with(&raw.frames().await, 1, h2::Code::PROTOCOL_ERROR));
}

/// RFC 9113 §6.5.2: "A client MUST treat receipt of a SETTINGS frame with
/// SETTINGS_ENABLE_PUSH set to 1 as a connection error of type
/// PROTOCOL_ERROR."
#[tokio::test]
async fn a_client_refuses_a_server_that_enables_push() {
    let (_raw, client) = facing(Role::UserAgent, limits(), vec![(h2::Settings::ENABLE_PUSH, 1)]).await;

    let (_, error) = settle(&client).await;
    assert!(matches!(error, Some(Error::Protocol(_))), "{error:?}");
}

/// RFC 8441 §3: "A sender MUST NOT send a SETTINGS_ENABLE_CONNECT_PROTOCOL
/// parameter with the value of 0 after previously sending a value of 1."
#[test]
fn extended_connect_cannot_be_taken_back() {
    let mut settings = Settings::peer();

    assert!(settings.apply(h2::Settings::ENABLE_CONNECT_PROTOCOL, 1).is_ok());
    assert!(settings.apply(h2::Settings::ENABLE_CONNECT_PROTOCOL, 1).is_ok(), "repeating 1 is no change");
    assert!(settings.apply(h2::Settings::ENABLE_CONNECT_PROTOCOL, 0).is_err(), "1 went back to 0");
}

/// RFC 9113 §6.5.2: SETTINGS_MAX_HEADER_LIST_SIZE informs a peer of the
/// largest field section that will be accepted, so a connection that refuses
/// past `max_headers_size` says so.
#[tokio::test]
async fn the_header_list_ceiling_enforced_is_the_one_advertised() {
    let ceiling = 12_345u64;
    let (mut raw, _server) = facing(Role::Origin, Limits { max_headers_size: ceiling, ..limits() }, Vec::new()).await;

    let advertised = raw.frames().await.into_iter().find_map(|frame| match frame {
        Frame::Settings { ack: false, params } => params.into_iter().find(|(id, _)| *id == h2::Settings::MAX_HEADER_LIST_SIZE),
        _ => None,
    });

    assert_eq!(advertised, Some((h2::Settings::MAX_HEADER_LIST_SIZE, ceiling as u32)));
}

// ------------------------------------------------------ flow control

/// RFC 9113 §6.1: "The entire DATA frame payload is included in flow control,
/// including the Pad Length and Padding fields if present." So the credit a
/// receiver gives back for padded frames covers their padding too; credit
/// given back for the data alone would mean the padding was never charged.
///
/// The stream's credit is what is counted: the connection window is raised
/// well past 65,535 as soon as the connection opens, so credit on stream 0
/// says nothing about what these frames were charged.
#[tokio::test]
async fn padding_counts_against_flow_control() {
    let narrow = Limits { h2_initial_window_size: h2::Settings::DEFAULT_INITIAL_WINDOW_SIZE, ..limits() };
    let (mut raw, server) = facing(Role::Origin, narrow, Vec::new()).await;

    let head = raw.headers(1, &POST, false);
    raw.send(&[head]).await;

    let frames = 160usize;
    let mut payload = vec![0u8; 256];
    payload[0] = 254;
    payload[1] = b'x';

    let mut out = BytesMut::new();
    for index in 0..frames {
        let flags = h2::Flag::PADDED | if index + 1 == frames { h2::Flag::END_STREAM } else { 0 };
        FrameHeader::write(&mut out, FrameType::Data, flags, StreamID(1), &payload);
    }
    raw.send_octets(&out).await;

    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    assert_eq!(delivered[0].body.as_ref().and_then(Body::len), Some(frames), "the padding leaked into the body");

    let credited = credit_on(&raw.frames().await, 1);

    assert!(
        credited >= h2::Settings::DEFAULT_INITIAL_WINDOW_SIZE as u64 / 2,
        "{credited} octets of credit came back for {} octets of padded payload",
        frames * payload.len()
    );
}

/// RFC 9113 §6.9.2: "An endpoint MUST treat a change to
/// SETTINGS_INITIAL_WINDOW_SIZE that causes any flow-control window to exceed
/// the maximum size as a connection error of type FLOW_CONTROL_ERROR."
#[tokio::test]
async fn an_initial_window_change_that_overflows_a_stream_is_a_connection_error() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    let head = raw.headers(1, &POST, false);
    let increment = h2::Settings::MAXIMUM_WINDOW_SIZE - h2::Settings::DEFAULT_INITIAL_WINDOW_SIZE;
    raw.send(&[
        head,
        Frame::WindowUpdate { stream_id: StreamID(1), increment },
        Frame::Settings { ack: false, params: vec![(h2::Settings::INITIAL_WINDOW_SIZE, h2::Settings::DEFAULT_INITIAL_WINDOW_SIZE + 1)] },
    ])
    .await;

    let (_, error) = settle(&server).await;
    assert!(matches!(error, Some(Error::Protocol(_))), "{error:?}");
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::FLOW_CONTROL_ERROR));
}

/// RFC 9113 §6.9.1: a connection window taken past 2^31-1 is a connection error
/// of type FLOW_CONTROL_ERROR, and RFC 9113 §5.4.1 says so with GOAWAY.
#[tokio::test]
async fn an_overflowed_connection_window_is_reported_as_a_flow_control_error() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    raw.send(&[Frame::WindowUpdate { stream_id: StreamID(0), increment: h2::Settings::MAXIMUM_WINDOW_SIZE }]).await;

    let (_, error) = settle(&server).await;
    assert!(error.is_some());
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::FLOW_CONTROL_ERROR));
}

/// RFC 9113 §4.3: a field block that will not decode is a connection error of
/// type COMPRESSION_ERROR.
#[tokio::test]
async fn an_undecodable_field_block_is_reported_as_a_compression_error() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    raw.send(&[Frame::Headers { stream_id: StreamID(1), end_stream: true, end_headers: true, dependency: None, block: vec![0x80].into() }]).await;

    let (_, error) = settle(&server).await;
    assert!(error.is_some());
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::COMPRESSION_ERROR));
}

/// A request body far larger than any window still arrives whole, since the
/// receiver gives credit back as it takes the octets in.
#[tokio::test]
async fn a_body_larger_than_every_window_arrives() {
    let (mut client, mut server) = pair().await;

    let mut request = Message::request(Method::POST, "/", Version::V2_0);
    request.headers = Headers::new();
    request.body = Some(Body::Data(bytes::Bytes::from(vec![7u8; 1024 * 1024])));

    // The body is read as it arrives: a stream's credit comes back only as
    // its reader takes the octets in, so the send cannot finish before that.
    let receiving = async {
        let mut received = server.receive().await?;
        received.collect_body(u64::MAX).await?;
        Ok::<Message, Error>(received)
    };
    let (sent, received) = tokio::join!(client.send(request), receiving);
    sent.expect("the request did not send");

    let received = received.expect("the request did not arrive");
    assert_eq!(received.body.as_ref().and_then(Body::len), Some(1024 * 1024));
}

/// WINDOW_UPDATE frames are batched rather than sent for every DATA frame: two
/// for each would let a peer make this end write more frames than it reads.
#[tokio::test]
async fn small_data_frames_are_not_answered_frame_for_frame() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    let head = raw.headers(1, &POST, false);
    let mut frames = vec![head];
    let count = 64;
    for index in 0..count {
        frames.push(data(1, &[b'x'; 100], index + 1 == count));
    }
    raw.send(&frames).await;

    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    assert_eq!(delivered.len(), 1);

    let updates = raw.frames().await.iter().filter(|frame| matches!(frame, Frame::WindowUpdate { .. })).count();
    assert!(updates * 4 <= count, "{updates} WINDOW_UPDATE frames answered {count} DATA frames");
}

/// Bodies the connection has received and nobody has read yet still count
/// against `max_connection_buffer_size`, however they arrived — otherwise
/// every stream could fill to `max_message_body_size` behind one receiver
/// that stalled. Here nothing is ever received, so the connection may never
/// have granted more credit than the ceiling: whatever it granted the peer
/// was entitled to send (RFC 9113 §6.9), and all of it is still unread.
#[tokio::test]
async fn bodies_nobody_has_read_count_against_the_connection() {
    const BODY: usize = 500;
    const REQUESTS: u64 = 600;
    let ceiling = 200_000u64;

    let limits = Limits { max_connection_buffer_size: ceiling, max_concurrent_streams: 1_000, ..limits() };
    let (mut raw, server) = facing(Role::Origin, limits, Vec::new()).await;

    let mut seen = raw.frames().await;
    let mut window = h2::Settings::DEFAULT_INITIAL_WINDOW_SIZE as u64 + credit_on(&seen, 0);
    let mut sent = 0u64;

    // Whole requests, small enough that each arrives in one read and so is
    // handed over with its body in memory, each sent only within the credit
    // the connection has granted so far. The PING after each is answered
    // once everything before it has been acted on, credit included.
    for request in 0..REQUESTS {
        if sent + BODY as u64 > window {
            break;
        }

        let stream_id = request * 2 + 1;
        let frames = [raw.headers(stream_id, &POST, false), data_of(stream_id, vec![b'x'; BODY], true), Frame::Ping { ack: false, payload: [0; 8] }];
        raw.send(&frames).await;
        sent += BODY as u64;

        let more = raw.until(|frame| matches!(frame, Frame::Ping { ack: true, .. })).await;
        window += credit_on(&more, 0);
        seen.extend(more);
    }

    assert!(goaway_of(&seen).is_none(), "{seen:?}");
    assert!(window <= ceiling, "{window} octets of credit were granted with {sent} octets sent and none read, past the {ceiling} octet ceiling");
    assert!(sent * 2 > ceiling, "too little was sent to come near the ceiling");

    // Once a receiver takes the messages, their octets stop counting and the
    // credit comes back.
    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    assert_eq!(delivered.iter().map(|message| message.body.as_ref().and_then(Body::len).unwrap_or(0) as u64).sum::<u64>(), sent);
    assert!(credit_on(&raw.frames().await, 0) > 0, "no credit came back once the bodies were taken");
}

// ------------------------------------------------------ resets and floods

/// Resets the peer provokes cost this end as much as resets the peer sends
/// (MadeYouReset, CVE-2025-8671), so they draw on the same budget.
#[tokio::test]
async fn resets_the_peer_provokes_count_against_the_reset_budget() {
    let (mut raw, server) = facing(Role::Origin, Limits { max_premature_resets: 2, ..limits() }, Vec::new()).await;

    let mut fields = POST.to_vec();
    fields.push(("content-length", "1"));

    let mut frames = Vec::new();
    for stream_id in [1u64, 3, 5] {
        frames.push(raw.headers(stream_id, &fields, false));
        frames.push(data(stream_id, b"too long", false));
    }
    raw.send(&frames).await;

    let (_, error) = settle(&server).await;
    assert!(matches!(error, Some(Error::Limit(_))), "{error:?}");
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::ENHANCE_YOUR_CALM));
}

/// A one-octet DATA frame does not buy a fresh idle budget, or a PING flood
/// with one between every few PINGs would never end (CVE-2019-9512).
#[tokio::test]
async fn trivial_data_does_not_reset_the_idle_budget() {
    let (mut raw, server) = facing(Role::Origin, Limits { max_idle_frames: 4, ..limits() }, Vec::new()).await;

    let head = raw.headers(1, &POST, false);
    let mut frames = vec![head];
    for _ in 0..32 {
        frames.push(Frame::Ping { ack: false, payload: [0; 8] });
        frames.push(data(1, b"x", false));
    }
    raw.send(&frames).await;

    let (_, error) = settle(&server).await;
    assert!(matches!(error, Some(Error::Limit(_))), "a PING flood interleaved with one-octet DATA was let run: {error:?}");
}

/// RFC 9113 §5.1.2: a stream past SETTINGS_MAX_CONCURRENT_STREAMS is refused
/// with REFUSED_STREAM, and the connection carries on — with its HPACK state
/// intact, since the refused stream's field block was still decoded (§4.3).
#[tokio::test]
async fn a_stream_past_the_concurrency_limit_is_refused_alone() {
    let (mut raw, server) = facing(Role::Origin, Limits { max_concurrent_streams: 1, ..limits() }, Vec::new()).await;

    let first = raw.headers(1, &GET, true);
    let mut indexed = GET.to_vec();
    indexed.push(("x-indexed", "remembered"));
    let refused = raw.headers(3, &indexed, true);
    raw.send(&[first, refused]).await;

    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    assert_eq!(delivered.len(), 1);
    assert!(reset_with(&raw.frames().await, 3, h2::Code::REFUSED_STREAM));

    let mut response = Message::response(204, Version::V2_0);
    response.stream_id = delivered[0].stream_id;
    server.send_message(response).await.expect("the response did not send");

    let mut again = GET.to_vec();
    again.push(("x-indexed", "remembered"));
    let later = raw.headers(5, &again, true);
    raw.send(&[later]).await;

    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "the field block after a refused stream did not decode: {error:?}");
    assert_eq!(delivered[0].headers.get("x-indexed"), Some("remembered"));
}

// ------------------------------------------------------ GOAWAY

/// RFC 9113 §6.8: the last stream identifier is "the highest-numbered stream
/// identifier for which the sender of the GOAWAY frame might have taken some
/// action on or might yet take action on" — the peer's streams, not this
/// end's.
#[tokio::test]
async fn a_server_goaway_names_the_last_stream_it_processed() {
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    let first = raw.headers(1, &GET, true);
    let second = raw.headers(3, &GET, true);
    raw.send(&[first, second]).await;

    let (delivered, _) = settle(&server).await;
    for request in delivered {
        let mut response = Message::response(204, Version::V2_0);
        response.stream_id = request.stream_id;
        server.send_message(response).await.expect("the response did not send");
    }

    server.close().await;
    assert_eq!(goaway_of(&raw.frames().await), Some((StreamID(3), h2::Code::NO_ERROR)));
}

/// RFC 9113 §6.8: streams above the GOAWAY's last stream identifier were never
/// processed — the requests on them fail with REFUSED_STREAM, which §8.7
/// says may safely be retried — and no new stream may be opened after it.
#[tokio::test]
async fn a_client_honours_the_servers_goaway() {
    let (mut raw, mut client) = facing(Role::UserAgent, limits(), Vec::new()).await;

    // Each request waits on its own stream, from a task of its own; the ids
    // are given out as the HEADERS frames are written, so the first request
    // to go out has stream 1.
    let ask = |client: H2Connection| {
        tokio::spawn(async move {
            let mut request = Message::request(Method::GET, "/", Version::V2_0);
            request.headers = Headers::new();
            client.request(request).await
        })
    };

    let first = ask(client.clone());
    raw.until(|frame| matches!(frame, Frame::Headers { stream_id: StreamID(1), .. })).await;
    let second = ask(client.clone());
    raw.until(|frame| matches!(frame, Frame::Headers { stream_id: StreamID(3), .. })).await;

    let answer = raw.headers(1, &[(":status", "204")], true);
    raw.send(&[Frame::GoAway { last_stream_id: StreamID(1), error_code: h2::Code::NO_ERROR, debug_data: Vec::new() }, answer]).await;

    let answered =
        tokio::time::timeout(std::time::Duration::from_secs(2), first).await.expect("the processed stream was not answered").expect("the task panicked");
    assert_eq!(answered.expect("the processed stream failed").stream_id, Some(StreamID(1)));

    let refused = tokio::time::timeout(std::time::Duration::from_secs(2), second)
        .await
        .expect("a stream the server never processed is still waiting")
        .expect("the task panicked");
    assert!(matches!(refused, Err(Error::Stream { id: StreamID(3), code, .. }) if code == h2::Code::REFUSED_STREAM as u64), "{refused:?}");

    assert!(!client.reusable(), "a client may open no stream after GOAWAY");
    let mut late = Message::request(Method::GET, "/", Version::V2_0);
    late.headers = Headers::new();
    assert!(client.send(late).await.is_err(), "a stream was opened after GOAWAY");
    assert!(!raw.frames().await.iter().any(|frame| matches!(frame, Frame::Headers { .. })), "a request went out after GOAWAY");
}

/// A send abandoned part way — its caller's deadline passed while it waited
/// on flow control — leaves nothing half framed: the connection frames
/// whole frames on its own task, so it stays fit for the next request, which
/// goes out on the next stream (RFC 9113 §5.1.1).
#[tokio::test]
async fn a_send_cut_off_part_way_leaves_the_connection_usable() {
    let (mut raw, client) = facing(Role::UserAgent, limits(), Vec::new()).await;

    let mut request = Message::request(Method::POST, "/", Version::V2_0);
    request.headers = Headers::new();
    request.body = Some(Body::Data(bytes::Bytes::from(vec![0u8; 256 * 1024])));

    let cut = tokio::time::timeout(std::time::Duration::from_millis(300), client.send_message(request)).await;
    assert!(cut.is_err(), "the send was expected to block on flow control");

    assert!(client.reusable(), "an abandoned send left the connection unusable");

    let mut next = Message::request(Method::GET, "/", Version::V2_0);
    next.headers = Headers::new();
    client.send_message(next).await.expect("the next request did not go out");

    let frames = raw.until(|frame| matches!(frame, Frame::Headers { stream_id: StreamID(3), .. })).await;
    assert!(frames.iter().any(|frame| matches!(frame, Frame::Headers { stream_id: StreamID(3), end_stream: true, .. })), "{frames:?}");

    let sent: usize = frames
        .iter()
        .filter_map(|frame| match frame {
            Frame::Data { stream_id: StreamID(1), data, .. } => Some(data.len()),
            _ => None,
        })
        .sum();
    assert_eq!(sent, h2::Settings::DEFAULT_INITIAL_WINDOW_SIZE as usize, "the first body went past, or short of, the window the peer gave");
}

// ------------------------------------------------------ pseudo-headers

fn request_fields(extra: &[(&str, &str)]) -> Vec<HeaderField> {
    // RFC 9113 §8.3.1: an https request names its authority; a case about
    // the authority replaces this one.
    let mut fields = vec![
        HeaderField::new(":method", "GET"),
        HeaderField::new(":scheme", "https"),
        HeaderField::new(":authority", "example.test"),
        HeaderField::new(":path", "/"),
    ];
    for (name, value) in extra {
        fields.retain(|field| field.name != *name);
        fields.insert(0, HeaderField::new(*name, *value));
    }
    fields
}

/// RFC 9113 §8.3.1: `:scheme` is a URI scheme, `:authority` carries no
/// userinfo, `:path` begins with "/" unless it is the "*" of an OPTIONS
/// request; RFC 8441 §4: `:protocol` belongs on CONNECT alone.
#[test]
fn refuses_pseudo_headers_of_the_wrong_syntax() {
    let refused: &[(&str, &[(&str, &str)])] = &[
        ("a scheme with a space", &[(":scheme", "ht tp")]),
        ("a scheme that starts with a digit", &[(":scheme", "1http")]),
        ("a scheme carrying a colon", &[(":scheme", "http:")]),
        ("an authority with userinfo", &[(":authority", "user@example.test")]),
        ("an authority with a path", &[(":authority", "example.test/admin")]),
        ("an authority with a query", &[(":authority", "example.test?x")]),
        ("an authority with a fragment", &[(":authority", "example.test#x")]),
        ("an authority with a bad port", &[(":authority", "example.test:12a")]),
        ("an unclosed IPv6 literal", &[(":authority", "[::1")]),
        ("an empty host", &[(":authority", ":443")]),
        ("a path without a slash", &[(":path", "index.html")]),
        ("an absolute path", &[(":path", "http://elsewhere.test/")]),
        ("an asterisk on GET", &[(":path", "*")]),
        ("a protocol on GET", &[(":protocol", "websocket")]),
    ];

    for (description, extra) in refused {
        assert!(common::Fields::message(&request_fields(extra), Version::V2_0).is_err(), "{description} was accepted");
    }

    let accepted: &[(&str, &[(&str, &str)])] = &[
        ("a host", &[(":authority", "example.test")]),
        ("a host and port", &[(":authority", "example.test:8443")]),
        ("an IPv6 literal and port", &[(":authority", "[::1]:443")]),
        ("a percent-encoded host", &[(":authority", "ex%41mple.test")]),
        ("a scheme with every permitted octet", &[(":scheme", "a1+-.b")]),
        ("an asterisk on OPTIONS", &[(":method", "OPTIONS"), (":path", "*")]),
    ];

    for (description, extra) in accepted {
        let outcome = common::Fields::message(&request_fields(extra), Version::V2_0);
        assert!(outcome.is_ok(), "{description} was refused: {:?}", outcome.err());
    }
}

/// RFC 8441 §4: an extended CONNECT carries `:protocol`, `:scheme`, `:path` and
/// `:authority`, and is accepted as such.
#[test]
fn an_extended_connect_is_accepted() {
    let fields = vec![
        HeaderField::new(":method", "CONNECT"),
        HeaderField::new(":protocol", "websocket"),
        HeaderField::new(":scheme", "https"),
        HeaderField::new(":path", "/chat"),
        HeaderField::new(":authority", "example.test"),
    ];

    assert!(common::Fields::message(&fields, Version::V2_0).is_ok());
}

/// RFC 9113 §6.8: "Endpoints SHOULD always send a GOAWAY frame before closing
/// a connection". A receive that reached its deadline while waiting for the
/// next request left nothing half written, so the keep-alive connection it
/// ends still closes with GOAWAY.
#[tokio::test]
async fn a_receive_cut_off_by_its_deadline_still_closes_with_goaway() {
    let (mut raw, mut server) = facing(Role::Origin, Limits { receive_timeout: 0.3, ..limits() }, Vec::new()).await;

    let waited = server.receive().await;
    assert!(matches!(waited, Err(Error::Timeout(_))), "{waited:?}");
    assert!(server.reusable(), "a receive that only waited left the connection unusable");

    server.close().await;
    assert_eq!(goaway_of(&raw.frames().await), Some((StreamID(0), h2::Code::NO_ERROR)), "the connection closed without GOAWAY");
}

/// A body larger than `max_connection_buffer_size` is never held whole: it is
/// handed to its reader as it arrives, and credit goes back as the reader
/// takes it (RFC 9113 §6.9), so it crosses in full rather than stalling both
/// ends until a timeout.
#[tokio::test]
async fn a_body_larger_than_the_connection_can_hold_streams_through_rather_than_stalling() {
    let (client_pipe, server_pipe) = tokio::io::duplex(1024 * 1024);
    let mut client = H2Connection::new(client_pipe, Role::UserAgent, id(), limits())
        .with_request_finalizer(soyokaze::finalizer::RequestFinalizer::new(Some("example.test")));
    let server = H2Connection::new(server_pipe, Role::Origin, id(), Limits { max_connection_buffer_size: 100_000, ..limits() });

    let mut request = Message::request(Method::POST, "/", Version::V2_0);
    request.headers = Headers::new();
    request.body = Some(Body::Data(bytes::Bytes::from(vec![0u8; 300_000])));

    let serving = async {
        let mut received = server.receive_message().await?;
        received.collect_body(u64::MAX).await?;
        Ok::<Message, Error>(received)
    };

    let crossing = async { tokio::join!(client.send(request), serving) };
    let (sent, received) = tokio::time::timeout(std::time::Duration::from_secs(5), crossing).await.expect("the body stalled");
    sent.expect("the request did not send");
    assert_eq!(received.expect("the request did not arrive").body.as_ref().and_then(Body::len), Some(300_000));
}

/// The idle budget recovers with time, so a quiet connection kept alive by
/// PING (gRPC sends one every ten to thirty seconds) is not mistaken for a
/// flood after enough hours.
#[tokio::test]
async fn keepalive_pings_spread_over_time_are_not_a_flood() {
    let (mut raw, server) = facing(Role::Origin, Limits { max_idle_frames: 4, ..limits() }, Vec::new()).await;

    let pings = [Frame::Ping { ack: false, payload: [0; 8] }, Frame::Ping { ack: false, payload: [1; 8] }, Frame::Ping { ack: false, payload: [2; 8] }];

    raw.send(&pings).await;
    let (_, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");

    tokio::time::sleep(std::time::Duration::from_millis(600)).await;

    raw.send(&pings).await;
    let (_, error) = settle(&server).await;
    assert!(error.is_none(), "PINGs spread over time were taken for a flood: {error:?}");
}

/// RFC 7541 §6.2.3: a field that arrives never-indexed keeps that mark through
/// the received message, so a proxy that forwards the message re-encodes it
/// the same way.
#[tokio::test]
async fn a_never_indexed_field_keeps_its_mark_through_a_message() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    let mut fields: Vec<HeaderField> = GET.iter().map(|(name, value)| HeaderField::new(*name, *value)).collect();
    fields.insert(1, HeaderField::new(":authority", "example.test"));
    fields.push(HeaderField::new("x-secret", "v").with_never_indexed(true));
    fields.push(HeaderField::new("x-plain", "w"));
    let block = raw.encoder.encode(&fields);
    raw.send(&[Frame::Headers { stream_id: StreamID(1), end_stream: true, end_headers: true, dependency: None, block: block.into() }]).await;

    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    let headers = &delivered[0].headers;
    let marked = |name: &str| headers.fields().iter().find(|field| field.name == name).map(|field| field.never_indexed);
    assert_eq!(marked("x-secret"), Some(true));
    assert_eq!(marked("x-plain"), Some(false));

    let forwarded = common::Fields::of(&delivered[0]).expect("the message did not frame");
    let block = soyokaze::codecs::hpack::Encoder::new().encode(&forwarded);
    let again = soyokaze::codecs::hpack::Decoder::new().decode(&block).expect("the forwarded block did not decode");
    assert_eq!(again.iter().find(|field| field.name == "x-secret").map(|field| field.never_indexed), Some(true));
}

/// RFC 9110 §6.5.1: "A sender MUST NOT generate a trailer field unless the
/// sender knows the corresponding header field name's definition permits the
/// field to be sent in trailers." A forbidden trailer is refused before
/// anything goes out, and no stream is left behind.
#[tokio::test]
async fn a_forbidden_trailer_is_refused_before_anything_is_sent() {
    let (mut raw, client) = facing(Role::UserAgent, limits(), Vec::new()).await;

    let mut request = Message::request(Method::POST, "/", Version::V2_0);
    request.headers = Headers::new();
    request.body = Some(Body::Data(bytes::Bytes::from_static(b"x")));
    let mut trailers = Headers::new();
    trailers.append("authorization", "Bearer late");
    request.trailers = Some(trailers);

    assert!(matches!(client.send_message(request).await, Err(Error::Protocol(_))));
    assert!(client.status().await.expect("the connection shut").streams.is_empty(), "a refused message left a stream open");
    assert!(!raw.frames().await.iter().any(|frame| matches!(frame, Frame::Headers { .. } | Frame::Data { .. })), "part of the refused message went out");

    let mut request = Message::request(Method::POST, "/", Version::V2_0);
    request.headers = Headers::new();
    request.body = Some(Body::Data(bytes::Bytes::from_static(b"x")));
    let mut trailers = Headers::new();
    trailers.append("x-checksum", "abc");
    request.trailers = Some(trailers);
    client.send_message(request).await.expect("an ordinary trailer was refused");
}

/// RFC 9113 §5.1.1: streams a client opens are odd-numbered and each is
/// numbered higher than the last; a request goes out on a stream of its own
/// and its answer comes back on that stream.
#[tokio::test]
async fn each_request_opens_a_higher_odd_stream_that_carries_its_answer() {
    let (mut client, mut server) = pair().await;
    let mut previous = 0u64;

    for _ in 0..3 {
        let mut request = Message::request(Method::GET, "/", Version::V2_0);
        request.headers = Headers::new();
        request.headers.set("host", "example.test");
        client.send(request).await.expect("the request did not go out");

        let received = server.receive().await.expect("the request did not arrive");
        let stream_id = received.stream_id.expect("the request named no stream");
        assert_eq!(stream_id.0 % 2, 1, "a client opened an even stream");
        assert!(stream_id.0 > previous, "stream {} does not exceed {previous}", stream_id.0);
        previous = stream_id.0;

        let mut response = Message::response(204, Version::V2_0);
        response.stream_id = received.stream_id;
        server.send(response).await.expect("the response did not go out");

        let answered = client.receive().await.expect("the response did not arrive");
        assert_eq!(answered.stream_id, Some(stream_id));
    }
}

/// A server opens no stream of its own: push is never enabled, and RFC 9113
/// §8.4 is the only way a server initiates one. A response that names no
/// request's stream is refused rather than sent somewhere.
#[tokio::test]
async fn a_server_cannot_open_a_stream() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    let response = Message::response(200, Version::V2_0);
    assert!(matches!(server.send_message(response).await, Err(Error::Invalid(_))));
    assert!(!raw.frames().await.iter().any(|frame| matches!(frame, Frame::Headers { .. })), "a response went out on a stream nobody opened");
}

/// RFC 9113 §6.8: a stream whose request never reached the caller was not
/// processed, so the GOAWAY a closing server sends leaves it above the last
/// stream identifier, where the client knows it may retry it.
#[tokio::test]
async fn a_server_goaway_leaves_out_a_request_it_never_handed_over() {
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    let first = raw.headers(1, &GET, true);
    raw.send(&[first]).await;
    let request = server.receive_message().await.expect("the first request did not arrive");
    assert_eq!(request.stream_id, Some(StreamID(1)));

    // Stream 3 opens with a field section still to come, so its request is
    // never handed over.
    let block = raw.block(&GET);
    raw.send(&[Frame::Headers { stream_id: StreamID(3), end_stream: true, end_headers: false, dependency: None, block }]).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    server.close().await;
    assert_eq!(goaway_of(&raw.frames().await), Some((StreamID(1), h2::Code::NO_ERROR)));
}

// ------------------------------------------------------ concurrency

/// RFC 9113 §6.7: a PING is answered as it arrives. A request still waiting
/// for its handler is no reason to hold the answer back: the connection is
/// not the stream.
#[tokio::test]
async fn a_ping_is_answered_while_a_request_waits_for_its_answer() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    let request = raw.headers(1, &GET, true);
    raw.send(&[request]).await;
    let waiting = server.receive_message().await.expect("the request did not arrive");
    raw.frames().await;

    raw.send(&[Frame::Ping { ack: false, payload: [5; 8] }]).await;
    let frames = raw.until(|frame| matches!(frame, Frame::Ping { ack: true, .. })).await;

    assert!(frames.iter().any(|frame| matches!(frame, Frame::Ping { ack: true, payload } if *payload == [5; 8])), "{frames:?}");
    assert!(!frames.iter().any(|frame| matches!(frame, Frame::Headers { .. })), "the request was answered without its handler");

    let mut response = Message::response(204, Version::V2_0);
    response.stream_id = waiting.stream_id;
    server.send_message(response).await.expect("the response did not send");
    let frames = raw.until(|frame| matches!(frame, Frame::Headers { stream_id: StreamID(1), .. })).await;
    assert!(frames.iter().any(|frame| matches!(frame, Frame::Headers { stream_id: StreamID(1), end_stream: true, .. })), "{frames:?}");
}

/// RFC 9113 §5: streams are independent, and "frames from different streams
/// MAY be interleaved"; nothing orders the responses on one connection. Two
/// requests sent from two tasks over one handle, answered from two tasks in
/// the reverse order, both complete — the second first.
#[tokio::test]
async fn requests_answered_out_of_order_both_complete() {
    let (client, server) = pair().await;

    let ask = |path: &'static str| {
        let client = client.clone();
        tokio::spawn(async move {
            let mut request = Message::request(Method::GET, path, Version::V2_0);
            request.headers = Headers::new();
            let mut response = client.request(request).await?;
            response.collect_body(u64::MAX).await?;
            Ok::<Message, Error>(response)
        })
    };

    let first = ask("/first");
    let one = server.receive_message().await.expect("the first request did not arrive");
    let second = ask("/second");
    let two = server.receive_message().await.expect("the second request did not arrive");
    assert_ne!(one.stream_id, two.stream_id);

    let answer = |request: Message| {
        let server = server.clone();
        tokio::spawn(async move {
            let mut response = Message::response(200, Version::V2_0);
            response.stream_id = request.stream_id;
            response.body = Some(Body::Data(bytes::Bytes::from(request.target.map(|target| target.to_string()).unwrap_or_default())));
            server.send_message(response).await
        })
    };

    answer(two).await.expect("the task panicked").expect("the second answer did not send");
    let second =
        tokio::time::timeout(std::time::Duration::from_secs(2), second).await.expect("the second request waited on the first").expect("the task panicked");
    assert_eq!(second.expect("the second request failed").body, Some(Body::Data(bytes::Bytes::from_static(b"/second"))));
    assert!(!first.is_finished(), "the first request finished without an answer");

    answer(one).await.expect("the task panicked").expect("the first answer did not send");
    let first = tokio::time::timeout(std::time::Duration::from_secs(2), first).await.expect("the first request was never answered").expect("the task panicked");
    assert_eq!(first.expect("the first request failed").body, Some(Body::Data(bytes::Bytes::from_static(b"/first"))));
}

// ------------------------------------------------------ flow control and readers

/// RFC 9113 §5.2 and §6.9: a receiver grants credit with WINDOW_UPDATE, and
/// a body larger than the stream's window can only cross as credit comes
/// back. That credit is given as the reader takes octets in, never ahead of
/// it, so a reader that stops reading stops its stream; and the body reaches
/// the reader a piece at a time rather than once it has all arrived.
#[tokio::test]
async fn a_body_larger_than_its_window_is_read_progressively_and_credited_as_read() {
    const WINDOW: usize = h2::Settings::DEFAULT_INITIAL_WINDOW_SIZE as usize;
    let narrow = Limits { h2_initial_window_size: WINDOW as u32, ..limits() };
    let (mut raw, server) = facing(Role::Origin, narrow, Vec::new()).await;

    // The whole of the stream's window, in frames no larger than
    // SETTINGS_MAX_FRAME_SIZE allows.
    let mut frames = vec![raw.headers(1, &POST, false)];
    let mut remaining = WINDOW;
    while remaining > 0 {
        let size = remaining.min(h2::Settings::DEFAULT_MAX_FRAME_SIZE as usize);
        frames.push(data_of(1, vec![b'a'; size], false));
        remaining -= size;
    }
    raw.send(&frames).await;

    let mut request = server.receive_message().await.expect("the request did not arrive");
    let mut body = match request.body.take() {
        Some(Body::Stream(stream)) => stream.into_incoming().expect("the body has no reader"),
        other => panic!("a body still arriving was handed over as {other:?}"),
    };

    let unread = raw.frames().await;
    assert_eq!(credit_on(&unread, 1), 0, "credit came back for octets nobody read: {unread:?}");

    // The reader takes the window's worth; the stream's credit follows it.
    let mut consumed = 0usize;
    while consumed < WINDOW {
        let piece = tokio::time::timeout(std::time::Duration::from_secs(2), body.next())
            .await
            .expect("the body stopped")
            .expect("the body ended early")
            .expect("the body failed");
        consumed += piece.len();
    }
    assert_eq!(consumed, WINDOW);

    let credited = credit_on(&raw.frames().await, 1);
    assert!(credited > 0, "no credit came back for octets the reader took");
    assert!(credited <= consumed as u64, "{credited} octets of credit for {consumed} octets read");

    // Exactly the credit granted, then the end of the stream.
    let mut more = Vec::new();
    let mut remaining = credited as usize;
    while remaining > 0 {
        let size = remaining.min(h2::Settings::DEFAULT_MAX_FRAME_SIZE as usize);
        more.push(data_of(1, vec![b'b'; size], false));
        remaining -= size;
    }
    more.push(data(1, b"", true));
    raw.send(&more).await;

    while let Some(piece) = tokio::time::timeout(std::time::Duration::from_secs(2), body.next()).await.expect("the body stopped") {
        consumed += piece.expect("the body failed").len();
    }
    assert_eq!(consumed as u64, WINDOW as u64 + credited, "the body did not arrive whole");

    let frames = raw.frames().await;
    assert!(goaway_of(&frames).is_none(), "{frames:?}");
    assert!(!frames.iter().any(|frame| matches!(frame, Frame::RstStream { .. })), "{frames:?}");
}

/// RFC 9113 §8.1: "A server can send a complete response prior to the client
/// sending an entire request if the response does not depend on any portion
/// of the request that has not been sent and received. When this is true, a
/// server MAY request that the client abort transmission of a request
/// without error by sending a RST_STREAM with an error code of NO_ERROR after
/// sending a complete response."
#[tokio::test]
async fn a_request_body_let_go_unread_is_stopped_after_the_complete_response() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    let head = raw.headers(1, &POST, false);
    raw.send(&[head, data(1, b"the start of a long body", false)]).await;

    let mut request = server.receive_message().await.expect("the request did not arrive");
    drop(request.body.take());
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let before = raw.frames().await;
    assert!(!before.iter().any(|frame| matches!(frame, Frame::RstStream { .. })), "the request was stopped before its response: {before:?}");

    let mut response = Message::response(200, Version::V2_0);
    response.stream_id = request.stream_id;
    response.body = Some(Body::Data(bytes::Bytes::from_static(b"answered early")));
    server.send_message(response).await.expect("the response did not send");

    let frames = raw.until(|frame| matches!(frame, Frame::RstStream { .. })).await;
    let ended = frames.iter().position(|frame| {
        matches!(frame, Frame::Data { stream_id: StreamID(1), end_stream: true, .. } | Frame::Headers { stream_id: StreamID(1), end_stream: true, .. })
    });
    let reset = frames.iter().position(|frame| matches!(frame, Frame::RstStream { stream_id: StreamID(1), error_code } if *error_code == h2::Code::NO_ERROR));

    assert!(ended.is_some(), "the response was not completed: {frames:?}");
    assert!(reset.is_some(), "the client was not asked to stop sending: {frames:?}");
    assert!(ended < reset, "RST_STREAM(NO_ERROR) went out before the response was complete: {frames:?}");
    assert!(goaway_of(&frames).is_none(), "{frames:?}");
}

/// A body past `max_message_body_size` is that stream's failure alone: the
/// stream is reset (RFC 9113 §5.4.2, here with CANCEL, §7: "the stream is no
/// longer needed") and every other stream on the connection carries on.
#[tokio::test]
async fn a_body_past_the_ceiling_resets_its_stream_alone() {
    let (mut raw, server) = facing(Role::Origin, Limits { max_message_body_size: 1_000, ..limits() }, Vec::new()).await;

    let large = raw.headers(1, &POST, false);
    let small = raw.headers(3, &GET, true);
    raw.send(&[large, data_of(1, vec![b'x'; 2_000], true), small]).await;

    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "a body past the ceiling failed the connection: {error:?}");
    assert_eq!(delivered.iter().map(|message| message.stream_id).collect::<Vec<_>>(), vec![Some(StreamID(3))]);

    let frames = raw.frames().await;
    assert!(reset_with(&frames, 1, h2::Code::CANCEL), "{frames:?}");
    assert!(goaway_of(&frames).is_none(), "{frames:?}");

    let mut response = Message::response(204, Version::V2_0);
    response.stream_id = Some(StreamID(3));
    server.send_message(response).await.expect("the other stream could not be answered");
    let frames = raw.until(|frame| matches!(frame, Frame::Headers { stream_id: StreamID(3), .. })).await;
    assert!(frames.iter().any(|frame| matches!(frame, Frame::Headers { stream_id: StreamID(3), end_stream: true, .. })), "{frames:?}");
}

/// The same from the reader's side: a body already being read when it
/// passes the ceiling fails its reader with a limit error, and the request
/// that follows on another stream is still served.
#[tokio::test]
async fn a_body_that_passes_the_ceiling_while_read_fails_its_reader_alone() {
    let (mut raw, server) = facing(Role::Origin, Limits { max_message_body_size: 1_000, ..limits() }, Vec::new()).await;

    let large = raw.headers(1, &POST, false);
    raw.send(&[large, data_of(1, vec![b'x'; 600], false)]).await;
    let mut request = server.receive_message().await.expect("the request did not arrive");

    raw.send(&[data_of(1, vec![b'x'; 600], true)]).await;
    let failed = tokio::time::timeout(std::time::Duration::from_secs(2), request.collect_body(u64::MAX)).await.expect("the reader was never told");
    assert!(failed.is_err(), "a body past the ceiling was read whole");

    let small = raw.headers(3, &GET, true);
    raw.send(&[small]).await;
    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    assert_eq!(delivered.iter().map(|message| message.stream_id).collect::<Vec<_>>(), vec![Some(StreamID(3))]);
    assert!(reset_with(&raw.frames().await, 1, h2::Code::CANCEL));
}

/// A request body that stalls is ended with a timeout once its wait runs
/// past the grace plus what it earned. Once the server has answered, the
/// peer is asked to stop sending the rest with `RST_STREAM` (`NO_ERROR`,
/// RFC 9113 §8.1), and the connection carries on for the streams beside it.
#[tokio::test]
async fn a_request_body_slower_than_the_floor_is_cut_off_and_its_stream_reset() {
    let paced = Limits { min_body_rate: 1000, body_rate_grace: 0.3, ..limits() };
    let (mut raw, mut server) = facing(Role::Origin, paced, Vec::new()).await;
    raw.frames().await;

    let opening = raw.headers(1, &POST, false);
    raw.send(&[opening, data(1, b"0123456789", false)]).await;

    let mut request = server.receive_message().await.expect("the request did not arrive");
    let start = std::time::Instant::now();
    let error = request.collect_body(u64::MAX).await.expect_err("a stalled body was waited on for ever");
    assert!(matches!(error, Error::Timeout(_)), "{error:?}");
    assert!(start.elapsed() < std::time::Duration::from_secs(2), "the floor was not held");
    drop(request);

    let mut response = Message { version: Version::V2_0, ..Message::from(soyokaze::PlainTextResponse::new("too slow")) };
    response.status_code = Some(408);
    response.stream_id = Some(StreamID(1));
    server.send(response).await.expect("the response did not send");

    let stopped = |frame: &Frame| matches!(frame, Frame::RstStream { stream_id: StreamID(1), error_code } if *error_code == h2::Code::NO_ERROR);
    let frames = raw.until(stopped).await;
    assert!(frames.iter().any(stopped), "{frames:?}");
    assert!(!frames.iter().any(|frame| matches!(frame, Frame::GoAway { .. })), "{frames:?}");

    // Another request on the same connection is still taken.
    let next = raw.headers(3, &GET, true);
    raw.send(&[next]).await;
    let next = server.receive_message().await.expect("the connection did not carry on");
    assert_eq!(next.stream_id, Some(StreamID(3)));
}

// ------------------------------------------------- extensible priorities

/// RFC 9218 §7.1: type 0x10, on stream 0, the prioritized stream in 31 bits
/// and the Priority field value after it.
#[test]
fn a_priority_update_frame_has_the_layout_rfc_9218_gives_it() {
    let frame = Frame::PriorityUpdate { prioritized: StreamID(5), value: Bytes::from_static(b"u=1, i") };
    let encoded = frame.encode();
    let (header, payload) = split(&encoded);

    assert_eq!(encoded[3], 0x10, "the frame type");
    assert_eq!(header.kind, FrameType::PriorityUpdate);
    assert_eq!(header.stream_id, StreamID(0), "the frame header names stream 0");
    assert_eq!(&payload[..4], &[0, 0, 0, 5], "the prioritized stream");
    assert_eq!(&payload[4..], b"u=1, i", "the Priority field value");
    assert_eq!(reencode(&frame), Some(frame));
}

#[test]
fn the_reserved_bit_of_a_prioritized_stream_is_ignored() {
    let header = FrameHeader { length: 7, kind: FrameType::PriorityUpdate, flags: 0, stream_id: StreamID(0) };
    let frame = Frame::decode(header, Bytes::from_static(&[0x80, 0, 0, 3, b'u', b'=', b'0']));
    assert!(matches!(frame, Ok(Frame::PriorityUpdate { prioritized: StreamID(3), .. })), "{frame:?}");
}

/// RFC 9218 §7.1: a stream identifier other than 0 in the frame header is a
/// connection error of type PROTOCOL_ERROR.
#[test]
fn a_priority_update_on_a_stream_is_refused() {
    let header = FrameHeader { length: 4, kind: FrameType::PriorityUpdate, flags: 0, stream_id: StreamID(1) };
    assert!(matches!(Frame::decode(header, Bytes::from_static(&[0, 0, 0, 1])), Err(Error::Protocol(_))));
}

/// RFC 9113 §4.2: a frame too small for its mandatory data is an error.
#[test]
fn a_priority_update_too_short_for_its_stream_is_refused() {
    for length in 0..4u32 {
        let header = FrameHeader { length, kind: FrameType::PriorityUpdate, flags: 0, stream_id: StreamID(0) };
        assert!(Frame::decode(header, Bytes::from(vec![0; length as usize])).is_err(), "{length} octets");
    }
}

/// RFC 9218 §2: SETTINGS_NO_RFC7540_PRIORITIES (0x9) is 0 or 1, and anything
/// else is a connection error of type PROTOCOL_ERROR.
#[test]
fn no_rfc7540_priorities_is_a_flag() {
    assert_eq!(h2::Settings::NO_RFC7540_PRIORITIES, 0x9);

    let mut settings = Settings::default();
    assert!(settings.apply(h2::Settings::NO_RFC7540_PRIORITIES, 0).is_ok());
    assert!(!settings.no_rfc7540_priorities);
    assert!(settings.apply(h2::Settings::NO_RFC7540_PRIORITIES, 1).is_ok());
    assert!(settings.no_rfc7540_priorities);
    assert!(matches!(settings.apply(h2::Settings::NO_RFC7540_PRIORITIES, 2), Err(Error::Protocol(_))));
}

/// RFC 9218 §2: the initial value is 0, so a peer that sends nothing has not
/// left RFC 7540 priorities.
#[test]
fn a_peer_that_says_nothing_has_not_left_rfc7540_priorities() {
    assert!(!Settings::peer().no_rfc7540_priorities);
}

/// RFC 9218 §2: an endpoint that uses the setting sends it in its first
/// SETTINGS; this one ignores RFC 7540 priorities, so it says so.
#[tokio::test]
async fn a_server_says_in_its_first_settings_that_it_ignores_rfc7540_priorities() {
    let (mut raw, _server) = facing(Role::Origin, limits(), Vec::new()).await;

    let frames = raw.until(|frame| matches!(frame, Frame::Settings { ack: false, .. })).await;
    let first = frames.iter().find_map(|frame| match frame {
        Frame::Settings { ack: false, params } => Some(params.clone()),
        _ => None,
    });
    let params = first.expect("no SETTINGS was sent");
    assert!(params.contains(&(h2::Settings::NO_RFC7540_PRIORITIES, 1)), "{params:?}");
}

/// The parameters of the first SETTINGS `role` sends under `limits`.
async fn opening_settings(role: Role, limits: Limits) -> Vec<(u16, u32)> {
    let (mut raw, _connection) = facing(role, limits, Vec::new()).await;

    let frames = raw.until(|frame| matches!(frame, Frame::Settings { ack: false, .. })).await;
    let first = frames.into_iter().find_map(|frame| match frame {
        Frame::Settings { ack: false, params } => Some(params),
        _ => None,
    });
    first.expect("no SETTINGS was sent")
}

/// RFC 9113 §6.5.2 and RFC 8441 §9.1 give every setting an initial value that
/// holds until a SETTINGS replaces it (§6.5), so sending one at that value
/// says nothing. Apache Traffic Server up to 10.1 closes a connection whose
/// SETTINGS carries more than seven parameters with ENHANCE_YOUR_CALM.
#[tokio::test]
async fn the_first_settings_leave_out_what_is_at_its_initial_value() {
    // RFC 9113 §6.5.2, RFC 8441 §9.1 and RFC 9218 §2.1.
    let initial = [(0x1, 4096), (0x2, 1), (0x4, 65_535), (0x5, 16_384), (0x8, 0), (0x9, 0)];

    for role in [Role::UserAgent, Role::Origin] {
        for window in [65_535, 1 << 20] {
            let params = opening_settings(role, Limits { h2_initial_window_size: window, ..limits() }).await;

            assert!(params.iter().all(|param| !initial.contains(param)), "{role:?}: {params:?}");
            assert!(params.len() <= 7, "{role:?}: {params:?}");
            assert_eq!(params.contains(&(0x4, window)), window != 65_535, "{role:?}: {params:?}");
        }
    }
}

/// RFC 9113 §6.5.2: ENABLE_PUSH starts at 1, so a client that takes no pushed
/// response has to send 0. RFC 8441 §3: a server allows extended CONNECT by
/// sending 1, while receipt of the setting by a server has no impact, so a
/// client has nothing to say with it.
#[tokio::test]
async fn the_first_settings_say_what_each_role_has_to() {
    let client = opening_settings(Role::UserAgent, limits()).await;
    assert!(client.contains(&(0x2, 0)), "{client:?}");
    assert!(client.iter().all(|(id, _)| *id != 0x8), "{client:?}");

    let server = opening_settings(Role::Origin, limits()).await;
    assert!(server.contains(&(0x8, 1)), "{server:?}");
}

/// RFC 9218 §2: a receiver that detects a change after the first SETTINGS
/// may treat it as a connection error of type PROTOCOL_ERROR.
#[tokio::test]
async fn a_change_to_no_rfc7540_priorities_is_refused() {
    let (mut raw, server) = facing(Role::Origin, limits(), vec![(h2::Settings::NO_RFC7540_PRIORITIES, 1)]).await;

    raw.send(&[Frame::Settings { ack: false, params: vec![(h2::Settings::NO_RFC7540_PRIORITIES, 0)] }]).await;

    let (_, failure) = settle(&server).await;
    assert!(matches!(failure, Some(Error::Protocol(_))), "{failure:?}");
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::PROTOCOL_ERROR));
}

/// RFC 9218 §7.1: a prioritized stream ID of 0 is a connection error of
/// type PROTOCOL_ERROR.
#[tokio::test]
async fn a_priority_update_for_stream_zero_is_a_connection_error() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    raw.send(&[Frame::PriorityUpdate { prioritized: StreamID(0), value: Bytes::from_static(b"u=1") }]).await;

    let (_, failure) = settle(&server).await;
    assert!(matches!(failure, Some(Error::Protocol(_))), "{failure:?}");
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::PROTOCOL_ERROR));
}

/// RFC 9218 §7.1: a PRIORITY_UPDATE for a push stream in the "idle" state is
/// a connection error of type PROTOCOL_ERROR; this server never pushes, so
/// every server-initiated stream is idle.
#[tokio::test]
async fn a_priority_update_for_an_idle_push_stream_is_a_connection_error() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    raw.send(&[Frame::PriorityUpdate { prioritized: StreamID(2), value: Bytes::from_static(b"u=1") }]).await;

    let (_, failure) = settle(&server).await;
    assert!(matches!(failure, Some(Error::Protocol(_))), "{failure:?}");
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::PROTOCOL_ERROR));
}

/// RFC 9218 §7.1: servers never send PRIORITY_UPDATE, and a client that
/// receives one responds with a connection error of type PROTOCOL_ERROR.
#[tokio::test]
async fn a_client_refuses_a_priority_update() {
    let (mut raw, client) = facing(Role::UserAgent, limits(), Vec::new()).await;
    client.settings_remote().await.expect("the settings did not arrive");

    raw.send(&[Frame::PriorityUpdate { prioritized: StreamID(1), value: Bytes::from_static(b"u=1") }]).await;

    let frames = raw.until(|frame| matches!(frame, Frame::GoAway { .. })).await;
    assert_eq!(goaway_of(&frames).map(|(_, code)| code), Some(h2::Code::PROTOCOL_ERROR));
}

/// RFC 9218 §7.1: idle streams that have been prioritized plus active ones
/// must not exceed SETTINGS_MAX_CONCURRENT_STREAMS, and a server that
/// receives one past that responds with PROTOCOL_ERROR.
#[tokio::test]
async fn prioritized_idle_streams_count_against_the_concurrency_limit() {
    let bounded = Limits { max_concurrent_streams: 2, ..limits() };
    let (mut raw, server) = facing(Role::Origin, bounded, Vec::new()).await;

    let update = |stream_id| Frame::PriorityUpdate { prioritized: StreamID(stream_id), value: Bytes::from_static(b"u=1") };
    raw.send(&[update(1), update(3)]).await;
    let (_, failure) = settle(&server).await;
    assert!(failure.is_none(), "two prioritized idle streams fit a limit of two: {failure:?}");

    raw.send(&[update(5)]).await;
    let (_, failure) = settle(&server).await;
    assert!(matches!(failure, Some(Error::Protocol(_))), "{failure:?}");
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::PROTOCOL_ERROR));
}

/// RFC 9218 §7.1: updating the same idle stream again replaces the update
/// held for it, so it takes no more room.
#[tokio::test]
async fn a_repeated_update_for_one_idle_stream_takes_one_place() {
    let bounded = Limits { max_concurrent_streams: 1, ..limits() };
    let (mut raw, server) = facing(Role::Origin, bounded, Vec::new()).await;

    let update = |value: &'static [u8]| Frame::PriorityUpdate { prioritized: StreamID(1), value: Bytes::from_static(value) };
    raw.send(&[update(b"u=1"), update(b"u=2"), update(b"u=6")]).await;

    let (_, failure) = settle(&server).await;
    assert!(failure.is_none(), "{failure:?}");
}

/// RFC 9218 §4: a value that does not parse, or parameters of the wrong type
/// or range, are ignored rather than an error.
#[tokio::test]
async fn a_priority_update_that_does_not_parse_is_ignored() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    let update = |value: &'static [u8]| Frame::PriorityUpdate { prioritized: StreamID(1), value: Bytes::from_static(value) };
    raw.send(&[update(b"u=("), update(b"u=9, i=3"), update(b"\xff\xfe")]).await;

    let (_, failure) = settle(&server).await;
    assert!(failure.is_none(), "{failure:?}");
}

/// A server facing `raw` that has received `requests` (each a stream and its
/// `Priority` field, if any) and answered each with a ten-octet body that
/// waits for flow-control credit, the peer having opened with an initial
/// window of 0.
async fn answered_without_credit(fair_share: u32, before: &[Frame], requests: &[(u64, Option<&str>, Option<&str>)]) -> Raw {
    let shaped = Limits { h2_fair_share: fair_share, ..limits() };
    let (mut raw, server) = facing(Role::Origin, shaped, vec![(h2::Settings::INITIAL_WINDOW_SIZE, 0)]).await;
    raw.send(before).await;

    let mut frames = Vec::new();
    for (stream_id, priority, _) in requests {
        let mut fields = GET.to_vec();
        if let Some(priority) = priority {
            fields.push(("priority", priority));
        }
        frames.push(raw.headers(*stream_id, &fields, true));
    }
    raw.send(&frames).await;

    for _ in requests {
        let request = server.receive_message().await.expect("a request did not arrive");
        let stream_id = request.stream_id.expect("the request named no stream");
        let answer = requests.iter().find(|(id, _, _)| StreamID(*id) == stream_id).and_then(|(_, _, answer)| *answer);

        let mut response = Message::response(200, Version::V2_0);
        response.headers = Headers::new();
        if let Some(answer) = answer {
            response.headers.append("priority", answer);
        }
        response.body = Some(Body::Data(Bytes::from_static(b"0123456789")));
        response.stream_id = Some(stream_id);

        let sender = server.clone();
        tokio::spawn(async move {
            let _ = sender.send_message(response).await;
        });
    }

    // Every response's field section goes out, which flow control does not
    // hold back; only then is every body queued behind the closed window.
    let mut answered = 0;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while answered < requests.len() && tokio::time::Instant::now() < deadline {
        answered += raw.frames().await.iter().filter(|frame| matches!(frame, Frame::Headers { .. })).count();
    }
    assert_eq!(answered, requests.len(), "every response's field section went out");
    raw
}

/// The streams DATA frames went out on, in order, once `streams` are given
/// credit in that order in one write.
async fn sent_after_credit(raw: &mut Raw, streams: &[u64]) -> Vec<u64> {
    let credit: Vec<Frame> = streams.iter().map(|stream_id| Frame::WindowUpdate { stream_id: StreamID(*stream_id), increment: 1000 }).collect();
    raw.send(&credit).await;

    let frames = raw.frames().await;
    frames
        .iter()
        .filter_map(|frame| match frame {
            Frame::Data { stream_id, .. } => Some(stream_id.0),
            _ => None,
        })
        .collect()
}

/// RFC 9218 §10: higher-urgency responses go before lower-urgency ones, and
/// non-incremental ones of the same urgency in ascending stream order —
/// whatever order the credit to send them came in.
#[tokio::test]
async fn responses_go_out_by_urgency_and_then_by_stream() {
    let mut raw = answered_without_credit(0, &[], &[(1, Some("u=5"), None), (3, Some("u=1"), None), (5, None, None), (7, Some("u=5"), None)]).await;
    let order = sent_after_credit(&mut raw, &[7, 5, 3, 1]).await;
    assert_eq!(order, vec![3, 5, 1, 7]);
}

/// RFC 9218 §7: a PRIORITY_UPDATE that arrives before its stream opens is
/// buffered and applied once it does, overriding the request's own field.
#[tokio::test]
async fn an_early_priority_update_applies_when_its_stream_opens() {
    let early = [Frame::PriorityUpdate { prioritized: StreamID(3), value: Bytes::from_static(b"u=0") }];
    let mut raw = answered_without_credit(0, &early, &[(1, Some("u=1"), None), (3, Some("u=6"), None)]).await;
    let order = sent_after_credit(&mut raw, &[1, 3]).await;
    assert_eq!(order, vec![3, 1]);
}

/// RFC 9218 §8: a server's own Priority field on the response is merged over
/// the client's, the parameters it leaves out keeping the client's values.
#[tokio::test]
async fn a_response_priority_field_overrides_the_requests() {
    let mut raw = answered_without_credit(0, &[], &[(1, Some("u=1"), Some("u=6")), (3, Some("u=4"), None)]).await;
    let order = sent_after_credit(&mut raw, &[1, 3]).await;
    assert_eq!(order, vec![3, 1]);
}

/// RFC 9218 §10 recommends avoiding starvation; with a fair share of one,
/// every turn goes to the stream that has waited longest.
#[tokio::test]
async fn a_fair_share_serves_streams_in_the_order_they_became_ready() {
    let mut raw = answered_without_credit(1, &[], &[(1, Some("u=7"), None), (3, Some("u=0"), None)]).await;
    let order = sent_after_credit(&mut raw, &[1, 3]).await;
    assert_eq!(order, vec![1, 3]);
}

/// RFC 9218 §2.1.1: a client stops sending PRIORITY_UPDATE once the server
/// shows, by 0 or by leaving the setting out, that it does not use them.
#[tokio::test]
async fn a_client_sends_no_priority_update_to_a_server_that_keeps_rfc7540() {
    let (mut raw, client) = facing(Role::UserAgent, limits(), Vec::new()).await;
    client.settings_remote().await.expect("the settings did not arrive");

    let sent = client.prioritize(StreamID(1), soyokaze::Priority::new(1, true)).await;
    assert_eq!(sent.ok(), Some(false));
    assert!(!raw.frames().await.iter().any(|frame| matches!(frame, Frame::PriorityUpdate { .. })));
}

/// RFC 9218 §7.1: a client reprioritizes with PRIORITY_UPDATE on stream 0,
/// naming the stream and carrying the Priority field value.
#[tokio::test]
async fn a_client_sends_priority_update_to_a_server_that_left_rfc7540() {
    let (mut raw, client) = facing(Role::UserAgent, limits(), vec![(h2::Settings::NO_RFC7540_PRIORITIES, 1)]).await;
    client.settings_remote().await.expect("the settings did not arrive");

    let sent = client.prioritize(StreamID(1), soyokaze::Priority::new(1, true)).await;
    assert_eq!(sent.ok(), Some(true));

    let frames = raw.until(|frame| matches!(frame, Frame::PriorityUpdate { .. })).await;
    let update = frames.iter().find_map(|frame| match frame {
        Frame::PriorityUpdate { prioritized, value } => Some((*prioritized, value.clone())),
        _ => None,
    });
    let (prioritized, value) = update.expect("no PRIORITY_UPDATE was sent");
    assert_eq!(prioritized, StreamID(1));
    assert_eq!(soyokaze::Priority::parse(&value), soyokaze::Priority::new(1, true));
}

/// RFC 9218 §7.1: the prioritized stream is a client-initiated one; a
/// client asked to name any other is refused before anything is sent.
#[tokio::test]
async fn a_client_refuses_to_prioritize_a_stream_it_could_not_have_opened() {
    let (_raw, client) = facing(Role::UserAgent, limits(), vec![(h2::Settings::NO_RFC7540_PRIORITIES, 1)]).await;
    client.settings_remote().await.expect("the settings did not arrive");

    for stream_id in [0, 2, 1 << 31] {
        let sent = client.prioritize(StreamID(stream_id), soyokaze::Priority::DEFAULT).await;
        assert!(matches!(sent, Err(Error::Invalid(_))), "{stream_id}: {sent:?}");
    }
}

// ------------------------------------------------------------ frame sizes

/// A frame of `kind` with `flags` on `stream_id` whose payload is `payload`,
/// written octet by octet so its length may be one the type forbids.
fn raw_frame(kind: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let length = payload.len() as u32;
    let mut octets = length.to_be_bytes()[1..].to_vec();
    octets.extend_from_slice(&[kind, flags]);
    octets.extend_from_slice(&stream_id.to_be_bytes());
    octets.extend_from_slice(payload);
    octets
}

/// The frames RFC 9113 §4.2 has answered with FRAME_SIZE_ERROR: too small
/// for their mandatory data, or another length than their type fixes (§6.3
/// to §6.9, and RFC 9218 §7.1 for PRIORITY_UPDATE's stream identifier).
fn frames_of_the_wrong_size() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("HEADERS too short for its priority", raw_frame(0x1, h2::Flag::PRIORITY | h2::Flag::END_HEADERS, 1, &[0, 0, 0, 0])),
        ("PRIORITY of four octets", raw_frame(0x2, 0, 1, &[0, 0, 0, 0])),
        ("RST_STREAM of three octets", raw_frame(0x3, 0, 1, &[0, 0, 0])),
        ("SETTINGS of five octets", raw_frame(0x4, 0, 0, &[0, 0, 0, 0, 0])),
        ("SETTINGS acknowledgement with a payload", raw_frame(0x4, h2::Flag::ACK, 0, &[0, 0, 0, 0, 0, 0])),
        ("PUSH_PROMISE of three octets", raw_frame(0x5, h2::Flag::END_HEADERS, 1, &[0, 0, 0])),
        ("PING of seven octets", raw_frame(0x6, 0, 0, &[0; 7])),
        ("GOAWAY of seven octets", raw_frame(0x7, 0, 0, &[0; 7])),
        ("WINDOW_UPDATE of three octets", raw_frame(0x8, 0, 0, &[0, 0, 1])),
        ("PRIORITY_UPDATE without its stream identifier", raw_frame(0x10, 0, 0, &[0, 0, 1])),
    ]
}

/// RFC 9113 §4.2: each of these is a frame size error, which `Frame::take`
/// reports as `Error::Limit`, as it does a frame past SETTINGS_MAX_FRAME_SIZE —
/// except a PRIORITY, which §6.3 makes "a stream error of type
/// FRAME_SIZE_ERROR", reported as `Error::Stream` on its stream.
#[test]
fn a_frame_of_a_size_its_type_forbids_is_a_frame_size_error() {
    for (name, octets) in frames_of_the_wrong_size() {
        let mut buffer = BytesMut::from(&octets[..]);
        let taken = Frame::take(&mut buffer, h2::Settings::DEFAULT_MAX_FRAME_SIZE);
        if octets[3] == 0x2 {
            assert!(matches!(taken, Err(Error::Stream { id: StreamID(1), code, .. }) if code == u64::from(h2::Code::FRAME_SIZE_ERROR)), "{name}: {taken:?}");
        } else {
            assert!(matches!(taken, Err(Error::Limit(_))), "{name}: {taken:?}");
        }
    }
}

/// RFC 9113 §4.2: a frame too small for its mandatory data, or of another
/// length than its type fixes, gets FRAME_SIZE_ERROR — here a connection
/// error, which GOAWAY reports (§5.4.1).
#[tokio::test]
async fn a_frame_of_a_size_its_type_forbids_closes_the_connection_with_frame_size_error() {
    for (name, octets) in frames_of_the_wrong_size() {
        let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;
        raw.send_octets(&octets).await;

        let (_, error) = settle(&server).await;
        assert!(error.is_some(), "{name}");
        assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::FRAME_SIZE_ERROR), "{name}");
    }
}

/// RFC 9113 §8.1: a server that has sent a complete response "MAY request
/// that the client abort transmission of a request without error by sending
/// a RST_STREAM with an error code of NO_ERROR". The client stops sending the
/// body, and the response it already has stands.
#[tokio::test]
async fn a_complete_response_stands_when_the_server_stops_the_request_body_with_no_error() {
    let (mut raw, client) = facing(Role::UserAgent, limits(), Vec::new()).await;
    let (body_reader, mut body_writer) = tokio::io::duplex(64 * 1024);

    let feeder = tokio::spawn(async move {
        body_writer.write_all(b"the first piece").await.expect("the body did not write");
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        // The stream is reset by now: the rest goes nowhere, and must not
        // turn the exchange into a failure.
        let _ = body_writer.write_all(b"the second piece").await;
    });

    let mut request = Message::request(Method::POST, "/", Version::V2_0);
    request.headers.set("host", "example.test");
    request.body = Some(Body::Stream(soyokaze::types::BodyStream::new(body_reader, None)));

    let peer = async {
        raw.until(|frame| matches!(frame, Frame::Data { stream_id: StreamID(1), .. })).await;
        let block = raw.block(&[(":status", "200")]);
        raw.send(&[
            Frame::Settings { ack: true, params: Vec::new() },
            Frame::Headers { stream_id: StreamID(1), end_stream: true, end_headers: true, dependency: None, block },
            Frame::RstStream { stream_id: StreamID(1), error_code: h2::Code::NO_ERROR },
        ])
        .await;
    };

    let (response, ()) = tokio::join!(client.request(request), peer);
    let response = response.expect("a complete response was lost to RST_STREAM(NO_ERROR)");
    assert_eq!(response.status_code, Some(200));

    feeder.await.expect("the body feeder failed");
    let frames = raw.frames().await;
    assert!(goaway_of(&frames).is_none(), "the connection was closed: {frames:?}");
}

/// The same reset is how RFC 9113 §8.1 has a request end without error, so
/// it is not a stream cut short: a budget of no premature resets at all
/// still lets the connection carry on.
#[tokio::test]
async fn a_no_error_reset_after_a_complete_response_is_not_a_premature_reset() {
    let (mut raw, client) = facing(Role::UserAgent, Limits { max_premature_resets: 0, ..limits() }, Vec::new()).await;

    for stream_id in [1u64, 3] {
        let (body_reader, mut body_writer) = tokio::io::duplex(64 * 1024);
        let feeder = tokio::spawn(async move {
            body_writer.write_all(b"a piece").await.expect("the body did not write");
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let _ = body_writer.write_all(b"the rest").await;
        });

        let mut request = Message::request(Method::POST, "/", Version::V2_0);
        request.headers.set("host", "example.test");
        request.body = Some(Body::Stream(soyokaze::types::BodyStream::new(body_reader, None)));

        let peer = async {
            raw.until(|frame| matches!(frame, Frame::Data { stream_id: id, .. } if *id == StreamID(stream_id))).await;
            let block = raw.block(&[(":status", "204")]);
            raw.send(&[
                Frame::Settings { ack: true, params: Vec::new() },
                Frame::Headers { stream_id: StreamID(stream_id), end_stream: true, end_headers: true, dependency: None, block },
                Frame::RstStream { stream_id: StreamID(stream_id), error_code: h2::Code::NO_ERROR },
            ])
            .await;
        };

        let (response, ()) = tokio::join!(client.request(request), peer);
        assert_eq!(response.expect("the response was lost").status_code, Some(204));
        feeder.await.expect("the body feeder failed");
    }

    let frames = raw.frames().await;
    assert!(goaway_of(&frames).is_none(), "the connection was closed: {frames:?}");
}

/// RFC 9113 §8.1: "A server can send a complete response prior to the client
/// sending an entire request". The response is the client's as soon as it
/// arrives, so a request body that has not ended — here one that never ends —
/// does not hold it back.
#[tokio::test]
async fn a_complete_response_is_returned_while_the_request_body_has_not_ended() {
    let (mut raw, client) = facing(Role::UserAgent, limits(), Vec::new()).await;
    let (body_reader, mut body_writer) = tokio::io::duplex(64 * 1024);
    body_writer.write_all(b"the first piece").await.expect("the body did not write");

    let mut request = Message::request(Method::POST, "/", Version::V2_0);
    request.headers.set("host", "example.test");
    request.body = Some(Body::Stream(soyokaze::types::BodyStream::new(body_reader, None)));

    let peer = async {
        raw.until(|frame| matches!(frame, Frame::Data { stream_id: StreamID(1), .. })).await;
        let block = raw.block(&[(":status", "200")]);
        raw.send(&[
            Frame::Settings { ack: true, params: Vec::new() },
            Frame::Headers { stream_id: StreamID(1), end_stream: true, end_headers: true, dependency: None, block },
            Frame::RstStream { stream_id: StreamID(1), error_code: h2::Code::NO_ERROR },
        ])
        .await;
    };

    let requesting = tokio::time::timeout(std::time::Duration::from_secs(2), client.request(request));
    let (response, ()) = tokio::join!(requesting, peer);
    let response = response.expect("the response waited for a request body that never ends");
    assert_eq!(response.expect("the response was lost").status_code, Some(200));

    // The body's writer is still open: nothing may have ended the stream with
    // END_STREAM on the client's side, and the connection carries on.
    let frames = raw.frames().await;
    assert!(
        !frames.iter().any(|frame| matches!(frame, Frame::Data { stream_id: StreamID(1), end_stream: true, .. })),
        "the body was ended for the caller: {frames:?}"
    );
    assert!(goaway_of(&frames).is_none(), "the connection was closed: {frames:?}");

    // The server asked for no more, so the send lets go of the source: the
    // body's writer finds nothing reading it, rather than feeding a send that
    // waits on a stream already gone.
    let released = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while body_writer.write_all(b"more").await.is_ok() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(released.is_ok(), "the body's source was still held after the server asked for no more");
}

/// RFC 9113 §8.1 has the response begin while the request is still being
/// sent; HTTP/2 streams are bidirectional (§5), so the rest of the request
/// body still goes out after the response is handed over, and ends the
/// stream as usual.
#[tokio::test]
async fn the_request_body_goes_on_after_the_response_arrived() {
    let (mut raw, client) = facing(Role::UserAgent, limits(), Vec::new()).await;
    let (body_reader, mut body_writer) = tokio::io::duplex(64 * 1024);
    body_writer.write_all(b"before").await.expect("the body did not write");

    let mut request = Message::request(Method::POST, "/", Version::V2_0);
    request.headers.set("host", "example.test");
    request.body = Some(Body::Stream(soyokaze::types::BodyStream::new(body_reader, None)));

    let peer = async {
        raw.until(|frame| matches!(frame, Frame::Data { stream_id: StreamID(1), .. })).await;
        let block = raw.block(&[(":status", "200")]);
        raw.send(&[
            Frame::Settings { ack: true, params: Vec::new() },
            Frame::Headers { stream_id: StreamID(1), end_stream: false, end_headers: true, dependency: None, block },
        ])
        .await;
    };

    let requesting = tokio::time::timeout(std::time::Duration::from_secs(2), client.request(request));
    let (response, ()) = tokio::join!(requesting, peer);
    let response = response.expect("the response waited for the request body to end").expect("the response was lost");
    assert_eq!(response.status_code, Some(200));

    body_writer.write_all(b"after").await.expect("the body did not write");
    drop(body_writer);

    let frames = raw.until(|frame| matches!(frame, Frame::Data { stream_id: StreamID(1), end_stream: true, .. })).await;
    let sent: Vec<u8> = frames
        .iter()
        .filter_map(|frame| match frame {
            Frame::Data { stream_id: StreamID(1), data, .. } => Some(data.to_vec()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(sent, b"after", "the rest of the body did not follow the response: {frames:?}");
    assert!(
        frames.iter().any(|frame| matches!(frame, Frame::Data { stream_id: StreamID(1), end_stream: true, .. })),
        "the body did not end the stream: {frames:?}"
    );
    assert!(!frames.iter().any(|frame| matches!(frame, Frame::RstStream { stream_id: StreamID(1), .. })), "the stream was reset: {frames:?}");
}

/// The rest of a request body sent after its response was handed over is
/// held to the send deadline, as any send is: a body that never ends on a
/// stream the server leaves open is reset once `send_timeout` passes, rather
/// than holding the stream, and the connection, open for good.
#[tokio::test]
async fn a_request_body_left_sending_after_the_response_is_reset_at_the_send_deadline() {
    let (mut raw, client) = facing(Role::UserAgent, Limits { send_timeout: 0.3, ..limits() }, Vec::new()).await;
    let (body_reader, mut body_writer) = tokio::io::duplex(64 * 1024);
    body_writer.write_all(b"part").await.expect("the body did not write");

    let mut request = Message::request(Method::POST, "/", Version::V2_0);
    request.headers.set("host", "example.test");
    request.body = Some(Body::Stream(soyokaze::types::BodyStream::new(body_reader, None)));

    let peer = async {
        raw.until(|frame| matches!(frame, Frame::Data { stream_id: StreamID(1), .. })).await;
        let block = raw.block(&[(":status", "200")]);
        raw.send(&[
            Frame::Settings { ack: true, params: Vec::new() },
            Frame::Headers { stream_id: StreamID(1), end_stream: true, end_headers: true, dependency: None, block },
        ])
        .await;
    };

    let requesting = tokio::time::timeout(std::time::Duration::from_secs(2), client.request(request));
    let (response, ()) = tokio::join!(requesting, peer);
    let response = response.expect("the response waited for the request body to end").expect("the response was lost");
    assert_eq!(response.status_code, Some(200));

    let frames = raw.until(|frame| matches!(frame, Frame::RstStream { stream_id: StreamID(1), .. })).await;
    assert!(
        frames.iter().any(|frame| matches!(frame, Frame::RstStream { stream_id: StreamID(1), .. })),
        "the body was left sending past the deadline: {frames:?}"
    );
    assert!(goaway_of(&frames).is_none(), "the connection was closed: {frames:?}");
    drop(body_writer);
}

/// A request body that ends short of its declared length after the response
/// arrived is still an incomplete message: the stream is reset (RFC 9113
/// §8.1.1 has the receiver treat the short body as malformed, and a reset
/// tells it at once), and the response body fails rather than looking whole.
#[tokio::test]
async fn a_request_body_cut_short_after_the_response_arrived_resets_the_stream() {
    let (mut raw, client) = facing(Role::UserAgent, limits(), Vec::new()).await;
    let (body_reader, mut body_writer) = tokio::io::duplex(64 * 1024);
    body_writer.write_all(b"part").await.expect("the body did not write");

    let mut request = Message::request(Method::POST, "/", Version::V2_0);
    request.headers.set("host", "example.test");
    request.body = Some(Body::Stream(soyokaze::types::BodyStream::new(body_reader, Some(100))));

    let peer = async {
        raw.until(|frame| matches!(frame, Frame::Data { stream_id: StreamID(1), .. })).await;
        let block = raw.block(&[(":status", "200")]);
        raw.send(&[
            Frame::Settings { ack: true, params: Vec::new() },
            Frame::Headers { stream_id: StreamID(1), end_stream: false, end_headers: true, dependency: None, block },
        ])
        .await;
    };

    let requesting = tokio::time::timeout(std::time::Duration::from_secs(2), client.request(request));
    let (response, ()) = tokio::join!(requesting, peer);
    let mut response = response.expect("the response waited for the request body to end").expect("the response was lost");
    assert_eq!(response.status_code, Some(200));

    drop(body_writer);

    let frames = raw.until(|frame| matches!(frame, Frame::RstStream { stream_id: StreamID(1), .. })).await;
    assert!(reset_with(&frames, 1, h2::Code::INTERNAL_ERROR), "the short body did not reset the stream: {frames:?}");
    assert!(
        !frames.iter().any(|frame| matches!(frame, Frame::Data { stream_id: StreamID(1), end_stream: true, .. })),
        "the short body ended the stream as if whole: {frames:?}"
    );

    let read = tokio::time::timeout(std::time::Duration::from_secs(2), response.collect_body(1024)).await.expect("the response body was left waiting");
    assert!(read.is_err(), "the response body of a reset stream looked whole: {read:?}");
}

/// A field section on a stream this end reset is still decoded, to keep the
/// HPACK tables in step (RFC 9113 §4.3), but advances nothing: a peer that
/// goes on sending them is cut off as any other run of frames that advance
/// nothing is, rather than kept decoding for free.
#[tokio::test]
async fn field_sections_on_a_reset_stream_spend_the_idle_budget() {
    let (mut raw, server) = facing(Role::Origin, Limits { max_idle_frames: 4, ..limits() }, Vec::new()).await;

    // An uppercase field name makes the request malformed, and its stream is
    // reset (RFC 9113 §8.2.1, §8.1.1).
    let mut malformed = GET.to_vec();
    malformed.push(("X-Uppercase", "1"));
    let head = raw.headers(1, &malformed, false);
    raw.send(&[head]).await;
    assert!(reset_with(&raw.until(|frame| matches!(frame, Frame::RstStream { .. })).await, 1, h2::Code::PROTOCOL_ERROR));

    let mut frames = Vec::new();
    for _ in 0..32 {
        frames.push(raw.headers(1, &[("x-trailer", "again")], false));
    }
    raw.send(&frames).await;

    let (_, error) = settle(&server).await;
    assert!(matches!(error, Some(Error::Limit(_))), "field sections on a reset stream were decoded without end: {error:?}");
}

/// RFC 9113 §6.9: "A receiver MUST treat the receipt of a WINDOW_UPDATE frame
/// with a flow-control window increment of 0 as a stream error of type
/// PROTOCOL_ERROR; errors on the connection flow-control window MUST be
/// treated as a connection error." §6.3: "A PRIORITY frame with a length
/// other than 5 octets MUST be treated as a stream error of type
/// FRAME_SIZE_ERROR." Either resets its stream, and the connection carries on.
#[tokio::test]
async fn a_zero_stream_window_update_or_a_misframed_priority_resets_its_stream_alone() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    let first = raw.headers(1, &POST, false);
    let second = raw.headers(3, &POST, false);
    raw.send(&[first, second]).await;

    let mut zero = BytesMut::new();
    FrameHeader::write(&mut zero, FrameType::WindowUpdate, 0, StreamID(1), &[0, 0, 0, 0]);
    FrameHeader::write(&mut zero, FrameType::Priority, 0, StreamID(3), &[0, 0, 0, 0]);
    raw.send_octets(&zero).await;

    let frames = raw.until(|frame| matches!(frame, Frame::RstStream { stream_id: StreamID(3), .. })).await;
    assert!(reset_with(&frames, 1, h2::Code::PROTOCOL_ERROR), "{frames:?}");
    assert!(reset_with(&frames, 3, h2::Code::FRAME_SIZE_ERROR), "{frames:?}");
    assert!(goaway_of(&frames).is_none(), "the connection was failed: {frames:?}");

    let later = raw.headers(5, &GET, true);
    raw.send(&[later]).await;
    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    assert!(delivered.iter().any(|message| message.stream_id == Some(StreamID(5))), "the connection stopped taking requests");
}

/// RFC 9113 §6.9: a zero increment on the connection is a connection error.
#[tokio::test]
async fn a_zero_connection_window_update_fails_the_connection() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;

    let mut zero = BytesMut::new();
    FrameHeader::write(&mut zero, FrameType::WindowUpdate, 0, StreamID(0), &[0, 0, 0, 0]);
    raw.send_octets(&zero).await;

    let (_, error) = settle(&server).await;
    assert!(error.is_some(), "a zero connection WINDOW_UPDATE was let pass");
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::PROTOCOL_ERROR));
}

/// RFC 9113 §6.5.2: SETTINGS_MAX_HEADER_LIST_SIZE tells the sender the
/// largest field section the peer will take. A response past it is refused
/// before it is written, and its stream, which the request opened, is reset,
/// so the client is not left waiting on an answer that will never come.
#[tokio::test]
async fn a_response_past_the_peers_header_list_size_resets_its_stream() {
    let (mut raw, mut server) = facing(Role::Origin, limits(), vec![(h2::Settings::MAX_HEADER_LIST_SIZE, 64)]).await;
    let head = raw.headers(1, &GET, true);
    raw.send(&[head]).await;

    let received = server.receive().await.expect("the request did not arrive");
    let mut response = Message { version: Version::V2_0, ..Message::from(soyokaze::PlainTextResponse::new("ok")) };
    response.headers.set("x-large", "x".repeat(200));
    response.stream_id = received.stream_id;
    assert!(server.send(response).await.is_err(), "a response the peer will not take was sent");

    let frames = raw.until(|frame| matches!(frame, Frame::RstStream { .. })).await;
    assert!(reset_with(&frames, 1, h2::Code::INTERNAL_ERROR), "the stream was left open: {frames:?}");
    assert!(!frames.iter().any(|frame| matches!(frame, Frame::Headers { .. })), "the response was written: {frames:?}");
}

/// RFC 9113 §8.1 lets RST_STREAM(NO_ERROR) end a request without error only
/// when a server sends it after a complete response. A client that resets a
/// response midway has cut it short, so the send that was cut short fails.
#[tokio::test]
async fn a_response_cut_short_by_a_no_error_reset_is_not_sent() {
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;
    let head = raw.headers(1, &GET, true);
    raw.send(&[head]).await;
    let received = server.receive().await.expect("the request did not arrive");

    let (body_reader, mut body_writer) = tokio::io::duplex(64 * 1024);
    let feeder = tokio::spawn(async move {
        body_writer.write_all(b"the first piece").await.expect("the body did not write");
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let _ = body_writer.write_all(b"the second piece").await;
    });

    let mut response = Message { version: Version::V2_0, ..Message::from(soyokaze::PlainTextResponse::new("")) };
    response.headers.remove("content-length");
    response.body = Some(Body::Stream(soyokaze::types::BodyStream::new(body_reader, None)));
    response.stream_id = received.stream_id;

    let peer = async {
        raw.until(|frame| matches!(frame, Frame::Data { stream_id: StreamID(1), .. })).await;
        raw.send(&[Frame::RstStream { stream_id: StreamID(1), error_code: h2::Code::NO_ERROR }]).await;
    };

    let (sent, ()) = tokio::join!(server.send(response), peer);
    assert!(sent.is_err(), "a response the client cut short was reported as sent");
    feeder.await.expect("the body feeder failed");
}

// ------------------------------------------------------ field sections past SETTINGS_MAX_HEADER_LIST_SIZE

/// A request whose fields are few octets on the wire but many decoded: one
/// large field, then indexed references to it.
fn swollen(fields: &[(&'static str, &'static str)], copies: usize) -> Vec<(&'static str, &'static str)> {
    const LARGE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let mut fields = fields.to_vec();
    fields.extend(std::iter::repeat_n(("x-large", LARGE), copies));
    fields
}

/// RFC 9113 §6.5.2: SETTINGS_MAX_HEADER_LIST_SIZE is advisory, and §10.5.1
/// has a server that receives a larger field section answer it with 431
/// rather than fail the connection. The section is still decoded whole, so
/// the HPACK tables stay in step (RFC 9113 §4.3): a later request that
/// refers to what the refused section inserted decodes as the peer meant.
/// The refused request had ended its side, so the 431 closes the stream and
/// no RST_STREAM may follow on it (§5.1).
#[tokio::test]
async fn a_section_decoding_past_the_list_size_is_answered_431_and_the_tables_stay_in_step() {
    let narrow = Limits { max_headers_size: 1024, ..limits() };
    let (mut raw, server) = facing(Role::Origin, narrow, Vec::new()).await;

    let refused = raw.headers(1, &swollen(&GET, 16), true);
    let Frame::Headers { block, .. } = &refused else { unreachable!() };
    assert!(block.len() < 1024, "the swollen section is {} octets on the wire, past the ceiling itself", block.len());
    let later = raw.headers(3, &swollen(&GET, 1), true);
    raw.send(&[refused, later]).await;

    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "a section past the list size failed the connection with {error:?}");
    assert_eq!(delivered.iter().map(|message| message.stream_id).collect::<Vec<_>>(), [Some(StreamID(3))]);
    let large = swollen(&[], 1)[0].1;
    assert_eq!(delivered[0].headers.get("x-large"), Some(large), "the later section was read against a table out of step");

    let frames = raw.frames().await;
    assert_eq!(status_on(&frames, 1), Some(("431".to_string(), true)));
    assert!(!frames.iter().any(|frame| matches!(frame, Frame::RstStream { stream_id: StreamID(1), .. })), "a closed stream was reset: {frames:?}");
    assert!(goaway_of(&frames).is_none(), "{frames:?}");
}

/// As above, for a request whose body is still to come: after the 431 the
/// server asks for no more of it with RST_STREAM(NO_ERROR) (RFC 9113 §8.1),
/// and the DATA already in flight is ignored rather than taken for an error
/// on a closed stream (§5.1).
#[tokio::test]
async fn a_section_past_the_list_size_with_a_body_to_come_is_answered_and_then_stopped() {
    let narrow = Limits { max_headers_size: 1024, ..limits() };
    let (mut raw, server) = facing(Role::Origin, narrow, Vec::new()).await;

    let refused = raw.headers(1, &swollen(&POST, 16), false);
    raw.send(&[refused, data(1, b"body", true)]).await;

    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    assert!(delivered.is_empty());

    let frames = raw.frames().await;
    assert_eq!(status_on(&frames, 1), Some(("431".to_string(), true)));
    assert!(reset_with(&frames, 1, h2::Code::NO_ERROR), "{frames:?}");
    assert!(goaway_of(&frames).is_none(), "{frames:?}");
}

/// A client cannot answer a response, so a response section past the list
/// size costs its stream (RFC 9113 §10.5.1) and nothing more.
#[tokio::test]
async fn a_response_section_past_the_list_size_fails_only_its_stream() {
    let narrow = Limits { max_headers_size: 1024, ..limits() };
    let (mut raw, client) = facing(Role::UserAgent, narrow, Vec::new()).await;

    let pending = {
        let client = client.clone();
        tokio::spawn(async move { client.request(Message::request(Method::GET, "http://example.test/", Version::V2_0)).await })
    };
    raw.until(|frame| matches!(frame, Frame::Headers { .. })).await;
    let response = raw.headers(1, &swollen(&[(":status", "200")], 16), true);
    raw.send(&[response]).await;

    let answer = tokio::time::timeout(std::time::Duration::from_secs(2), pending).await.expect("the request was left waiting").expect("the task panicked");
    assert!(answer.is_err(), "an oversized response was delivered: {answer:?}");
    assert!(goaway_of(&raw.frames().await).is_none());
    assert!(client.reusable(), "the connection did not survive one oversized response");
}

// ------------------------------------------------------ the connection preface

/// A server facing a peer that has sent the preface octets and then
/// `frames`, but not yet its SETTINGS.
async fn before_settings(frames: &[u8]) -> (tokio::io::DuplexStream, H2Connection) {
    let (near, mut far) = tokio::io::duplex(1024 * 1024);
    far.write_all(h2::PREFACE).await.expect("the peer could not write");
    far.write_all(frames).await.expect("the peer could not write");
    (far, H2Connection::new(near, Role::Origin, id(), limits()))
}

/// RFC 9113 §3.4: the preface "MUST be followed by a SETTINGS frame", and a
/// frame of any other type — even one of unknown type, which §4.1 otherwise
/// has a receiver ignore — is a connection error of type PROTOCOL_ERROR.
#[tokio::test]
async fn a_frame_of_unknown_type_before_settings_is_a_protocol_error() {
    let mut frame = BytesMut::new();
    frame.extend_from_slice(&[0, 0, 4, 0xfa, 0, 0, 0, 0, 0, 1, 2, 3, 4]);
    let (far, server) = before_settings(&frame).await;

    let (_, error) = settle(&server).await;
    assert!(matches!(error, Some(Error::Protocol(_))), "{error:?}");

    let mut raw = Raw { pipe: far, encoder: soyokaze::codecs::hpack::Encoder::new(), inbox: common::Buffer::new() };
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::PROTOCOL_ERROR));
}

/// The same holds for a frame that would otherwise be a stream error: a
/// WINDOW_UPDATE of zero on a stream (RFC 9113 §6.9) before SETTINGS fails
/// the connection with PROTOCOL_ERROR (§3.4).
#[tokio::test]
async fn a_broken_stream_frame_before_settings_is_a_protocol_error() {
    let frame = [0, 0, 4, 0x8, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    let (far, server) = before_settings(&frame).await;

    let (_, error) = settle(&server).await;
    assert!(matches!(error, Some(Error::Protocol(_))), "{error:?}");

    let mut raw = Raw { pipe: far, encoder: soyokaze::codecs::hpack::Encoder::new(), inbox: common::Buffer::new() };
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::PROTOCOL_ERROR));
}

// ------------------------------------------------------ stream concurrency

/// RFC 9113 §5.1.2: only streams that are open or half-closed count toward
/// SETTINGS_MAX_CONCURRENT_STREAMS. A stream that has closed on both sides,
/// whose request body its reader has not yet taken, is not one of them, so a
/// new stream is not refused because of it.
#[tokio::test]
async fn a_closed_stream_with_an_unread_body_does_not_count_as_open() {
    let narrow = Limits { max_concurrent_streams: 1, ..limits() };
    let (mut raw, server) = facing(Role::Origin, narrow, Vec::new()).await;

    let frames = [raw.headers(1, &POST, false)];
    raw.send(&frames).await;
    let request = tokio::time::timeout(std::time::Duration::from_secs(2), server.receive_message())
        .await
        .expect("the request did not arrive")
        .expect("the request failed");

    // The body ends, unread, and the response ends this end's side.
    raw.send(&[data(1, b"unread", true), Frame::Ping { ack: false, payload: [0; 8] }]).await;
    raw.until(|frame| matches!(frame, Frame::Ping { ack: true, .. })).await;
    let mut response = Message::response(204, Version::V2_0);
    response.stream_id = request.stream_id;
    server.send_message(response).await.expect("the response did not send");
    raw.until(|frame| matches!(frame, Frame::Headers { stream_id: StreamID(1), .. })).await;

    let frames = [raw.headers(3, &GET, true)];
    raw.send(&frames).await;
    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    assert!(!reset_with(&raw.frames().await, 3, h2::Code::REFUSED_STREAM), "a stream was refused on account of a closed one");
    assert_eq!(delivered.iter().map(|message| message.stream_id).collect::<Vec<_>>(), [Some(StreamID(3))]);
    drop(request);
}

// ------------------------------------------------------ connection lifetime

/// Once a server has taken `max_requests_per_connection` streams it winds the
/// connection down with GOAWAY(NO_ERROR) naming the last of them, so every
/// one it took is still served (RFC 9113 §6.8); a stream opened after is
/// refused with REFUSED_STREAM, which §8.7 says may be retried.
#[tokio::test]
async fn a_server_winds_down_after_max_requests_per_connection() {
    let narrow = Limits { max_requests_per_connection: 2, ..limits() };
    let (mut raw, server) = facing(Role::Origin, narrow, Vec::new()).await;

    let requests = [raw.headers(1, &GET, true), raw.headers(3, &GET, true), raw.headers(5, &GET, true)];
    raw.send(&requests).await;

    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    assert_eq!(delivered.iter().map(|message| message.stream_id).collect::<Vec<_>>(), [Some(StreamID(1)), Some(StreamID(3))]);

    let frames = raw.frames().await;
    assert_eq!(goaway_of(&frames), Some((StreamID(3), h2::Code::NO_ERROR)));
    assert!(reset_with(&frames, 5, h2::Code::REFUSED_STREAM), "{frames:?}");

    for request in delivered {
        let mut response = Message::response(204, Version::V2_0);
        response.stream_id = request.stream_id;
        server.send_message(response).await.expect("a stream taken before GOAWAY could not be answered");
    }
}

/// The reset budget guards against streams cut short faster than they are
/// served (CVE-2023-44487). A connection that serves requests in full and
/// cancels one now and then must not run it out over its life: each stream
/// that finishes normally gives one back.
#[tokio::test]
async fn streams_served_in_full_give_back_the_reset_budget() {
    let narrow = Limits { max_premature_resets: 2, ..limits() };
    let (mut raw, server) = facing(Role::Origin, narrow, Vec::new()).await;

    let mut fields = POST.to_vec();
    fields.push(("content-length", "1"));

    for round in 0..6u64 {
        let cut = round * 4 + 1;
        let served = cut + 2;
        let frames = [raw.headers(cut, &fields, false), data(cut, b"too long", false), raw.headers(served, &GET, true)];
        raw.send(&frames).await;

        let request = tokio::time::timeout(std::time::Duration::from_secs(2), server.receive_message())
            .await
            .expect("the request did not arrive")
            .expect("the connection failed");
        assert_eq!(request.stream_id, Some(StreamID(served)));
        let mut response = Message::response(204, Version::V2_0);
        response.stream_id = request.stream_id;
        server.send_message(response).await.expect("the response did not send");

        let frames = raw.until(|frame| matches!(frame, Frame::Headers { stream_id, .. } if *stream_id == StreamID(served))).await;
        assert!(goaway_of(&frames).is_none(), "round {round}: {frames:?}");
    }
}

// ------------------------------------------------------ flow control windows

/// RFC 9113 §6.5.2: SETTINGS_INITIAL_WINDOW_SIZE carries the window this
/// end gives each stream, and it is what the configuration asked for. A
/// SETTINGS that does not carry it leaves the initial 65,535 octets.
#[tokio::test]
async fn the_initial_window_advertised_is_the_one_configured() {
    for size in [65_535u32, 1 << 20, 4 << 20] {
        let params = opening_settings(Role::Origin, Limits { h2_initial_window_size: size, ..limits() }).await;
        let advertised = params.iter().find(|(id, _)| *id == h2::Settings::INITIAL_WINDOW_SIZE).map_or(65_535, |(_, value)| *value);
        assert_eq!(advertised, size, "{params:?}");
    }
}

/// RFC 9113 §6.9.2 and §6.9.3: a peer applies a smaller initial window only
/// once it processes the SETTINGS, and "the receiver MUST be prepared to
/// receive data that exceeds this window size" until then. Before it
/// acknowledges, a stream may carry RFC 9113's 65,535 octets.
#[tokio::test]
async fn a_smaller_window_is_not_held_to_before_the_peer_acknowledges_it() {
    let narrow = Limits { h2_initial_window_size: 16_384, ..limits() };
    let (mut raw, server) = facing(Role::Origin, narrow, Vec::new()).await;

    let mut frames = vec![raw.headers(1, &POST, false)];
    let mut remaining = h2::Settings::DEFAULT_INITIAL_WINDOW_SIZE as usize;
    while remaining > 0 {
        let size = remaining.min(h2::Settings::DEFAULT_MAX_FRAME_SIZE as usize);
        remaining -= size;
        frames.push(data_of(1, vec![b'a'; size], remaining == 0));
    }
    raw.send(&frames).await;

    let (delivered, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    assert!(!reset_with(&raw.frames().await, 1, h2::Code::FLOW_CONTROL_ERROR));
    assert_eq!(delivered[0].body.as_ref().and_then(Body::len), Some(h2::Settings::DEFAULT_INITIAL_WINDOW_SIZE as usize));
}

/// Once the peer has acknowledged the smaller window, DATA past it is a
/// flow-control error on the stream (RFC 9113 §6.9.1).
#[tokio::test]
async fn a_smaller_window_is_held_to_once_acknowledged() {
    let narrow = Limits { h2_initial_window_size: 16_384, ..limits() };
    let (mut raw, server) = facing(Role::Origin, narrow, Vec::new()).await;
    raw.send(&[Frame::Settings { ack: true, params: Vec::new() }]).await;

    let frames = [raw.headers(1, &POST, false), data_of(1, vec![b'a'; 16_384], false), data_of(1, vec![b'a'; 1], true)];
    raw.send(&frames).await;

    let (_, error) = settle(&server).await;
    assert!(error.is_none(), "{error:?}");
    assert!(reset_with(&raw.frames().await, 1, h2::Code::FLOW_CONTROL_ERROR));
}

/// A peer may allow frames of up to 16 MiB (RFC 9113 §6.5.2), but this end
/// sends DATA no larger than `h2_max_send_frame_size`, so one large body
/// does not hold every other stream back for a whole frame.
#[tokio::test]
async fn data_frames_are_held_to_the_configured_send_size() {
    let opening =
        vec![(h2::Settings::MAX_FRAME_SIZE, h2::Settings::MAXIMUM_FRAME_SIZE), (h2::Settings::INITIAL_WINDOW_SIZE, h2::Settings::MAXIMUM_WINDOW_SIZE)];
    let (mut raw, server) = facing(Role::Origin, limits(), opening).await;
    let frames = [Frame::WindowUpdate { stream_id: StreamID(0), increment: 1 << 30 }, raw.headers(1, &GET, true)];
    raw.send(&frames).await;

    let request = tokio::time::timeout(std::time::Duration::from_secs(2), server.receive_message())
        .await
        .expect("the request did not arrive")
        .expect("the request failed");
    let mut response = Message::response(200, Version::V2_0);
    response.stream_id = request.stream_id;
    response.body = Some(Body::Data(Bytes::from(vec![b'x'; 200_000])));
    server.send_message(response).await.expect("the response did not send");

    let frames = raw.until(|frame| matches!(frame, Frame::Data { end_stream: true, .. })).await;
    let sizes: Vec<usize> = frames
        .iter()
        .filter_map(|frame| match frame {
            Frame::Data { data, .. } => Some(data.len()),
            _ => None,
        })
        .collect();
    assert_eq!(sizes.iter().sum::<usize>(), 200_000);
    assert!(sizes.iter().all(|size| *size <= 16_384), "{sizes:?}");
}

// ------------------------------------------------------ TE

/// RFC 9113 §8.2.2: TE may be present in an HTTP/2 request with the value
/// "trailers"; transfer-coding names, that keyword among them, are
/// case-insensitive (RFC 9110 §10.1.4, RFC 5234 §2.3). Any other value
/// makes the request malformed.
#[tokio::test]
async fn te_trailers_is_accepted_in_any_case_and_nothing_else_is() {
    for (value, accepted) in [("trailers", true), ("Trailers", true), ("TRAILERS", true), ("gzip", false), ("trailers, gzip", false)] {
        let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;
        let mut fields = GET.to_vec();
        fields.push(("te", value));
        let frames = [raw.headers(1, &fields, true)];
        raw.send(&frames).await;

        let (delivered, error) = settle(&server).await;
        assert!(error.is_none(), "{value}: {error:?}");
        assert_eq!(delivered.len() == 1, accepted, "TE: {value}");
        if !accepted {
            assert!(reset_with(&raw.frames().await, 1, h2::Code::PROTOCOL_ERROR), "TE: {value} was not refused as malformed");
        }
    }
}

// ------------------------------------------------------ sending after the end

/// RFC 9113 §5.1: once this end has sent END_STREAM it may send no more
/// DATA on the stream; a body sent after the end is refused to the caller,
/// never framed.
#[tokio::test]
async fn nothing_is_sent_on_a_stream_after_this_end_ended_it() {
    let mut session = h2::H2Session::new(Role::UserAgent, limits(), common::Buffer::new(), soyokaze::body::BodySignal::new());
    let fields = vec![
        HeaderField::new(":method", "GET"),
        HeaderField::new(":scheme", "http"),
        HeaderField::new(":authority", "example.test"),
        HeaderField::new(":path", "/"),
    ];
    let (sent, answer) = tokio::sync::oneshot::channel();
    session.head(h2::Head {
        stream_id: None,
        method: Some(Method::GET),
        fields,
        data: None,
        trailers: None,
        streamed: false,
        open: false,
        responder: None,
        interim: None,
        reserved: false,
        reply: sent,
    });
    let stream_id = answer.await.expect("no answer").expect("the request was refused");

    let before = session.output().len();
    let (more, refused) = tokio::sync::oneshot::channel();
    session.data(stream_id, Bytes::from_static(b"late"), true, more);
    assert!(matches!(refused.await.expect("no answer"), Err(Error::Invalid(_))));
    session.send_queued();
    assert_eq!(session.output().len(), before, "octets went out after END_STREAM");
}

/// RFC 9113 §8.1.1 applies even if the reader already has the request
/// and the stream ends with HEADERS instead of DATA.
#[tokio::test]
async fn trailers_do_not_complete_a_short_streamed_body() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;
    let mut fields = POST.to_vec();
    fields.push(("content-length", "4"));
    let head = raw.headers(1, &fields, false);
    raw.send(&[head, data(1, b"abc", false)]).await;
    let mut request = server.receive_message().await.unwrap();

    let trailers = raw.headers(1, &[("x-end", "yes")], true);
    let next = raw.headers(3, &GET, true);
    raw.send(&[trailers, next]).await;
    let result = tokio::time::timeout(std::time::Duration::from_secs(2), request.collect_body(4)).await.unwrap();
    assert!(matches!(result, Err(Error::Stream { id: StreamID(1), code, .. }) if code == u64::from(h2::Code::PROTOCOL_ERROR)), "{result:?}");
    assert!(request.trailers.is_none());
    assert_eq!(server.receive_message().await.unwrap().stream_id, Some(StreamID(3)));
}

/// The peer of a connection under test, a frame at a time.
struct RawPeer {
    transport: tokio::io::DuplexStream,
    received: BytesMut,
    encoder: soyokaze::codecs::hpack::Encoder,
}

impl RawPeer {
    fn new(transport: tokio::io::DuplexStream) -> Self {
        Self { transport, received: BytesMut::new(), encoder: soyokaze::codecs::hpack::Encoder::new() }
    }

    async fn send(&mut self, frame: Frame) {
        self.transport.write_all(&frame.encode()).await.expect("the connection took no more input");
    }

    /// Opens as a client with stream windows of `window` octets and a
    /// connection window as large as RFC 9113 §6.9.1 allows.
    async fn open(&mut self, window: u32) {
        self.transport.write_all(h2::PREFACE).await.expect("the preface was not taken");
        self.send(Frame::Settings { ack: false, params: vec![(Settings::INITIAL_WINDOW_SIZE, window)] }).await;
        self.send(Frame::WindowUpdate { stream_id: StreamID(0), increment: Settings::MAXIMUM_WINDOW_SIZE - 65_535 }).await;
    }

    async fn headers(&mut self, stream_id: u64, end_stream: bool, fields: &[(&str, &str)]) {
        let fields: Vec<HeaderField> = fields.iter().map(|(name, value)| HeaderField::new(*name, *value)).collect();
        let block = self.encoder.encode(&fields).into();
        self.send(Frame::Headers { stream_id: StreamID(stream_id), end_stream, end_headers: true, dependency: None, block }).await;
    }

    async fn request(&mut self, stream_id: u64, method: &str, end_stream: bool) {
        self.headers(stream_id, end_stream, &[(":method", method), (":scheme", "http"), (":path", "/"), (":authority", "example.com")]).await;
    }

    /// The next frame, or `None` once the connection has closed.
    async fn next(&mut self) -> Option<Frame> {
        loop {
            if self.received.starts_with(h2::PREFACE) {
                bytes::Buf::advance(&mut self.received, h2::PREFACE.len());
            }
            if let Some(frame) = Frame::parse(&mut self.received, 1 << 24).expect("a malformed frame arrived") {
                return Some(frame);
            }
            if tokio::io::AsyncReadExt::read_buf(&mut self.transport, &mut self.received).await.unwrap_or(0) == 0 {
                return None;
            }
        }
    }

    /// Reads until `wanted` matches a frame, for at most five seconds.
    async fn until(&mut self, wanted: impl Fn(&Frame) -> bool) -> Option<Frame> {
        let waiting = async {
            while let Some(frame) = self.next().await {
                if wanted(&frame) {
                    return Some(frame);
                }
            }
            None
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), waiting).await.ok().flatten()
    }
}

fn answer(stream_id: u64, octets: usize) -> Message {
    let mut response = Message::response(200, Version::V2_0);
    response.stream_id = Some(StreamID(stream_id));
    response.body = Some(Body::Data(Bytes::from(vec![0; octets])));
    response
}

fn ask(method: Method) -> Message {
    let mut request = Message::request(method, "/", Version::V2_0);
    request.headers.append("host", "example.com");
    request
}

async fn drain(message: Message) -> Result<usize, Error> {
    let Some(Body::Stream(stream)) = message.body else {
        return Ok(0);
    };
    let mut body = stream.into_incoming().expect("the body was not one still arriving");
    let mut octets = 0;
    while let Some(piece) = body.next().await {
        octets += piece?.len();
    }
    Ok(octets)
}

/// RFC 9113 §6.4: after RST_STREAM nothing more may be sent on the stream;
/// §6.7: PING answers SHOULD be given higher priority than any other frame.
/// Both hold however much of a body is still to go out.
#[tokio::test]
async fn frames_are_read_while_a_long_body_is_being_sent() {
    const BODY: usize = 32 << 20;
    let (server, client) = tokio::io::duplex(1 << 16);
    let mut server = H2Connection::new(server, Role::Origin, id(), limits());
    let mut peer = RawPeer::new(client);

    peer.open(Settings::MAXIMUM_WINDOW_SIZE).await;
    peer.request(1, "GET", true).await;
    server.receive().await.expect("the request did not arrive");
    let sending = tokio::spawn(async move { server.send(answer(1, BODY)).await });

    peer.until(|frame| matches!(frame, Frame::Data { .. })).await.expect("the body never began");
    peer.send(Frame::Ping { ack: false, payload: [7; 8] }).await;

    let mut octets = 0;
    loop {
        match peer.next().await.expect("the connection closed") {
            Frame::Data { data, .. } => octets += data.len(),
            Frame::Ping { ack: true, payload } => {
                assert_eq!(payload, [7; 8]);
                break;
            }
            _ => {}
        }
    }
    assert!(octets < BODY / 4, "the PING waited for {octets} octets of body");

    peer.send(Frame::RstStream { stream_id: StreamID(1), error_code: h2::Code::CANCEL }).await;
    assert!(matches!(sending.await.expect("the send panicked"), Err(Error::Stream { .. })), "a reset stream went on being sent");
}

/// RFC 9113 §5.2.2 warns that an implementation that does not keep reading
/// can deadlock: two peers with bodies for each other must both finish.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_peers_sending_long_bodies_at_once_both_finish() {
    const BODY: usize = 4 << 20;
    let (near, far) = tokio::io::duplex(1 << 16);
    let mut server = H2Connection::new(near, Role::Origin, id(), limits());
    let client = H2Connection::new(far, Role::UserAgent, id(), limits());

    tokio::spawn(async move {
        while let Ok(request) = server.receive().await {
            let mut answering = server.clone();
            tokio::spawn(async move {
                let stream_id = request.stream_id.expect("a request without a stream").0;
                let (sent, read) = tokio::join!(answering.send(answer(stream_id, BODY)), drain(request));
                sent.expect("the response was cut off");
                assert_eq!(read.expect("the request was cut off"), BODY);
            });
        }
    });

    let exchanges: Vec<_> = (0..8)
        .map(|_| {
            let client = client.clone();
            tokio::spawn(async move {
                let mut request = ask(Method::POST);
                request.body = Some(Body::Data(Bytes::from(vec![0; BODY])));
                drain(client.request(request).await?).await
            })
        })
        .collect();

    for exchange in exchanges {
        assert_eq!(exchange.await.expect("the exchange panicked").expect("the exchange failed"), BODY);
    }
}

/// RFC 9113 §6.8: an endpoint SHOULD send GOAWAY before it closes, and a
/// connection nobody holds has nothing to stay open for.
#[tokio::test]
async fn dropping_the_last_handle_winds_the_connection_down_whatever_the_driver_is_doing() {
    let (server, client) = tokio::io::duplex(1 << 16);
    let server = H2Connection::new(server, Role::Origin, id(), limits());
    let mut peer = RawPeer::new(client);
    peer.open(65_535).await;
    server.settings_remote().await.expect("the settings never arrived");

    // A command just queued, so the driver is not waiting when the handle goes.
    server.reset(StreamID(1), h2::Code::CANCEL).await;
    drop(server);

    let goaway = peer.until(|frame| matches!(frame, Frame::GoAway { .. })).await;
    assert!(goaway.is_some(), "no GOAWAY was sent");
    assert!(tokio::time::timeout(std::time::Duration::from_secs(5), peer.next()).await.expect("the transport stayed open").is_none());
}

/// RFC 9113 §8.7 and §5.4.2: a request nobody waits for is cancelled, which
/// also frees its place under SETTINGS_MAX_CONCURRENT_STREAMS (§5.1.2).
#[tokio::test]
async fn a_request_dropped_before_its_response_cancels_its_stream() {
    for body in [None, Some(Body::Data(Bytes::from_static(b"in hand")))] {
        let (client, server) = tokio::io::duplex(1 << 16);
        let client = H2Connection::new(client, Role::UserAgent, id(), limits());
        let mut peer = RawPeer::new(server);
        peer.send(Frame::Settings { ack: false, params: vec![(Settings::MAX_CONCURRENT_STREAMS, 1)] }).await;
        client.settings_remote().await.expect("the settings never arrived");

        let mut request = ask(Method::POST);
        request.body = body;
        assert!(tokio::time::timeout(std::time::Duration::from_millis(50), client.request(request)).await.is_err());

        let reset = peer.until(|frame| matches!(frame, Frame::RstStream { .. })).await;
        assert_eq!(reset, Some(Frame::RstStream { stream_id: StreamID(1), error_code: h2::Code::CANCEL }));

        let next = tokio::spawn(async move { client.request(ask(Method::GET)).await });
        peer.until(|frame| matches!(frame, Frame::Headers { stream_id: StreamID(3), .. })).await.expect("the stream was not freed");
        peer.headers(3, true, &[(":status", "204")]).await;
        assert_eq!(next.await.expect("the request panicked").expect("the request failed").status_code, Some(204));
    }
}

/// RFC 9113 §8.1: a server may answer before the whole request has been
/// sent, and the client MUST NOT discard that response.
#[tokio::test]
async fn a_response_is_returned_while_a_body_in_hand_waits_for_credit() {
    let (client, server) = tokio::io::duplex(1 << 16);
    let client = H2Connection::new(client, Role::UserAgent, id(), limits());
    let mut peer = RawPeer::new(server);
    peer.send(Frame::Settings { ack: false, params: vec![(Settings::INITIAL_WINDOW_SIZE, 10)] }).await;
    client.settings_remote().await.expect("the settings never arrived");

    let mut request = ask(Method::POST);
    request.body = Some(Body::Data(Bytes::from(vec![0; 1000])));
    let asking = tokio::spawn(async move { client.request(request).await });

    peer.until(|frame| matches!(frame, Frame::Data { .. })).await.expect("no body was sent");
    peer.headers(1, true, &[(":status", "413")]).await;
    let response = tokio::time::timeout(std::time::Duration::from_secs(2), asking).await.expect("the response was held back");
    assert_eq!(response.expect("the request panicked").expect("the request failed").status_code, Some(413));
}

#[tokio::test]
async fn a_send_that_runs_out_of_time_resets_its_stream() {
    let (server, client) = tokio::io::duplex(1 << 16);
    let mut server = H2Connection::new(server, Role::Origin, id(), Limits { send_timeout: 0.1, ..limits() });
    let mut peer = RawPeer::new(client);
    peer.open(10).await;
    peer.request(1, "GET", true).await;
    server.receive().await.expect("the request did not arrive");

    assert!(matches!(server.send(answer(1, 1000)).await, Err(Error::Timeout(_))));
    assert!(peer.until(|frame| matches!(frame, Frame::RstStream { stream_id: StreamID(1), .. })).await.is_some());
    assert!(server.status().await.expect("the connection closed").streams.is_empty(), "the stream still holds its place");
}

/// RFC 9113 §8.5: a tunnel that fails is ended with RST_STREAM.
#[tokio::test]
async fn a_tunnel_dropped_without_a_shutdown_resets_its_stream() {
    let (server, client) = tokio::io::duplex(1 << 16);
    let mut server = H2Connection::new(server, Role::Origin, id(), limits());
    let mut peer = RawPeer::new(client);
    peer.open(65_535).await;

    for (stream_id, shut) in [(1, false), (3, true)] {
        peer.headers(stream_id, false, &[(":method", "CONNECT"), (":authority", "example.com:443")]).await;
        let request = server.receive().await.expect("the request did not arrive");
        let mut response = Message::response(200, Version::V2_0);
        response.stream_id = request.stream_id;
        server.send(response).await.expect("the response was not sent");

        let Some(Body::Stream(stream)) = request.body else { panic!("a tunnel has a body") };
        let mut tunnel = server.tunnel(StreamID(stream_id), stream.into_incoming().ok());
        if shut {
            tunnel.shutdown().await.expect("the tunnel did not shut");
        }
        drop(tunnel);

        let ended = peer.until(|frame| matches!(frame, Frame::RstStream { .. } | Frame::Data { end_stream: true, .. })).await;
        assert_eq!(matches!(ended, Some(Frame::RstStream { error_code: h2::Code::CANCEL, .. })), !shut, "{ended:?}");
    }
}

/// RFC 9113 §6.9.2: the peer moves its windows by the change when it applies
/// SETTINGS, and can then send nothing until it is given credit.
#[tokio::test]
async fn a_smaller_window_taking_effect_after_the_body_was_read_gives_credit() {
    let (server, client) = tokio::io::duplex(1 << 18);
    let mut server = H2Connection::new(server, Role::Origin, id(), Limits { h2_initial_window_size: 1000, ..limits() });
    let mut peer = RawPeer::new(client);
    peer.open(65_535).await;
    peer.request(1, "POST", false).await;

    let request = server.receive().await.expect("the request did not arrive");
    let Some(Body::Stream(stream)) = request.body else { panic!("the body was not streamed") };
    let mut body = stream.into_incoming().expect("the body was not one still arriving");
    for _ in 0..4 {
        peer.send(Frame::Data { stream_id: StreamID(1), end_stream: false, data: Bytes::from(vec![0; 15_000]) }).await;
    }
    let mut read = 0;
    while read < 60_000 {
        read += body.next().await.expect("the body ended").expect("the body failed").len();
    }

    // The peer applies the window of 1000 now: it has 1000 - 60,000 left.
    peer.send(Frame::Settings { ack: true, params: Vec::new() }).await;
    let mut window = 1000 - 60_000i64;
    while window <= 0 {
        let credit = peer.until(|frame| matches!(frame, Frame::WindowUpdate { stream_id: StreamID(1), .. })).await;
        let Some(Frame::WindowUpdate { increment, .. }) = credit else { panic!("the stream was left without credit at {window}") };
        window += i64::from(increment);
    }
    assert!(window <= 1000, "more credit was given than the window allows");
}

#[tokio::test]
async fn a_client_receiving_in_line_is_told_of_a_response_past_its_limits() {
    let (client, server) = tokio::io::duplex(1 << 16);
    let mut client = H2Connection::new(client, Role::UserAgent, id(), Limits { max_header_count: 5, ..limits() });
    let mut peer = RawPeer::new(server);
    peer.send(Frame::Settings { ack: false, params: Vec::new() }).await;
    client.send(ask(Method::GET)).await.expect("the request was not sent");
    peer.headers(1, true, &[(":status", "200"), ("a", "1"), ("b", "2"), ("c", "3"), ("d", "4"), ("e", "5")]).await;

    let told = tokio::time::timeout(std::time::Duration::from_secs(1), client.receive()).await.expect("the client was left waiting");
    assert!(matches!(told, Err(Error::Stream { id: StreamID(1), .. })), "{told:?}");
}

/// RFC 9113 §5.1: nothing but PRIORITY, RST_STREAM and WINDOW_UPDATE may
/// follow END_STREAM; §8.1: a request has one final response.
#[tokio::test]
async fn a_second_response_on_a_stream_is_refused_and_the_first_stands() {
    let (server, client) = tokio::io::duplex(1 << 16);
    let mut server = H2Connection::new(server, Role::Origin, id(), limits());
    let mut peer = RawPeer::new(client);
    peer.open(65_535).await;
    peer.request(1, "POST", false).await;
    let _request = server.receive().await.expect("the request did not arrive");

    let mut interim = Message::response(103, Version::V2_0);
    interim.stream_id = Some(StreamID(1));
    server.send(interim).await.expect("an interim response was refused");
    server.send(answer(1, 5)).await.expect("the response was refused");
    assert!(server.send(answer(1, 5)).await.is_err());

    peer.send(Frame::Ping { ack: false, payload: [0; 8] }).await;
    let mut kinds = Vec::new();
    loop {
        match peer.next().await.expect("the connection closed") {
            Frame::Ping { ack: true, .. } => break,
            frame if matches!(frame, Frame::Headers { .. } | Frame::Data { .. } | Frame::RstStream { .. }) => kinds.push(frame.kind()),
            _ => {}
        }
    }
    assert_eq!(kinds, [FrameType::Headers, FrameType::Headers, FrameType::Data]);
}

/// RFC 9113 §5.4.1: a connection error is reported with GOAWAY, and §6.8
/// allows one after the GOAWAY of a graceful shutdown, whose last stream
/// identifier it MUST NOT exceed.
#[tokio::test]
async fn an_error_after_a_graceful_goaway_is_still_reported() {
    let (server, client) = tokio::io::duplex(1 << 16);
    let mut server = H2Connection::new(server, Role::Origin, id(), Limits { max_requests_per_connection: 1, ..limits() });
    let mut peer = RawPeer::new(client);
    peer.open(65_535).await;
    peer.request(1, "GET", true).await;
    server.receive().await.expect("the request did not arrive");
    peer.send(Frame::PushPromise { stream_id: StreamID(1), promised_stream_id: StreamID(2), block: Bytes::new() }).await;

    let mut said = Vec::new();
    while let Some(frame) = peer.next().await {
        if let Frame::GoAway { last_stream_id, error_code, .. } = frame {
            said.push((last_stream_id.0, error_code));
        }
    }
    assert_eq!(said.iter().map(|(_, code)| *code).collect::<Vec<_>>(), [h2::Code::NO_ERROR, h2::Code::PROTOCOL_ERROR]);
    assert!(said[1].0 <= said[0].0, "the last stream identifier rose: {said:?}");
}

// --------------------------------------------------- ends of connections

/// RFC 9113 §6.8: GOAWAY names the highest stream this end "might have taken
/// some action on", so a peer that reads it does not send a request again
/// that is being acted on already.
#[tokio::test]
async fn the_goaway_of_an_error_names_the_requests_handed_over() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;
    let request = raw.headers(1, &POST, true);
    raw.send(&[request]).await;
    server.receive_message().await.expect("no request");

    // RST_STREAM on an idle stream is a connection error (§6.4).
    raw.send(&[Frame::RstStream { stream_id: StreamID(99), error_code: 0 }]).await;
    assert_eq!(goaway_of(&raw.frames().await), Some((StreamID(1), h2::Code::PROTOCOL_ERROR)));
}

/// RFC 9113 §6.8: an endpoint SHOULD send GOAWAY before it closes, whatever
/// the reason, a deadline included.
#[tokio::test]
async fn a_read_timeout_says_goaway() {
    let (mut raw, server) = facing(Role::Origin, Limits { read_timeout: 0.2, ..limits() }, Vec::new()).await;
    let request = raw.headers(1, &POST, false);
    raw.send(&[request]).await;
    let _request = server.receive_message().await.expect("no request");
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert_eq!(goaway_of(&raw.frames().await), Some((StreamID(1), h2::Code::NO_ERROR)));
}

/// A tunnel is quiet when neither end has anything to say, which is no
/// failure of the connection: RFC 9298 §3.1 wants a UDP tunnel kept for two
/// minutes, and other streams have nothing to do with it.
#[tokio::test]
async fn a_quiet_tunnel_does_not_end_the_connection() {
    let (mut raw, server) = facing(Role::Origin, Limits { read_timeout: 0.2, ..limits() }, Vec::new()).await;
    let tunnel = raw.headers(1, &[(":method", "CONNECT"), (":authority", "a.test:1")], false);
    raw.send(&[tunnel]).await;
    let request = server.receive_message().await.expect("no request");
    let mut accepted = Message::response(200, Version::V2_0);
    accepted.stream_id = request.stream_id;
    server.send_message(accepted).await.expect("the tunnel was not accepted");

    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    let other = raw.headers(3, &GET, true);
    raw.send(&[other]).await;
    assert_eq!(server.receive_message().await.expect("the connection ended").stream_id, Some(StreamID(3)));
}

/// RFC 9113 §5.1: after sending RST_STREAM an endpoint "MUST ignore frames"
/// the peer had sent already, however many streams it reset meanwhile.
#[tokio::test]
async fn frames_on_any_stream_this_end_reset_are_ignored() {
    let (mut raw, server) = facing(Role::Origin, Limits { max_concurrent_streams: 4, ..limits() }, Vec::new()).await;
    let opened: Vec<Frame> = (0..40).map(|index| raw.headers(1 + 2 * index, &POST, false)).collect();
    raw.send(&opened).await;
    let refused = raw.frames().await;
    assert!((4..40).all(|index| reset_with(&refused, 1 + 2 * index, h2::Code::REFUSED_STREAM)));

    let late: Vec<Frame> = (4..40).map(|index| data(1 + 2 * index, b"late", true)).collect();
    raw.send(&late).await;
    assert_eq!(goaway_of(&raw.frames().await), None);
    assert!(server.status().await.is_ok());
}

/// Octets a peer had on their way when its uploads were refused count as the
/// data they are, not as a flood.
#[tokio::test]
async fn uploads_under_way_when_they_are_refused_are_no_flood() {
    let (mut raw, server) = facing(Role::Origin, Limits { max_idle_frames: 50, ..limits() }, Vec::new()).await;
    let request = raw.headers(1, &POST, false);
    raw.send(&[request]).await;
    let request = server.receive_message().await.expect("no request");
    let mut refusal = Message::response(413, Version::V2_0);
    refusal.stream_id = request.stream_id;
    drop(request);
    server.send_message(refusal).await.expect("no refusal");
    assert!(reset_with(&raw.frames().await, 1, h2::Code::NO_ERROR));

    let late: Vec<Frame> = (0..200).map(|_| data_of(1, vec![0; 4096], false)).collect();
    raw.send(&late).await;
    assert_eq!(goaway_of(&raw.frames().await), None);
}

/// A body stays in memory until its reader takes it, so it counts against
/// `max_connection_buffer_size` until then, its stream reset or not.
#[tokio::test]
async fn a_body_left_unread_counts_after_its_stream_was_reset() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;
    let head = raw.headers(1, &POST, false);
    raw.send(&[head]).await;
    let mut request = soyokaze::Request::try_from(server.receive_message().await.expect("no request")).expect("not a request");
    raw.send(&[data_of(1, vec![1; 10_000], false), Frame::RstStream { stream_id: StreamID(1), error_code: h2::Code::CANCEL }]).await;
    raw.frames().await;
    assert_eq!(server.status().await.expect("status").buffered, 10_000);

    // What arrived before the reset is still the reader's.
    let first = request.chunk().await.expect("the octets were lost").expect("no octets");
    assert!(!first.is_empty());
    drop(request);
    raw.frames().await;
    assert_eq!(server.status().await.expect("status").buffered, 0);
}

/// A request nobody is left to answer is reset, and the connection closes:
/// its peer would otherwise wait for good.
#[tokio::test]
async fn letting_go_of_a_server_resets_what_it_never_answered() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;
    let request = raw.headers(1, &GET, true);
    raw.send(&[request]).await;
    drop(server.receive_message().await.expect("no request"));
    drop(server);

    let frames = raw.frames().await;
    assert!(reset_with(&frames, 1, h2::Code::INTERNAL_ERROR), "{frames:?}");
    assert_eq!(goaway_of(&frames), Some((StreamID(1), h2::Code::NO_ERROR)));
    let ended = tokio::time::timeout(std::time::Duration::from_secs(3), raw.inbox.fill(&mut raw.pipe, 0.0)).await.expect("the transport stayed open");
    assert!(matches!(ended, Ok(false)), "{ended:?}");
}

/// A client still reading the last response sends WINDOW_UPDATE as it goes;
/// a server that had let go of the socket would answer with a reset and cut
/// the response short.
#[tokio::test(flavor = "multi_thread")]
async fn a_graceful_close_does_not_cut_off_the_last_response() {
    const LENGTH: usize = 1_500_000;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("no listener");
    let address = listener.local_addr().expect("no address");
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("no connection");
        socket2::SockRef::from(&stream).set_send_buffer_size(1 << 20).expect("no buffer");
        let mut server = H2Connection::new(stream, Role::Origin, id(), limits());
        let request = server.receive_message().await.expect("no request");
        let mut response = Message::response(200, Version::V2_0);
        response.stream_id = request.stream_id;
        response.body = Some(Body::Data(vec![7; LENGTH].into()));
        server.send_message(response).await.expect("no response");
        server.close().await;
    });

    let socket = tokio::net::TcpSocket::new_v4().expect("no socket");
    socket.set_recv_buffer_size(32 * 1024).expect("no buffer");
    let mut stream = socket.connect(address).await.expect("no connection");
    let mut encoder = soyokaze::codecs::hpack::Encoder::new();
    let fields: Vec<HeaderField> =
        [(":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "a")].map(|(name, value)| HeaderField::new(name, value)).into();
    let mut out = BytesMut::from(h2::PREFACE);
    for frame in [
        Frame::Settings { ack: false, params: vec![(h2::Settings::INITIAL_WINDOW_SIZE, 1 << 24)] },
        Frame::WindowUpdate { stream_id: StreamID(0), increment: 1 << 24 },
        Frame::Headers { stream_id: StreamID(1), end_stream: true, end_headers: true, dependency: None, block: encoder.encode(&fields).into() },
    ] {
        frame.encode_into(&mut out);
    }
    stream.write_all(&out).await.expect("no request");

    let (mut inbox, mut received, mut whole) = (common::Buffer::new(), 0, false);
    while !whole && inbox.fill(&mut stream, 5.0).await.expect("the connection was reset") {
        while let Ok(Some((frame, _))) = Frame::take(inbox.as_bytes_mut(), h2::Settings::MAXIMUM_FRAME_SIZE) {
            if let Ok(Frame::Data { data, end_stream, .. }) = frame {
                received += data.len();
                whole |= end_stream;
                let mut credit = BytesMut::new();
                Frame::WindowUpdate { stream_id: StreamID(0), increment: data.len().max(1) as u32 }.encode_into(&mut credit);
                let _ = stream.write_all(&credit).await;
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        }
    }
    assert_eq!((received, whole), (LENGTH, true));
    server.await.expect("the server failed");
}

/// A response that arrived whole stands, though a later frame in the same
/// read fails the connection.
#[tokio::test]
async fn a_whole_response_ahead_of_a_connection_error_is_kept() {
    let (mut raw, client) = facing(Role::UserAgent, limits(), Vec::new()).await;
    let asking = {
        let client = client.clone();
        tokio::spawn(async move { client.request(request(None)).await })
    };
    raw.frames().await;
    let response = raw.headers(1, &[(":status", "204")], true);
    raw.send(&[response, Frame::WindowUpdate { stream_id: StreamID(77), increment: 1 }]).await;
    assert_eq!(asking.await.expect("join").expect("the response was lost").status_code, Some(204));
}

// ------------------------------------------------------------- reservations

/// A reserved stream is given back when the send it was for is dropped while
/// it waits for room, and belongs to the handle it was reserved for alone.
#[tokio::test]
async fn a_reservation_is_neither_leaked_nor_given_back_early() {
    let (_raw, client) = facing(Role::UserAgent, Limits { command_backlog: 1, ..limits() }, vec![(h2::Settings::MAX_CONCURRENT_STREAMS, 2)]).await;
    client.settings_remote().await.expect("no settings");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    for round in 0..5 {
        let (first, second) = (client.reserve().expect("a slot leaked"), client.reserve().unwrap_or_else(|| panic!("a slot leaked in round {round}")));
        assert!(client.reserve().is_none(), "RFC 9113 §5.1.2: two streams at most");
        drop(first.clone());
        assert!(client.reserve().is_none(), "a clone gave back a reservation that was not its own");

        // Both polled before the driver runs, so the second finds no room.
        let (mut one, mut two) = (Box::pin(first.request(request(None))), Box::pin(second.request(request(None))));
        std::future::poll_fn(|context| {
            let _ = std::future::Future::poll(one.as_mut(), context);
            let _ = std::future::Future::poll(two.as_mut(), context);
            std::task::Poll::Ready(())
        })
        .await;
        drop((one, two));
        drop((first, second));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// RFC 9113 §6.8: no stream is opened after this end sent GOAWAY.
#[tokio::test]
async fn a_client_opens_nothing_after_it_closed() {
    let (mut raw, mut client) = facing(Role::UserAgent, limits(), Vec::new()).await;
    client.settings_remote().await.expect("no settings");
    let other = client.clone();
    let asking = {
        let client = client.clone();
        tokio::spawn(async move { client.request(request(None)).await })
    };
    raw.frames().await;
    client.close().await;
    assert!(!Connection::reusable(&client) && other.reserve().is_none());
    assert!(tokio::time::timeout(std::time::Duration::from_secs(1), other.request(request(None))).await.expect("it waited").is_err());
    assert!(!raw.frames().await.iter().any(|frame| matches!(frame, Frame::Headers { .. })));
    asking.abort();
}

// ----------------------------------------------------------------- messages

/// RFC 9113 §8.2.3: split `cookie` fields MUST be joined with "; " before
/// they are passed on to anything that is not HTTP/2.
#[test]
fn split_cookies_are_joined_into_one_field() {
    let fields: Vec<HeaderField> =
        [(":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "a"), ("cookie", "a=b"), ("x-a", "1"), ("cookie", "c=d"), ("cookie", "e=f")]
            .map(|(name, value)| HeaderField::new(name, value))
            .into();
    for version in [Version::V2_0, Version::V3_0] {
        let message = common::Fields::into_message(fields.clone(), version).expect("refused");
        assert_eq!(message.headers.get_all("cookie").collect::<Vec<_>>(), ["a=b; c=d; e=f"]);
        assert_eq!(message.headers.get("x-a"), Some("1"));
    }
}

/// RFC 9113 §8.1.1: a message whose body is not the length it declares is
/// malformed, and this end generates none. RFC 9110 §8.6 lets a response to
/// HEAD, and a 304, declare the length they leave out.
#[tokio::test]
async fn a_body_that_is_not_its_declared_length_is_not_sent() {
    let head = [(":method", "HEAD"), (":scheme", "http"), (":path", "/")];
    for (fields, status, body, sent) in [(&GET, 200, 3, false), (&GET, 200, 10, true), (&GET, 200, 0, false), (&head, 200, 0, true), (&GET, 304, 0, true)] {
        let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;
        let request = raw.headers(1, fields, true);
        raw.send(&[request]).await;
        let request = server.receive_message().await.expect("no request");
        let mut response = Message::response(status, Version::V2_0);
        response.stream_id = request.stream_id;
        response.headers.append("content-length", "10");
        response.body = (body > 0).then(|| Body::Data(vec![1; body].into()));
        assert_eq!(server.send_message(response).await.is_ok(), sent, "{status} to {fields:?} with {body} octets");
        assert_eq!(status_on(&raw.frames().await, 1).is_some(), sent);
    }
}

/// What is written to a tunnel goes out without a flush, as on a socket: a
/// protocol that writes and then waits for the answer would hang otherwise.
#[tokio::test]
async fn octets_written_to_a_tunnel_go_out_without_a_flush() {
    let (mut raw, server) = facing(Role::Origin, limits(), Vec::new()).await;
    let tunnel = raw.headers(1, &[(":method", "CONNECT"), (":authority", "a.test:1")], false);
    raw.send(&[tunnel]).await;
    let request = server.receive_message().await.expect("no request");
    let mut accepted = Message::response(200, Version::V2_0);
    accepted.stream_id = request.stream_id;
    server.send_message(accepted).await.expect("the tunnel was not accepted");

    let mut tunnel = server.tunnel(StreamID(1), None);
    tunnel.write_all(b"hello").await.expect("write");
    assert!(raw.frames().await.iter().any(|frame| matches!(frame, Frame::Data { data, .. } if &data[..] == b"hello")));
}

/// A timeout too long for the clock is a timeout that never comes.
#[tokio::test]
async fn a_timeout_past_the_end_of_the_clock_is_no_failure() {
    for forever in [1e18, 1e19, 1e300] {
        let (_raw, server) =
            facing(Role::Origin, Limits { read_timeout: forever, write_timeout: forever, keepalive_interval: forever, ..limits() }, Vec::new()).await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(server.status().await.is_ok(), "{forever}");
    }
}

/// RFC 9113 §6.8, §8.7: a request the connection could no longer send was not
/// processed, and its error says so, as for one the GOAWAY left out.
#[tokio::test]
async fn a_request_after_goaway_fails_as_one_never_processed() {
    let (mut raw, client) = facing(Role::UserAgent, limits(), Vec::new()).await;
    client.settings_remote().await.expect("no settings");
    raw.send(&[Frame::GoAway { last_stream_id: StreamID(0), error_code: h2::Code::NO_ERROR, debug_data: Vec::new() }]).await;
    raw.frames().await;
    let refused = tokio::time::timeout(std::time::Duration::from_secs(2), client.request(request(None))).await.expect("it waited");
    assert!(matches!(refused, Err(Error::Stream { code, .. }) if code == u64::from(h2::Code::REFUSED_STREAM)), "{refused:?}");
}

/// A server that goes away closes once its GOAWAY is out, so a client may
/// find that it can no longer write before it has read the GOAWAY. What it
/// says of the requests under way holds all the same.
#[tokio::test]
async fn a_goaway_is_heard_though_the_transport_takes_no_more() {
    let (near, far) = tokio::io::duplex(1 << 20);
    let (mut reading, mut writing) = tokio::io::split(far);
    struct Deaf<T>(T, std::sync::Arc<std::sync::atomic::AtomicBool>);
    impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Deaf<T> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
            buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            // Nothing is read until a write has failed: the order the kernel
            // may well report the two in.
            match self.1.load(std::sync::atomic::Ordering::SeqCst) {
                true => std::pin::Pin::new(&mut self.0).poll_read(context, buffer),
                false => std::task::Poll::Pending,
            }
        }
    }
    impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Deaf<T> {
        fn poll_write(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>, data: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
            // The opening goes out; the request after it finds nobody.
            if data.starts_with(b"PRI") {
                return std::pin::Pin::new(&mut self.0).poll_write(context, data);
            }
            self.1.store(true, std::sync::atomic::Ordering::SeqCst);
            std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
        }
        fn poll_flush(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_flush(context)
        }
        fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_shutdown(context)
        }
    }

    let client = H2Connection::new(Deaf(near, Default::default()), Role::UserAgent, id(), limits());
    let mut preface = vec![0u8; h2::PREFACE.len()];
    tokio::io::AsyncReadExt::read_exact(&mut reading, &mut preface).await.expect("no preface");

    let mut out = BytesMut::new();
    Frame::Settings { ack: false, params: Vec::new() }.encode_into(&mut out);
    Frame::GoAway { last_stream_id: StreamID(0), error_code: h2::Code::NO_ERROR, debug_data: Vec::new() }.encode_into(&mut out);
    writing.write_all(&out).await.expect("no GOAWAY");
    writing.shutdown().await.expect("no end");

    let refused = tokio::time::timeout(std::time::Duration::from_secs(5), client.request(request(None))).await.expect("it waited");
    assert!(matches!(refused, Err(Error::Stream { code, .. }) if code == u64::from(h2::Code::REFUSED_STREAM)), "{refused:?}");
}

/// A request made at the very moment the connection ends is answered with an
/// error, never left waiting, whichever of the two comes first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_that_races_the_end_of_the_connection_never_hangs() {
    for _ in 0..300 {
        let (near, far) = tokio::io::duplex(64 * 1024);
        let client = H2Connection::new(near, Role::UserAgent, id(), limits());
        let asking: Vec<_> = (0..8)
            .map(|_| {
                let client = client.clone();
                tokio::spawn(async move { while client.request(request(None)).await.is_ok() {} })
            })
            .collect();
        tokio::task::yield_now().await;
        drop(far);
        for asking in asking {
            tokio::time::timeout(std::time::Duration::from_secs(5), asking).await.expect("a request was left waiting").expect("join");
        }
    }
}

/// What the peer does after the connection has ended keeps nobody waiting: a
/// peer that goes on sending is read for a while, but the calls on the
/// connection return at once.
#[tokio::test]
async fn a_peer_that_goes_on_sending_keeps_no_call_waiting() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);
    let server = H2Connection::new(server_pipe, Role::Origin, id(), limits());
    client_pipe.write_all(b"PRI * HTTP/1.1\r\n\r\n").await.expect("the fixture did not write");
    assert!(server.receive_message().await.is_err());
    let trickling = tokio::spawn(async move {
        while client_pipe.write_all(b"x").await.is_ok() {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    });

    let started = std::time::Instant::now();
    assert!(server.receive_message().await.is_err());
    assert!(server.status().await.is_err());
    let mut response = Message::response(200, Version::V2_0);
    response.stream_id = Some(StreamID(1));
    assert!(server.send_message(response).await.is_err());
    assert!(started.elapsed() < std::time::Duration::from_millis(500), "the calls took {:?}", started.elapsed());
    trickling.abort();
}

/// RFC 9110 §9.3.6, RFC 9113 §8.5, RFC 9114 §4.4: a CONNECT names a host and
/// a port, and one with an empty or invalid port MUST be rejected. An
/// extended CONNECT (RFC 8441 §4) names an authority as any request does.
#[test]
fn a_connect_with_an_unusable_port_is_malformed() {
    let fields = |fields: &[(&str, &str)]| fields.iter().map(|(name, value)| HeaderField::new(*name, *value)).collect::<Vec<_>>();
    for version in [Version::V2_0, Version::V3_0] {
        for (authority, usable) in
            [("a.test:443", true), ("[::1]:1", true), ("a.test", false), ("a.test:", false), ("a.test:0", false), ("a.test:99999", false)]
        {
            let message = common::Fields::into_message(fields(&[(":method", "CONNECT"), (":authority", authority)]), version);
            assert_eq!(message.is_ok(), usable, "{authority} over {version}");
        }
        let extended = [(":method", "CONNECT"), (":protocol", "websocket"), (":scheme", "https"), (":path", "/"), (":authority", "a.test")];
        assert!(common::Fields::into_message(fields(&extended), version).is_ok());
    }
}

/// A server that has begun to answer may wait for the rest of the request
/// before it goes on (RFC 9113 §8.1), so it is not late while that is still
/// being sent, and is once it has been.
#[tokio::test]
async fn a_response_begun_early_waits_for_the_upload() {
    let (mut raw, client) = facing(Role::UserAgent, Limits { read_timeout: 0.2, ..limits() }, Vec::new()).await;
    client.settings_remote().await.expect("no settings");
    let (sender, body) = soyokaze::types::BodyStream::channel(1, None);
    let mut upload = request(None);
    upload.method = Some(Method::POST);
    upload.body = Some(Body::Stream(body));
    let asking = {
        let client = client.clone();
        tokio::spawn(async move { client.request(upload).await })
    };
    raw.frames().await;
    let head = raw.headers(1, &[(":status", "200")], false);
    raw.send(&[head]).await;
    let mut response = soyokaze::Response::try_from(asking.await.expect("join").expect("no response")).expect("not a response");

    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    sender.send("late").await.expect("the upload was cut");
    drop(sender);
    let late = raw.frames().await;
    assert!(late.iter().any(|frame| matches!(frame, Frame::Data { data, .. } if &data[..] == b"late")), "{late:?}");

    let waited = tokio::time::timeout(std::time::Duration::from_secs(3), response.bytes()).await.expect("the response has no deadline left");
    assert!(waited.is_err());
}
