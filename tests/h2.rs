use bytes::BytesMut;
use tokio::io::AsyncWriteExt;

use soyokaze::helpers::compression::Compression;
use soyokaze::helpers::fields::HeaderField;
use soyokaze::models::Limits;
use soyokaze::hsts::HSTSPolicy;
use soyokaze::models::{Body, ConnectionID, Headers, Message, Method, Port, Role, StreamID, Version};
use soyokaze::tls::Security;
use soyokaze::protocol::base::{AnyConnection, Connection};
use soyokaze::protocol::common;
use soyokaze::protocol::h2::{self, Frame, FrameHeader, FrameType, H2Connection, Settings, StreamState};
use soyokaze::{Client, ClientConfig, Handler, Server, ServerConfig};
use soyokaze::Error;

fn limits() -> Limits {
    Limits { read_timeout: 5.0, write_timeout: 5.0, receive_timeout: 5.0, send_timeout: 5.0, ..Limits::default() }
}

fn id() -> ConnectionID {
    ConnectionID(bytes::Bytes::from_static(b"test"))
}

fn split(encoded: &[u8]) -> (FrameHeader, &[u8]) {
    let octets = <[u8; h2::FrameHeader::SIZE]>::try_from(&encoded[..h2::FrameHeader::SIZE])
        .expect("an encoded frame is shorter than a frame header");

    let (_, header) = FrameHeader::decode(&octets);
    (header.expect("an encoded frame named a frame type that does not exist"), &encoded[h2::FrameHeader::SIZE..])
}

fn reencode(frame: &Frame) -> Option<Frame> {
    let encoded = frame.encode();
    let (header, payload) = split(&encoded);
    Frame::decode(header, payload).ok()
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
        Frame::Headers { stream_id: StreamID(3), end_stream: false, end_headers: true, block: vec![0x82].into() },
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
    let frame = Frame::PushPromise {
        stream_id: StreamID(1),
        promised_stream_id: StreamID(2),
        block: vec![0x82, 0x86].into(),
    };

    assert_eq!(reencode(&frame).as_ref(), Some(&frame));
}

#[test]
fn padding_is_stripped_from_the_payload() {
    let payload = [0x02, b'a', b'b', b'c', 0x00, 0x00];
    let header = FrameHeader { length: payload.len() as u32, kind: FrameType::Data, flags: h2::Flag::PADDED, stream_id: StreamID(1) };

    assert_eq!(
        Frame::decode(header, &payload).ok(),
        Some(Frame::Data { stream_id: StreamID(1), end_stream: false, data: b"abc".to_vec().into() }),
    );
}

#[test]
fn refuses_padding_longer_than_the_payload() {
    let payload = [0xff, b'a'];
    let header = FrameHeader { length: payload.len() as u32, kind: FrameType::Data, flags: h2::Flag::PADDED, stream_id: StreamID(1) };

    assert!(Frame::decode(header, &payload).is_err());

    let empty = FrameHeader { length: 0, kind: FrameType::Data, flags: h2::Flag::PADDED, stream_id: StreamID(1) };
    assert!(Frame::decode(empty, &[]).is_err(), "a padded frame must carry at least the padding length");
}

#[test]
fn a_priority_prefix_is_stripped_from_a_header_block() {
    let payload = [0x00, 0x00, 0x00, 0x03, 0x10, 0x82];
    let header = FrameHeader { length: payload.len() as u32, kind: FrameType::Headers, flags: h2::Flag::PRIORITY, stream_id: StreamID(1) };

    assert_eq!(
        Frame::decode(header, &payload).ok(),
        Some(Frame::Headers { stream_id: StreamID(1), end_stream: false, end_headers: false, block: vec![0x82].into() }),
    );
}

#[test]
fn refuses_a_frame_whose_length_does_not_match_its_payload() {
    let header = FrameHeader { length: 9, kind: FrameType::Data, flags: 0, stream_id: StreamID(1) };
    assert!(Frame::decode(header, b"short").is_err());
}

#[test]
fn refuses_a_frame_on_the_wrong_stream() {
    let on_connection = FrameHeader { length: 0, kind: FrameType::Data, flags: 0, stream_id: StreamID(0) };
    assert!(Frame::decode(on_connection, &[]).is_err());

    let on_stream = FrameHeader { length: 0, kind: FrameType::Settings, flags: 0, stream_id: StreamID(1) };
    assert!(Frame::decode(on_stream, &[]).is_err());
}

#[test]
fn refuses_frames_of_the_wrong_fixed_size() {
    for (kind, length) in [(FrameType::RstStream, 4usize), (FrameType::Ping, 8), (FrameType::WindowUpdate, 4)] {
        let stream_id = if kind == FrameType::Ping { StreamID(0) } else { StreamID(1) };

        for wrong in [length - 1, length + 1] {
            let payload = vec![1u8; wrong];
            let header = FrameHeader { length: wrong as u32, kind, flags: 0, stream_id };
            assert!(Frame::decode(header, &payload).is_err(), "{kind:?} accepted {wrong} octets");
        }
    }
}

#[test]
fn refuses_a_settings_frame_that_is_not_a_run_of_pairs() {
    let payload = [0u8; 7];
    let header = FrameHeader { length: 7, kind: FrameType::Settings, flags: 0, stream_id: StreamID(0) };
    assert!(Frame::decode(header, &payload).is_err());

    let acked = FrameHeader { length: 6, kind: FrameType::Settings, flags: h2::Flag::ACK, stream_id: StreamID(0) };
    assert!(Frame::decode(acked, &[0u8; 6]).is_err());
}

#[test]
fn refuses_a_zero_window_update() {
    let header = FrameHeader { length: 4, kind: FrameType::WindowUpdate, flags: 0, stream_id: StreamID(1) };
    assert!(Frame::decode(header, &[0, 0, 0, 0]).is_err());
}

#[test]
fn refuses_a_goaway_or_push_promise_that_is_too_short() {
    let goaway = FrameHeader { length: 7, kind: FrameType::GoAway, flags: 0, stream_id: StreamID(0) };
    assert!(Frame::decode(goaway, &[0u8; 7]).is_err());

    let promise = FrameHeader { length: 3, kind: FrameType::PushPromise, flags: 0, stream_id: StreamID(1) };
    assert!(Frame::decode(promise, &[0u8; 3]).is_err());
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
                    let _ = Frame::decode(header, &payload);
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
    request.headers = Some(headers);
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
    assert_eq!(back.headers.as_ref().and_then(|headers| headers.get("host")), Some("example.test"));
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
        ("neither a method nor a status", vec![HeaderField::new("accept", "*/*")]),
        ("a request with no scheme", vec![HeaderField::new(":method", "GET"), HeaderField::new(":path", "/")]),
        ("a request with an empty path", vec![
            HeaderField::new(":method", "GET"),
            HeaderField::new(":scheme", "https"),
            HeaderField::new(":path", ""),
        ]),
        ("a response pseudo-header on a request", vec![
            HeaderField::new(":method", "GET"),
            HeaderField::new(":scheme", "https"),
            HeaderField::new(":path", "/"),
            HeaderField::new(":status", "200"),
        ]),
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
    response.headers = Some(headers);

    assert!(matches!(common::Fields::of(&response), Err(Error::Protocol(_))));
}

/// The address the loopback fixtures pretend a peer dialled from.
fn peer() -> std::net::SocketAddr {
    "203.0.113.7:54321".parse().expect("the fixture address did not parse")
}

async fn pair() -> (H2Connection<tokio::io::DuplexStream>, H2Connection<tokio::io::DuplexStream>) {
    let (client_pipe, server_pipe) = tokio::io::duplex(256 * 1024);

    let mut client = H2Connection::new(client_pipe, Role::UserAgent, id(), limits());
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits()).with_client(Some(peer()));

    client.start().await.expect("the client preface did not send");
    server.start().await.expect("the server did not accept the preface");

    (client, server)
}

#[tokio::test]
async fn a_request_and_response_cross_a_connection() {
    let (mut client, mut server) = pair().await;

    let mut request = Message::request(Method::POST, "/submit", Version::V2_0);
    request.headers = Some(Headers::new());
    request.body = Some(Body::Text("hello".to_owned()));
    request.security.secure = true;

    client.send(request).await.expect("the request did not send");

    let received = server.receive().await.expect("the request did not arrive");
    assert_eq!(received.method, Some(Method::POST));
    assert_eq!(received.target.as_deref(), Some("/submit"));
    assert_eq!(received.body, Some(Body::Data(bytes::Bytes::from_static(b"hello"))));

    let stream_id = received.stream_id.expect("the request named no stream");
    assert_eq!(stream_id, StreamID(1), "a client opens odd-numbered streams");

    let mut response = Message::text("thanks", Version::V2_0);
    response.stream_id = Some(stream_id);
    server.send(response).await.expect("the response did not send");

    let answer = client.receive().await.expect("the response did not arrive");
    assert_eq!(answer.status_code, Some(200));
    assert_eq!(answer.body, Some(Body::Data(bytes::Bytes::from_static(b"thanks"))));
}

#[tokio::test]
async fn a_configured_hsts_policy_rides_only_on_a_secure_transport() {
    for secure in [false, true] {
        let (client_pipe, server_pipe) = tokio::io::duplex(256 * 1024);

        let mut client = H2Connection::new(client_pipe, Role::UserAgent, id(), limits());
        let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits())
            .with_response_finalizer(soyokaze::finalizer::ResponseFinalizer::new(Some(HSTSPolicy::new(600))))
            .with_security(Security { secure, ..Security::default() });

        client.start().await.expect("the client preface did not send");
        server.start().await.expect("the server did not accept the preface");

        let mut request = Message::request(Method::GET, "/", Version::V2_0);
        request.headers = Some(Headers::new());
        request.security.secure = true;
        client.send(request).await.expect("the request did not send");

        let received = server.receive().await.expect("the request did not arrive");

        let mut response = Message::text("ok", Version::V2_0);
        response.stream_id = received.stream_id;
        server.send(response).await.expect("the response did not send");

        let answer = client.receive().await.expect("the response did not arrive");
        let policy = answer.headers.as_ref().and_then(|headers| headers.get("strict-transport-security"));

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
    request.headers = Some(Headers::new());
    request.body = Some(Body::Text("hello".to_owned()));
    request.trailers = Some(trailers);

    client.send(request).await.expect("the request did not send");

    let received = server.receive().await.expect("the request did not arrive");
    assert_eq!(received.body, Some(Body::Data(bytes::Bytes::from_static(b"hello"))));
    assert_eq!(
        received.trailers.as_ref().and_then(|trailers| trailers.get("x-checksum")),
        Some("deadbeef"),
    );
}

#[tokio::test]
async fn a_field_block_spanning_continuation_frames_is_reassembled() {
    let (mut client, mut server) = pair().await;

    let mut headers = Headers::new();
    for index in 0..64 {
        headers.append(format!("x-field-{index}"), "x".repeat(512));
    }

    let mut request = Message::request(Method::GET, "/", Version::V2_0);
    request.headers = Some(headers);

    let fields = common::Fields::of(&request).expect("the request did not become fields");
    let block = soyokaze::helpers::hpack::Encoder::new().encode(&fields);
    assert!(block.len() > h2::Settings::DEFAULT_MAX_FRAME_SIZE as usize, "the field section fits in one frame after all");

    client.send(request).await.expect("the request did not send");

    let received = server.receive().await.expect("the request did not arrive");
    let headers = received.headers.as_ref().expect("the request lost its fields");
    assert_eq!(headers.get("x-field-63").map(str::len), Some(512));
}

#[tokio::test]
async fn a_ping_is_answered_with_its_own_payload() {
    let (mut client, mut server) = pair().await;

    client.write(&Frame::Ping { ack: false, payload: [9; 8] }).await.expect("the ping did not send");

    for _ in 0..2 {
        assert_eq!(server.pump().await.ok(), Some(None), "neither frame delivers a message");
    }

    let mut acknowledged = None;
    for _ in 0..3 {
        if let Frame::Ping { ack: true, payload } = client.read_frame().await.expect("nothing came back") {
            acknowledged = Some(payload);
            break;
        }
    }

    assert_eq!(acknowledged, Some([9; 8]), "a ping must come back with the payload it carried");
}

#[tokio::test]
async fn refuses_a_preface_that_is_not_the_preface() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits());

    client_pipe.write_all(b"GET / HTTP/1.1\r\n\r\nnot the preface").await.expect("the fixture did not write");

    assert!(matches!(server.start().await, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn refuses_a_stream_the_peer_may_not_open() {
    let (mut client, mut server) = pair().await;

    let block = Frame::Headers { stream_id: StreamID(2), end_stream: true, end_headers: true, block: vec![0x82, 0x86, 0x84].into() };
    client.write(&block).await.expect("the frame did not send");

    assert!(matches!(server.receive().await, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn refuses_a_stream_identifier_that_goes_backwards() {
    let (mut client, mut server) = pair().await;

    let request = |stream_id| Frame::Headers {
        stream_id,
        end_stream: true,
        end_headers: true,
        block: vec![0x82, 0x86, 0x84].into(),
    };

    client.write(&request(StreamID(3))).await.expect("the frame did not send");
    server.receive().await.expect("the first request did not arrive");

    client.write(&request(StreamID(1))).await.expect("the frame did not send");
    assert!(matches!(server.receive().await, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn refuses_a_continuation_that_starts_a_block() {
    let (mut client, mut server) = pair().await;

    let stray = Frame::Continuation { stream_id: StreamID(1), end_headers: true, block: vec![0x82].into() };
    client.write(&stray).await.expect("the frame did not send");

    assert!(matches!(server.receive().await, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn refuses_data_on_a_stream_that_was_never_opened() {
    let (mut client, mut server) = pair().await;

    client
        .write(&Frame::Data { stream_id: StreamID(1), end_stream: false, data: b"x".to_vec().into() })
        .await
        .expect("the frame did not send");

    assert!(matches!(server.receive().await, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn refuses_a_frame_larger_than_the_advertised_maximum() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(256 * 1024);
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits());

    let header = FrameHeader {
        length: h2::Settings::DEFAULT_MAX_FRAME_SIZE + 1,
        kind: FrameType::Data,
        flags: 0,
        stream_id: StreamID(1),
    };

    let mut out = BytesMut::from(h2::PREFACE);
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(&[0u8; 16]);

    client_pipe.write_all(&out).await.expect("the fixture did not write");

    assert!(matches!(server.receive().await, Err(Error::Limit(_))));
}

#[tokio::test]
async fn an_idle_frame_budget_is_enforced() {
    let (client_pipe, server_pipe) = tokio::io::duplex(256 * 1024);

    let mut client = H2Connection::new(client_pipe, Role::UserAgent, id(), limits());
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), Limits { max_idle_frames: 4, ..limits() });

    client.start().await.expect("the client preface did not send");
    server.start().await.expect("the server did not accept the preface");

    let mut refused = false;
    for _ in 0..32 {
        if client.write(&Frame::Ping { ack: false, payload: [0; 8] }).await.is_err() {
            break;
        }

        if matches!(server.pump().await, Err(Error::Limit(_))) {
            refused = true;
            break;
        }
    }

    assert!(refused, "a flood of frames that advance nothing must be refused");
}

struct Counting<T> {
    inner: T,
    writes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Counting<T> {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>, buffer: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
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
    let block = soyokaze::helpers::hpack::Encoder::new().encode(&[
        HeaderField::new(":method", "GET"),
        HeaderField::new(":scheme", "http"),
        HeaderField::new(":path", "/"),
    ]);

    let mut opening = BytesMut::new();
    opening.extend_from_slice(h2::PREFACE);
    Frame::Settings { ack: false, params: Vec::new() }.encode_into(&mut opening);
    Frame::Headers { stream_id: StreamID(1), end_stream: true, end_headers: true, block: block.into() }.encode_into(&mut opening);
    client_pipe.write_all(&opening).await.expect("the request did not send");

    let transport = Counting { inner: server_pipe, writes: writes.clone() };
    let mut server = H2Connection::new(transport, Role::Origin, id(), limits());

    let request = server.receive().await.expect("the request did not arrive");
    writes.store(0, std::sync::atomic::Ordering::Relaxed);

    let mut response = Message::response(200, Version::V2_0);
    response.stream_id = request.stream_id;
    response.body = Some(Body::Data(bytes::Bytes::from_static(b"hello")));

    server.send_message(response).await.expect("the response did not send");

    assert_eq!(
        writes.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "HEADERS and DATA for one message belong in the same write"
    );

    drop(client_pipe);
}

#[tokio::test]
async fn a_response_to_a_stream_the_peer_reset_does_not_resurrect_it() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(256 * 1024);
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits());

    let mut encoder = soyokaze::helpers::hpack::Encoder::new();
    let block = encoder.encode(&[
        HeaderField::new(":method", "GET"),
        HeaderField::new(":scheme", "http"),
        HeaderField::new(":path", "/"),
    ]);

    let mut opening = BytesMut::new();
    opening.extend_from_slice(h2::PREFACE);
    Frame::Settings { ack: false, params: Vec::new() }.encode_into(&mut opening);

    let rounds = 8u64;
    for round in 0..rounds {
        let stream_id = StreamID(round * 2 + 1);
        Frame::Headers { stream_id, end_stream: true, end_headers: true, block: block.clone().into() }.encode_into(&mut opening);
    }
    for round in 0..rounds {
        Frame::RstStream { stream_id: StreamID(round * 2 + 1), error_code: h2::Code::CANCEL }.encode_into(&mut opening);
    }
    client_pipe.write_all(&opening).await.expect("the requests did not send");

    let mut requests = Vec::new();
    for _ in 0..rounds {
        requests.push(server.receive().await.expect("a request did not arrive"));
    }

    // Drain the resets, which is what a server that queues its work sees
    // before it gets round to answering.
    for _ in 0..rounds {
        let _ = server.pump().await;
    }

    for request in requests {
        let mut response = Message::response(200, Version::V2_0);
        response.stream_id = request.stream_id;

        let refused = server.send_message(response).await;
        assert!(matches!(refused, Err(Error::Stream { .. })), "answering a reset stream must fail on that stream alone");
    }

    for round in 0..rounds {
        assert!(
            server.stream(StreamID(round * 2 + 1)).is_none(),
            "a stream the peer reset must not come back when the answer to it does"
        );
    }
}

#[tokio::test]
async fn opening_streams_without_reading_them_does_not_grow_without_limit() {
    let (client_pipe, _server_pipe) = tokio::io::duplex(4 * 1024 * 1024);
    let mut client = H2Connection::new(client_pipe, Role::UserAgent, id(), limits());

    let ceiling = client.local_stream_ceiling();
    let mut opened = 0usize;

    let refused = loop {
        let mut request = Message::request(Method::GET, "/", Version::V2_0);
        request.headers = Some(Headers::new());

        match client.send(request).await {
            Ok(()) => opened += 1,
            Err(error) => break error,
        }

        assert!(opened <= ceiling, "{opened} streams are open with nothing read back");
    };

    assert!(matches!(refused, Error::Limit(_)), "an unanswered client was refused with {refused:?}");
    assert_eq!(opened, ceiling, "the client stopped opening streams at the wrong point");
}

#[tokio::test]
async fn unread_bodies_are_bounded_across_every_stream_together() {
    let ceiling = 4 * 1024u64;

    let mut bounded = limits();
    bounded.max_connection_buffer_size = ceiling;

    let (client_pipe, server_pipe) = tokio::io::duplex(1024 * 1024);
    let mut client = H2Connection::new(client_pipe, Role::UserAgent, id(), bounded);
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), bounded);

    client.start().await.expect("the client preface did not send");
    server.start().await.expect("the server did not accept the preface");

    let chunk = vec![0u8; 512];
    let mut streams = 0u64;

    loop {
        let mut request = Message::request(Method::CONNECT, "example.test:443", Version::V2_0);
        request.headers = Some(Headers::new());
        client.send(request).await.expect("the CONNECT did not send");

        let opened = loop {
            match server.pump().await.expect("the CONNECT was refused") {
                Some(message) => break message.stream_id.expect("the request named no stream"),
                None => continue,
            }
        };

        client.write_data(opened, &chunk, false).await.expect("the body did not send");
        client.flush_out().await.expect("the body did not flush");

        let held = server.buffered();
        let outcome = server.pump().await;
        let after = held + chunk.len() as u64;

        if after <= ceiling {
            outcome.unwrap_or_else(|error| panic!("{after} octets were refused below the {ceiling} ceiling: {error:?}"));
            assert_eq!(server.buffered(), after, "the connection lost track of what it is holding");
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
fn the_assumed_peer_settings_are_the_ones_the_specification_names() {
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

    // A connection must not take its own advertisement for the peer's.
    let connection = H2Connection::new(tokio::io::duplex(64).0, Role::UserAgent, id(), limits());
    assert_eq!(*connection.settings_remote(), Settings::peer(), "the peer's settings start at the assumed ones");
    assert_ne!(
        *connection.settings_local(),
        *connection.settings_remote(),
        "what this end advertises differs from what a silent peer must be assumed to allow",
    );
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
    async fn on_connection(&self, connection: AnyConnection) {
        let mut connection = connection;

        while let Ok(request) = connection.receive().await {
            let mut response = Message::response(200, connection.version());
            response.stream_id = request.stream_id;
            response.body = Some(Body::Data(bytes::Bytes::from_static(b"Hello, World!")));

            if connection.send(response).await.is_err() {
                break;
            }
        }

        connection.close().await;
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
    request.headers = Some(Headers::new());

    if let Some(accept) = accept {
        request.headers.get_or_insert_with(Headers::new).append("accept-encoding", accept);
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

    client.receive().await.expect("the response did not arrive")
}

/// RFC 9110 §12.5.3: a server codes a response in something the request said it
/// would take, and in nothing else.
#[tokio::test]
async fn a_server_compresses_a_response_in_the_coding_the_request_accepted() {
    for (accept, expected) in [("gzip", Compression::Gzip), ("br, gzip", Compression::Brotli), ("*", Compression::Zstd)] {
        let answer = coded(Some(accept), Some(Compression::Auto)).await;

        assert_eq!(answer.compression, Some(expected), "{accept:?} must be answered with {expected}");
        assert!(!answer.compressed(), "a decoded body must carry no Content-Encoding");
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
    assert!(!answer.compressed());
    assert!(!answer.headers.as_ref().is_some_and(|headers| headers.contains("content-encoding")));
    assert_eq!(answer.headers.as_ref().and_then(|headers| headers.get("vary")), Some("Accept-Encoding"));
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

    let received = server.receive().await.expect("the request did not arrive");
    assert_eq!(received.compression, None);
    assert_eq!(received.body, Some(Body::Data(payload())));

    let mut named = request(None);
    named.body = Some(Body::Data(payload()));
    named.compression = Some(Compression::Zstd);
    client.send(named).await.expect("the request did not send");

    // A server leaves a request body as it arrived, so the coding shows as
    // the `Content-Encoding` the client applied rather than being undone.
    let coded = server.receive().await.expect("the request did not arrive");
    assert!(coded.compressed(), "a request coding the caller named is applied");
    assert_eq!(coded.headers.as_ref().and_then(|headers| headers.get("content-encoding")), Some("zstd"));
    assert_ne!(coded.body, Some(Body::Data(payload())), "the body went out uncoded");
}

/// The ceilings on a received message count the octets that crossed the wire,
/// so a body that only fits once it is coded proves the coded form is what went
/// out — and that decoding happens after the connection has stopped counting.
#[tokio::test]
async fn the_octets_that_go_out_are_the_coded_ones() {
    let (client_pipe, server_pipe) = tokio::io::duplex(4 * 1024 * 1024);
    let narrow = Limits { max_message_size: 128 * 1024, max_message_body_size: 64 * 1024, ..limits() };

    let mut client = H2Connection::new(client_pipe, Role::UserAgent, id(), narrow);
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits());

    client.start().await.expect("the client preface did not send");
    server.start().await.expect("the server did not accept the preface");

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

    let mut client = H2Connection::new(client_pipe, Role::UserAgent, id(), ceiling);
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits());

    client.start().await.expect("the client preface did not send");
    server.start().await.expect("the server did not accept the preface");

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
    async fn on_connection(&self, connection: AnyConnection) {
        let mut connection = connection;

        while let Ok(request) = connection.receive().await {
            let seen = request.client.map_or_else(|| "none".to_owned(), |client| client.to_string());

            let mut response = Message::response(200, connection.version());
            response.stream_id = request.stream_id;
            response.body = Some(Body::Data(bytes::Bytes::from(format!("{seen}|{}", "x".repeat(8192)))));
            response.compression = Some(Compression::Auto);

            if connection.send(response).await.is_err() {
                break;
            }
        }

        connection.close().await;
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
        assert!(!response.compressed());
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

    let block = soyokaze::helpers::hpack::Encoder::new().encode(&[
        HeaderField::new(":method", method),
        HeaderField::new(":scheme", "http"),
        HeaderField::new(":path", "/"),
    ]);

    let mut opening = BytesMut::new();
    opening.extend_from_slice(h2::PREFACE);
    Frame::Settings { ack: false, params: Vec::new() }.encode_into(&mut opening);
    Frame::Headers { stream_id: StreamID(1), end_stream: true, end_headers: true, block: block.into() }.encode_into(&mut opening);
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

    assert!(
        !wire.windows(16).any(|window| window == b"UNFRAMED-TRAILER"),
        "RFC 9112 6.3: a response to HEAD carries no trailer section either"
    );
}

#[tokio::test]
async fn nothing_may_come_between_a_field_block_and_its_continuation() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(256 * 1024);
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits());

    let block = soyokaze::helpers::hpack::Encoder::new().encode(&[
        HeaderField::new(":method", "GET"),
        HeaderField::new(":scheme", "http"),
        HeaderField::new(":path", "/"),
    ]);
    let (first, rest) = block.split_at(2);

    let mut opening = BytesMut::new();
    opening.extend_from_slice(h2::PREFACE);
    Frame::Settings { ack: false, params: Vec::new() }.encode_into(&mut opening);
    Frame::Headers { stream_id: StreamID(1), end_stream: true, end_headers: false, block: bytes::Bytes::copy_from_slice(first) }
        .encode_into(&mut opening);

    // A frame of a type this end does not know, slipped in mid-block.
    opening.extend_from_slice(&[0, 0, 0, 0xfe, 0, 0, 0, 0, 0]);

    Frame::Continuation { stream_id: StreamID(1), end_headers: true, block: bytes::Bytes::copy_from_slice(rest) }
        .encode_into(&mut opening);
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
        let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits());

        let mut encoder = soyokaze::helpers::hpack::Encoder::new();
        let head = encoder.encode(&[
            HeaderField::new(":method", "POST"),
            HeaderField::new(":scheme", "http"),
            HeaderField::new(":path", "/"),
        ]);
        let trailers = encoder.encode(&[HeaderField::new(name, value)]);

        let mut opening = BytesMut::new();
        opening.extend_from_slice(h2::PREFACE);
        Frame::Settings { ack: false, params: Vec::new() }.encode_into(&mut opening);
        Frame::Headers { stream_id: StreamID(1), end_stream: false, end_headers: true, block: head.into() }.encode_into(&mut opening);
        Frame::Data { stream_id: StreamID(1), end_stream: false, data: bytes::Bytes::from_static(b"x") }.encode_into(&mut opening);
        Frame::Headers { stream_id: StreamID(1), end_stream: true, end_headers: true, block: trailers.into() }.encode_into(&mut opening);
        client_pipe.write_all(&opening).await.expect("the probe did not send");

        let (delivered, error) = settle(&mut server).await;
        assert!(error.is_none(), "{name:?}: a refused trailer is a stream error: {error:?}");
        assert!(
            delivered.is_empty(),
            "RFC 9110 6.5.1: {name:?} arrives after the message has been framed and routed, so it may not appear in a trailer"
        );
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
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    let bad = raw.headers(1, fields, true);
    let good = raw.headers(3, &GET, true);
    raw.send(&[bad, good]).await;

    let (delivered, error) = settle(&mut server).await;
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
    let (mut raw, mut server) = facing(Role::Origin, limits, Vec::new()).await;

    let mut frames = Vec::new();
    for stream_id in (1..=9).step_by(2) {
        frames.push(raw.headers(stream_id, &[(":method", "GET"), (":scheme", "http")], true));
    }
    raw.send(&frames).await;

    let (_, error) = settle(&mut server).await;
    assert!(matches!(error, Some(Error::Limit(_))), "{error:?}");
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::ENHANCE_YOUR_CALM));
}

/// RFC 9113 §8.1.1 and §4.3: the HPACK table outlives a malformed request,
/// so a field indexed in the malformed block is still found by the next one.
#[tokio::test]
async fn a_malformed_request_keeps_the_compression_state_in_step() {
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    // The raw encoder indexes `x-tag` while encoding the malformed block, and
    // refers to it by index in the next; a decoder that skipped the first
    // block would read the second wrongly or not at all.
    let bad = raw.headers(1, &[(":method", "GET"), (":scheme", "http"), ("x-tag", "indexed-value")], true);
    let good = raw.headers(3, &[GET[0], GET[1], GET[2], ("x-tag", "indexed-value")], true);
    raw.send(&[bad, good]).await;

    let (delivered, error) = settle(&mut server).await;
    assert!(error.is_none(), "{error:?}");
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].headers.as_ref().and_then(|headers| headers.get("x-tag")), Some("indexed-value"));
}

/// RFC 9113 §5.3.1: "A stream cannot depend on itself. An endpoint MUST treat
/// this as a stream error (Section 5.4.2) of type PROTOCOL_ERROR." For a
/// HEADERS frame, the block is still decoded so HPACK stays in step.
#[tokio::test]
async fn headers_that_depend_on_their_own_stream_are_reset() {
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    let block = raw.block(&[GET[0], GET[1], GET[2], ("x-tag", "kept")]);
    let mut payload = vec![0x00, 0x00, 0x00, 0x01, 0x0f];
    payload.extend_from_slice(&block);
    let mut octets = FrameHeader { length: payload.len() as u32, kind: FrameType::Headers, flags: h2::Flag::END_STREAM | h2::Flag::END_HEADERS | h2::Flag::PRIORITY, stream_id: StreamID(1) }.encode().to_vec();
    octets.extend_from_slice(&payload);
    raw.send_octets(&octets).await;

    let good = raw.headers(3, &[GET[0], GET[1], GET[2], ("x-tag", "kept")], true);
    raw.send(&[good]).await;

    let (delivered, error) = settle(&mut server).await;
    assert!(error.is_none(), "{error:?}");
    assert_eq!(delivered.len(), 1, "only the stream that does not depend on itself is served");
    assert_eq!(delivered[0].stream_id, Some(StreamID(3)));
    assert_eq!(delivered[0].headers.as_ref().and_then(|headers| headers.get("x-tag")), Some("kept"));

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
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    raw.send(&[Frame::Priority { stream_id: StreamID(5), dependency: StreamID(3), exclusive: false, weight: 16 }]).await;
    let (_, error) = settle(&mut server).await;
    assert!(error.is_none(), "{error:?}");
    assert!(!reset_with(&raw.frames().await, 5, h2::Code::PROTOCOL_ERROR));

    raw.send(&[Frame::Priority { stream_id: StreamID(7), dependency: StreamID(7), exclusive: false, weight: 16 }]).await;
    let (_, error) = settle(&mut server).await;
    assert!(error.is_some(), "a self-dependent PRIORITY on an idle stream must fail the connection");
    let frames = raw.frames().await;
    assert!(!frames.iter().any(|frame| matches!(frame, Frame::RstStream { stream_id: StreamID(7), .. })), "{frames:?}");
    assert_eq!(goaway_of(&frames).map(|(_, code)| code), Some(h2::Code::PROTOCOL_ERROR), "{frames:?}");
}

/// The dependency is read off the raw frame, padding included.
#[test]
fn the_dependency_of_a_headers_frame_is_read_past_its_padding() {
    let mut padded = FrameHeader { length: 8, kind: FrameType::Headers, flags: h2::Flag::PRIORITY | h2::Flag::PADDED, stream_id: StreamID(3) }.encode().to_vec();
    padded.extend_from_slice(&[0x01, 0x80, 0x00, 0x00, 0x03, 0x0f, 0x82, 0x00]);
    assert_eq!(Frame::dependency(&padded), Some(StreamID(3)), "the exclusive bit is not part of the stream");

    let mut plain = FrameHeader { length: 1, kind: FrameType::Headers, flags: 0, stream_id: StreamID(3) }.encode().to_vec();
    plain.push(0x82);
    assert_eq!(Frame::dependency(&plain), None);
    assert_eq!(Frame::dependency(&padded[..10]), None, "an incomplete frame names nothing");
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
    let read = tokio::time::timeout(std::time::Duration::from_secs(1), tokio::io::AsyncReadExt::read(&mut client_pipe, &mut written)).await.expect("nothing was written").expect("the pipe failed");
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
    let (_, error) = settle(&mut server).await;
    assert!(error.is_none(), "{error:?}");

    raw.send(&[Frame::Ping { ack: false, payload: [7; 8] }]).await;
    let (_, error) = settle(&mut server).await;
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
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), limits());

    client_pipe.write_all(b"PRI * HTTP/1.1\r\n\r\nmore octets the server will not read").await.expect("the fixture did not write");
    assert!(server.receive().await.is_err());

    let started = std::time::Instant::now();
    server.close().await;
    let lingered = started.elapsed();

    assert!(lingered >= std::time::Duration::from_millis(900), "closed after {lingered:?}, without lingering");
    assert!(lingered < std::time::Duration::from_secs(3), "lingered {lingered:?}, past the timeout");

    let (_client_pipe2, server_pipe) = tokio::io::duplex(64 * 1024);
    let mut quiet = H2Connection::new(server_pipe, Role::Origin, id(), h2::H2Limits { linger_timeout: 0.0, ..h2::H2Limits::from(limits()) });
    let _ = tokio::time::timeout(std::time::Duration::from_millis(100), quiet.receive()).await;
    let started = std::time::Instant::now();
    quiet.close().await;
    assert!(started.elapsed() < std::time::Duration::from_millis(500), "a zero linger_timeout must not linger");
}

// ------------------------------------------------------- hand-played peers

/// The other end of a connection, played frame by frame.
struct Raw {
    pipe: tokio::io::DuplexStream,
    encoder: soyokaze::helpers::hpack::Encoder,
    inbox: BytesMut,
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

    fn block(&mut self, fields: &[(&str, &str)]) -> bytes::Bytes {
        let fields: Vec<HeaderField> = fields.iter().map(|(name, value)| HeaderField::new(*name, *value)).collect();
        self.encoder.encode(&fields).into()
    }

    fn headers(&mut self, stream_id: u64, fields: &[(&str, &str)], end_stream: bool) -> Frame {
        Frame::Headers { stream_id: StreamID(stream_id), end_stream, end_headers: true, block: self.block(fields) }
    }

    /// Every frame the connection has written so far.
    async fn frames(&mut self) -> Vec<Frame> {
        let mut chunk = vec![0u8; 64 * 1024];

        while let Ok(Ok(read)) = tokio::time::timeout(std::time::Duration::from_millis(100), tokio::io::AsyncReadExt::read(&mut self.pipe, &mut chunk)).await {
            if read == 0 {
                break;
            }
            self.inbox.extend_from_slice(&chunk[..read]);
        }

        let mut frames = Vec::new();
        while let Ok(Some(frame)) = Frame::parse(&mut self.inbox, Settings::MAXIMUM_FRAME_SIZE) {
            frames.push(frame);
        }
        frames
    }
}

const GET: [(&str, &str); 3] = [(":method", "GET"), (":scheme", "http"), (":path", "/")];
const POST: [(&str, &str); 3] = [(":method", "POST"), (":scheme", "http"), (":path", "/")];

/// A connection playing `role` against a [`Raw`] peer, both prefaces already
/// exchanged and the peer's opening SETTINGS carrying `opening`.
async fn facing(role: Role, limits: Limits, opening: Vec<(u16, u32)>) -> (Raw, H2Connection<tokio::io::DuplexStream>) {
    let (near, far) = tokio::io::duplex(4 * 1024 * 1024);
    let mut raw = Raw { pipe: far, encoder: soyokaze::helpers::hpack::Encoder::new(), inbox: BytesMut::new() };

    if !role.is_client() {
        raw.send_octets(h2::PREFACE).await;
    }
    raw.send(&[Frame::Settings { ack: false, params: opening }]).await;

    let mut connection = H2Connection::new(near, role, id(), limits);
    connection.start().await.expect("the connection did not start");

    if role.is_client() {
        let mut preface = vec![0u8; h2::PREFACE.len()];
        tokio::io::AsyncReadExt::read_exact(&mut raw.pipe, &mut preface).await.expect("the client preface did not arrive");
        assert_eq!(preface, h2::PREFACE);
    }

    (raw, connection)
}

/// Drives a connection until it has nothing left to read, returning what it
/// delivered and the error it stopped on, if it stopped on one.
async fn settle(connection: &mut H2Connection<tokio::io::DuplexStream>) -> (Vec<Message>, Option<Error>) {
    let mut delivered = Vec::new();

    loop {
        match tokio::time::timeout(std::time::Duration::from_millis(200), connection.pump()).await {
            Err(_) => return (delivered, None),
            Ok(Ok(Some(message))) => delivered.push(message),
            Ok(Ok(None)) => {}
            Ok(Err(error)) => return (delivered, Some(error)),
        }
    }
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

fn data(stream_id: u64, octets: &'static [u8], end_stream: bool) -> Frame {
    Frame::Data { stream_id: StreamID(stream_id), end_stream, data: bytes::Bytes::from_static(octets) }
}

// ------------------------------------------------------ content-length

/// RFC 9113 §8.1.1: "A request or response is also malformed if the value of a
/// content-length header field does not equal the sum of the DATA frame
/// payload lengths", and a malformed message is a stream error of type
/// PROTOCOL_ERROR. Short, long, unparsable and disagreeing lengths alike.
#[tokio::test]
async fn a_body_that_does_not_add_up_to_its_content_length_is_refused() {
    let cases: &[(&str, &[&str], &[&'static [u8]])] = &[
        ("short", &["5"], &[b"abc"]),
        ("long", &["2"], &[b"abc"]),
        ("long across frames", &["4"], &[b"abc", b"de"]),
        ("not a number", &["abc"], &[b"abc"]),
        ("a list", &["3, 3"], &[b"abc"]),
        ("repeats that disagree", &["3", "4"], &[b"abc"]),
    ];

    for (description, lengths, chunks) in cases {
        let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

        let mut fields = POST.to_vec();
        fields.extend(lengths.iter().map(|length| ("content-length", *length)));
        let headers = raw.headers(1, &fields, false);

        let mut frames = vec![headers];
        for (index, chunk) in chunks.iter().enumerate() {
            frames.push(data(1, *chunk, index + 1 == chunks.len()));
        }
        raw.send(&frames).await;

        let (delivered, error) = settle(&mut server).await;
        assert!(delivered.is_empty(), "a {description} content-length was delivered");
        assert!(error.is_none(), "a {description} content-length failed the connection with {error:?} rather than the stream");
        assert!(reset_with(&raw.frames().await, 1, h2::Code::PROTOCOL_ERROR), "a {description} content-length did not reset the stream");
    }
}

#[tokio::test]
async fn a_body_that_adds_up_to_its_content_length_is_delivered() {
    for lengths in [&["3"][..], &["3", "3"][..]] {
        let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

        let mut fields = POST.to_vec();
        fields.extend(lengths.iter().map(|length| ("content-length", *length)));
        let headers = raw.headers(1, &fields, false);
        raw.send(&[headers, data(1, b"ab", false), data(1, b"c", true)]).await;

        let (delivered, error) = settle(&mut server).await;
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
    let (mut raw, mut client) = facing(Role::UserAgent, limits(), Vec::new()).await;

    let mut request = Message::request(Method::HEAD, "/", Version::V2_0);
    request.headers = Some(Headers::new());
    client.send_message(request).await.expect("the request did not send");

    let response = raw.headers(1, &[(":status", "200"), ("content-length", "100")], true);
    raw.send(&[response]).await;

    let (delivered, error) = settle(&mut client).await;
    assert!(error.is_none(), "{error:?}");
    assert_eq!(delivered.len(), 1, "a HEAD response declaring a length was refused");
    assert_eq!(delivered[0].status_code, Some(200));
}

#[tokio::test]
async fn a_response_body_that_does_not_add_up_is_refused_by_a_client() {
    let (mut raw, mut client) = facing(Role::UserAgent, limits(), Vec::new()).await;

    let mut request = Message::request(Method::GET, "/", Version::V2_0);
    request.headers = Some(Headers::new());
    client.send_message(request).await.expect("the request did not send");

    let response = raw.headers(1, &[(":status", "200"), ("content-length", "10")], false);
    raw.send(&[response, data(1, b"abc", true)]).await;

    let (delivered, error) = settle(&mut client).await;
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
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    let first = raw.headers(1, &GET, true);
    raw.send(&[first]).await;
    let (delivered, _) = settle(&mut server).await;
    assert_eq!(delivered.len(), 1);

    let again = raw.headers(1, &[(":method", "DELETE"), (":scheme", "http"), (":path", "/admin")], true);
    raw.send(&[again]).await;

    let (delivered, error) = settle(&mut server).await;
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
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    let head = raw.headers(1, &POST, false);
    let trailers = raw.headers(1, &[("x-checksum", "1")], false);
    raw.send(&[head, data(1, b"a", false), trailers, data(1, b"smuggled", true)]).await;

    let (delivered, error) = settle(&mut server).await;
    assert!(error.is_none(), "{error:?}");
    assert!(delivered.is_empty(), "a body continued past its trailers was delivered");
    assert!(reset_with(&raw.frames().await, 1, h2::Code::PROTOCOL_ERROR));
}

/// RFC 9113 §8.5: once CONNECT has opened a tunnel, only DATA and stream
/// management frames may follow on it; another field section is a stream
/// error, and certainly not a new request on the stream.
#[tokio::test]
async fn a_field_section_on_a_tunnel_is_refused() {
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    let connect = raw.headers(1, &[(":method", "CONNECT"), (":authority", "example.test:443")], false);
    raw.send(&[connect]).await;
    let (delivered, _) = settle(&mut server).await;
    assert_eq!(delivered.len(), 1, "the tunnel did not open");

    let again = raw.headers(1, &GET, false);
    raw.send(&[again]).await;

    let (delivered, error) = settle(&mut server).await;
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
    let (delivered, _) = settle(&mut server).await;
    assert_eq!(delivered.len(), 1, "the tunnel did not open");

    let mut response = Message::response(200, Version::V2_0);
    response.stream_id = Some(StreamID(1));
    response.headers = Some(Headers::new());
    server.send(response).await.expect("the response did not go out");

    let (mut application_read, mut application_write) = tokio::io::split(server.tunnel(StreamID(1)));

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
    let _pipe = tokio::time::timeout(std::time::Duration::from_secs(5), draining).await.expect("the application's octets did not reach the peer").expect("the peer panicked");
}

/// RFC 9113 §5.1: "An endpoint MUST ignore frames that it receives on closed
/// streams after it has sent a RST_STREAM frame." The connection carries on.
#[tokio::test]
async fn frames_in_flight_on_a_stream_this_end_reset_are_ignored() {
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    let mut fields = POST.to_vec();
    fields.push(("content-length", "1"));
    let head = raw.headers(1, &fields, false);
    let trailers = raw.headers(1, &[("x-late", "1")], true);
    let next = raw.headers(3, &GET, true);
    raw.send(&[head, data(1, b"too long", false), data(1, b"more", false), trailers, next]).await;

    let (delivered, error) = settle(&mut server).await;
    assert!(error.is_none(), "frames after a reset failed the connection with {error:?}");
    assert_eq!(delivered.iter().map(|message| message.stream_id).collect::<Vec<_>>(), vec![Some(StreamID(3))]);
    assert!(reset_with(&raw.frames().await, 1, h2::Code::PROTOCOL_ERROR));
}

/// RFC 9113 §5.1: a stream that closed with END_STREAM both ways takes no more
/// frames, and DATA on one is a connection error of type STREAM_CLOSED.
#[tokio::test]
async fn data_on_a_stream_that_closed_is_a_connection_error() {
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    let request = raw.headers(1, &GET, true);
    raw.send(&[request]).await;
    let (delivered, _) = settle(&mut server).await;

    let mut response = Message::response(204, Version::V2_0);
    response.stream_id = delivered[0].stream_id;
    server.send_message(response).await.expect("the response did not send");

    raw.send(&[data(1, b"x", true)]).await;

    let (_, error) = settle(&mut server).await;
    assert!(matches!(error, Some(Error::Protocol(_))), "{error:?}");
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::STREAM_CLOSED));
}

/// RFC 9113 §5.1: only HEADERS and PRIORITY may arrive on an idle stream.
#[tokio::test]
async fn reset_and_credit_on_an_idle_stream_are_connection_errors() {
    for frame in [
        Frame::RstStream { stream_id: StreamID(1), error_code: h2::Code::CANCEL },
        Frame::WindowUpdate { stream_id: StreamID(1), increment: 1 },
    ] {
        let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;
        let kind = frame.kind();
        raw.send(&[frame]).await;

        let (_, error) = settle(&mut server).await;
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
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;
    let response = raw.headers(1, &[(":status", "200")], true);
    raw.send(&[response]).await;
    let (delivered, error) = settle(&mut server).await;
    assert!(delivered.is_empty(), "a server took a response as a request");
    assert!(error.is_none(), "a malformed request is a stream error, not a connection error: {error:?}");
    let frames = raw.frames().await;
    assert!(reset_with(&frames, 1, h2::Code::PROTOCOL_ERROR), "{frames:?}");
    assert!(goaway_of(&frames).is_none(), "{frames:?}");

    let (mut raw, mut client) = facing(Role::UserAgent, limits(), Vec::new()).await;
    let mut request = Message::request(Method::GET, "/", Version::V2_0);
    request.headers = Some(Headers::new());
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
    let (mut raw, mut client) = facing(Role::UserAgent, limits(), Vec::new()).await;

    let mut request = Message::request(Method::GET, "/", Version::V2_0);
    request.headers = Some(Headers::new());
    client.send_message(request).await.expect("the request did not send");

    let early = raw.headers(1, &[(":status", "103")], true);
    raw.send(&[early]).await;

    let (delivered, error) = settle(&mut client).await;
    assert!(error.is_none(), "{error:?}");
    assert!(delivered.is_empty(), "an informational response that ended the stream was delivered");
    assert!(reset_with(&raw.frames().await, 1, h2::Code::PROTOCOL_ERROR));
}

/// RFC 9113 §6.5.2: "A client MUST treat receipt of a SETTINGS frame with
/// SETTINGS_ENABLE_PUSH set to 1 as a connection error of type
/// PROTOCOL_ERROR."
#[tokio::test]
async fn a_client_refuses_a_server_that_enables_push() {
    let (_raw, mut client) = facing(Role::UserAgent, limits(), vec![(h2::Settings::ENABLE_PUSH, 1)]).await;

    let (_, error) = settle(&mut client).await;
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
#[tokio::test]
async fn padding_counts_against_flow_control() {
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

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

    let (delivered, error) = settle(&mut server).await;
    assert!(error.is_none(), "{error:?}");
    assert_eq!(delivered[0].body.as_ref().and_then(Body::len), Some(frames), "the padding leaked into the body");

    let credited: u64 = raw
        .frames()
        .await
        .iter()
        .filter_map(|frame| match frame {
            Frame::WindowUpdate { stream_id: StreamID(0), increment } => Some(*increment as u64),
            _ => None,
        })
        .sum();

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
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    let head = raw.headers(1, &POST, false);
    let increment = h2::Settings::MAXIMUM_WINDOW_SIZE - h2::Settings::DEFAULT_INITIAL_WINDOW_SIZE;
    raw.send(&[
        head,
        Frame::WindowUpdate { stream_id: StreamID(1), increment },
        Frame::Settings { ack: false, params: vec![(h2::Settings::INITIAL_WINDOW_SIZE, h2::Settings::DEFAULT_INITIAL_WINDOW_SIZE + 1)] },
    ])
    .await;

    let (_, error) = settle(&mut server).await;
    assert!(matches!(error, Some(Error::Protocol(_))), "{error:?}");
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::FLOW_CONTROL_ERROR));
}

/// RFC 9113 §6.9.1: a connection window taken past 2^31-1 is a connection error
/// of type FLOW_CONTROL_ERROR, and RFC 9113 §5.4.1 says so with GOAWAY.
#[tokio::test]
async fn an_overflowed_connection_window_is_reported_as_a_flow_control_error() {
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    raw.send(&[Frame::WindowUpdate { stream_id: StreamID(0), increment: h2::Settings::MAXIMUM_WINDOW_SIZE }]).await;

    let (_, error) = settle(&mut server).await;
    assert!(error.is_some());
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::FLOW_CONTROL_ERROR));
}

/// RFC 9113 §4.3: a field block that will not decode is a connection error of
/// type COMPRESSION_ERROR.
#[tokio::test]
async fn an_undecodable_field_block_is_reported_as_a_compression_error() {
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    raw.send(&[Frame::Headers { stream_id: StreamID(1), end_stream: true, end_headers: true, block: vec![0x80].into() }]).await;

    let (_, error) = settle(&mut server).await;
    assert!(error.is_some());
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::COMPRESSION_ERROR));
}

/// A request body far larger than any window still arrives whole, since the
/// receiver gives credit back as it takes the octets in.
#[tokio::test]
async fn a_body_larger_than_every_window_arrives() {
    let (mut client, mut server) = pair().await;

    let mut request = Message::request(Method::POST, "/", Version::V2_0);
    request.headers = Some(Headers::new());
    request.body = Some(Body::Data(bytes::Bytes::from(vec![7u8; 1024 * 1024])));

    let (sent, received) = tokio::join!(client.send(request), server.receive());
    sent.expect("the request did not send");

    let received = received.expect("the request did not arrive");
    assert_eq!(received.body.as_ref().and_then(Body::len), Some(1024 * 1024));
}

/// WINDOW_UPDATE frames are batched rather than sent for every DATA frame: two
/// for each would let a peer make this end write more frames than it reads.
#[tokio::test]
async fn small_data_frames_are_not_answered_frame_for_frame() {
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    let head = raw.headers(1, &POST, false);
    let mut frames = vec![head];
    let count = 64;
    for index in 0..count {
        frames.push(data(1, &[b'x'; 100], index + 1 == count));
    }
    raw.send(&frames).await;

    let (delivered, error) = settle(&mut server).await;
    assert!(error.is_none(), "{error:?}");
    assert_eq!(delivered.len(), 1);

    let updates = raw.frames().await.iter().filter(|frame| matches!(frame, Frame::WindowUpdate { .. })).count();
    assert!(updates * 4 <= count, "{updates} WINDOW_UPDATE frames answered {count} DATA frames");
}

/// Messages that complete while a send is blocked on flow control wait for the
/// next receive, and their bodies still count against
/// `max_connection_buffer_size` until then — otherwise every stream could fill
/// to `max_message_body_size` behind one stalled response.
#[tokio::test]
async fn bodies_held_behind_a_blocked_send_count_against_the_connection() {
    let (mut raw, mut server) = facing(Role::Origin, Limits { max_connection_buffer_size: 4096, ..limits() }, Vec::new()).await;

    let request = raw.headers(1, &GET, true);
    raw.send(&[request]).await;
    let (delivered, _) = settle(&mut server).await;

    let mut frames = Vec::new();
    for stream_id in [3u64, 5, 7] {
        frames.push(raw.headers(stream_id, &POST, false));
        frames.push(data(stream_id, &[b'x'; 2000], true));
    }
    raw.send(&frames).await;

    let mut response = Message::response(200, Version::V2_0);
    response.stream_id = delivered[0].stream_id;
    response.body = Some(Body::Data(bytes::Bytes::from(vec![0u8; 256 * 1024])));

    let outcome = tokio::time::timeout(std::time::Duration::from_secs(3), server.send_message(response)).await;
    assert!(
        matches!(outcome, Ok(Err(Error::Limit(_)))),
        "6000 octets of held bodies passed a 4096 octet ceiling: {outcome:?}"
    );
}

// ------------------------------------------------------ resets and floods

/// Resets the peer provokes cost this end as much as resets the peer sends
/// (MadeYouReset, CVE-2025-8671), so they draw on the same budget.
#[tokio::test]
async fn resets_the_peer_provokes_count_against_the_reset_budget() {
    let (mut raw, mut server) = facing(Role::Origin, Limits { max_premature_resets: 2, ..limits() }, Vec::new()).await;

    let mut fields = POST.to_vec();
    fields.push(("content-length", "1"));

    let mut frames = Vec::new();
    for stream_id in [1u64, 3, 5] {
        frames.push(raw.headers(stream_id, &fields, false));
        frames.push(data(stream_id, b"too long", false));
    }
    raw.send(&frames).await;

    let (_, error) = settle(&mut server).await;
    assert!(matches!(error, Some(Error::Limit(_))), "{error:?}");
    assert_eq!(goaway_of(&raw.frames().await).map(|(_, code)| code), Some(h2::Code::ENHANCE_YOUR_CALM));
}

/// A one-octet DATA frame does not buy a fresh idle budget, or a PING flood
/// with one between every few PINGs would never end (CVE-2019-9512).
#[tokio::test]
async fn trivial_data_does_not_reset_the_idle_budget() {
    let (mut raw, mut server) = facing(Role::Origin, Limits { max_idle_frames: 4, ..limits() }, Vec::new()).await;

    let head = raw.headers(1, &POST, false);
    let mut frames = vec![head];
    for _ in 0..32 {
        frames.push(Frame::Ping { ack: false, payload: [0; 8] });
        frames.push(data(1, b"x", false));
    }
    raw.send(&frames).await;

    let (_, error) = settle(&mut server).await;
    assert!(matches!(error, Some(Error::Limit(_))), "a PING flood interleaved with one-octet DATA was let run: {error:?}");
}

/// RFC 9113 §5.1.2: a stream past SETTINGS_MAX_CONCURRENT_STREAMS is refused
/// with REFUSED_STREAM, and the connection carries on — with its HPACK state
/// intact, since the refused stream's field block was still decoded (§4.3).
#[tokio::test]
async fn a_stream_past_the_concurrency_limit_is_refused_alone() {
    let (mut raw, mut server) = facing(Role::Origin, Limits { max_concurrent_streams: 1, ..limits() }, Vec::new()).await;

    let first = raw.headers(1, &GET, true);
    let mut indexed = GET.to_vec();
    indexed.push(("x-indexed", "remembered"));
    let refused = raw.headers(3, &indexed, true);
    raw.send(&[first, refused]).await;

    let (delivered, error) = settle(&mut server).await;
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

    let (delivered, error) = settle(&mut server).await;
    assert!(error.is_none(), "the field block after a refused stream did not decode: {error:?}");
    assert_eq!(delivered[0].headers.as_ref().and_then(|headers| headers.get("x-indexed")), Some("remembered"));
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

    let (delivered, _) = settle(&mut server).await;
    for request in delivered {
        let mut response = Message::response(204, Version::V2_0);
        response.stream_id = request.stream_id;
        server.send_message(response).await.expect("the response did not send");
    }

    server.close().await;
    assert_eq!(goaway_of(&raw.frames().await), Some((StreamID(3), h2::Code::NO_ERROR)));
}

/// RFC 9113 §6.8: streams above the GOAWAY's last stream identifier were never
/// processed, and no new stream may be opened after it.
#[tokio::test]
async fn a_client_honours_the_servers_goaway() {
    let (mut raw, mut client) = facing(Role::UserAgent, limits(), Vec::new()).await;

    for _ in 0..2 {
        let mut request = Message::request(Method::GET, "/", Version::V2_0);
        request.headers = Some(Headers::new());
        client.send_message(request).await.expect("the request did not send");
    }

    let answer = raw.headers(1, &[(":status", "204")], true);
    raw.send(&[Frame::GoAway { last_stream_id: StreamID(1), error_code: h2::Code::NO_ERROR, debug_data: Vec::new() }, answer]).await;

    let response = client.receive_message().await.expect("the processed stream was not answered");
    assert_eq!(response.stream_id, Some(StreamID(1)));
    assert!(client.stream(StreamID(3)).is_none(), "a stream the server never processed is still waiting");
    assert!(matches!(client.receive_message().await, Err(Error::Closed)));

    assert!(!client.reusable(), "a client may open no stream after GOAWAY");
    let mut late = Message::request(Method::GET, "/", Version::V2_0);
    late.headers = Some(Headers::new());
    assert!(client.send_message(late).await.is_err(), "a stream was opened after GOAWAY");
}

/// A send cut off part way may leave half a frame on the wire, after which
/// nothing more can be framed on the connection.
#[tokio::test]
async fn a_send_cut_off_part_way_leaves_the_connection_unusable() {
    let (_raw, mut client) = facing(Role::UserAgent, limits(), Vec::new()).await;

    let mut request = Message::request(Method::POST, "/", Version::V2_0);
    request.headers = Some(Headers::new());
    request.body = Some(Body::Data(bytes::Bytes::from(vec![0u8; 256 * 1024])));

    let cut = tokio::time::timeout(std::time::Duration::from_millis(300), client.send_message(request)).await;
    assert!(cut.is_err(), "the send was expected to block on flow control");

    assert!(!client.reusable(), "a connection left mid-send was still offered for reuse");

    let mut next = Message::request(Method::GET, "/", Version::V2_0);
    next.headers = Some(Headers::new());
    assert!(matches!(client.send_message(next).await, Err(Error::Closed)));
}

// ------------------------------------------------------ pseudo-headers

fn request_fields(extra: &[(&str, &str)]) -> Vec<HeaderField> {
    let mut fields = vec![HeaderField::new(":method", "GET"), HeaderField::new(":scheme", "https"), HeaderField::new(":path", "/")];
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

/// A body larger than `max_connection_buffer_size` can never be held whole.
/// Granting no more credit would leave both ends waiting for a timeout; the
/// stream is reset with ENHANCE_YOUR_CALM (RFC 9113 §7) instead, at once.
#[tokio::test]
async fn a_body_the_connection_cannot_hold_is_refused_rather_than_stalled() {
    let (client_pipe, server_pipe) = tokio::io::duplex(1024 * 1024);
    let mut client = H2Connection::new(client_pipe, Role::UserAgent, id(), limits());
    let mut server = H2Connection::new(server_pipe, Role::Origin, id(), Limits { max_connection_buffer_size: 100_000, ..limits() });

    client.start().await.expect("the client preface did not send");
    server.start().await.expect("the server did not accept the preface");

    let mut request = Message::request(Method::POST, "/", Version::V2_0);
    request.headers = Some(Headers::new());
    request.body = Some(Body::Data(bytes::Bytes::from(vec![0u8; 300_000])));

    let serving = async {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while server.pump().await.is_ok() {}
        })
        .await;
    };

    let (sent, ()) = tokio::join!(client.send_message(request), serving);
    assert!(
        matches!(sent, Err(Error::Stream { .. })),
        "a body past the connection ceiling must fail on its stream, not stall until a timeout: {sent:?}"
    );
}

/// The idle budget recovers with time, so a quiet connection kept alive by
/// PING (gRPC sends one every ten to thirty seconds) is not mistaken for a
/// flood after enough hours.
#[tokio::test]
async fn keepalive_pings_spread_over_time_are_not_a_flood() {
    let (mut raw, mut server) = facing(Role::Origin, Limits { max_idle_frames: 4, ..limits() }, Vec::new()).await;

    let pings = [Frame::Ping { ack: false, payload: [0; 8] }, Frame::Ping { ack: false, payload: [1; 8] }, Frame::Ping { ack: false, payload: [2; 8] }];

    raw.send(&pings).await;
    let (_, error) = settle(&mut server).await;
    assert!(error.is_none(), "{error:?}");

    tokio::time::sleep(std::time::Duration::from_millis(600)).await;

    raw.send(&pings).await;
    let (_, error) = settle(&mut server).await;
    assert!(error.is_none(), "PINGs spread over time were taken for a flood: {error:?}");
}

/// RFC 7541 §6.2.3: a field that arrives never-indexed keeps that mark through
/// the received message, so a proxy that forwards the message re-encodes it
/// the same way.
#[tokio::test]
async fn a_never_indexed_field_keeps_its_mark_through_a_message() {
    let (mut raw, mut server) = facing(Role::Origin, limits(), Vec::new()).await;

    let mut fields: Vec<HeaderField> = GET.iter().map(|(name, value)| HeaderField::new(*name, *value)).collect();
    fields.push(HeaderField::new("x-secret", "v").with_never_indexed(true));
    fields.push(HeaderField::new("x-plain", "w"));
    let block = raw.encoder.encode(&fields);
    raw.send(&[Frame::Headers { stream_id: StreamID(1), end_stream: true, end_headers: true, block: block.into() }]).await;

    let (delivered, error) = settle(&mut server).await;
    assert!(error.is_none(), "{error:?}");
    let headers = delivered[0].headers.as_ref().expect("the request carried no headers");
    let marked = |name: &str| headers.fields().iter().find(|field| field.name == name).map(|field| field.never_indexed);
    assert_eq!(marked("x-secret"), Some(true));
    assert_eq!(marked("x-plain"), Some(false));

    let forwarded = common::Fields::of(&delivered[0]).expect("the message did not frame");
    let block = soyokaze::helpers::hpack::Encoder::new().encode(&forwarded);
    let again = soyokaze::helpers::hpack::Decoder::new().decode(&block).expect("the forwarded block did not decode");
    assert_eq!(again.iter().find(|field| field.name == "x-secret").map(|field| field.never_indexed), Some(true));
}


/// RFC 9110 §6.5.1: "A sender MUST NOT generate a trailer field unless the
/// sender knows the corresponding header field name's definition permits the
/// field to be sent in trailers." A forbidden trailer is refused before
/// anything goes out, and no stream is left behind.
#[tokio::test]
async fn a_forbidden_trailer_is_refused_before_anything_is_sent() {
    let (mut raw, mut client) = facing(Role::UserAgent, limits(), Vec::new()).await;

    let mut request = Message::request(Method::POST, "/", Version::V2_0);
    request.headers = Some(Headers::new());
    request.body = Some(Body::Data(bytes::Bytes::from_static(b"x")));
    let mut trailers = Headers::new();
    trailers.append("authorization", "Bearer late");
    request.trailers = Some(trailers);

    assert!(matches!(client.send_message(request).await, Err(Error::Protocol(_))));
    assert!(client.stream(StreamID(1)).is_none(), "a refused message left a stream open");
    assert!(!raw.frames().await.iter().any(|frame| matches!(frame, Frame::Headers { .. } | Frame::Data { .. })), "part of the refused message went out");

    let mut request = Message::request(Method::POST, "/", Version::V2_0);
    request.headers = Some(Headers::new());
    request.body = Some(Body::Data(bytes::Bytes::from_static(b"x")));
    let mut trailers = Headers::new();
    trailers.append("x-checksum", "abc");
    request.trailers = Some(trailers);
    client.send_message(request).await.expect("an ordinary trailer was refused");
}

#[tokio::test]
async fn a_stream_opened_ahead_carries_the_request_and_its_answer() {
    // RFC 9113 §5.1.1: client streams are odd and increase; a request sent on a
    // stream opened beforehand goes out on that stream, and its answer comes
    // back on it.
    let (mut client, mut server) = pair().await;

    let first = client.open().expect("the first stream did not open");
    let second = client.open().expect("the second stream did not open");
    assert_eq!((first.0 % 2, second.0 % 2), (1, 1));
    assert!(second.0 > first.0);

    for stream_id in [first, second] {
        let mut request = Message::request(Method::GET, "/", Version::V2_0);
        request.headers = Some(Headers::new());
        request.headers.as_mut().expect("fields").insert("host", "example.test");
        request.stream_id = Some(stream_id);
        client.send(request).await.expect("the request did not go out");

        let received = server.receive().await.expect("the request did not arrive");
        assert_eq!(received.stream_id, Some(stream_id));

        let mut response = Message::response(204, Version::V2_0);
        response.stream_id = received.stream_id;
        server.send(response).await.expect("the response did not go out");

        let answered = client.receive().await.expect("the response did not arrive");
        assert_eq!(answered.stream_id, Some(stream_id));
    }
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

    // Stream 3 opens with a body still to come, so it never completes.
    let second = raw.headers(3, &GET, false);
    raw.send(&[second]).await;
    let _ = tokio::time::timeout(std::time::Duration::from_millis(200), server.pump()).await;

    server.close().await;
    assert_eq!(goaway_of(&raw.frames().await), Some((StreamID(1), h2::Code::NO_ERROR)));
}
