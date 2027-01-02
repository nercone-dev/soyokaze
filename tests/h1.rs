use bytes::BytesMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use bytes::Bytes;
use soyokaze::Error;
use soyokaze::codecs::compression::Compression;
use soyokaze::helpers::sync;
use soyokaze::hsts::HSTSPolicy;
use soyokaze::tls::Security;
use soyokaze::tunnel::Tunnel;
use soyokaze::types::Limits;
use soyokaze::types::{Body, ConnectionID, HeaderCase, Headers, Message, Method, Role, Version};
use soyokaze::versions::common::{self, Buffer};
use soyokaze::versions::connection::{AnyConnection, Connection, Transport};
use soyokaze::versions::h1::{self, BodyLength, H1Connection};

fn limits() -> Limits {
    Limits { read_timeout: 5.0, write_timeout: 5.0, receive_timeout: 5.0, send_timeout: 5.0, ..Limits::default() }
}

fn id() -> ConnectionID {
    ConnectionID(bytes::Bytes::from_static(b"test"))
}

/// A client connection that knows the authority it dialled, so that every
/// request it sends carries the `Host` RFC 9112 §3.2 requires of HTTP/1.1.
fn dialled<T>(transport: T, limits: impl Into<h1::H1Limits>) -> H1Connection<T>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    H1Connection::new(transport, Role::UserAgent, id(), limits).with_request_finalizer(soyokaze::finalizer::RequestFinalizer::new(Some("example.test")))
}

/// Sends a request, so that a response written by hand has one to answer:
/// RFC 9112 §9.3 has a client refuse a response that answers nothing.
async fn ask<T>(client: &mut H1Connection<T>, method: Method)
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    client.send(Message::request(method, "/", Version::V1_1)).await.expect("the request did not send");
}

#[test]
fn parses_a_request_line() {
    let message = h1::StartLine::parse("GET /index.html HTTP/1.1").expect("a request line did not parse");

    assert_eq!(message.method, Some(Method::GET));
    assert_eq!(message.target.as_deref(), Some("/index.html"));
    assert_eq!(message.version, Version::V1_1);
}

#[test]
fn parses_a_status_line() {
    let message = h1::StartLine::parse("HTTP/1.1 404 Not Found").expect("a status line did not parse");

    assert_eq!(message.status_code, Some(404));
    assert_eq!(message.version, Version::V1_1);
    assert!(message.is_response());

    assert!(h1::StartLine::parse("HTTP/1.0 200 ").is_ok());
}

/// RFC 9112 §4: a server MUST send the SP before an absent reason phrase, but
/// a recipient MAY parse on word boundaries ignoring trailing whitespace, and
/// a client SHOULD ignore the phrase. A line that ends right after the three
/// digits is read as a status line with no phrase; anything else after them is
/// still refused.
#[test]
fn a_status_line_without_the_space_before_an_empty_reason_parses() {
    for (line, status_code, version) in [("HTTP/1.1 200", 200, Version::V1_1), ("HTTP/1.0 404", 404, Version::V1_0), ("HTTP/1.1 101", 101, Version::V1_1)] {
        let message = h1::StartLine::parse(line).unwrap_or_else(|error| panic!("{line:?} did not parse: {error}"));
        assert_eq!(message.status_code, Some(status_code), "{line:?}");
        assert_eq!(message.version, version, "{line:?}");
        assert!(message.is_response(), "{line:?}");
    }

    // Only the status line: a request line still needs all three parts.
    assert!(h1::StartLine::parse("GET /").is_err());
}

#[tokio::test]
async fn a_status_line_without_the_space_before_an_empty_reason_is_received() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());
    ask(&mut client, Method::GET).await;

    server_pipe.write_all(b"HTTP/1.1 200\r\ncontent-length: 2\r\n\r\nok").await.expect("the fixture did not write");

    let message = client.receive().await.expect("a status line with no space before the empty phrase did not arrive");
    assert_eq!(message.status_code, Some(200));
    assert_eq!(message.body, Some(Body::Data(bytes::Bytes::from_static(b"ok"))));
    assert!(client.reusable(), "the framing was read exactly, so the connection carries on");
}

#[test]
fn refuses_a_malformed_start_line() {
    for line in [
        "",
        "GET",
        "GET /",
        // RFC 9110 §9.1: a method is a token, and `(` and `@` are delimiters.
        "BR(EW / HTTP/1.1",
        "M@ / HTTP/1.1",
        "GET / HTTP/2",
        "GET  HTTP/1.1",
        "HTTP/1.1 20 OK",
        "HTTP/1.1 2xx OK",
        "HTTP/1.1 2000",
        "HTTP/1.1 20",
        "HTTP/1.1",
        "HTTP/1.1 ",
        "HTTP/1.1 200\t",
        "HTTP/1.1 200 O\u{7f}K",
    ] {
        assert!(h1::StartLine::parse(line).is_err(), "{line:?} should not parse");
    }
}

/// `reason-phrase = 1*( HTAB / SP / VCHAR / obs-text )` — RFC 9112 §4, with
/// `VCHAR = %x21-7E` from RFC 5234 and `obs-text = %x80-FF` from RFC 9110
/// §5.6.4. Every other octet, which is to say every control octet but the tab,
/// is outside the grammar.
fn is_reason_octet(octet: u8) -> bool {
    octet == 0x09 || octet == 0x20 || (0x21..=0x7e).contains(&octet) || octet >= 0x80
}

#[test]
fn classifies_every_octet_of_a_reason_phrase_as_the_grammar_does() {
    for octet in 0..=u8::MAX {
        let allowed = h1::Octets::TABLE[octet as usize] & h1::Octets::FIELD != 0;
        assert_eq!(allowed, is_reason_octet(octet), "octet {octet:#04x} is classified against RFC 9112 §4");
        assert_eq!(h1::Octets::is_reason_bytes(&[octet]), is_reason_octet(octet), "octet {octet:#04x} as a reason phrase");
    }
}

/// `obs-text` is `%x80-FF`, which is not UTF-8, so a status line has to be read
/// as octets rather than as text for RFC 9112 §4 to be met.
#[test]
fn accepts_a_reason_phrase_of_raw_obs_text_octets() {
    for octet in 0x80..=u8::MAX {
        let mut line = b"HTTP/1.1 200 Not".to_vec();
        line.push(octet);
        line.extend_from_slice(b"OK");

        assert!(h1::Octets::is_reason_bytes(&line[13..]), "obs-text {octet:#04x} is a reason phrase");

        let message = h1::StartLine::parse_bytes(&line).unwrap_or_else(|error| panic!("obs-text {octet:#04x} did not parse: {error}"));
        assert_eq!(message.status_code, Some(200));
        assert_eq!(message.version, Version::V1_1);
    }

    let every = (0x80..=u8::MAX).collect::<Vec<u8>>();
    let mut line = b"HTTP/1.0 204 ".to_vec();
    line.extend_from_slice(&every);

    assert!(std::str::from_utf8(&line).is_err(), "the fixture should not be valid UTF-8");

    let message = h1::StartLine::parse_bytes(&line).expect("a reason phrase of every obs-text octet did not parse");
    assert_eq!(message.status_code, Some(204));
    assert_eq!(message.version, Version::V1_0);
}

#[tokio::test]
async fn a_status_line_carrying_obs_text_and_a_tab_is_received() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());
    ask(&mut client, Method::GET).await;

    let response = b"HTTP/1.1 503 Service\tUnavailable \xe2\x98\x83 \xff\xfe\r\ncontent-length: 0\r\n\r\n";
    server_pipe.write_all(response).await.expect("the fixture did not write");

    let message = client.receive().await.expect("a status line with obs-text did not arrive");
    assert_eq!(message.status_code, Some(503));
}

#[test]
fn accepts_a_reason_phrase_of_htab_sp_vchar_and_obs_text() {
    for reason in ["OK", "Not Found", "\tOK", "OK\t", "No\tContent", "\t", " ", "", "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"] {
        assert!(h1::Octets::is_reason(reason), "{reason:?} is a reason phrase");

        let line = format!("HTTP/1.1 200 {reason}");
        let message = h1::StartLine::parse(&line).unwrap_or_else(|error| panic!("{line:?} did not parse: {error}"));
        assert_eq!(message.status_code, Some(200));
    }

    for octet in (0x21..=0x7e).chain(std::iter::once(0x20)) {
        let reason = String::from_utf8(vec![octet]).expect("an ASCII octet is UTF-8");
        assert!(h1::Octets::is_reason(&reason), "VCHAR {octet:#04x} is a reason phrase");
        assert!(h1::StartLine::parse(&format!("HTTP/1.1 200 {reason}")).is_ok(), "VCHAR {octet:#04x} did not parse");
    }

    for reason in ["理由句", "\u{80}\u{ff}", "Ünicode", "café"] {
        assert!(reason.bytes().any(|octet| octet >= 0x80), "{reason:?} should carry obs-text");
        assert!(h1::Octets::is_reason(reason), "obs-text {reason:?} is a reason phrase");
        assert!(h1::StartLine::parse(&format!("HTTP/1.1 200 {reason}")).is_ok(), "obs-text {reason:?} did not parse");
    }
}

#[test]
fn refuses_a_reason_phrase_carrying_a_control_octet() {
    for octet in (0x00..=0x1fu8).chain(std::iter::once(0x7f)).filter(|octet| *octet != 0x09) {
        let reason = String::from_utf8(vec![b'O', octet, b'K']).expect("an ASCII octet is UTF-8");
        assert!(!h1::Octets::is_reason(&reason), "control octet {octet:#04x} is not a reason phrase");
        assert!(h1::StartLine::parse(&format!("HTTP/1.1 200 {reason}")).is_err(), "control octet {octet:#04x} parsed");
    }
}

/// A reason phrase that could carry a CR or an LF would let a peer write a line
/// terminator into a response another recipient reads as the start of the next
/// message, so the relaxation to RFC 9112 §4 must not reach either.
#[test]
fn refuses_a_reason_phrase_carrying_a_line_terminator() {
    for reason in ["OK\rInjected", "OK\nInjected", "OK\r\nInjected", "\r", "\n", "OK\r", "OK\n", "OK\0Injected", "OK\u{7f}"] {
        assert!(!h1::Octets::is_reason(reason), "{reason:?} is not a reason phrase");
        assert!(h1::StartLine::parse(&format!("HTTP/1.1 200 {reason}")).is_err(), "{reason:?} parsed");
    }

    assert!(h1::Octets::TABLE[0x0d] & h1::Octets::FIELD == 0, "CR is never a reason phrase octet");
    assert!(h1::Octets::TABLE[0x0a] & h1::Octets::FIELD == 0, "LF is never a reason phrase octet");

    for terminator in [b"\r".as_slice(), b"\n", b"\r\n"] {
        let mut line = b"HTTP/1.1 200 OK".to_vec();
        line.extend_from_slice(terminator);
        line.extend_from_slice(b"\xffInjected");

        assert!(h1::StartLine::parse_bytes(&line).is_err(), "{terminator:?} beside obs-text parsed");
    }
}

/// A request target is US-ASCII by RFC 9112 §3.2 and RFC 3986, so unlike a
/// reason phrase it gains nothing from being read as octets, and the octets it
/// is refused for must not depend on where in the line they sit.
#[test]
fn refuses_a_request_target_that_is_not_text() {
    for line in [b"GET /\xff HTTP/1.1".as_slice(), b"GET \xc3\x28 HTTP/1.1", b"GET \xff HTTP/1.1"] {
        assert!(h1::StartLine::parse_bytes(line).is_err(), "{line:?} should not parse");
        assert_eq!(h1::StartLine::error_status_bytes(line), 400, "{line:?} is the client's fault");
    }

    // RFC 9112 §3: a method that is not a token makes an invalid
    // request-line, which SHOULD be answered with 400.
    assert_eq!(h1::StartLine::error_status_bytes(b"\xff / HTTP/1.1"), 400, "a method that is not a token is the client's fault");
    // RFC 9112 §3: a request-line that does not match the grammar is invalid
    // and SHOULD be answered with 400; 505 (RFC 9110 §15.6.6) is for a major
    // version that is well formed but not supported.
    assert_eq!(h1::StartLine::error_status_bytes(b"GET / HTTP/\xff.1"), 400, "a version that is not text is not a version at all");
}

#[test]
fn writes_a_start_line_for_each_half() {
    let request = Message::request(Method::POST, "/submit", Version::V1_1);
    assert_eq!(h1::StartLine::encode(&request).ok().as_deref(), Some(&b"POST /submit HTTP/1.1"[..]));

    let response = Message::response(404, Version::V1_1);
    assert_eq!(h1::StartLine::encode(&response).ok().as_deref(), Some(&b"HTTP/1.1 404 Not Found"[..]));

    assert!(h1::StartLine::encode(&Message::request(Method::GET, "/", Version::V2_0)).is_err());
    assert!(h1::StartLine::encode(&Message::new(Version::V1_1)).is_err());
}

#[test]
fn reason_phrases_cover_the_registered_codes_and_fall_back() {
    assert_eq!(soyokaze::responses::Status::reason(200), "OK");
    assert_eq!(soyokaze::responses::Status::reason(418), "I'm a teapot");
    assert_eq!(soyokaze::responses::Status::reason(511), "Network Authentication Required");
    assert_eq!(soyokaze::responses::Status::reason(299), "Unknown");
}

#[test]
fn writes_numbers_without_allocating_a_string() {
    for value in [0u64, 1, 9, 10, 200, 65_535, u64::MAX] {
        let mut out = BytesMut::new();
        h1::Number::write_decimal(value, &mut out);
        assert_eq!(out, value.to_string().as_bytes());

        // RFC 9112 §7.1: a chunk size is hexadecimal.
        let mut out = BytesMut::new();
        h1::Number::write_hexadecimal(value, &mut out);
        assert_eq!(out, format!("{value:x}").as_bytes());
    }
}

#[test]
fn parses_a_field_line_and_lowercases_the_name() {
    assert_eq!(h1::Field::parse("Content-Type: text/html").ok(), Some(("content-type".into(), "text/html".into())));

    assert_eq!(h1::Field::parse("X-A:\t value \t").ok(), Some(("x-a".into(), "value".into())));
    assert_eq!(h1::Field::parse("X-A:").ok(), Some(("x-a".into(), String::new())));
}

#[test]
fn refuses_a_malformed_field_line() {
    for line in ["no-colon", ": value", "bad name: value", "x-a\u{7f}: value", "x-a: va\u{1}lue"] {
        assert!(h1::Field::parse(line).is_err(), "{line:?} should not parse");
    }
}

#[test]
fn refuses_an_obs_folded_field_line() {
    // RFC 9112 §5.2: obs-fold, with a space or a tab.
    for folded in [&b"x-a: one\r\n  continued\r\n"[..], b"x-a: one\r\n\tcontinued\r\n"] {
        assert!(matches!(h1::Field::parse_block(folded, 100), Err(Error::Protocol(_))), "obs-fold must be rejected, not joined");
    }
}

#[test]
fn writes_field_lines_in_the_case_the_version_wants() {
    assert_eq!(h1::Field::encode("content-type", "text/html", HeaderCase::Title).ok().as_deref(), Some(&b"Content-Type: text/html\r\n"[..]));
    assert_eq!(h1::Field::encode("Content-Type", "text/html", HeaderCase::Lower).ok().as_deref(), Some(&b"content-type: text/html\r\n"[..]));

    let mut headers = Headers::new();
    headers.append("host", "example.test");
    headers.append("accept", "*/*");

    assert_eq!(h1::Field::encode_all(&headers, HeaderCase::Title).ok().as_deref(), Some(&b"Host: example.test\r\nAccept: */*\r\n"[..]));
    assert_eq!(h1::Field::size(&headers), (4 + 12 + 4) + (6 + 3 + 4));
}

#[test]
fn refuses_to_write_a_header_value_that_smuggles_a_crlf() {
    assert!(h1::Field::encode("x-evil", "value\r\nInjected: header", HeaderCase::Title).is_err());
    assert!(h1::Field::encode("x-evil\r\nInjected", "value", HeaderCase::Title).is_err());

    let mut headers = Headers::new();
    headers.append("location", "/redirect\r\nSet-Cookie: session=stolen");

    assert!(h1::Field::encode_all(&headers, HeaderCase::Title).is_err());
}

#[test]
fn encodes_and_decodes_a_chunk() {
    assert_eq!(h1::Chunk::encode(b"hello"), b"5\r\nhello\r\n");
    assert_eq!(h1::Chunk::encode(b""), b"0\r\n\r\n");
    // RFC 9112 §7.1: the size is hexadecimal, and `encode` is `write` on its own.
    let data = vec![b'x'; 0x1a2b];
    let mut out = BytesMut::new();
    h1::Chunk::write(&data, &mut out);
    assert_eq!(h1::Chunk::encode(&data), out);
    assert!(out.starts_with(b"1a2b\r\n") && out.ends_with(b"x\r\n"));

    let (consumed, range) = h1::Chunk::decode(b"5\r\nhello\r\n").expect("a chunk did not decode");
    assert_eq!(consumed, 10);
    assert_eq!(&b"5\r\nhello\r\n"[range], b"hello");
}

#[test]
fn reads_a_chunk_size_with_extensions() {
    assert_eq!(h1::Chunk::parse_size(b"a\r\n").ok(), Some(Some((3, 10))));
    assert_eq!(h1::Chunk::parse_size(b"A\r\n").ok(), Some(Some((3, 10))));
    assert_eq!(h1::Chunk::parse_size(b"5;name=value\r\n").ok(), Some(Some((14, 5))));

    assert_eq!(h1::Chunk::parse_size(b"5").ok(), Some(None));
}

#[test]
fn refuses_a_malformed_chunk() {
    assert!(h1::Chunk::parse_size(b"\n").is_err(), "a chunk size line needs a CR");
    assert!(h1::Chunk::parse_size(b"zz\r\n").is_err(), "a chunk size must be hexadecimal");
    assert!(h1::Chunk::decode(b"1\r\nab\r\n").is_err(), "chunk data must end at its declared size");
}

#[test]
fn waits_for_a_chunk_that_has_not_fully_arrived() {
    assert_eq!(h1::Chunk::decode(b"5\r\nhel").ok(), Some((0, 0..0)));
    assert_eq!(h1::Chunk::decode(b"").ok(), Some((0, 0..0)));

    assert_eq!(h1::Chunk::decode(b"0\r\n").ok(), Some((3, 0..0)));
}

fn with_headers(mut message: Message, fields: &[(&str, &str)]) -> Message {
    let mut headers = Headers::new();
    for (name, value) in fields {
        headers.append(*name, *value);
    }
    message.headers = headers;
    message
}

fn framing(message: &Message, method: Option<Method>) -> Option<BodyLength> {
    h1::BodyLength::of(message, method).ok()
}

fn refuses_framing(message: &Message) -> bool {
    matches!(h1::BodyLength::of(message, None), Err(Error::Protocol(_)))
}

#[test]
fn a_content_length_frames_a_fixed_body() {
    let request = with_headers(Message::request(Method::POST, "/", Version::V1_1), &[("content-length", "42")]);
    assert_eq!(framing(&request, None), Some(BodyLength::Fixed(42)));

    let agreeing = with_headers(Message::request(Method::POST, "/", Version::V1_1), &[("content-length", "1, 1")]);
    assert_eq!(framing(&agreeing, None), Some(BodyLength::Fixed(1)));

    let disagreeing = with_headers(Message::request(Method::POST, "/", Version::V1_1), &[("content-length", "1, 2")]);
    assert!(refuses_framing(&disagreeing));
}

#[test]
fn a_chunked_transfer_coding_frames_the_body() {
    let request = with_headers(Message::request(Method::POST, "/", Version::V1_1), &[("transfer-encoding", "chunked")]);
    assert_eq!(framing(&request, None), Some(BodyLength::Chunked));

    let unframed = with_headers(Message::request(Method::POST, "/", Version::V1_1), &[("transfer-encoding", "gzip")]);
    assert!(refuses_framing(&unframed));

    let response = with_headers(Message::response(200, Version::V1_1), &[("transfer-encoding", "gzip")]);
    assert_eq!(framing(&response, None), Some(BodyLength::Close));
}

#[test]
fn refuses_a_message_framed_two_ways_at_once() {
    let framing = [("content-length", "5"), ("transfer-encoding", "chunked")];
    let smuggled = with_headers(Message::request(Method::POST, "/", Version::V1_1), &framing);

    assert!(refuses_framing(&smuggled), "request smuggling must be refused");
}

#[test]
fn responses_that_never_carry_a_body_are_recognised() {
    for status_code in [100u16, 199, 204, 304] {
        let response = with_headers(Message::response(status_code, Version::V1_1), &[("content-length", "5")]);
        assert_eq!(framing(&response, None), Some(BodyLength::None), "status {status_code}");
    }

    let head = with_headers(Message::response(200, Version::V1_1), &[("content-length", "5")]);
    assert_eq!(framing(&head, Some(Method::HEAD)), Some(BodyLength::None));
    assert_eq!(framing(&head, Some(Method::CONNECT)), Some(BodyLength::None));
}

#[test]
fn an_unframed_request_has_no_body_and_a_response_runs_to_close() {
    let request = Message::request(Method::GET, "/", Version::V1_1);
    assert_eq!(framing(&request, None), Some(BodyLength::None));

    let response = Message::response(200, Version::V1_1);
    assert_eq!(framing(&response, None), Some(BodyLength::Close));
}

#[test]
fn refuses_a_content_length_that_is_not_a_number() {
    // RFC 9110 §8.6: Content-Length = 1*DIGIT.
    assert!(common::Fields::content_length_value("").is_err());
    assert!(common::Fields::content_length_value("+5").is_err());
    assert!(common::Fields::content_length_value("5.0").is_err());
    assert!(common::Fields::content_length_value("99999999999999999999999").is_err());
    assert_eq!(common::Fields::content_length_value("0").ok(), Some(0));
}

#[tokio::test]
async fn a_request_and_response_cross_a_connection() {
    let (client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);

    let mut client = dialled(client_pipe, limits());
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    let mut request = Message::request(Method::POST, "/submit", Version::V1_1);
    request.headers = Headers::new();
    request.body = Some(Body::Text("hello".to_owned()));

    client.send(request).await.expect("the request did not send");

    let received = server.receive().await.expect("the request did not arrive");
    assert_eq!(received.method, Some(Method::POST));
    assert_eq!(received.target.as_deref(), Some("/submit"));
    assert_eq!(received.body, Some(Body::Data(bytes::Bytes::from_static(b"hello"))));
    assert_eq!(received.headers.get("content-length"), Some("5"));

    server.send(Message::from(soyokaze::PlainTextResponse::new("thanks"))).await.expect("the response did not send");

    let answer = client.receive().await.expect("the response did not arrive");
    assert_eq!(answer.status_code, Some(200));
    assert_eq!(answer.body, Some(Body::Data(bytes::Bytes::from_static(b"thanks"))));
    assert!(answer.headers.contains("date"), "a server must send a Date");
}

#[tokio::test]
async fn a_configured_hsts_policy_rides_only_on_a_secure_transport() {
    for secure in [false, true] {
        let (client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);

        let mut client = dialled(client_pipe, limits());
        let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits())
            .with_response_finalizer(soyokaze::finalizer::ResponseFinalizer::new(Some(HSTSPolicy::new(600))))
            .with_security(Security { secure, ..Security::default() });

        client.send(Message::request(Method::GET, "/", Version::V1_1)).await.expect("the request did not send");
        server.receive().await.expect("the request did not arrive");

        server.send(Message::from(soyokaze::PlainTextResponse::new("ok"))).await.expect("the response did not send");

        let answer = client.receive().await.expect("the response did not arrive");
        let policy = answer.headers.get("strict-transport-security");

        match secure {
            false => assert_eq!(policy, None, "a plaintext response must not advertise HSTS"),
            true => assert_eq!(policy, Some("max-age=600"), "a secure response must advertise the configured policy"),
        }
    }
}

#[tokio::test]
async fn a_chunked_body_and_its_trailers_arrive() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());
    ask(&mut client, Method::GET).await;

    let response = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nx-checksum: deadbeef\r\n\r\n";

    server_pipe.write_all(response).await.expect("the fixture did not write");

    let response = client.receive().await.expect("the response did not arrive");

    assert_eq!(response.body, Some(Body::Data(bytes::Bytes::from_static(b"hello world"))));
    assert_eq!(response.trailers.as_ref().and_then(|trailers| trailers.get("x-checksum")), Some("deadbeef"),);
}

#[tokio::test]
async fn a_connection_close_field_ends_the_connection() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());

    assert!(client.reusable());
    ask(&mut client, Method::GET).await;

    server_pipe.write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 0\r\n\r\n").await.expect("the fixture did not write");

    let _ = client.receive().await.expect("the response did not arrive");
    assert!(!client.reusable(), "a connection that said close must not be reused");
}

#[tokio::test]
async fn a_head_response_is_not_mistaken_for_a_body() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());

    let mut request = Message::request(Method::HEAD, "/", Version::V1_1);
    request.headers = Headers::new();
    client.send(request).await.expect("the request did not send");

    let mut scratch = [0u8; 512];
    let _ = server_pipe.read(&mut scratch).await.expect("the request did not arrive");

    server_pipe.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 12345\r\n\r\n").await.expect("the fixture did not write");

    let response = client.receive().await.expect("the response did not arrive");
    assert_eq!(response.body, None, "a response to HEAD must not be read as a body");
}

#[tokio::test]
async fn a_head_of_line_limit_is_enforced() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);

    let limits = Limits { max_start_line_size: 32, ..limits() };
    let mut client = dialled(client_pipe, limits);

    let long = format!("HTTP/1.1 200 {}\r\n\r\n", "x".repeat(64));
    server_pipe.write_all(long.as_bytes()).await.expect("the fixture did not write");

    assert!(matches!(client.receive().await, Err(Error::Limit(_))), "an over-long status line must be refused");
}

#[tokio::test]
async fn a_field_count_limit_is_enforced() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);

    let limits = Limits { max_header_count: 4, ..limits() };
    let mut client = dialled(client_pipe, limits);
    ask(&mut client, Method::GET).await;

    let mut response = "HTTP/1.1 200 OK\r\n".to_owned();
    for index in 0..16 {
        response.push_str(&format!("x-field-{index}: value\r\n"));
    }
    response.push_str("\r\n");

    server_pipe.write_all(response.as_bytes()).await.expect("the fixture did not write");

    assert!(matches!(client.receive().await, Err(Error::Limit(_))), "too many fields must be refused");
}

#[tokio::test]
async fn a_truncated_message_reports_a_closed_connection() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());
    ask(&mut client, Method::GET).await;

    server_pipe.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nshort").await.expect("the fixture did not write");
    drop(server_pipe);

    assert!(matches!(client.receive().await, Err(Error::Closed)));
}

/// RFC 9110 §9.1: "method = token", case-sensitive, from an open set
/// (§16.1). Every token parses, exactly as written, the nine standard names
/// as their own variants and anything else as an extension method.
#[test]
fn any_token_is_a_method_on_the_request_line() {
    for (line, name) in [
        ("PROPFIND /dav/ HTTP/1.1", "PROPFIND"),
        ("QUERY /search HTTP/1.1", "QUERY"),
        ("get / HTTP/1.1", "get"),
        ("Get / HTTP/1.1", "Get"),
        ("BASELINE-CONTROL / HTTP/1.1", "BASELINE-CONTROL"),
        ("!#$%&'*+-.^_`|~09az / HTTP/1.1", "!#$%&'*+-.^_`|~09az"),
    ] {
        let message = h1::StartLine::parse(line).unwrap_or_else(|error| panic!("{line:?} did not parse: {error}"));
        let method = message.method.expect("a request line carries a method");
        assert!(matches!(method, Method::Other(_)), "{name:?} is none of the nine");
        assert_eq!(method.as_str(), name, "a method is read exactly as written");
    }

    let message = h1::StartLine::parse("GET / HTTP/1.1").expect("GET did not parse");
    assert_eq!(message.method, Some(Method::GET), "a standard name is its own variant");
}

/// RFC 9112 §3: "A server that receives a method longer than any that it
/// implements SHOULD respond with a 501 (Not Implemented) status code." A
/// method within the documented capacity is not refused here at all.
#[test]
fn a_method_longer_than_any_held_is_answered_501() {
    let capacity = soyokaze::ExtensionMethod::CAPACITY;
    let longest = format!("{} / HTTP/1.1", "M".repeat(capacity));
    let longer = format!("{} / HTTP/1.1", "M".repeat(capacity + 1));

    assert!(h1::StartLine::parse(&longest).is_ok(), "a method of the capacity parses");
    assert!(h1::StartLine::parse(&longer).is_err(), "a longer method is not held");
    assert_eq!(h1::StartLine::error_status(&longer), 501);
}

#[tokio::test]
async fn a_method_longer_than_any_held_gets_a_501_before_the_connection_closes() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    let method = "M".repeat(soyokaze::ExtensionMethod::CAPACITY + 1);
    client_pipe.write_all(format!("{method} / HTTP/1.1\r\nhost: example.test\r\n\r\n").as_bytes()).await.expect("the fixture did not write");

    assert!(server.receive().await.is_err(), "a method past the capacity must not parse");
    server.close().await;
    drop(server);

    let mut response = Vec::new();
    client_pipe.read_to_end(&mut response).await.expect("reading the response failed");
    let response = String::from_utf8(response).expect("the response was not valid UTF-8");

    assert!(response.starts_with("HTTP/1.1 501 "), "expected a 501 response, got {response:?}");
    assert!(response.to_ascii_lowercase().contains("connection: close"), "expected Connection: close, got {response:?}");
}

/// An extension method crosses an HTTP/1.1 connection both ways, with a body
/// (RFC 9110 §9.1 sets no rule against content on a method it does not
/// define), and the response to it is framed as any other response is: only
/// `HEAD` and `CONNECT` change how a response is read (RFC 9112 §6.3).
#[tokio::test]
async fn an_extension_method_round_trips_with_a_body() {
    let (client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    let method: Method = "PROPFIND".parse().expect("PROPFIND is a token");
    let mut request = Message::request(method, "/dav/", Version::V1_1);
    request.headers.append("depth", "1");
    request.body = Some(Body::Data(Bytes::from_static(b"<propfind/>")));
    client.send(request).await.expect("the request did not send");

    let mut received = server.receive().await.expect("the request did not arrive");
    assert_eq!(received.method, Some(method));
    assert_eq!(received.method.map(|method| method.to_string()).as_deref(), Some("PROPFIND"));
    received.collect_body(u64::MAX).await.expect("the body did not arrive");
    assert_eq!(received.body, Some(Body::Data(Bytes::from_static(b"<propfind/>"))));

    let mut response = Message::response(207, Version::V1_1);
    response.body = Some(Body::Data(Bytes::from_static(b"<multistatus/>")));
    server.send(response).await.expect("the response did not send");

    let mut answer = client.receive().await.expect("the response did not arrive");
    assert_eq!(answer.status_code, Some(207));
    answer.collect_body(u64::MAX).await.expect("the response body did not arrive");
    assert_eq!(answer.body, Some(Body::Data(Bytes::from_static(b"<multistatus/>"))));
}

/// RFC 9112 §3.2.3 and §3.2.4: the authority form is for `CONNECT` alone and
/// the asterisk form for `OPTIONS` alone, so an extension method takes the
/// origin and absolute forms and neither of those.
#[test]
fn an_extension_method_takes_the_origin_and_absolute_forms_only() {
    let method: Method = "PROPFIND".parse().expect("PROPFIND is a token");

    assert!(h1::TargetForm::Origin.allows(method));
    assert!(h1::TargetForm::Absolute.allows(method));
    assert!(!h1::TargetForm::Authority.allows(method));
    assert!(!h1::TargetForm::Asterisk.allows(method));

    let mut out = BytesMut::new();
    assert!(h1::StartLine::write(&Message::request(method, "*", Version::V1_1), &mut out).is_err(), "an asterisk is for OPTIONS");
    assert!(h1::StartLine::write(&Message::request(method, "example.test:443", Version::V1_1), &mut out).is_err(), "an authority is for CONNECT");

    let mut out = BytesMut::new();
    h1::StartLine::write(&Message::request(method, "/dav/", Version::V1_1), &mut out).expect("an origin-form target writes");
    assert_eq!(&out[..], b"PROPFIND /dav/ HTTP/1.1");
}

#[tokio::test]
async fn a_malformed_request_line_gets_a_400_before_the_connection_closes() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    client_pipe.write_all(b"GET \r\n\r\n").await.expect("the fixture did not write");

    assert!(server.receive().await.is_err(), "a request missing its target and version must not parse");
    server.close().await;
    drop(server);

    let mut response = Vec::new();
    client_pipe.read_to_end(&mut response).await.expect("reading the response failed");
    let response = String::from_utf8(response).expect("the response was not valid UTF-8");

    assert!(response.starts_with("HTTP/1.1 400 "), "expected a 400 response, got {response:?}");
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
async fn a_response_and_its_body_leave_in_one_write() {
    let (client_pipe, server_pipe) = tokio::io::duplex(256 * 1024);
    let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let transport = Counting { inner: server_pipe, writes: writes.clone() };
    let mut server = H1Connection::new(transport, Role::Origin, id(), limits());

    let mut response = Message::response(200, Version::V1_1);
    response.body = Some(Body::Data(bytes::Bytes::from_static(b"hello")));

    server.send_message(response).await.expect("the response did not send");

    assert_eq!(writes.load(std::sync::atomic::Ordering::Relaxed), 1, "a head and a small body belong in the same write");

    drop(client_pipe);
}

#[tokio::test]
async fn a_body_too_large_to_copy_is_not_copied() {
    let (client_pipe, server_pipe) = tokio::io::duplex(4 * 1024 * 1024);
    let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let transport = Counting { inner: server_pipe, writes: writes.clone() };
    let mut server = H1Connection::new(transport, Role::Origin, id(), limits());

    let mut response = Message::response(200, Version::V1_1);
    response.body = Some(Body::Data(bytes::Bytes::from(vec![b'x'; 2 * 1024 * 1024])));

    server.send_message(response).await.expect("the response did not send");

    assert_eq!(writes.load(std::sync::atomic::Ordering::Relaxed), 2, "a body past the inline limit is handed over on its own rather than copied");

    drop(client_pipe);
}

#[tokio::test]
async fn pipelining_without_reading_does_not_queue_without_limit() {
    let limits = Limits { max_concurrent_streams: 4, ..limits() };
    let (client_pipe, mut server_pipe) = tokio::io::duplex(1024 * 1024);
    let mut client = dialled(client_pipe, limits);

    let mut sent = 0u32;
    let refused = loop {
        let request = Message::request(Method::GET, "/", Version::V1_1);

        match client.send(request).await {
            Ok(()) => sent += 1,
            Err(error) => break error,
        }

        assert!(sent <= limits.max_concurrent_streams, "{sent} requests went out with no response read");
    };

    assert!(matches!(refused, Error::Limit(_)), "an unread pipeline was refused with {refused:?}");
    assert_eq!(sent, limits.max_concurrent_streams, "the pipeline stopped at the wrong depth");

    let mut drain = Vec::new();
    let _ = server_pipe.read_buf(&mut drain).await;
}

#[tokio::test]
async fn a_large_message_does_not_leave_its_buffer_attached_to_the_connection() {
    let limits = Limits { max_message_size: 8 * 1024 * 1024, max_message_body_size: 8 * 1024 * 1024, ..limits() };
    let (client_pipe, server_pipe) = tokio::io::duplex(4 * 1024 * 1024);

    let mut client = dialled(client_pipe, limits);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits);

    let mut request = Message::request(Method::POST, "/upload", Version::V1_1);
    request.body = Some(Body::Data(bytes::Bytes::from(vec![b'x'; 2 * 1024 * 1024])));

    let sending = tokio::spawn(async move {
        client.send(request).await.expect("the upload was refused");
        client
    });

    // A large body arrives a piece at a time; it is read in before checking.
    let mut received = server.receive().await.expect("the upload did not arrive");
    received.collect_body(u64::MAX).await.expect("the upload did not arrive whole");
    assert_eq!(received.body.expect("the upload carried no body").len(), Some(2 * 1024 * 1024));

    let client = sending.await.expect("the sending task panicked");

    assert!(
        server.buffer_capacity() <= limits.idle_capacity as usize,
        "a finished upload left {} octets of read buffer on the connection",
        server.buffer_capacity()
    );
    assert!(
        client.scratch_capacity() <= limits.idle_capacity as usize,
        "a finished upload left {} octets of write buffer on the connection",
        client.scratch_capacity()
    );
}

#[tokio::test]
async fn a_lowered_idle_capacity_is_honoured_when_buffers_are_reclaimed() {
    let limits = Limits { max_message_size: 8 * 1024 * 1024, max_message_body_size: 8 * 1024 * 1024, idle_capacity: 16 * 1024, ..limits() };
    let (client_pipe, server_pipe) = tokio::io::duplex(4 * 1024 * 1024);

    let mut client = dialled(client_pipe, limits);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits);

    let mut request = Message::request(Method::POST, "/upload", Version::V1_1);
    request.body = Some(Body::Data(bytes::Bytes::from(vec![b'x'; 2 * 1024 * 1024])));

    let sending = tokio::spawn(async move {
        client.send(request).await.expect("the upload was refused");
        client
    });

    // A large body arrives a piece at a time; it is read in before checking.
    let mut received = server.receive().await.expect("the upload did not arrive");
    received.collect_body(u64::MAX).await.expect("the upload did not arrive whole");
    assert_eq!(received.body.expect("the upload carried no body").len(), Some(2 * 1024 * 1024));

    let client = sending.await.expect("the sending task panicked");

    assert!(
        server.buffer_capacity() <= limits.idle_capacity as usize,
        "a finished upload left {} octets of read buffer against a 16 KiB idle capacity",
        server.buffer_capacity()
    );
    assert!(
        client.scratch_capacity() <= limits.idle_capacity as usize,
        "a finished upload left {} octets of write buffer against a 16 KiB idle capacity",
        client.scratch_capacity()
    );
}

#[tokio::test]
async fn a_large_chunked_message_does_not_leave_its_buffer_attached_to_the_connection() {
    let limits = Limits { max_message_size: 8 * 1024 * 1024, max_message_body_size: 8 * 1024 * 1024, ..limits() };
    let (client_pipe, server_pipe) = tokio::io::duplex(8 * 1024 * 1024);

    let mut client = dialled(client_pipe, limits);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits);

    let mut headers = Headers::new();
    headers.append("host", "example.test");
    headers.append("transfer-encoding", "chunked");

    let mut request = Message::request(Method::POST, "/upload", Version::V1_1);
    request.headers = headers;
    request.body = Some(Body::Data(bytes::Bytes::from(vec![b'x'; 2 * 1024 * 1024])));

    let sending = tokio::spawn(async move {
        client.send(request).await.expect("the upload was refused");
        client
    });

    // A large body arrives a piece at a time; it is read in before checking.
    let mut received = server.receive().await.expect("the upload did not arrive");
    received.collect_body(u64::MAX).await.expect("the upload did not arrive whole");
    assert_eq!(received.body.expect("the upload carried no body").len(), Some(2 * 1024 * 1024));

    let client = sending.await.expect("the sending task panicked");

    assert!(
        client.scratch_capacity() <= limits.idle_capacity as usize,
        "a finished chunked upload left {} octets of write buffer on the connection",
        client.scratch_capacity()
    );
}

#[tokio::test]
async fn a_small_request_does_not_reserve_a_large_read_buffer() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    for _ in 0..8 {
        client_pipe.write_all(b"GET /index.html HTTP/1.1\r\nhost: example.test\r\naccept: */*\r\n\r\n").await.expect("the request did not reach the server");

        server.receive().await.expect("the request did not parse");
    }

    assert!(
        server.buffer_capacity() <= 2 * (Buffer::DEFAULT_CHUNK_SIZE / Buffer::CHUNK_RAMP),
        "a keep-alive connection carrying small requests holds {} octets of read buffer",
        server.buffer_capacity()
    );
}

#[test]
fn a_field_name_is_taken_up_to_its_colon() {
    assert_eq!(h1::Field::name_end(b"host: example.com").ok(), Some(4), "a well-formed name did not end at its colon");
    assert_eq!(h1::Field::name_end(b"x:").ok(), Some(1), "a name followed by an empty value did not end at its colon");

    assert_eq!(h1::Field::name_end(b"host: a:b").ok(), Some(4), "a colon in the value moved the end of the name");

    assert!(matches!(h1::Field::name_end(b":empty"), Err(Error::Protocol(_))), "an empty name was accepted");
    assert!(matches!(h1::Field::name_end(b"no-colon"), Err(Error::Protocol(_))), "a line with no colon was accepted");

    for octet in (0..=255u8).filter(|octet| *octet != b':') {
        let token = octet.is_ascii_alphanumeric()
            || matches!(octet, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~');

        for at in 0..14usize {
            let mut line = vec![b'x'; 14];
            line[at] = octet;
            line.extend_from_slice(b": value");

            let end = h1::Field::name_end(&line).ok();
            assert_eq!(end.is_some(), token, "{octet:#04x} at {at} of a field name");

            if token {
                assert_eq!(end, Some(14), "a valid name did not end at its colon");
            }
        }
    }
}

#[test]
fn a_timeout_only_means_a_deadline_when_it_names_one() {
    for seconds in [0.0, -1.0, -0.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert!(!sync::Timeout::armed(seconds), "{seconds} was read as a deadline");
        assert_eq!(sync::Timeout::duration(seconds), None, "{seconds} yielded a deadline");
    }

    assert_eq!(sync::Timeout::duration(1.5), Some(std::time::Duration::from_millis(1500)), "a plain timeout was not converted");

    assert_eq!(sync::Timeout::duration(f64::MAX), Some(std::time::Duration::MAX), "an enormous timeout did not cap");
}

/// HTTP/1.0 and HTTP/1.1 share one connection type, so the version a connection
/// reports has to be carried rather than read off the type.
///
/// RFC 9112 §2.3 has each end send its own version rather than echo the peer's,
/// so this is what the connection originates with, not what it last received.
#[test]
fn a_connection_reports_the_http_1_version_it_was_told_to_speak() {
    let (_client_pipe, server_pipe) = tokio::io::duplex(1024);

    let connection = H1Connection::new(server_pipe, Role::Origin, id(), limits());
    assert_eq!(connection.version(), Version::V1_1, "a connection told nothing speaks HTTP/1.1");

    let (_client_pipe, server_pipe) = tokio::io::duplex(1024);
    let connection = H1Connection::new(server_pipe, Role::Origin, id(), limits()).with_version(Version::V1_0);
    assert_eq!(connection.version(), Version::V1_0);
}

#[test]
fn a_connection_refuses_a_version_it_cannot_speak() {
    for version in [Version::V2_0, Version::V3_0] {
        let (_client_pipe, server_pipe) = tokio::io::duplex(1024);
        let connection = H1Connection::new(server_pipe, Role::Origin, id(), limits()).with_version(version);

        assert_eq!(connection.version().major(), 1, "an HTTP/1.x connection must not claim to speak {version}",);
    }
}

#[tokio::test]
async fn a_request_originated_on_a_1_0_connection_carries_http_1_0() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits()).with_version(Version::V1_0);

    let request = Message::request(Method::GET, "/", client.version());
    client.send_message(request).await.expect("the request did not send");

    let mut read = vec![0u8; 64];
    let taken = server_pipe.read(&mut read).await.expect("nothing arrived");

    assert!(read[..taken].starts_with(b"GET / HTTP/1.0\r\n"), "a connection pinned to HTTP/1.0 sent {:?}", String::from_utf8_lossy(&read[..taken]),);
}

#[tokio::test]
async fn a_rejection_carries_the_version_the_connection_speaks() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits()).with_version(Version::V1_0);

    server.reject(400).await.expect("the rejection did not send");

    let mut read = vec![0u8; 64];
    let taken = client_pipe.read(&mut read).await.expect("nothing arrived");

    assert!(read[..taken].starts_with(b"HTTP/1.0 400 "), "a rejection went out as {:?}", String::from_utf8_lossy(&read[..taken]),);
}
#[test]
fn http_1_1_persists_unless_told_otherwise() {
    let mut headers = Headers::new();
    assert!(h1::Persistence::keep_alive(Some(&headers), Version::V1_1));
    assert!(h1::Persistence::keep_alive(None, Version::V1_1));

    headers.append("connection", "close");
    assert!(!h1::Persistence::keep_alive(Some(&headers), Version::V1_1));
}

#[test]
fn http_1_0_persists_only_when_asked() {
    let mut headers = Headers::new();
    assert!(!h1::Persistence::keep_alive(Some(&headers), Version::V1_0));

    headers.append("connection", "Keep-Alive");
    assert!(h1::Persistence::keep_alive(Some(&headers), Version::V1_0));
}

#[test]
fn close_wins_over_keep_alive_wherever_it_appears() {
    let mut headers = Headers::new();
    headers.append("connection", "keep-alive, close");
    assert!(!h1::Persistence::keep_alive(Some(&headers), Version::V1_1));

    let mut split = Headers::new();
    split.append("connection", "keep-alive");
    split.append("connection", "close");
    assert!(!h1::Persistence::keep_alive(Some(&split), Version::V1_1));
}

#[test]
fn later_versions_persist_by_default() {
    let headers = Headers::new();

    assert!(h1::Persistence::keep_alive(Some(&headers), Version::V2_0));
    assert!(h1::Persistence::keep_alive(Some(&headers), Version::V3_0));
    assert!(h1::Persistence::keep_alive(None, Version::V3_0));
}

#[test]
fn an_unknown_connection_token_is_ignored() {
    let mut headers = Headers::new();
    headers.append("connection", "TE, Trailers");

    assert!(h1::Persistence::keep_alive(Some(&headers), Version::V1_1));
    assert!(!h1::Persistence::keep_alive(Some(&headers), Version::V1_0), "HTTP/1.0 still needs keep-alive");
}

/// A connection carries the ceilings it uses, and no others.
///
/// The whole [`Limits`] still configures one — that is the struct a caller
/// fills in — but what an HTTP/1.x connection then holds is HTTP/1.x's own, so
/// the module reads and can be used as the HTTP/1.x library it is.
#[test]
fn a_connection_takes_its_own_share_of_the_configured_limits() {
    let configured = Limits { max_start_line_size: 111, inline_body_size: 222, ..Limits::default() };
    let (_client_pipe, server_pipe) = tokio::io::duplex(1024);

    let connection = H1Connection::new(server_pipe, Role::Origin, id(), configured);
    let limits = connection.limits();

    assert_eq!(limits.max_start_line_size, 111);
    assert_eq!(limits.inline_body_size, 222);
    assert_eq!(limits.max_message_size, configured.max_message_size, "the shared ceilings come across too");
}

#[test]
fn the_protocol_limits_default_to_what_the_whole_limits_default_to() {
    let whole = Limits::default();

    let h1 = soyokaze::versions::H1Limits::default();
    assert_eq!(h1.max_start_line_size, whole.max_start_line_size);
    assert_eq!(h1.read_timeout, whole.read_timeout);

    let h2 = soyokaze::versions::H2Limits::default();
    assert_eq!(h2.max_encoder_table_size, whole.max_encoder_table_size);

    let h3 = soyokaze::versions::H3Limits::default();
    assert_eq!(h3.qpack_block_timeout, whole.qpack_block_timeout);
    assert_eq!(h3.qpack_feedback_delay, whole.qpack_feedback_delay);
    assert_eq!(h3.qpack_feedback_timeout, whole.qpack_feedback_timeout);
    assert_eq!(h3.command_backlog, whole.command_backlog);
}

/// The address the loopback fixtures pretend a peer dialled from.
fn peer() -> std::net::SocketAddr {
    "203.0.113.7:54321".parse().expect("the fixture address did not parse")
}

/// A client and a server over one pipe, the server told where the peer came from.
fn exchange() -> (H1Connection<tokio::io::DuplexStream>, H1Connection<tokio::io::DuplexStream>) {
    let (client_pipe, server_pipe) = tokio::io::duplex(1024 * 1024);

    let client = dialled(client_pipe, limits());
    let server = H1Connection::new(server_pipe, Role::Origin, id(), limits()).with_client(Some(peer()));

    (client, server)
}

fn payload() -> Bytes {
    Bytes::from(vec![b'a'; 8192])
}

/// A request with a body and the `Accept-Encoding` the caller chose, or the one
/// the client fills in when the caller chooses nothing.
fn request(accept: Option<&str>) -> Message {
    let mut request = Message::request(Method::POST, "/submit", Version::V1_1);

    if let Some(accept) = accept {
        request.headers.append("accept-encoding", accept);
    }

    request
}

/// RFC 9110 §12.5.3: a server codes a response in something the request said it
/// would take, and in nothing else.
#[tokio::test]
async fn a_server_compresses_a_response_in_the_coding_the_request_accepted() {
    for (accept, expected) in [("gzip", Compression::Gzip), ("br, gzip", Compression::Brotli), ("*", Compression::Zstd)] {
        let (mut client, mut server) = exchange();

        client.send(request(Some(accept))).await.expect("the request did not send");
        server.receive().await.expect("the request did not arrive");

        let mut response = Message::response(200, Version::V1_1);
        response.body = Some(Body::Data(payload()));
        response.compression = Some(Compression::Auto);
        server.send(response).await.expect("the response did not send");

        let answer = client.receive().await.expect("the response did not arrive");

        assert_eq!(answer.compression, Some(expected), "{accept:?} must be answered with {expected}");
        assert!(!answer.is_compressed(), "a decoded body must carry no Content-Encoding");
        assert_eq!(answer.body, Some(Body::Data(payload())), "the body must survive the round trip");
    }
}

#[tokio::test]
async fn a_server_sends_the_body_as_it_stands_when_the_request_accepted_nothing() {
    for accept in ["identity", "*;q=0", "gzip;q=0, br;q=0, zstd;q=0, deflate;q=0"] {
        let (mut client, mut server) = exchange();

        client.send(request(Some(accept))).await.expect("the request did not send");
        server.receive().await.expect("the request did not arrive");

        let mut response = Message::response(200, Version::V1_1);
        response.body = Some(Body::Data(payload()));
        response.compression = Some(Compression::Auto);
        server.send(response).await.expect("the response did not send");

        let answer = client.receive().await.expect("the response did not arrive");

        assert_eq!(answer.compression, None, "{accept:?} permits no coding");
        assert_eq!(answer.headers.get("content-length"), Some("8192"));
        assert_eq!(answer.body, Some(Body::Data(payload())));
    }
}

#[tokio::test]
async fn an_explicit_coding_is_applied_whatever_the_peer_accepts() {
    let (mut client, mut server) = exchange();

    client.send(request(Some("gzip"))).await.expect("the request did not send");
    server.receive().await.expect("the request did not arrive");

    let mut response = Message::response(200, Version::V1_1);
    response.body = Some(Body::Data(payload()));
    response.compression = Some(Compression::Brotli);
    server.send(response).await.expect("the response did not send");

    let answer = client.receive().await.expect("the response did not arrive");
    assert_eq!(answer.compression, Some(Compression::Brotli), "a caller that named a coding gets it");
}

/// A client cannot know what an origin decodes, so `Auto` on a request sends
/// the body as it stands; a coding the caller named is applied all the same.
#[tokio::test]
async fn auto_never_compresses_a_client_request() {
    let (mut client, mut server) = exchange();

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

    let mut coded = server.receive().await.expect("the request did not arrive");
    assert!(coded.is_compressed(), "a request coding the caller named is applied, and a server hands it over as it arrived");
    assert_eq!(coded.compression, None, "nothing was decoded on the way in");

    coded.decompress(1 << 20).expect("the request body did not decode");
    assert_eq!(coded.compression, Some(Compression::Zstd));
    assert_eq!(coded.body, Some(Body::Data(payload())));
}

/// RFC 9112 §6.2: `Content-Length` counts the octets that actually go out.
#[tokio::test]
async fn the_content_length_that_goes_out_counts_the_encoded_octets() {
    let (mut peer_pipe, server_pipe) = tokio::io::duplex(1024 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());
    let mut wire = vec![0u8; 64 * 1024];

    peer_pipe.write_all(b"GET / HTTP/1.1\r\nhost: example.test\r\naccept-encoding: gzip\r\n\r\n").await.expect("the fixture did not write");
    server.receive().await.expect("the request did not arrive");

    let mut response = Message::response(200, Version::V1_1);
    response.body = Some(Body::Data(payload()));
    response.compression = Some(Compression::Auto);
    server.send(response).await.expect("the response did not send");

    let read = peer_pipe.read(&mut wire).await.expect("nothing came back");
    assert!(read > 0);

    let text = String::from_utf8_lossy(&wire[..read]).into_owned();
    let (head, _) = text.split_once("\r\n\r\n").expect("the response carried no field section");

    let length: usize = head
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .and_then(|value| value.trim().parse().ok())
        .expect("the response carried no Content-Length");

    assert!(head.contains("Content-Encoding: gzip"), "the coded response must name its coding: {head}");
    assert!(head.contains("Vary: Accept-Encoding"), "a response coded from Accept-Encoding must vary on it: {head}");
    assert!(length < 8192, "Content-Length {length} counts the identity body rather than the coded one");
}

/// RFC 9110 §9.3.2: a response to HEAD carries the fields the GET would carry
/// and no content, so `Content-Encoding` describes a body that is not there.
#[tokio::test]
async fn a_response_to_head_carries_no_encoded_body() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());

    client.send(Message::request(Method::HEAD, "/", Version::V1_1)).await.expect("the request did not send");

    let response = b"HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: 40\r\n\r\n";
    server_pipe.write_all(response).await.expect("the fixture did not write");

    let answer = client.receive().await.expect("the response did not arrive");

    assert_eq!(answer.body, None, "a response to HEAD carries no content");
    assert_eq!(answer.compression, None, "nothing was decoded, because nothing arrived");
    assert!(answer.is_compressed(), "the fields still describe the coded representation a GET would return");
}

#[tokio::test]
async fn a_received_request_carries_the_address_it_came_from() {
    let (mut client, mut server) = exchange();

    client.send(request(None)).await.expect("the request did not send");

    let received = server.receive().await.expect("the request did not arrive");
    assert_eq!(received.client, Some(peer()), "a server must be told where the request came from");
    assert_eq!(server.client(), Some(peer()), "the connection must report the same address");
}

#[tokio::test]
async fn a_message_a_client_receives_carries_no_client_address() {
    let (mut client, mut server) = exchange();

    client.send(request(None)).await.expect("the request did not send");
    server.receive().await.expect("the request did not arrive");
    server.send(Message::from(soyokaze::PlainTextResponse::new("thanks"))).await.expect("the response did not send");

    let answer = client.receive().await.expect("the response did not arrive");
    assert_eq!(answer.client, None, "a response names no access source");
    assert_eq!(client.client(), None, "a client connection has no peer to report");
}

/// A client that named no preference still gets one, so that a response may
/// come back coded and be handed over decoded.
#[tokio::test]
async fn a_client_request_advertises_the_codings_it_decodes() {
    let (mut client, mut server) = exchange();

    client.send(request(None)).await.expect("the request did not send");

    let received = server.receive().await.expect("the request did not arrive");
    assert_eq!(received.headers.get("accept-encoding"), Some(Compression::ACCEPTED));

    let (mut client, mut server) = exchange();
    client.send(request(Some("gzip"))).await.expect("the request did not send");

    let chosen = server.receive().await.expect("the request did not arrive");
    assert_eq!(chosen.headers.get("accept-encoding"), Some("gzip"), "what the caller chose is not replaced");
}

/// Each pipelined request is answered in the coding it asked for, which is only
/// possible if the connection remembers them in order.
#[tokio::test]
async fn a_pipelined_response_is_coded_for_the_request_that_asked_for_it() {
    let (mut client, mut server) = exchange();

    client.send(request(Some("gzip"))).await.expect("the first request did not send");
    client.send(request(Some("br"))).await.expect("the second request did not send");

    server.receive().await.expect("the first request did not arrive");
    server.receive().await.expect("the second request did not arrive");

    for expected in [Compression::Gzip, Compression::Brotli] {
        let mut response = Message::response(200, Version::V1_1);
        response.body = Some(Body::Data(payload()));
        response.compression = Some(Compression::Auto);
        server.send(response).await.expect("a response did not send");

        let answer = client.receive().await.expect("a response did not arrive");
        assert_eq!(answer.compression, Some(expected), "the answers must follow the order the requests came in");
    }
}

/// RFC 9110 §15.2: a 1xx precedes the real response for the same request, so it
/// must not be taken as the answer that finishes the exchange.
#[tokio::test]
async fn an_informational_response_does_not_consume_the_exchange() {
    let (mut client, mut server) = exchange();

    client.send(request(Some("gzip"))).await.expect("the request did not send");
    server.receive().await.expect("the request did not arrive");

    server.send(Message::response(103, Version::V1_1)).await.expect("the hint did not send");

    let mut response = Message::response(200, Version::V1_1);
    response.body = Some(Body::Data(payload()));
    response.compression = Some(Compression::Auto);
    server.send(response).await.expect("the response did not send");

    client.receive().await.expect("the hint did not arrive");
    let answer = client.receive().await.expect("the response did not arrive");

    assert_eq!(answer.compression, Some(Compression::Gzip), "the exchange must survive an informational response");
}

/// A body that decodes into more than the ceiling allows must be refused rather
/// than held: a small coded body can otherwise become an enormous one.
#[tokio::test]
async fn a_received_body_past_the_decoded_ceiling_is_refused() {
    let ceiling = Limits { max_decompressed_body_size: 1024, ..limits() };
    let (client_pipe, mut server_pipe) = tokio::io::duplex(1024 * 1024);
    let mut client = dialled(client_pipe, ceiling);
    ask(&mut client, Method::GET).await;

    let bomb = Compression::Gzip.encode(&vec![0u8; 1024 * 1024]).expect("the fixture did not encode");

    let head = format!("HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n", bomb.len());
    server_pipe.write_all(head.as_bytes()).await.expect("the fixture did not write");
    server_pipe.write_all(&bomb).await.expect("the fixture did not write");

    let failure = client.receive().await.expect_err("a body past the ceiling was accepted");
    assert!(matches!(failure, Error::Limit(_)), "a body past the ceiling must be a limit failure, not {failure}");
}

/// Incompressible octets, so a coded body is as long as the content and is
/// too long to be handed over whole.
fn incompressible(length: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

/// A coded response body too long to arrive with its head is decoded as it
/// is read, in pieces no larger than `stream_chunk_size`, rather than read
/// in whole first; what comes out is the content the server coded, with the
/// fields describing it rather than the coded octets.
#[tokio::test]
async fn a_coded_body_too_long_to_hold_is_decoded_as_it_is_read() {
    let piece = 16 * 1024;
    let (client_pipe, mut server_pipe) = tokio::io::duplex(1024 * 1024);
    let mut client = dialled(client_pipe, Limits { stream_chunk_size: piece, ..limits() });
    ask(&mut client, Method::GET).await;

    let content = incompressible(512 * 1024);
    let coded = Compression::Gzip.encode(&content).expect("the fixture did not encode");
    let head = format!("HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n", coded.len());

    let writer = tokio::spawn(async move {
        server_pipe.write_all(head.as_bytes()).await.expect("the fixture did not write");
        server_pipe.write_all(&coded).await.expect("the fixture did not write");
        server_pipe
    });

    let mut answer = client.receive().await.expect("the response did not arrive");
    assert!(matches!(answer.body, Some(Body::Stream(_))), "a body this long must stream rather than be read in first");
    assert_eq!(answer.compression, Some(Compression::Gzip), "the coding that came off is recorded");
    assert!(!answer.headers.contains("content-encoding"), "the body is no longer coded");
    assert!(!answer.headers.contains("content-length"), "the declared length counted the coded octets");

    let mut decoded = Vec::new();
    while let Some(read) = answer.next_body_piece().await.expect("the body did not decode") {
        assert!(read.len() as u64 <= piece, "a piece of {} octets is past stream_chunk_size", read.len());
        decoded.extend_from_slice(&read);
    }

    assert!(decoded == content, "the decoded body is not what was coded");
    drop(writer.await);
}

/// The decoded ceiling holds for a body that streams too: its reader is told
/// once the decoded octets pass it.
#[tokio::test]
async fn a_streamed_body_past_the_decoded_ceiling_fails_as_it_is_read() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(1024 * 1024);
    let mut client = dialled(client_pipe, Limits { max_decompressed_body_size: 200 * 1024, ..limits() });
    ask(&mut client, Method::GET).await;

    let coded = Compression::Gzip.encode(&incompressible(512 * 1024)).expect("the fixture did not encode");
    let head = format!("HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n", coded.len());

    let writer = tokio::spawn(async move {
        server_pipe.write_all(head.as_bytes()).await.expect("the fixture did not write");
        let _ = server_pipe.write_all(&coded).await;
        server_pipe
    });

    let answer = client.receive().await.expect("the response head did not arrive");
    let failure = answer.body.expect("the response has a body").read_in(u64::MAX).await.expect_err("a body past the ceiling was read whole");
    assert!(matches!(failure, Error::Limit(_)), "a body past the ceiling must be a limit failure, not {failure}");
    drop(writer.await);
}

/// A coded body that stops short of its coding's end is refused at its end,
/// even though every octet its `Content-Length` promised arrived.
#[tokio::test]
async fn a_streamed_coded_body_cut_short_fails_at_its_end() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(1024 * 1024);
    let mut client = dialled(client_pipe, limits());
    ask(&mut client, Method::GET).await;

    let mut coded = Compression::Zstd.encode(&incompressible(256 * 1024)).expect("the fixture did not encode").to_vec();
    coded.truncate(coded.len() - 3);
    let head = format!("HTTP/1.1 200 OK\r\ncontent-encoding: zstd\r\ncontent-length: {}\r\n\r\n", coded.len());

    let writer = tokio::spawn(async move {
        server_pipe.write_all(head.as_bytes()).await.expect("the fixture did not write");
        server_pipe.write_all(&coded).await.expect("the fixture did not write");
        server_pipe
    });

    let answer = client.receive().await.expect("the response head did not arrive");
    let failure = answer.body.expect("the response has a body").read_in(u64::MAX).await.expect_err("a truncated coding was read whole");
    assert!(matches!(failure, Error::Protocol(_)), "a body that will not decode is a protocol failure, not {failure}");
    drop(writer.await);
}

/// A server whose request body streams past `max_message_body_size` reads
/// `body`'s pieces, sends `answer`, and hands back what reached the client.
async fn answer_after_a_failed_body(head: &str, body: Vec<u8>, answer: Message) -> String {
    let ceiling = Limits { max_message_body_size: 100 * 1024, ..limits() };
    let (mut peer, server_pipe) = tokio::io::duplex(4 * 1024 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), ceiling);

    let head = head.to_owned();
    let writer = tokio::spawn(async move {
        peer.write_all(head.as_bytes()).await.expect("the fixture did not write");
        let _ = peer.write_all(&body).await;
        peer
    });

    let request = server.receive().await.expect("the request head did not arrive");
    assert!(matches!(request.body, Some(Body::Stream(_))), "the body must stream for this test to mean anything");

    let mut body_read = request.body.expect("the request has a body");
    let failure = body_read.read_in(u64::MAX).await.expect_err("the body should have failed");
    let _ = server.send(answer).await;
    drop(server);

    let mut peer = writer.await.expect("the writer panicked");
    let mut wire = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), peer.read_to_end(&mut wire)).await;
    let wire = String::from_utf8_lossy(&wire).into_owned();
    assert!(matches!(failure, Error::Limit(_) | Error::Protocol(_)), "unexpected failure {failure}");
    wire
}

/// RFC 9110 §15.5.14: content larger than the server is willing to process
/// is answered 413, and RFC 9112 §9.6 lets it close the connection. That
/// holds for a body read as it streams as for one read in first, whatever
/// the handler answered once its read failed.
#[tokio::test]
async fn a_streamed_body_past_the_ceiling_is_answered_413() {
    let body = vec![b'x'; 300 * 1024];

    // A fixed length past the ceiling is refused before it is read at all,
    // so the body is sent chunked, whose length is only learnt as it comes.
    let mut chunked = Vec::new();
    for chunk in body.chunks(16 * 1024) {
        chunked.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        chunked.extend_from_slice(chunk);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");

    let wire = answer_after_a_failed_body(
        "POST /upload HTTP/1.1\r\nhost: example.test\r\ntransfer-encoding: chunked\r\n\r\n",
        chunked,
        Message::from(soyokaze::PlainTextResponse::new("stored")),
    )
    .await;

    assert!(wire.starts_with("HTTP/1.1 413 "), "a body past the ceiling must be answered 413, not {:?}", wire.lines().next());
    assert!(wire.to_ascii_lowercase().contains("connection: close"), "the body was not read to its end, so the connection must close");
    assert!(!wire.contains("stored"), "the handler's answer must not go out");
}

/// RFC 9112 §7.1: a chunk that is not followed by CRLF is malformed, which
/// RFC 9110 §15.5.1 answers with 400.
#[tokio::test]
async fn a_streamed_body_framed_wrongly_is_answered_400() {
    // 80 KiB: past what is read in whole, short of the 100 KiB ceiling.
    let mut chunked = Vec::new();
    for _ in 0..5 {
        chunked.extend_from_slice(format!("{:x}\r\n", 16 * 1024).as_bytes());
        chunked.extend_from_slice(&[b'y'; 16 * 1024]);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"4\r\nabcdXX");

    let wire = answer_after_a_failed_body(
        "POST / HTTP/1.1\r\nhost: example.test\r\ntransfer-encoding: chunked\r\n\r\n",
        chunked,
        Message::response(204, Version::V1_1),
    )
    .await;

    assert!(wire.starts_with("HTTP/1.1 400 "), "a malformed body must be answered 400, not {:?}", wire.lines().next());
}

/// A handler that answers a failed body with an error of its own keeps it:
/// it may carry an explanation the bare status would not.
#[tokio::test]
async fn a_handlers_own_error_answer_to_a_failed_body_is_kept() {
    let mut chunked = Vec::new();
    for _ in 0..20 {
        chunked.extend_from_slice(format!("{:x}\r\n", 16 * 1024).as_bytes());
        chunked.extend_from_slice(&[b'z'; 16 * 1024]);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");

    let mut own = Message::from(soyokaze::PlainTextResponse::new("too big, try the bulk endpoint"));
    own.status_code = Some(413);

    let wire = answer_after_a_failed_body("POST / HTTP/1.1\r\nhost: example.test\r\ntransfer-encoding: chunked\r\n\r\n", chunked, own).await;

    assert!(wire.starts_with("HTTP/1.1 413 "), "{:?}", wire.lines().next());
    assert!(wire.contains("try the bulk endpoint"), "the handler's own error must go out as it was");
    assert!(wire.to_ascii_lowercase().contains("connection: close"), "RFC 9112 §9.6: the connection closes after it, and the answer must say so");
}

/// A streamed body that arrives whole leaves the handler's answer alone.
#[tokio::test]
async fn a_streamed_body_that_arrives_whole_leaves_the_answer_alone() {
    let (mut peer, server_pipe) = tokio::io::duplex(4 * 1024 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());
    let body = vec![b'w'; 200 * 1024];
    let head = format!("POST / HTTP/1.1\r\nhost: example.test\r\ncontent-length: {}\r\n\r\n", body.len());

    let writer = tokio::spawn(async move {
        peer.write_all(head.as_bytes()).await.expect("the fixture did not write");
        peer.write_all(&body).await.expect("the fixture did not write");
        peer
    });

    let request = server.receive().await.expect("the request did not arrive");
    let mut read = request.body.expect("the request has a body");
    read.read_in(u64::MAX).await.expect("the body did not arrive");
    assert_eq!(read.inline().map(|data| data.len()), Some(200 * 1024));

    server.send(Message::from(soyokaze::PlainTextResponse::new("stored"))).await.expect("the answer did not send");
    let mut peer = writer.await.expect("the writer panicked");
    let mut wire = vec![0u8; 4096];
    let count = peer.read(&mut wire).await.expect("nothing came back");
    let wire = String::from_utf8_lossy(&wire[..count]).into_owned();

    assert!(wire.starts_with("HTTP/1.1 200 "), "{:?}", wire.lines().next());
    assert!(wire.ends_with("stored"));
}

/// A coded response whose body turns out to be empty — its last chunk
/// arriving after its head — is an empty body, as it would be had both
/// arrived together: no coding was applied to nothing.
#[tokio::test]
async fn a_coded_body_that_ends_empty_is_empty() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());
    ask(&mut client, Method::GET).await;

    let writer = tokio::spawn(async move {
        server_pipe.write_all(b"HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ntransfer-encoding: chunked\r\n\r\n").await.expect("the fixture did not write");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        server_pipe.write_all(b"0\r\n\r\n").await.expect("the fixture did not write");
        server_pipe
    });

    let answer = client.receive().await.expect("the response did not arrive");
    let mut body = answer.body.expect("a chunked response has a body, if an empty one");
    body.read_in(u64::MAX).await.expect("an empty coded body must not fail");
    assert_eq!(body.inline().map(|data| data.len()), Some(0));
    drop(writer.await);
}

/// A response body a client stopped reading part way leaves the rest of it
/// in the transport. Nothing after it may be read as the next response: a
/// server could otherwise write a response of its choosing into the body.
#[tokio::test]
async fn a_client_does_not_read_past_a_body_it_did_not_finish() {
    for coded in [false, true] {
        let (client_pipe, mut server_pipe) = tokio::io::duplex(4 * 1024 * 1024);
        let mut client = dialled(client_pipe, limits());
        ask(&mut client, Method::GET).await;

        // Inside the body, a response the client must never see as one.
        let mut body = Vec::new();
        while body.len() < 1024 * 1024 {
            body.extend_from_slice(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nforgedHTTP/1.1 200 OK\r\n");
        }
        let coding = if coded { "content-encoding: gzip\r\n" } else { "" };
        let head = format!("HTTP/1.1 200 OK\r\n{coding}content-length: {}\r\n\r\n", body.len());

        let writer = tokio::spawn(async move {
            server_pipe.write_all(head.as_bytes()).await.expect("the fixture did not write");
            let _ = server_pipe.write_all(&body).await;
            server_pipe
        });

        let mut answer = client.receive().await.expect("the response head did not arrive");
        // A coded body that is not gzip fails at its first piece; an uncoded
        // one is read once and let go of.
        let first = answer.next_body_piece().await;
        assert_eq!(first.is_err(), coded, "coded: {coded}");
        drop(answer);

        let next = client.send(Message::request(Method::GET, "/", Version::V1_1)).await;
        let reply = client.receive().await;
        assert!(next.is_err() || reply.is_err(), "coded: {coded}: the connection carried on past an unfinished body");
        assert!(!matches!(reply, Ok(ref message) if message.status_code == Some(200)), "coded: {coded}: the rest of a body was read as a response");
        drop(writer);
    }
}

// ---------------------------------------------------------------- conformance

async fn answered(request: &str, mut response: Message) -> String {
    let (mut client, server_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    client.write_all(request.as_bytes()).await.expect("the request did not send");
    let _ = server.receive().await.expect("the request did not parse");

    response.version = Version::V1_1;
    server.send(response).await.expect("the response did not send");

    let mut out = vec![0u8; 8192];
    let read = tokio::time::timeout(std::time::Duration::from_millis(300), client.read(&mut out))
        .await
        .map(|read| read.expect("the response could not be read"))
        .unwrap_or(0);

    String::from_utf8_lossy(&out[..read]).into_owned()
}

#[tokio::test]
async fn a_response_to_head_carries_no_body() {
    let mut response = Message::response(200, Version::V1_1);
    response.body = Some(Body::Text("BODY".repeat(8)));

    let wire = answered("HEAD / HTTP/1.1\r\nHost: a\r\n\r\n", response).await;

    assert!(!wire.contains("BODYBODY"), "RFC 9112 6.3: a response to HEAD ends at its field section");
    assert!(wire.contains("Content-Length: 32"), "RFC 9110 9.3.2: it still carries the fields GET would have");
}

#[tokio::test]
async fn a_bodyless_status_carries_no_body() {
    for status_code in [204u16, 304] {
        let mut response = Message::response(status_code, Version::V1_1);
        response.body = Some(Body::Text("BODY".repeat(8)));

        let wire = answered("GET / HTTP/1.1\r\nHost: a\r\n\r\n", response).await;

        assert!(!wire.contains("BODYBODY"), "a {status_code} carries no content, so nothing may follow the blank line");
        assert!(!wire.contains("Content-Length"), "a {status_code} frames no content either");
    }
}

/// RFC 9112 §6.1: a server MUST NOT send Transfer-Encoding in a 1xx or a 204,
/// so a response that asks for one is refused before anything is written.
#[tokio::test]
async fn a_bodyless_response_framed_by_chunks_is_refused() {
    let (mut client, server_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    client.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").await.expect("the request did not send");
    server.receive().await.expect("the request did not parse");

    let mut response = Message::response(204, Version::V1_1);
    response.headers.append("transfer-encoding", "chunked");
    response.body = Some(Body::Text("BODY".repeat(8)));

    assert!(matches!(server.send(response).await, Err(Error::Protocol(_))), "a 204 framed by chunks must be refused");
}

#[test]
fn a_chunk_size_is_hexadecimal_digits_and_nothing_else() {
    assert_eq!(h1::Chunk::size(b"a").expect("a hexadecimal size did not parse"), 10);
    assert_eq!(h1::Chunk::size(b"00F").expect("a padded size did not parse"), 15);

    for probe in [&b"+5"[..], b"-5", b" 5", b"5 ", b"5\t", b"0x5", b"", b"5;"] {
        assert!(h1::Chunk::size(probe).is_err(), "RFC 9112 7.1: a chunk size is 1*HEXDIG, so {:?} names none", String::from_utf8_lossy(probe));
    }
}

#[test]
fn a_chunk_size_line_refuses_a_signed_size() {
    assert!(h1::Chunk::parse_size(b"+5\r\nhello\r\n").is_err(), "a size the next hop would refuse must be refused here, or one stream reads as two messages");

    let (start, size) = h1::Chunk::parse_size(b"5;ext=1\r\nhello\r\n").expect("a chunk extension did not parse").expect("the size line had not arrived");

    assert_eq!((start, size), (9, 5), "an extension is read past and discarded");
}

#[test]
fn a_start_line_refuses_a_target_that_would_write_a_second_one() {
    for target in ["/ HTTP/1.1\r\nX-Injected: yes\r\n\r\nGET /admin", "/a b", "/a\rb", "/a\nb", "/a\0b", ""] {
        let message = Message::request(Method::GET, target, Version::V1_1);

        assert!(
            h1::StartLine::encode(&message).is_err(),
            "a target of {target:?} must not reach the wire — a space or a CRLF in one frames a request of its own"
        );
    }
}

#[test]
fn the_chunked_coding_may_not_be_applied_twice() {
    let mut message = Message::request(Method::POST, "/", Version::V1_1);
    let headers = &mut message.headers;
    headers.append("transfer-encoding", "chunked");
    headers.append("transfer-encoding", "chunked");

    assert!(matches!(BodyLength::of(&message, None), Err(Error::Protocol(_))), "RFC 9112 6.1: a sender must not apply the chunked coding more than once");
}

#[test]
fn a_coding_after_chunked_is_refused_on_a_response_too() {
    let mut message = Message::response(200, Version::V1_1);
    message.headers.append("transfer-encoding", "chunked, gzip");

    assert!(
        matches!(BodyLength::of(&message, None), Err(Error::Protocol(_))),
        "a body chunked and then coded again is framed by something this end cannot read"
    );
}

#[tokio::test]
async fn one_empty_line_before_a_request_line_is_ignored() {
    let (mut client, server_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    client.write_all(b"\r\nGET /after HTTP/1.1\r\nHost: a\r\n\r\n").await.expect("the request did not send");

    let request = server.receive().await.expect("RFC 9112 2.2: a server ignores an empty line before a request line");
    assert_eq!(request.target.as_deref(), Some("/after"));
}

#[tokio::test]
async fn a_continue_expectation_is_answered_before_the_content_is_read() {
    let (mut client, server_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    // The head alone: the client is waiting to be told to go ahead.
    client.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n").await.expect("the head did not send");

    // RFC 9110 10.1.1: the server answers before the content arrives, so
    // taking the request in must not wait for the content. Whether to send
    // `100 Continue` or a final status is the receiver's choice.
    let request = tokio::time::timeout(std::time::Duration::from_millis(500), server.receive())
        .await
        .expect("RFC 9110 10.1.1: the head must be handed over without waiting for the content")
        .expect("the request did not arrive");

    server.send(Message::response(100, Version::V1_1)).await.expect("the interim response did not send");

    let mut out = vec![0u8; 128];
    let read = tokio::time::timeout(std::time::Duration::from_millis(500), client.read(&mut out))
        .await
        .expect("the interim response did not arrive")
        .expect("the interim response could not be read");

    let interim = String::from_utf8_lossy(&out[..read]).into_owned();
    assert!(interim.starts_with("HTTP/1.1 100 Continue\r\n"), "the answer is the interim status: {interim:?}");
    assert!(interim.ends_with("\r\n\r\n"), "and carries nothing after its blank line: {interim:?}");

    client.write_all(b"hello").await.expect("the content did not send");

    let mut request = request;
    request.collect_body(64).await.expect("the content could not be read");
    let content = request.body.take().expect("the request has a body").into_bytes().await.expect("the content is held");
    assert_eq!(&content[..], b"hello");
}

#[test]
fn an_expectation_is_read_across_repeats_and_lists() {
    let mut headers = Headers::new();
    headers.append("expect", "100-Continue");

    assert!(h1::Expectation::requested(Some(&headers), Version::V1_1), "the token is matched ignoring case");
    assert!(!h1::Expectation::requested(Some(&headers), Version::V1_0), "HTTP/1.0 has no interim response to build on, so the field is ignored there");

    let mut listed = Headers::new();
    listed.append("expect", "other, 100-continue");
    assert!(h1::Expectation::requested(Some(&listed), Version::V1_1));

    let mut unrelated = Headers::new();
    unrelated.append("expect", "something-else");
    assert!(!h1::Expectation::requested(Some(&unrelated), Version::V1_1));
    assert!(!h1::Expectation::requested(None, Version::V1_1));
}

// ------------------------------------------------------------- RFC 9112 checks

/// Hands `request` to a server, expects it refused, and returns what the server
/// wrote back before closing.
///
/// Every refusal must also leave the connection unusable: whatever follows a
/// message that could not be read may be part of it.
async fn refused(request: &[u8], limits: Limits) -> String {
    let (mut peer, server_pipe) = tokio::io::duplex(1024 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits);

    peer.write_all(request).await.expect("the request did not send");

    let outcome = server.receive().await;
    assert!(outcome.is_err(), "{:?} was accepted", String::from_utf8_lossy(request));
    assert!(!server.reusable(), "a connection that refused a request must not read another");

    server.close().await;
    drop(server);

    let mut wire = Vec::new();
    peer.read_to_end(&mut wire).await.expect("the answer could not be read");
    String::from_utf8_lossy(&wire).into_owned()
}

/// Hands `request` to a server and returns what it made of it.
async fn accepted(request: &[u8]) -> Message {
    let (mut peer, server_pipe) = tokio::io::duplex(1024 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    peer.write_all(request).await.expect("the request did not send");
    server.receive().await.unwrap_or_else(|error| panic!("{:?} was refused: {error}", String::from_utf8_lossy(request)))
}

/// A server and the raw pipe a hand-written request reaches it through, with
/// the request already received, ready for a response to be sent.
async fn answering(request: &[u8]) -> (H1Connection<tokio::io::DuplexStream>, tokio::io::DuplexStream) {
    let (mut peer, server_pipe) = tokio::io::duplex(8 * 1024 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    peer.write_all(request).await.expect("the request did not send");
    server.receive().await.expect("the request was refused");

    (server, peer)
}

/// Reads whatever the peer end of a pipe has been sent so far.
async fn drained(peer: &mut tokio::io::DuplexStream) -> String {
    let mut wire = vec![0u8; 64 * 1024];
    let read = tokio::time::timeout(std::time::Duration::from_millis(300), peer.read(&mut wire))
        .await
        .map(|read| read.expect("the pipe could not be read"))
        .unwrap_or(0);

    String::from_utf8_lossy(&wire[..read]).into_owned()
}

/// RFC 9112 §9.3: a response belongs to the first outstanding request that has
/// not had its final response, so a 1xx leaves the request outstanding and the
/// final response to HEAD is still framed as one — with no body.
#[tokio::test]
async fn the_final_response_after_an_interim_one_is_framed_for_the_request_that_asked() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());

    ask(&mut client, Method::HEAD).await;
    ask(&mut client, Method::GET).await;

    server_pipe
        .write_all(
            b"HTTP/1.1 103 Early Hints\r\nlink: </style.css>\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok",
        )
        .await
        .expect("the fixture did not write");

    let hint = client.receive().await.expect("the interim response did not arrive");
    assert_eq!(hint.status_code, Some(103));

    let head = client.receive().await.expect("the response to HEAD did not arrive");
    assert_eq!(head.status_code, Some(200));
    assert_eq!(head.body, None, "RFC 9112 §6.3: a response to HEAD ends at its field section, after a 1xx as before one");

    let get = client.receive().await.expect("the response to GET did not arrive");
    assert_eq!(get.body, Some(Body::Data(Bytes::from_static(b"ok"))), "the next response must start where the last one ended");
}

/// The same for CONNECT: a 2xx to it is followed by the tunnel, not a body.
#[tokio::test]
async fn a_tunnel_opened_after_an_interim_response_reads_no_body() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());

    client.send(Message::request(Method::CONNECT, "example.test:443", Version::V1_1)).await.expect("the request did not send");

    server_pipe.write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n").await.expect("the fixture did not write");

    client.receive().await.expect("the interim response did not arrive");
    let tunnel = client.receive().await.expect("the response to CONNECT did not arrive");
    assert_eq!(tunnel.body, None, "RFC 9110 §9.3.6: a 2xx to CONNECT is followed by tunnelled octets, not content");
}

/// RFC 9112 §9.3: data on a connection with no outstanding request is not a
/// valid response, and the connection is to be closed.
#[tokio::test]
async fn a_response_answering_no_request_is_refused() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());

    server_pipe.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await.expect("the fixture did not write");

    assert!(matches!(client.receive().await, Err(Error::Protocol(_))), "an unsolicited response must be refused");
    assert!(!client.reusable(), "and the connection closed");
}

/// RFC 9112 §6.3: a response delimited by the connection closing has nothing
/// after it to read.
#[tokio::test]
async fn a_response_delimited_by_close_ends_the_connection() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());
    ask(&mut client, Method::GET).await;

    server_pipe.write_all(b"HTTP/1.1 200 OK\r\n\r\nuntil the end").await.expect("the fixture did not write");
    drop(server_pipe);

    // A body that runs until the connection closes cannot be known whole
    // until then, so it arrives a piece at a time and is read in here.
    let mut response = client.receive().await.expect("the response did not arrive");
    response.collect_body(u64::MAX).await.expect("the body did not arrive");
    assert_eq!(response.body, Some(Body::Data(Bytes::from_static(b"until the end"))));
    assert!(!client.reusable(), "a close-delimited response leaves no connection to reuse");
}

/// RFC 9112 §6.1: a request framed both ways is refused or processed, and
/// either way the connection is closed — so the octets after it are never read
/// as a request of their own.
#[tokio::test]
async fn a_request_framed_two_ways_closes_the_connection() {
    let smuggling = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /admin HTTP/1.1\r\nHost: a\r\n\r\n";

    let wire = refused(smuggling, limits()).await;
    assert!(wire.starts_with("HTTP/1.1 400 "), "expected a 400, got {wire:?}");
    assert!(wire.contains("Connection: close"), "the refusal must say the connection is closing: {wire:?}");
    assert!(!wire.contains("HTTP/1.1 200"), "nothing after the refused request may be answered: {wire:?}");
}

/// RFC 9112 §3.2: a server responds with 400 to an HTTP/1.1 request lacking
/// Host, and to any request carrying more than one or an invalid one.
#[tokio::test]
async fn a_request_with_a_missing_repeated_or_malformed_host_gets_a_400() {
    let requests: [&[u8]; 8] = [
        b"GET / HTTP/1.1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n",
        b"GET / HTTP/1.0\r\nHost: a.test\r\nHost: a.test\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.test/evil\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: user@a.test\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.test:80x\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: [::1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a test\r\n\r\n",
    ];

    for request in requests {
        let wire = refused(request, limits()).await;
        assert!(wire.starts_with("HTTP/1.1 400 "), "{:?} must get a 400, got {wire:?}", String::from_utf8_lossy(request));
    }
}

/// RFC 9112 §3.2 and RFC 9110 §7.2: Host may be absent from HTTP/1.0, and
/// empty when the target URI has no authority.
#[tokio::test]
async fn a_request_with_an_acceptable_host_is_received() {
    let requests: [&[u8]; 6] = [
        b"GET / HTTP/1.0\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost:\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.test:8080\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n",
    ];

    for request in requests {
        accepted(request).await;
    }
}

/// RFC 9112 §3.2.2: an origin server ignores Host when the target is in
/// absolute form and uses the target's authority instead.
#[tokio::test]
async fn an_absolute_form_target_replaces_the_host() {
    let request = accepted(b"GET http://origin.test:8080/path?q HTTP/1.1\r\nHost: other.test\r\n\r\n").await;
    let hosts: Vec<&str> = request.headers.get_all("host").collect();

    assert_eq!(hosts, ["origin.test:8080"], "the target's authority must be the only host a handler can read");
}

/// RFC 9112 §3.2.3 and §3.2.4, RFC 9110 §9.3.6: the authority form is for
/// CONNECT alone, the asterisk form for OPTIONS alone, and CONNECT takes
/// nothing but the authority form.
#[tokio::test]
async fn a_target_in_a_form_its_method_does_not_allow_gets_a_400() {
    let requests: [&[u8]; 6] = [
        b"GET * HTTP/1.1\r\nHost: a\r\n\r\n",
        b"GET a.test:443 HTTP/1.1\r\nHost: a\r\n\r\n",
        b"CONNECT / HTTP/1.1\r\nHost: a\r\n\r\n",
        b"CONNECT http://a.test/ HTTP/1.1\r\nHost: a\r\n\r\n",
        b"CONNECT a.test HTTP/1.1\r\nHost: a\r\n\r\n",
        b"GET http://user@a.test/ HTTP/1.1\r\nHost: a\r\n\r\n",
    ];

    for request in requests {
        let wire = refused(request, limits()).await;
        assert!(wire.starts_with("HTTP/1.1 400 "), "{:?} must get a 400, got {wire:?}", String::from_utf8_lossy(request));
    }

    accepted(b"OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n").await;
    accepted(b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n").await;
}

#[test]
fn a_target_is_classified_into_the_forms_rfc_9112_defines() {
    use h1::TargetForm;

    assert_eq!(TargetForm::of("/"), Some(TargetForm::Origin));
    assert_eq!(TargetForm::of("/a?b"), Some(TargetForm::Origin));
    assert_eq!(TargetForm::of("http://a.test/"), Some(TargetForm::Absolute));
    assert_eq!(TargetForm::of("https://[2001:db8::1]:8443"), Some(TargetForm::Absolute));
    assert_eq!(TargetForm::of("a.test:443"), Some(TargetForm::Authority));
    assert_eq!(TargetForm::of("[::1]:443"), Some(TargetForm::Authority));
    assert_eq!(TargetForm::of("*"), Some(TargetForm::Asterisk));

    for target in ["a.test", "a.test:", "**", "http://", "http://user@a.test/", "1http://a/", "a.test:443/x"] {
        assert_eq!(TargetForm::of(target), None, "{target:?} is in no form");
    }

    assert_eq!(TargetForm::authority("http://a.test:80/x?y#z"), Some("a.test:80"));
}

#[test]
fn an_authority_is_read_to_rfc_3986() {
    assert_eq!(common::Authority::split("a.test"), Some(("a.test", None)));
    assert_eq!(common::Authority::split("a.test:80"), Some(("a.test", Some("80"))));
    assert_eq!(common::Authority::split("a.test:"), Some(("a.test", Some(""))), "RFC 3986 §3.2.3: port = *DIGIT");
    assert_eq!(common::Authority::split("[::1]:80"), Some(("[::1]", Some("80"))));
    assert_eq!(common::Authority::split("%41.test"), Some(("%41.test", None)));
    assert_eq!(common::Authority::split("sub-delims!$&'()*+,;="), Some(("sub-delims!$&'()*+,;=", None)));

    for text in ["", ":80", "a b", "a/b", "a?b", "a#b", "u@a", "[::1", "[]", "[::1]x", "a:b:c", "a:8x", "%4", "%zz", "a\"b", "a<b", "a\\b", "[v1.x]"] {
        assert_eq!(common::Authority::split(text), None, "{text:?} is not an authority");
    }
}

/// RFC 9110 §6.5.1: fields that frame, route or authenticate a message may not
/// arrive after its body.
#[tokio::test]
async fn a_trailer_that_would_reframe_or_reroute_the_message_is_refused() {
    for trailer in
        ["content-length: 5", "host: evil.test", "transfer-encoding: chunked", "trailer: x", "te: trailers", "expect: 100-continue", "connection: close"]
    {
        let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
        let mut client = dialled(client_pipe, limits());
        ask(&mut client, Method::GET).await;

        let response = format!("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n{trailer}\r\n\r\n");
        server_pipe.write_all(response.as_bytes()).await.expect("the fixture did not write");

        assert!(matches!(client.receive().await, Err(Error::Protocol(_))), "a trailer {trailer:?} must be refused");
        assert!(!client.reusable());

        let request = format!("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n{trailer}\r\n\r\n");
        let wire = refused(request.as_bytes(), limits()).await;
        assert!(wire.starts_with("HTTP/1.1 400 "), "a request trailer {trailer:?} must get a 400, got {wire:?}");
    }
}

#[tokio::test]
async fn a_forbidden_trailer_is_never_sent() {
    let (mut server, _peer) = answering(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").await;

    let mut response = Message::response(200, Version::V1_1);
    response.headers.append("transfer-encoding", "chunked");
    response.body = Some(Body::Data(Bytes::from_static(b"ok")));

    let mut trailers = Headers::new();
    trailers.append("content-length", "100");
    response.trailers = Some(trailers);

    assert!(matches!(server.send(response).await, Err(Error::Protocol(_))), "a Content-Length trailer must not reach the wire");
}

/// A trailer section is part of the message, so it counts against the message
/// ceiling like every other octet.
#[tokio::test]
async fn a_trailer_section_counts_against_the_message_size() {
    let small = Limits { max_message_size: 256, ..limits() };
    let mut request = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n".to_vec();
    request.extend_from_slice(format!("x-padding: {}\r\n\r\n", "p".repeat(240)).as_bytes());

    let wire = refused(&request, small).await;
    assert!(wire.starts_with("HTTP/1.1 413 "), "a message past its ceiling in the trailers must be refused, got {wire:?}");
}

/// A server leaves a request body coded, so a small coded body cannot become
/// an enormous decoded one on the server's account.
#[tokio::test]
async fn a_server_does_not_decode_a_request_body() {
    let bomb = Compression::Gzip.encode(&vec![0u8; 4 * 1024 * 1024]).expect("the fixture did not encode");

    let mut request = format!("POST / HTTP/1.1\r\nHost: a\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n", bomb.len()).into_bytes();
    request.extend_from_slice(&bomb);

    let received = accepted(&request).await;
    assert!(received.is_compressed(), "the request still names its coding");
    assert_eq!(received.compression, None, "nothing was decoded");
    assert_eq!(received.body.and_then(|body| body.len()), Some(bomb.len()), "the body arrives as it was sent");
}

/// RFC 9112 §7.1.1: `chunk-ext = *( BWS ";" BWS chunk-ext-name [ BWS "="
/// BWS chunk-ext-val ] )`, with a name a token and a value a token or a quoted
/// string.
#[test]
fn chunk_extensions_are_read_to_their_grammar() {
    for line in [&b"5;a\r\n"[..], b"5;a=b\r\n", b"5 ; a = b\r\n", b"5\t;\ta\t=\tb\r\n", b"5;a=\"q \\\" x\"\r\n", b"5;a;b=c;d=\"\"\r\n", b"5;a=\"\xff\"\r\n"] {
        assert_eq!(h1::Chunk::parse_size(line).ok(), Some(Some((line.len(), 5))), "{:?} is a size line", String::from_utf8_lossy(line));
    }

    for line in [
        &b"5 \r\n"[..],
        b"5;\r\n",
        b"5;a \r\n",
        b"5;=b\r\n",
        b"5;a=\r\n",
        b"5;a b\r\n",
        b"5;a=b c\r\n",
        b"5;a\x01\r\n",
        b"5;a=\x7f\r\n",
        b"5;a\rb\r\n",
        b"5;a=\"x\rx\"\r\n",
        b"5;a=\"x\x00\"\r\n",
        b"5;a=\"unterminated\r\n",
        b"5;a=b\"c\"\r\n",
        b"5x\r\n",
    ] {
        assert!(h1::Chunk::parse_size(line).is_err(), "{:?} is not a size line", String::from_utf8_lossy(line));
    }
}

/// RFC 9112 §7.1.1: a server ought to limit the length of chunk extensions,
/// however they arrive.
#[tokio::test]
async fn a_chunk_size_line_is_held_to_its_ceiling_even_when_it_arrives_whole() {
    let request = format!("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n2;{}\r\nok\r\n0\r\n\r\n", "e".repeat(4096));

    let wire = refused(request.as_bytes(), limits()).await;
    assert!(wire.starts_with("HTTP/1.1 413 "), "an over-long chunk size line must be refused, got {wire:?}");
}

/// The octets of size lines and extensions are part of the message even
/// though they are not part of the content (CVE-2024-22019).
#[tokio::test]
async fn chunk_framing_counts_against_the_message_size() {
    let small = Limits { max_message_size: 4096, ..limits() };

    let mut request = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for _ in 0..200 {
        request.extend_from_slice(format!("1;{}\r\nx\r\n", "e".repeat(64)).as_bytes());
    }
    request.extend_from_slice(b"0\r\n\r\n");

    let wire = refused(&request, small).await;
    assert!(wire.starts_with("HTTP/1.1 413 "), "200 octets of content in 14 KiB of framing must not fit 4 KiB, got {wire:?}");
}

/// RFC 9112 §6.1: an HTTP/1.0 message with Transfer-Encoding is treated as
/// faulty, even beside a Content-Length.
#[tokio::test]
async fn transfer_encoding_in_http_1_0_is_faulty_framing() {
    for request in
        [&b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"[..], b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n"]
    {
        let wire = refused(request, limits()).await;
        assert!(wire.starts_with("HTTP/1.1 400 "), "{:?} must get a 400, got {wire:?}", String::from_utf8_lossy(request));
    }

    let response = with_headers(Message::response(200, Version::V1_0), &[("transfer-encoding", "chunked")]);
    assert!(refuses_framing(&response), "an HTTP/1.0 response with Transfer-Encoding is faulty too");
}

/// RFC 9112 §6.1: a server answers a transfer coding it does not understand
/// with 501, and §6.3 answers one that leaves the length unknown with 400.
#[tokio::test]
async fn a_transfer_coding_other_than_chunked_is_refused() {
    let wire = refused(b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", limits()).await;
    assert!(wire.starts_with("HTTP/1.1 501 "), "a coding this server cannot remove must get a 501, got {wire:?}");

    let wire = refused(b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n", limits()).await;
    assert!(wire.starts_with("HTTP/1.1 400 "), "a request whose length cannot be determined must get a 400, got {wire:?}");

    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());
    ask(&mut client, Method::GET).await;

    server_pipe.write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: gzip, chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n").await.expect("the fixture did not write");

    assert!(client.receive().await.is_err(), "a body still coded in a transfer coding cannot be handed over as content");
}

#[test]
fn only_chunked_alone_is_an_understood_transfer_coding() {
    for value in ["chunked", "Chunked", " chunked ", "chunked,", ", chunked"] {
        let mut headers = Headers::new();
        headers.append("transfer-encoding", value);
        assert!(BodyLength::understood(&headers), "{value:?} is chunked alone");
    }

    for value in ["gzip, chunked", "chunked, chunked", "identity", "chunked;q=1", ""] {
        let mut headers = Headers::new();
        headers.append("transfer-encoding", value);
        assert!(!BodyLength::understood(&headers), "{value:?} is not chunked alone");
    }
}

/// RFC 9110 §10.1.1: a server that will refuse the content answers with the
/// final status instead of 100, and may answer an expectation it does not
/// understand with 417.
#[tokio::test]
async fn content_past_the_ceiling_is_refused_without_inviting_it() {
    let small = Limits { max_message_body_size: 1024, ..limits() };

    let wire = refused(b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 1000000\r\n\r\n", small).await;
    assert!(wire.starts_with("HTTP/1.1 413 "), "content past the ceiling must be refused outright, got {wire:?}");
    assert!(!wire.contains(" 100 "), "and the client must not be told to send it: {wire:?}");

    let wire = refused(b"POST / HTTP/1.1\r\nHost: a\r\nExpect: something-else\r\nContent-Length: 1\r\n\r\nx", limits()).await;
    assert!(wire.starts_with("HTTP/1.1 417 "), "an expectation this server cannot meet gets a 417, got {wire:?}");
}

/// RFC 9112 §9.6: a server that sends `Connection: close` closes after it.
#[tokio::test]
async fn a_response_that_says_close_closes_the_connection() {
    let (mut server, _peer) = answering(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").await;
    assert!(server.reusable());

    let mut response = Message::response(200, Version::V1_1);
    response.headers.append("connection", "close");
    server.send(response).await.expect("the response did not send");

    assert!(!server.reusable(), "a connection whose response said close must not read another request");
}

/// RFC 9112 §9.3: an HTTP/1.0 connection closes after each message unless it
/// says keep-alive, so an HTTP/1.0 request that means to reuse the connection
/// has to say so.
#[tokio::test]
async fn an_http_1_0_request_asks_to_persist() {
    let (client_pipe, mut peer) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());
    client.send(Message::request(Method::GET, "/", Version::V1_0)).await.expect("the request did not send");

    let wire = drained(&mut peer).await;
    assert!(wire.starts_with("GET / HTTP/1.0\r\n"), "{wire:?}");
    assert!(wire.contains("Connection: keep-alive\r\n"), "an HTTP/1.0 request must ask the server to keep the connection: {wire:?}");
}

/// A client holds a response with a declared length to the message ceiling
/// before reading any of it, as it holds every other body.
#[tokio::test]
async fn a_client_holds_a_declared_length_to_the_message_size() {
    let small = Limits { max_message_size: 1024, max_message_body_size: 1024 * 1024, ..limits() };
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, small);
    ask(&mut client, Method::GET).await;

    let mut response = b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n".to_vec();
    response.extend_from_slice(&[b'x'; 4096]);
    server_pipe.write_all(&response).await.expect("the fixture did not write");

    let received = client.receive().await;
    let collected = match received {
        Ok(mut message) => message.collect_body(u64::MAX).await,
        Err(error) => Err(error),
    };
    assert!(matches!(collected, Err(Error::Limit(_))), "a 4 KiB body passed a 1 KiB message ceiling: {collected:?}");
}

/// RFC 9112 §9.3: an HTTP/1.0 client keeps the connection only when the
/// response says keep-alive.
#[tokio::test]
async fn an_http_1_0_request_that_asked_to_persist_is_told_it_does() {
    let (mut server, mut peer) = answering(b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n").await;
    server.send(Message::from(soyokaze::PlainTextResponse::new("ok"))).await.expect("the response did not send");

    let wire = drained(&mut peer).await;
    assert!(wire.contains("Connection: keep-alive\r\n"), "an HTTP/1.0 client must be told the connection persists: {wire:?}");
    assert!(server.reusable());

    let (mut server, mut peer) = answering(b"GET / HTTP/1.0\r\n\r\n").await;
    server.send(Message::from(soyokaze::PlainTextResponse::new("ok"))).await.expect("the response did not send");

    let wire = drained(&mut peer).await;
    assert!(wire.contains("Connection: close\r\n"), "an HTTP/1.0 request that did not ask to persist is closed: {wire:?}");
    assert!(!server.reusable());
}

/// RFC 9112 §6.1: Transfer-Encoding is not sent to an HTTP/1.0 client.
#[tokio::test]
async fn transfer_encoding_is_not_sent_to_http_1_0() {
    let (mut server, _peer) = answering(b"GET / HTTP/1.0\r\n\r\n").await;

    let mut response = Message::response(200, Version::V1_1);
    response.headers.append("transfer-encoding", "chunked");
    response.body = Some(Body::Data(Bytes::from_static(b"ok")));

    assert!(matches!(server.send(response).await, Err(Error::Protocol(_))));
}

/// RFC 9110 §9.3.2 and §8.6: a response to HEAD may carry the Content-Length a
/// GET would, so none is invented for it; and RFC 9110 §8.6: no 2xx to
/// CONNECT carries one.
#[tokio::test]
async fn no_length_is_invented_for_a_response_to_head_or_connect() {
    let (mut server, mut peer) = answering(b"HEAD / HTTP/1.1\r\nHost: a\r\n\r\n").await;
    server.send(Message::response(200, Version::V1_1)).await.expect("the response did not send");

    let wire = drained(&mut peer).await;
    assert!(!wire.contains("Content-Length"), "a HEAD response knows nothing of the GET body, so says nothing: {wire:?}");

    let (mut server, mut peer) = answering(b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n").await;
    server.send(Message::response(200, Version::V1_1)).await.expect("the response did not send");

    let wire = drained(&mut peer).await;
    assert!(!wire.contains("Content-Length"), "a 2xx to CONNECT must not carry Content-Length: {wire:?}");
    assert!(wire.ends_with("\r\n\r\n"), "and nothing may follow its head but the tunnel: {wire:?}");
}

/// Each of these would let the peer read the body as something other than the
/// body, so none of them may be sent.
#[tokio::test]
async fn a_response_framed_two_ways_or_wrongly_is_refused() {
    type Case = (&'static [(&'static str, &'static str)], Option<&'static [u8]>);

    let cases: [Case; 4] = [
        (&[("transfer-encoding", "chunked"), ("content-length", "2")], Some(b"ok")),
        (&[("transfer-encoding", "gzip")], Some(b"ok")),
        (&[("content-length", "5")], Some(b"ok")),
        (&[("content-length", "5")], None),
    ];

    for (fields, body) in cases {
        let (mut server, _peer) = answering(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").await;

        let mut response = with_headers(Message::response(200, Version::V1_1), fields);
        response.body = body.map(|body| Body::Data(Bytes::from_static(body)));

        assert!(matches!(server.send(response).await, Err(Error::Protocol(_))), "{fields:?} must be refused");
    }

    let (mut server, _peer) = answering(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").await;
    let mut agreeing = with_headers(Message::response(200, Version::V1_1), &[("content-length", "2")]);
    agreeing.body = Some(Body::Data(Bytes::from_static(b"ok")));
    server.send(agreeing).await.expect("a Content-Length that matches its body must send");
}

/// A body sent chunked arrives whole whatever its size, including one too
/// large to be copied in with the head.
#[tokio::test]
async fn a_large_chunked_body_arrives_whole() {
    let (client_pipe, server_pipe) = tokio::io::duplex(8 * 1024 * 1024);
    let mut client = dialled(client_pipe, limits());
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    ask(&mut client, Method::GET).await;
    server.receive().await.expect("the request did not arrive");

    let body = Bytes::from((0..2 * 1024 * 1024).map(|index| (index % 251) as u8).collect::<Vec<u8>>());

    let mut response = Message::response(200, Version::V1_1);
    response.headers.append("transfer-encoding", "chunked");
    response.body = Some(Body::Data(body.clone()));

    let mut trailers = Headers::new();
    trailers.append("x-checksum", "abc");
    response.trailers = Some(trailers);

    server.send(response).await.expect("the response did not send");

    // A large body arrives a piece at a time, its trailers after it.
    let mut answer = client.receive().await.expect("the response did not arrive");
    answer.collect_body(u64::MAX).await.expect("the body did not arrive whole");
    assert_eq!(answer.body, Some(Body::Data(body)));
    assert_eq!(answer.trailers.as_ref().and_then(|trailers| trailers.get("x-checksum")), Some("abc"));
    assert!(client.reusable(), "the response ended where its framing said");
}

/// RFC 9110 §15: valid status codes are 100 to 599.
#[test]
fn a_status_code_outside_100_to_599_is_neither_read_nor_written() {
    for line in ["HTTP/1.1 000 X", "HTTP/1.1 099 X", "HTTP/1.1 600 X", "HTTP/1.1 999 X"] {
        assert!(h1::StartLine::parse(line).is_err(), "{line:?} carries no valid status code");
    }

    for line in ["HTTP/1.1 100 X", "HTTP/1.1 599 X"] {
        assert!(h1::StartLine::parse(line).is_ok(), "{line:?} does");
    }

    for status_code in [0u16, 99, 600, 999, 1000, u16::MAX] {
        assert!(h1::StartLine::encode(&Message::response(status_code, Version::V1_1)).is_err(), "{status_code} must not be written");
    }
}

#[test]
fn an_expectation_other_than_continue_is_unmet() {
    let mut headers = Headers::new();
    headers.append("expect", "100-continue, ");
    assert!(!h1::Expectation::unmet(Some(&headers), Version::V1_1));

    let mut other = Headers::new();
    other.append("expect", "100-continue, something-else");
    assert!(h1::Expectation::unmet(Some(&other), Version::V1_1));
    assert!(!h1::Expectation::unmet(Some(&other), Version::V1_0), "HTTP/1.0 ignores Expect altogether");
    assert!(!h1::Expectation::unmet(None, Version::V1_1));
}

/// RFC 9112 §2.3 and RFC 9110 §2.5: a recipient SHOULD process a message of a
/// higher minor version than it implements as the highest minor version it
/// implements, so `HTTP/1.2` through `HTTP/1.9` read as HTTP/1.1; only another
/// major version, or a version that is not `DIGIT "." DIGIT`, is refused.
#[test]
fn a_higher_minor_version_is_read_as_http_1_1() {
    for minor in 2..=9 {
        let line = format!("GET / HTTP/1.{minor}");
        let request = h1::StartLine::parse(&line).unwrap_or_else(|error| panic!("{line:?} did not parse: {error}"));
        assert_eq!(request.version, Version::V1_1, "{line:?}");
        assert_ne!(h1::StartLine::error_status(&line), 505, "{line:?} is not an unsupported version");

        let status = format!("HTTP/1.{minor} 200 OK");
        assert_eq!(h1::StartLine::parse(&status).expect("a higher minor version must parse").version, Version::V1_1);
    }

    // RFC 9110 §15.6.6: 505 names a major version the server does not
    // support, so it answers only a well-formed HTTP-version (RFC 9112 §2.3).
    for line in ["GET / HTTP/2.0", "GET / HTTP/3.0", "GET / HTTP/0.9"] {
        assert!(h1::StartLine::parse(line).is_err(), "{line:?} should not parse");
        assert_eq!(h1::StartLine::error_status(line), 505, "{line:?}");
    }

    // RFC 9112 §3: anything else in the version's place makes the request
    // line invalid, which SHOULD be answered with 400.
    for line in ["GET / HTTP/1.10", "GET / HTTP/1.x", "GET / HTTP/1.", "GET / http/1.1", "GET / FOO"] {
        assert!(h1::StartLine::parse(line).is_err(), "{line:?} should not parse");
        assert_eq!(h1::StartLine::error_status(line), 400, "{line:?}");
    }
}

/// RFC 9112 §3: a request-line is method SP request-target SP HTTP-version,
/// with exactly one space between each, and one that does not match is
/// answered with 400 — whatever follows the second space, a request-target
/// holding a space included.
#[test]
fn a_request_line_with_a_third_space_is_answered_with_400() {
    for line in ["GET /a b HTTP/1.1", "GET / HTTP/1.1 ", "GET  / HTTP/1.1"] {
        assert!(h1::StartLine::parse(line).is_err(), "{line:?} should not parse");
        assert_eq!(h1::StartLine::error_status(line), 400, "{line:?}");
    }
}

/// RFC 9112 §3: a server that receives a request-target longer than any
/// URI it wishes to parse MUST respond with 414 (URI Too Long).
#[tokio::test]
async fn a_request_line_longer_than_the_server_parses_is_answered_with_414() {
    let limits = Limits { max_start_line_size: 1024, ..limits() };
    let request = format!("GET /{} HTTP/1.1\r\nHost: example.test\r\n\r\n", "a".repeat(9 * 1024));

    let answer = refused(request.as_bytes(), limits).await;
    assert!(answer.starts_with("HTTP/1.1 414 "), "answered {answer:?}");
}

/// The same request line, sent whole, is answered with 400 rather than taken
/// for an unsupported version.
#[tokio::test]
async fn a_request_line_with_a_space_in_its_target_is_answered_with_400() {
    let answer = refused(b"GET /a b HTTP/1.1\r\nHost: example.test\r\n\r\n", limits()).await;
    assert!(answer.starts_with("HTTP/1.1 400 "), "answered {answer:?}");
}

/// A request line of a higher minor version is served, not answered with 505.
#[tokio::test]
async fn a_request_of_a_higher_minor_version_is_served() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    client_pipe.write_all(b"GET / HTTP/1.2\r\nHost: example.test\r\n\r\n").await.expect("the fixture did not write");
    let request = server.receive().await.expect("an HTTP/1.2 request must be received");
    assert_eq!(request.version, Version::V1_1);
}

/// RFC 9110 §8.6: a recipient may take a Content-Length list of identical
/// values as that value, and must treat one whose values differ as an
/// unrecoverable error. Repeated field lines are the same list.
#[test]
fn a_content_length_list_of_one_value_is_that_value() {
    let lines = with_headers(Message::request(Method::POST, "/", Version::V1_1), &[("content-length", "5"), ("content-length", "5")]);
    assert_eq!(framing(&lines, None), Some(BodyLength::Fixed(5)));

    let spaced = with_headers(Message::request(Method::POST, "/", Version::V1_1), &[("content-length", "5 ,\t5")]);
    assert_eq!(framing(&spaced, None), Some(BodyLength::Fixed(5)));

    for value in ["5, 6", "5,", ",5", "5, +5", "5, x"] {
        let refused = with_headers(Message::request(Method::POST, "/", Version::V1_1), &[("content-length", value)]);
        assert!(refuses_framing(&refused), "{value:?} must be refused");
    }

    let lines = with_headers(Message::request(Method::POST, "/", Version::V1_1), &[("content-length", "5"), ("content-length", "6")]);
    assert!(refuses_framing(&lines));
}

/// RFC 9112 §6.3: a request to an HTTP/1.0 server cannot be ended by closing
/// the connection and HTTP/1.0 has no chunked coding, so a stream of unknown
/// length has to be measured before it goes out. Measuring must stop at the
/// body ceiling rather than hold an endless stream in memory.
#[tokio::test]
async fn an_unmeasured_http_1_0_request_body_is_bounded() {
    let (client_pipe, _server_pipe) = tokio::io::duplex(64 * 1024);
    let limits = Limits { max_message_body_size: 1024, ..limits() };
    let mut client = dialled(client_pipe, limits);

    let endless = tokio::io::repeat(b'x');
    let mut request = Message::request(Method::POST, "/", Version::V1_0);
    request.body = Some(Body::Stream(soyokaze::types::BodyStream::new(endless, None)));

    let sent = sync::Timeout::within(5.0, client.send(request)).await.expect("measuring an endless body must stop");
    assert!(matches!(sent, Err(Error::Limit(_))), "expected a limit error, got {sent:?}");

    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits);
    let mut request = Message::request(Method::POST, "/", Version::V1_0);
    request.body = Some(Body::Stream(soyokaze::types::BodyStream::new(&b"ten octets"[..], None)));
    client.send(request).await.expect("a short body of unknown length must be measured and sent");
    drop(client);

    let mut sent = Vec::new();
    server_pipe.read_to_end(&mut sent).await.expect("reading the request failed");
    let sent = String::from_utf8(sent).expect("the request was not UTF-8").to_ascii_lowercase();
    assert!(sent.contains("content-length: 10\r\n"), "the measured length must be declared: {sent:?}");
    assert!(sent.ends_with("\r\n\r\nten octets"), "{sent:?}");
}

/// Limits with a floor of 1000 octets a second after 0.3 s of grace.
fn paced() -> Limits {
    Limits { min_body_rate: 1000, body_rate_grace: 0.3, ..limits() }
}

/// A request body that stalls is ended with a timeout once its wait runs
/// past the grace plus what it earned, and the connection is not used for
/// another request: the rest of the stalled body would be read as one.
#[tokio::test]
async fn a_request_body_slower_than_the_floor_is_cut_off_and_the_connection_closed() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), paced());

    client_pipe.write_all(b"POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: 100000\r\n\r\n0123456789").await.expect("the fixture did not write");

    let mut request = server.receive().await.expect("the request head did not arrive");
    let start = std::time::Instant::now();
    let error = request.collect_body(u64::MAX).await.expect_err("a stalled body was waited on for ever");
    let waited = start.elapsed();

    assert!(matches!(error, Error::Timeout(_)), "{error:?}");
    assert!(waited < std::time::Duration::from_secs(2), "the floor was not held: waited {waited:?}");

    let next = tokio::time::timeout(std::time::Duration::from_secs(2), server.receive()).await;
    assert!(matches!(next, Ok(Err(_))), "the connection was used again after a body was cut off: {next:?}");
}

/// A request body that keeps up with the floor arrives whole, however long
/// it takes in all, and the connection carries on.
#[tokio::test]
async fn a_request_body_at_the_floor_arrives_whole() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), paced());

    let sender = tokio::spawn(async move {
        client_pipe.write_all(b"POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: 2000\r\n\r\n").await.expect("the fixture did not write");
        // 100 octets every 50 ms is 2000 a second, twice the floor, for 1 s.
        for _ in 0..20 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            client_pipe.write_all(&[b'x'; 100]).await.expect("the fixture did not write");
        }
        client_pipe.write_all(b"GET /next HTTP/1.1\r\nHost: example.test\r\n\r\n").await.expect("the fixture did not write");
        client_pipe
    });

    let mut request = server.receive().await.expect("the request head did not arrive");
    request.collect_body(u64::MAX).await.expect("a body that kept up was cut off");
    assert_eq!(request.body, Some(Body::Data(Bytes::from(vec![b'x'; 2000]))));

    let mut response = Message::from(soyokaze::PlainTextResponse::new("ok"));
    response.version = Version::V1_1;
    server.send(response).await.expect("the response did not send");

    let next = server.receive().await.expect("the connection did not carry on");
    assert_eq!(next.target.as_deref(), Some("/next"));
    drop(sender.await.expect("the sender panicked"));
}

/// RFC 9110 §5.5: a value may carry obs-text, which a recipient SHOULD treat
/// as opaque; RFC 9112 §5 writes it on the line as it is. What crosses the
/// connection in either direction is the octets that were set.
#[tokio::test]
async fn an_obs_text_value_crosses_a_connection_octet_for_octet() {
    let (client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);

    let mut client = dialled(client_pipe, limits());
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    let long: Vec<u8> = (0x80..=0xffu8).collect();
    let values: [&[u8]; 4] = [b"caf\xe9", b"caf\xc3\xa9", b"\xff", &long];

    let mut request = Message::request(Method::GET, "/", Version::V1_1);
    for value in values {
        request.headers.append("x-opaque", value);
    }
    client.send(request).await.expect("the request did not send");

    let received = server.receive().await.expect("the request did not arrive");
    assert_eq!(received.headers.get_all_bytes("x-opaque").collect::<Vec<_>>(), values, "the server read different octets");

    let mut response = Message::response(200, Version::V1_1);
    for value in received.headers.get_all_bytes("x-opaque") {
        response.headers.append("x-opaque", value);
    }
    server.send(response).await.expect("the response did not send");

    let answer = client.receive().await.expect("the response did not arrive");
    assert_eq!(answer.headers.get_all_bytes("x-opaque").collect::<Vec<_>>(), values, "the client read different octets");
}

#[test]
fn a_field_line_keeps_obs_text_and_writes_it_back_unchanged() {
    let (name, value) = h1::Field::parse_bytes(b"X-Opaque: \t caf\xe9\xff \t").expect("obs-text is allowed in a value");
    assert_eq!(name.as_str(), "x-opaque");
    assert_eq!(value.as_bytes(), b"caf\xe9\xff", "RFC 9112 §5.1: only the whitespace around the value goes");

    assert_eq!(h1::Field::encode("x-opaque", &value, HeaderCase::Lower).ok().as_deref(), Some(&b"x-opaque: caf\xe9\xff\r\n"[..]));
}

#[test]
fn a_value_carrying_cr_lf_or_nul_is_refused_beside_obs_text() {
    // RFC 9110 §5.5: CR, LF and NUL are invalid and dangerous, obs-text or no.
    for value in [&b"\xff\r\nx-injected: 1"[..], b"\xff\r", b"\xff\n", b"\xff\x00"] {
        assert!(h1::Field::encode("x-opaque", value, HeaderCase::Lower).is_err(), "{value:02x?} was written");
    }

    for line in [&b"x-opaque: \xff\x00"[..], b"x-opaque: \xff\r\xff"] {
        assert!(h1::Field::parse_bytes(line).is_err(), "{line:02x?} was read");
    }
}

#[test]
fn a_framing_field_that_is_not_utf_8_is_refused_rather_than_ignored() {
    // A Content-Length or Transfer-Encoding that a string view passed over
    // would leave a body framed by nothing: RFC 9112 §6.3 makes both errors.
    let mut length = Message::request(Method::POST, "/", Version::V1_1);
    length.headers.append("content-length", &b"5\xff"[..]);
    assert!(refuses_framing(&length), "RFC 9110 §8.6: Content-Length is 1*DIGIT");

    let mut coding = Message::request(Method::POST, "/", Version::V1_1);
    coding.headers.append("transfer-encoding", "chunked");
    coding.headers.append("transfer-encoding", &b"gzip\xff"[..]);
    assert!(refuses_framing(&coding), "RFC 9112 §6.3: a request whose last coding is not chunked is refused");
}

#[tokio::test]
async fn a_host_that_is_not_utf_8_is_refused() {
    // RFC 9112 §3.2: a Host that is not a valid authority gets a 400; one a
    // string view passed over would leave the request with no Host at all.
    let (mut client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    client_pipe.write_all(b"GET / HTTP/1.1\r\nHost: ex\xffample.test\r\n\r\n").await.expect("the request did not write");
    assert!(server.receive().await.is_err(), "a Host that is not an authority was accepted");
}

/// Reads from `pipe` until a whole head — through the blank line — has
/// arrived, and returns everything read so far as text.
async fn raw_head(pipe: &mut tokio::io::DuplexStream) -> String {
    let mut seen = Vec::new();
    let mut piece = [0u8; 4096];

    while !seen.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), pipe.read(&mut piece))
            .await
            .expect("the head did not arrive in time")
            .expect("the pipe failed");
        assert!(read > 0, "the pipe closed before a whole head arrived: {:?}", String::from_utf8_lossy(&seen));
        seen.extend_from_slice(&piece[..read]);
    }

    String::from_utf8(seen).expect("the head is not text")
}

/// The values of every field line called `name` in a raw head, lowercased.
fn raw_fields(head: &str, name: &str) -> Vec<String> {
    head.split("\r\n")
        .filter_map(|line| line.split_once(':'))
        .filter(|(field, _)| field.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim().to_ascii_lowercase())
        .collect()
}

/// The options a raw head's `Connection` lines list, as one list (RFC 9110
/// §7.6.1, §5.3).
fn raw_options(head: &str) -> Vec<String> {
    raw_fields(head, "connection")
        .iter()
        .flat_map(|value| value.split(',').map(|option| option.trim().to_owned()))
        .filter(|option| !option.is_empty())
        .collect()
}

/// RFC 9110 §7.8 and §15.2.2: after a 101 the connection speaks the protocol
/// the server switched to, so nothing after it is read as an HTTP/1.1
/// response, the connection carries no further request, and the octets
/// that followed the 101 go to whoever takes the transport over.
#[tokio::test]
async fn a_received_101_hands_the_connection_over() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());

    let mut request = Message::request(Method::GET, "/chat", Version::V1_1);
    request.headers.append("connection", "upgrade");
    request.headers.append("upgrade", "example/1");
    client.send(request).await.expect("the request did not send");

    server_pipe
        .write_all(b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: example/1\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
        .await
        .expect("the fixture did not write");

    let switched = client.receive().await.expect("the 101 did not arrive");
    assert_eq!(switched.status_code, Some(101));
    assert!(!client.reusable(), "a connection that switched protocols must not carry another HTTP/1.1 exchange");

    assert!(client.send(Message::request(Method::GET, "/", Version::V1_1)).await.is_err(), "no request may follow a 101 on the connection");

    let (_, buffer) = client.upgrade().expect("the transport is not handed over after a 101");
    assert!(buffer.as_slice().starts_with(b"HTTP/1.1 200 OK"), "what followed the 101 belongs to the new protocol, and must not be consumed as a response");
}

/// RFC 9110 §9.3.6: a 2xx to CONNECT turns the connection into a tunnel, so
/// what follows is tunnelled octets, never a response.
#[tokio::test]
async fn a_received_2xx_to_connect_hands_the_connection_over() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());

    client.send(Message::request(Method::CONNECT, "origin.example:443", Version::V1_1)).await.expect("the CONNECT did not send");
    server_pipe.write_all(b"HTTP/1.1 200 OK\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await.expect("the fixture did not write");

    let opened = client.receive().await.expect("the 200 did not arrive");
    assert_eq!(opened.status_code, Some(200));
    assert!(!client.reusable(), "a tunnel must never go back to a pool");

    let (_, buffer) = client.upgrade().expect("the tunnel is not handed over");
    assert!(buffer.as_slice().starts_with(b"HTTP/1.1 200 OK"), "tunnelled octets must not be read as a response");
}

/// RFC 9110 §7.8: a server that sent a 101 switches with it; octets the
/// client pipelined after the upgrade request belong to the new protocol.
#[tokio::test]
async fn a_sent_101_hands_the_connection_over() {
    let (server_pipe, mut client_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    client_pipe
        .write_all(b"GET /chat HTTP/1.1\r\nhost: a.example\r\nconnection: upgrade\r\nupgrade: example/1\r\n\r\nGET /next HTTP/1.1\r\nhost: a.example\r\n\r\n")
        .await
        .expect("the fixture did not write");

    server.receive().await.expect("the upgrade request did not arrive");

    let mut switching = Message::response(101, Version::V1_1);
    switching.headers.append("connection", "upgrade");
    switching.headers.append("upgrade", "example/1");
    server.send(switching).await.expect("the 101 did not send");

    let head = raw_head(&mut client_pipe).await;
    assert!(head.starts_with("HTTP/1.1 101 "), "{head:?}");
    assert!(!raw_options(&head).contains(&"close".to_owned()), "a 101 does not close the connection it switches: {head:?}");

    assert!(!server.reusable(), "a connection that switched protocols must not carry another HTTP/1.1 exchange");
    assert!(server.receive().await.is_err(), "octets after the switch must not be read as a request");

    let (_, buffer) = server.upgrade().expect("the transport is not handed over after a 101");
    assert!(buffer.as_slice().starts_with(b"GET /next"), "what followed the upgrade request belongs to the new protocol");
}

/// RFC 9110 §9.3.6: a server that answered CONNECT with a 2xx is a tunnel
/// from then on.
#[tokio::test]
async fn a_sent_2xx_to_connect_hands_the_connection_over() {
    let (server_pipe, mut client_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    client_pipe
        .write_all(b"CONNECT origin.example:443 HTTP/1.1\r\nhost: origin.example:443\r\n\r\nGET / HTTP/1.1\r\nhost: a.example\r\n\r\n")
        .await
        .expect("the fixture did not write");

    server.receive().await.expect("the CONNECT did not arrive");
    server.send(Message::response(200, Version::V1_1)).await.expect("the 200 did not send");

    assert!(!server.reusable());
    assert!(server.receive().await.is_err(), "tunnelled octets must not be read as a request");

    let (_, buffer) = server.upgrade().expect("the tunnel is not handed over");
    assert!(buffer.as_slice().starts_with(b"GET / HTTP/1.1"));
}

/// RFC 9112 §3.2: a client MUST send `Host` in every HTTP/1.1 request, and
/// one that cannot name the target's authority has nothing to put there.
#[tokio::test]
async fn an_http_1_1_request_is_not_sent_without_a_host() {
    let (client_pipe, _server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = H1Connection::new(client_pipe, Role::UserAgent, id(), limits());

    match client.send(Message::request(Method::GET, "/", Version::V1_1)).await {
        Err(Error::Invalid(_)) => {}
        other => panic!("an HTTP/1.1 request with no authority to name must be refused, got {other:?}"),
    }
}

/// RFC 9112 §3.2: the `Host` of a request whose target names an authority
/// is identical to that authority; RFC 9112 §3.2.2 makes the absolute
/// form's authority the one that counts.
#[tokio::test]
async fn a_request_names_the_authority_of_its_target_in_host() {
    for (method, target, caller_host, expected) in [
        (Method::GET, "http://origin.example:8080/a?b", None, "origin.example:8080"),
        (Method::GET, "http://origin.example/a", Some("other.example"), "origin.example"),
        (Method::CONNECT, "origin.example:443", None, "origin.example:443"),
    ] {
        let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
        let mut client = H1Connection::new(client_pipe, Role::UserAgent, id(), limits());

        let mut request = Message::request(method, target, Version::V1_1);
        if let Some(host) = caller_host {
            request.headers.append("host", host);
        }
        client.send(request).await.unwrap_or_else(|error| panic!("{method} {target} did not send: {error}"));

        let head = raw_head(&mut server_pipe).await;
        assert_eq!(raw_fields(&head, "host"), vec![expected.to_owned()], "{method} {target}: {head:?}");
    }
}

/// RFC 9112 §3.2 asks `Host` of HTTP/1.1 only: an HTTP/1.0 request may go
/// without one.
#[tokio::test]
async fn an_http_1_0_request_may_be_sent_without_a_host() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = H1Connection::new(client_pipe, Role::UserAgent, id(), limits()).with_version(Version::V1_0);

    client.send(Message::request(Method::GET, "/", Version::V1_0)).await.expect("an HTTP/1.0 request needs no Host");
    let head = raw_head(&mut server_pipe).await;
    assert!(head.starts_with("GET / HTTP/1.0\r\n"), "{head:?}");
}

/// RFC 9112 §3.2: a client MUST NOT send more than one `Host`.
#[tokio::test]
async fn a_request_with_two_hosts_is_not_sent() {
    let (client_pipe, _server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());

    let mut request = Message::request(Method::GET, "/", Version::V1_1);
    request.headers.append("host", "a.example");
    request.headers.append("host", "b.example");
    assert!(client.send(request).await.is_err(), "a request carrying two Hosts must not be sent");
}

/// RFC 9112 §9.6: a server that is going to close after its response
/// SHOULD send `close` in it — also when the response already lists other
/// connection options.
#[tokio::test]
async fn a_closing_response_announces_close_beside_the_options_it_lists() {
    let (server_pipe, mut client_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    client_pipe.write_all(b"GET / HTTP/1.1\r\nhost: a.example\r\nconnection: close\r\n\r\n").await.expect("the fixture did not write");
    server.receive().await.expect("the request did not arrive");

    let mut response = Message::response(200, Version::V1_1);
    response.headers.append("connection", "x-trace");
    response.headers.append("x-trace", "1");
    server.send(response).await.expect("the response did not send");

    let head = raw_head(&mut client_pipe).await;
    let options = raw_options(&head);
    assert!(options.contains(&"close".to_owned()), "a response the server closes after must say close: {head:?}");
    assert!(options.contains(&"x-trace".to_owned()), "the handler's own option must stay listed: {head:?}");
}

/// RFC 9112 §9.6: a server that received `close` MUST NOT process any
/// further request on the connection, a pipelined one included.
#[tokio::test]
async fn a_request_after_close_is_not_processed() {
    let (server_pipe, mut client_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    client_pipe
        .write_all(b"GET /first HTTP/1.1\r\nhost: a.example\r\nconnection: close\r\n\r\nGET /second HTTP/1.1\r\nhost: a.example\r\n\r\n")
        .await
        .expect("the fixture did not write");

    let first = server.receive().await.expect("the first request did not arrive");
    assert_eq!(first.target.as_deref(), Some("/first"));

    assert!(server.receive().await.is_err(), "a request pipelined after close must not be read before the answer");

    server.send(Message::response(204, Version::V1_1)).await.expect("the answer did not send");
    assert!(server.receive().await.is_err(), "a request pipelined after close must not be read after the answer either");
}

/// RFC 9110 §8.6: a user agent SHOULD send `Content-Length` in a request
/// whose method gives content a meaning, though it carries none, and
/// SHOULD NOT send it when the method anticipates no content.
#[tokio::test]
async fn an_empty_request_says_content_length_only_where_its_method_anticipates_content() {
    for (method, expected) in
        [(Method::POST, Some("0")), (Method::PUT, Some("0")), (Method::PATCH, Some("0")), (Method::GET, None), (Method::DELETE, None), (Method::OPTIONS, None)]
    {
        let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
        let mut client = dialled(client_pipe, limits());

        client.send(Message::request(method, "/", Version::V1_1)).await.unwrap_or_else(|error| panic!("{method} did not send: {error}"));

        let head = raw_head(&mut server_pipe).await;
        let lengths = raw_fields(&head, "content-length");
        assert_eq!(lengths.first().map(String::as_str), expected, "{method}: {head:?}");
        assert!(raw_fields(&head, "transfer-encoding").is_empty(), "{method}: {head:?}");
    }
}

/// RFC 9112 §3.2.3 and §3.2.4, RFC 9110 §9.3.6: the authority form is for
/// CONNECT alone, the asterisk form for OPTIONS alone, and CONNECT takes
/// nothing but the authority form.
#[test]
fn a_request_line_is_not_written_with_a_target_its_method_cannot_use() {
    for (method, target) in [
        (Method::CONNECT, "/"),
        (Method::CONNECT, "http://origin.example/"),
        (Method::GET, "origin.example:443"),
        (Method::GET, "*"),
        (Method::POST, "*"),
        (Method::GET, "not-a-target"),
    ] {
        let message = Message::request(method, target, Version::V1_1);
        assert!(h1::StartLine::encode(&message).is_err(), "{method} {target} must not be written");
    }

    for (method, target) in [(Method::CONNECT, "origin.example:443"), (Method::OPTIONS, "*"), (Method::GET, "/a?b"), (Method::GET, "http://origin.example/a")] {
        let message = Message::request(method, target, Version::V1_1);
        assert!(h1::StartLine::encode(&message).is_ok(), "{method} {target} must be written");
    }
}

/// RFC 9112 §3.2.1 with RFC 3986 §3.3 and §3.4: an origin-form target is an
/// absolute path of `pchar` segments and an optional query, each `%` the
/// start of two hex digits, and no fragment.
#[test]
fn an_origin_form_target_holds_to_the_uri_grammar() {
    for target in ["/", "/a/b", "/a%20b", "/a;p=1/b", "/~user/x.y_z-1", "/a:b@c", "/!$&'()*+,;=", "/a?", "/a?b=c&d=e", "/a?b/c?d", "/a?%zz"] {
        assert!(h1::TargetForm::is_origin(target), "{target:?} is origin-form");
    }

    for target in ["", "a", "/a#b", "/a?b#c", "/a\"b", "/a<b", "/a>b", "/a%2", "/a%zz", "/a%", "/a b", "/a\\b", "/a{b", "/a`b"] {
        assert!(!h1::TargetForm::is_origin(target), "{target:?} is not origin-form");
    }
}

/// RFC 9112 §3: a server SHOULD answer an invalid request-target with 400.
#[tokio::test]
async fn a_malformed_origin_form_target_is_answered_with_400() {
    for target in ["/a#b", "/a\"b", "/a<b>", "/a%zz", "/a\\..\\b"] {
        let (server_pipe, mut client_pipe) = tokio::io::duplex(64 * 1024);
        let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

        client_pipe.write_all(format!("GET {target} HTTP/1.1\r\nhost: a.example\r\n\r\n").as_bytes()).await.expect("the fixture did not write");

        assert!(server.receive().await.is_err(), "{target:?} must be refused");
        let head = raw_head(&mut client_pipe).await;
        assert!(head.starts_with("HTTP/1.1 400 "), "{target:?}: {head:?}");
    }
}

/// The octets browsers leave unencoded in a path and a query are taken, so
/// that the requests they send are not refused.
#[tokio::test]
async fn a_target_as_browsers_send_it_is_received() {
    let target = "/list[1]|x^y?filter[name]=a|b&q={c}";
    let (server_pipe, mut client_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    client_pipe.write_all(format!("GET {target} HTTP/1.1\r\nhost: a.example\r\n\r\n").as_bytes()).await.expect("the fixture did not write");

    let request = server.receive().await.expect("the request was refused");
    assert_eq!(request.target.as_deref(), Some(target));
}

/// RFC 9110 §15.3.6: a server MUST NOT generate content in a 205; over
/// HTTP/1.1 it says so with `Content-Length: 0`.
#[tokio::test]
async fn a_205_goes_out_without_content() {
    let (server_pipe, mut client_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    client_pipe.write_all(b"POST /form HTTP/1.1\r\nhost: a.example\r\ncontent-length: 0\r\n\r\n").await.expect("the fixture did not write");
    server.receive().await.expect("the request did not arrive");

    let mut response = Message::response(205, Version::V1_1);
    response.body = Some(Body::Text("ignored".to_owned()));
    server.send(response).await.expect("the 205 did not send");
    server.close().await;

    let mut wire = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(5), client_pipe.read_to_end(&mut wire))
        .await
        .expect("the response did not end in time")
        .expect("the pipe failed");
    let wire = String::from_utf8(wire).expect("the response is not text");

    let (head, content) = wire.split_once("\r\n\r\n").expect("no whole head arrived");
    assert!(head.starts_with("HTTP/1.1 205 "), "{head:?}");
    assert_eq!(raw_fields(head, "content-length"), vec!["0".to_owned()], "{head:?}");
    assert_eq!(content, "", "a 205 carries no content");
}

/// RFC 9110 §15.3.6, through the shared finalizer every version runs: a
/// 205 loses whatever content and framing a handler gave it.
#[test]
fn a_finalized_205_carries_no_content() {
    let mut response = Message::response(205, Version::V2_0);
    response.body = Some(Body::Text("ignored".to_owned()));
    response.headers.append("content-length", "7");

    soyokaze::finalizer::ResponseFinalizer::new(None).finalize(Role::Origin, false, &mut response);

    assert!(response.body.is_none());
    assert!(!response.headers.contains("content-length"));
}

/// RFC 9110 §7.7: a proxy MUST NOT transform content marked
/// `no-transform`, and §12.5.3 makes `Accept-Encoding` the user agent's to
/// send. A connection forwarding as a proxy adds no `Accept-Encoding` and
/// hands a coded response on as it came.
#[tokio::test]
async fn a_proxy_neither_asks_for_nor_undoes_a_content_coding() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut proxy =
        H1Connection::new(client_pipe, Role::Proxy, id(), limits()).with_request_finalizer(soyokaze::finalizer::RequestFinalizer::new(Some("origin.example")));

    proxy.send(Message::request(Method::GET, "/", Version::V1_1)).await.expect("the request did not send");
    let head = raw_head(&mut server_pipe).await;
    assert!(raw_fields(&head, "accept-encoding").is_empty(), "a proxy must not ask for a coding its client did not: {head:?}");
    assert_eq!(raw_fields(&head, "host"), vec!["origin.example".to_owned()], "{head:?}");

    let coded = Compression::Gzip.encode(b"hello").expect("the fixture did not encode");
    let mut response =
        format!("HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncache-control: no-transform\r\ncontent-length: {}\r\n\r\n", coded.len()).into_bytes();
    response.extend_from_slice(&coded);
    server_pipe.write_all(&response).await.expect("the fixture did not write");

    let received = proxy.receive().await.expect("the response did not arrive");
    assert_eq!(received.headers.get("content-encoding"), Some("gzip"));
    assert_eq!(received.body, Some(Body::Data(coded)), "a proxy must hand the content on as the origin coded it");
}

/// A user agent, by contrast, asks for the codings it can undo and undoes
/// them (RFC 9110 §12.5.3, §8.4).
#[tokio::test]
async fn a_user_agent_asks_for_and_undoes_a_content_coding() {
    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());

    client.send(Message::request(Method::GET, "/", Version::V1_1)).await.expect("the request did not send");
    let head = raw_head(&mut server_pipe).await;
    assert!(!raw_fields(&head, "accept-encoding").is_empty(), "{head:?}");

    let coded = Compression::Gzip.encode(b"hello").expect("the fixture did not encode");
    let mut response = format!("HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n", coded.len()).into_bytes();
    response.extend_from_slice(&coded);
    server_pipe.write_all(&response).await.expect("the fixture did not write");

    let mut received = client.receive().await.expect("the response did not arrive");
    let body = received.body.take().expect("no body").into_bytes().await.expect("the body did not decode");
    assert_eq!(&body[..], b"hello");
}

/// A user agent whose connection negotiates no codings
/// (`Limits::content_codings` off) asks for none, leaves an
/// `Accept-Encoding` the caller wrote as it is, and hands every response over
/// as it was sent.
#[tokio::test]
async fn a_user_agent_that_negotiates_no_codings_neither_asks_nor_decodes() {
    let off = Limits { content_codings: false, ..limits() };
    let coded = Compression::Gzip.encode(b"hello").expect("the fixture did not encode");
    let mut wire = format!("HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n", coded.len()).into_bytes();
    wire.extend_from_slice(&coded);

    for chosen in [None, Some("gzip")] {
        let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
        let mut client = dialled(client_pipe, off);

        let mut request = Message::request(Method::GET, "/", Version::V1_1);
        if let Some(chosen) = chosen {
            request.headers.append("accept-encoding", chosen);
        }
        client.send(request).await.expect("the request did not send");

        let head = raw_head(&mut server_pipe).await;
        let expected: Vec<String> = chosen.into_iter().map(str::to_owned).collect();
        assert_eq!(raw_fields(&head, "accept-encoding"), expected, "{head:?}");

        server_pipe.write_all(&wire).await.expect("the fixture did not write");

        let received = client.receive().await.expect("the response did not arrive");
        assert_eq!(received.headers.get("content-encoding"), Some("gzip"));
        assert_eq!(received.body, Some(Body::Data(coded.clone())), "the content is handed over as it was coded");
    }
}

#[test]
fn a_request_finalizer_adds_accept_encoding_only_when_codings_are_negotiated() {
    let finalizer = soyokaze::finalizer::RequestFinalizer::new(Some("example.test"));

    let mut on = Message::request(Method::GET, "/", Version::V1_1);
    finalizer.finalize_with(Role::UserAgent, true, &mut on);
    assert_eq!(on.headers.get("accept-encoding"), Some(Compression::ACCEPTED));

    let mut off = Message::request(Method::GET, "/", Version::V1_1);
    finalizer.finalize_with(Role::UserAgent, false, &mut off);
    assert!(!off.headers.contains("accept-encoding"));
    assert_eq!(off.headers.get("host"), Some("example.test"), "Host is owed either way");
}

/// RFC 9112 §3.2.2: an absolute-form request's Host is the target's
/// authority, whatever Host the caller set; a target with no authority to
/// take (empty, or with userinfo, which RFC 9110 §4.2.4 forbids a sender to
/// generate) is not sent.
#[tokio::test]
async fn an_absolute_target_sets_host_and_one_without_an_authority_is_refused() {
    use soyokaze::versions::h1::Routing;
    let mut message = soyokaze::Message::request(soyokaze::Method::GET, "http://example.com:8080/x", soyokaze::Version::V1_1);
    message.headers.append("host", "stale.example");
    Routing::address(&mut message).unwrap();
    assert_eq!(message.headers.get_all("host").collect::<Vec<_>>(), ["example.com:8080"]);

    let mut userinfo = soyokaze::Message::request(soyokaze::Method::GET, "http://user:pass@example.com/x", soyokaze::Version::V1_1);
    userinfo.headers.append("host", "stale.example");
    assert!(matches!(Routing::address(&mut userinfo), Err(soyokaze::Error::Invalid(_))));

    let mut empty = soyokaze::Message::request(soyokaze::Method::GET, "http:///x", soyokaze::Version::V1_1);
    empty.headers.append("host", "stale.example");
    assert!(matches!(Routing::address(&mut empty), Err(soyokaze::Error::Invalid(_))));
}

/// A ceiling on a line or on field lines excludes the final CRLF.
/// Its two octets can arrive in separate reads (RFC 9112 §2.1, §7.1).
#[tokio::test]
async fn splitting_a_terminator_at_the_limit_preserves_the_message() {
    let head = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n";
    let chunks = b"1;key=v\r\nx\r\n0\r\nX-End: yes\r\n\r\n";
    let wire = [&head[..], &chunks[..]].concat();
    let line = b"POST / HTTP/1.1".len();
    let exact = Limits { max_start_line_size: line as u32, max_headers_size: (head.len() - line - 4) as u64, max_chunk_header_size: 7, ..limits() };
    for split in 0..=wire.len() {
        let mut buffer = Buffer::new();
        buffer.as_bytes_mut().extend_from_slice(&wire[..split]);
        let mut input = h1::H1Input { buffer, reader: &wire[split..] };
        let size = h1::Line::end(&mut input.buffer, &mut input.reader, line, 0.0).await.unwrap_or_else(|err| panic!("start line at {split}: {err}"));
        assert_eq!(size, line);
        input.buffer.consume(size + 2);
        input.header_block(&exact.into()).await.unwrap_or_else(|err| panic!("fields at {split}: {err}"));
        let mut budget = chunks.len() as u64;
        let (body, trailers) = input.whole(BodyLength::Chunked, &mut budget, &exact.into()).await.unwrap_or_else(|err| panic!("chunks at {split}: {err}"));
        assert_eq!(body.unwrap(), &b"x"[..]);
        assert_eq!(trailers.unwrap().get("x-end"), Some("yes"));
        assert_eq!(budget, 0);
    }
}

#[tokio::test]
async fn a_reused_buffer_respects_the_read_chunk_size() {
    let mut buffer = Buffer::with_chunk_size(32);
    buffer.as_bytes_mut().reserve(1 << 16);
    let mut source = &[42u8; 512][..];
    let mut read = 0;
    while buffer.fill(&mut source, 0.0).await.unwrap() {
        assert!(buffer.len() - read <= 32, "one read returned {} octets", buffer.len() - read);
        read = buffer.len();
    }
    assert_eq!(read, 512);
}

#[tokio::test(start_paused = true)]
async fn a_body_deadline_interrupts_a_wait_for_the_trailers() {
    use soyokaze::body::{BodyFeed, BodySignal};
    use std::time::Duration;
    let (mut writer, reader) = tokio::io::duplex(128);
    writer.write_all(b"0\r\nX-End: ").await.unwrap();
    let mut input = h1::H1Input { reader, buffer: Buffer::new() };
    let signal = BodySignal::new();
    let (feed, mut body) = BodyFeed::channel(soyokaze::StreamID(0), signal.clone(), None);
    body.deadline(Some((tokio::time::Instant::now() + Duration::from_secs(1)).into_std()));
    let reading = input.feed(&feed, signal, BodyLength::Chunked, 128, Limits { read_timeout: 0.0, ..limits() }.into());
    let wait = async { tokio::join!(reading, body.next()) };
    let (usable, result) = tokio::time::timeout(Duration::from_secs(2), wait).await.unwrap();
    assert!(matches!(result, Some(Err(Error::Timeout(_)))));
    assert!(!usable.unwrap());
}

/// RFC 9112 §6 and §9.3: octets of one message are never the start of the
/// next. A receive dropped part way through a message has consumed some of
/// it, so what is left must not be read as a request.
#[tokio::test]
async fn a_receive_dropped_part_way_does_not_read_the_rest_as_a_request() {
    let smuggled = b"GET /smuggled HTTP/1.1\r\nHost: example.test\r\n\r\n";

    // Cut off in the body, and in the field section.
    for (first, rest) in [
        (format!("POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: {}\r\n\r\n", smuggled.len()), &smuggled[..]),
        ("GET / HTTP/1.1\r\n".to_owned(), &smuggled[..]),
    ] {
        let (mut client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);
        let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

        client_pipe.write_all(first.as_bytes()).await.expect("the fixture did not write");
        let cut = tokio::time::timeout(std::time::Duration::from_millis(50), server.receive()).await;
        assert!(cut.is_err(), "the message is not whole, so the receive must still wait");
        assert!(!server.reusable(), "a connection part way through a message carries no other exchange: {first:?}");

        client_pipe.write_all(rest).await.expect("the fixture did not write");
        let next = server.receive().await;
        assert!(matches!(next, Err(Error::Closed)), "the rest of a message was read as the next one: {next:?}");
    }
}

/// A receive dropped while nothing of a message was consumed loses nothing:
/// the next one reads the message whole.
#[tokio::test]
async fn a_receive_dropped_before_a_message_begins_can_be_repeated() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());

    for part in [&b""[..], b"GET /wh"] {
        client_pipe.write_all(part).await.expect("the fixture did not write");
        assert!(tokio::time::timeout(std::time::Duration::from_millis(20), server.receive()).await.is_err());
        assert!(server.reusable());
    }

    client_pipe.write_all(b"ole HTTP/1.1\r\nHost: example.test\r\n\r\n").await.expect("the fixture did not write");
    let request = server.receive().await.expect("the request was lost with the receive that was dropped");
    assert_eq!(request.target.as_deref(), Some("/whole"));
}

/// `Limits::write_timeout` is how long one write may wait for the peer to
/// accept more octets, so a peer that goes on accepting them is sent the whole
/// body however long that takes, and one that stops is given up on.
#[tokio::test]
async fn a_large_body_goes_out_whole_to_a_peer_that_keeps_reading() {
    let limits = Limits { write_timeout: 0.3, ..limits() };
    let request = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let body = Bytes::from(vec![b'x'; 512 * 1024]);

    let (mut client_pipe, server_pipe) = tokio::io::duplex(16 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits);
    client_pipe.write_all(request).await.expect("the fixture did not write");
    server.receive().await.expect("the request did not arrive");

    let reader = tokio::spawn(async move {
        let mut received = 0;
        let mut room = vec![0; 16 * 1024];
        while let Ok(count @ 1..) = client_pipe.read(&mut room).await {
            received += count;
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        received
    });

    let start = std::time::Instant::now();
    let mut response = Message::response(200, Version::V1_1);
    response.body = Some(Body::Data(body.clone()));
    server.send(response).await.expect("a peer that kept reading was cut off");
    assert!(start.elapsed() > std::time::Duration::from_millis(300), "the fixture read too fast to show anything");
    drop(server);
    assert!(reader.await.expect("the reader failed") > body.len());

    let (mut client_pipe, server_pipe) = tokio::io::duplex(16 * 1024);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits);
    client_pipe.write_all(request).await.expect("the fixture did not write");
    server.receive().await.expect("the request did not arrive");

    let mut response = Message::response(200, Version::V1_1);
    response.body = Some(Body::Data(body));
    assert!(matches!(server.send(response).await, Err(Error::Timeout(_))), "a peer that reads nothing must be given up on");
}

/// A transport that records when it is dropped, and whose shutdown, asked to,
/// never finishes, as TLS's does while the peer leaves no room for the
/// `close_notify`.
struct Watched {
    pipe: tokio::io::DuplexStream,
    stuck: bool,
    dropped: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for Watched {
    fn drop(&mut self) {
        self.dropped.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

impl tokio::io::AsyncRead for Watched {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        room: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.pipe).poll_read(context, room)
    }
}

impl tokio::io::AsyncWrite for Watched {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>, data: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.pipe).poll_write(context, data)
    }

    fn poll_flush(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.pipe).poll_flush(context)
    }

    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        match self.stuck {
            true => std::task::Poll::Pending,
            false => std::pin::Pin::new(&mut self.pipe).poll_shutdown(context),
        }
    }
}

/// A peer that takes nothing cannot hold a connection that is closing past
/// `Limits::write_timeout`.
#[tokio::test]
async fn closing_does_not_wait_forever_for_the_peer() {
    let (_client_pipe, pipe) = tokio::io::duplex(1024);
    let mut server =
        H1Connection::new(Watched { pipe, stuck: true, dropped: Default::default() }, Role::Origin, id(), Limits { write_timeout: 0.1, ..limits() });

    tokio::time::timeout(std::time::Duration::from_secs(2), server.close()).await.expect("the close waited on a peer that takes nothing");
}

/// A body whose reader has let go is read past for `Limits::read_timeout` in
/// all, not per read: a peer that trickles octets cannot keep the transport
/// open after the connection has gone.
#[tokio::test]
async fn a_body_nobody_reads_does_not_outlive_its_deadline() {
    let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (mut client_pipe, pipe) = tokio::io::duplex(64 * 1024);
    let mut server = H1Connection::new(Watched { pipe, stuck: false, dropped: dropped.clone() }, Role::Origin, id(), Limits { read_timeout: 0.3, ..limits() });

    client_pipe.write_all(b"POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: 1000000\r\n\r\n").await.expect("the fixture did not write");
    drop(server.receive().await.expect("the request did not arrive"));
    server.close().await;
    drop(server);

    let start = std::time::Instant::now();
    while !dropped.load(std::sync::atomic::Ordering::SeqCst) {
        assert!(start.elapsed() < std::time::Duration::from_secs(3), "a trickling peer kept the transport open");
        let _ = client_pipe.write_all(b"x").await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// RFC 9112 §9.3: the connection persists past a request whose content the
/// server did not want, once all of that content has been read past.
#[tokio::test]
async fn a_short_body_nobody_reads_leaves_the_connection_usable() {
    for framing in ["Content-Length: 100000", "Transfer-Encoding: chunked"] {
        let (mut client_pipe, server_pipe) = tokio::io::duplex(1 << 20);
        let mut server = H1Connection::new(server_pipe, Role::Origin, id(), Limits { inline_body_size: 80_000, ..limits() });

        client_pipe.write_all(format!("POST / HTTP/1.1\r\nHost: example.test\r\n{framing}\r\n\r\n").as_bytes()).await.expect("the fixture did not write");
        let mut request = server.receive().await.expect("the request did not arrive");

        let (first, second) = (vec![b'x'; 40_000], vec![b'x'; 60_000]);
        let part = |data: &[u8]| if framing.starts_with('T') { h1::Chunk::encode(data) } else { data.to_vec() };
        client_pipe.write_all(&part(&first)).await.expect("the fixture did not write");
        request.next_body_piece().await.expect("the body failed").expect("the body ended early");
        drop(request);
        server.send(Message::response(200, Version::V1_1)).await.expect("the response did not send");

        client_pipe.write_all(&part(&second)).await.expect("the fixture did not write");
        if framing.starts_with('T') {
            client_pipe.write_all(b"0\r\nx-checksum: 1\r\n\r\n").await.expect("the fixture did not write");
        }
        client_pipe.write_all(b"GET /next HTTP/1.1\r\nHost: example.test\r\n\r\n").await.expect("the fixture did not write");

        let next = server.receive().await.expect("the next request was not read");
        assert_eq!(next.target.as_deref(), Some("/next"), "{framing}");
    }
}

/// RFC 9931 §8: "proxy servers MUST close the underlying connection when
/// rejecting a CONNECT request without processing any further requests on
/// that connection. This requirement applies whether or not the request
/// includes a "close" connection option."
#[tokio::test]
async fn a_rejected_connect_closes_the_connection() {
    for status_code in [403, 407, 501] {
        let (mut server, mut peer) = answering(b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\nGET /payload HTTP/1.1\r\nHost: a.test\r\n\r\n").await;

        // An interim response decides nothing.
        server.send(Message::response(103, Version::V1_1)).await.expect("the interim response did not send");
        assert!(server.reusable());

        server.send(Message::response(status_code, Version::V1_1)).await.expect("the refusal did not send");
        assert!(!server.reusable(), "the connection outlived a {status_code} to CONNECT");
        assert!(matches!(server.receive().await, Err(Error::Closed)), "what followed a refused CONNECT was read as a request");

        // RFC 9112 §9.6: the last response says so.
        drop(server);
        let mut wire = String::new();
        peer.read_to_string(&mut wire).await.expect("the wire did not read");
        let (_, refusal) = wire.split_once("\r\n\r\n").expect("the interim response is not on the wire");
        assert!(raw_options(refusal).contains(&"close".to_owned()), "{wire:?}");
    }
}

/// RFC 9112 §9.2: "If a client receives data on a connection that doesn't
/// have outstanding requests, the client MUST NOT consider that data to be a
/// valid response", and CRLFs alone can be discarded.
#[tokio::test]
async fn a_response_nothing_asked_for_does_not_answer_the_next_request() {
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());
    ask(&mut client, Method::GET).await;
    server_pipe.write_all(&[&ok[..], b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nevil"].concat()).await.expect("the fixture did not write");
    client.receive().await.expect("the response did not arrive");

    let second = client.send(Message::request(Method::GET, "/", Version::V1_1)).await;
    assert!(matches!(second, Err(Error::Closed)), "a request went out to be answered by octets sent before it: {second:?}");
    assert!(!client.reusable());

    let (client_pipe, mut server_pipe) = tokio::io::duplex(64 * 1024);
    let mut client = dialled(client_pipe, limits());
    ask(&mut client, Method::GET).await;
    server_pipe.write_all(&[&ok[..], b"\r\n\r\n"].concat()).await.expect("the fixture did not write");
    client.receive().await.expect("the response did not arrive");

    ask(&mut client, Method::GET).await;
    server_pipe.write_all(ok).await.expect("the fixture did not write");
    client.receive().await.expect("blank lines between responses were not discarded");
}

/// RFC 9112 §6.3: a peer told a length reads that many octets as the body, so
/// nothing else may be written after a message that was cut off inside it.
#[tokio::test]
async fn nothing_follows_a_response_that_was_cut_off() {
    let (mut client_pipe, server_pipe) = tokio::io::duplex(256);
    let mut server = H1Connection::new(server_pipe, Role::Origin, id(), Limits { send_timeout: 0.1, ..limits() });
    client_pipe.write_all(b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n").await.expect("the fixture did not write");
    server.receive().await.expect("the request did not arrive");

    let mut response = Message::response(200, Version::V1_1);
    response.body = Some(Body::Data(Bytes::from(vec![b'a'; 1000])));
    assert!(matches!(server.send(response).await, Err(Error::Timeout(_))));

    let reader = tokio::spawn(async move {
        let mut wire = Vec::new();
        client_pipe.read_to_end(&mut wire).await.expect("the wire did not read");
        wire
    });
    let second = server.send(Message::response(500, Version::V1_1)).await;
    assert!(matches!(second, Err(Error::Closed)), "{second:?}");
    drop(server);

    let wire = reader.await.expect("the reader failed");
    assert!(!wire.windows(4).any(|octets| octets == b" 500"), "a second response went out inside the first");
}

/// RFC 9110 §4.2.1 and RFC 3986 §3: what follows the authority of an
/// absolute-form target is the same path and query an origin-form target
/// carries, and neither holds a fragment, a `\` in the path, or a `%` that
/// begins no escape (RFC 9112 §3.2.2, §3).
#[tokio::test]
async fn an_absolute_form_target_is_held_to_the_path_grammar() {
    for (target, valid) in [
        ("", true),
        ("/", true),
        ("?a=1", true),
        ("/a%20b?c[]={d}", true),
        ("/a#b", false),
        ("#b", false),
        ("?a#b", false),
        ("/a\\..\\b", false),
        ("/%zz", false),
    ] {
        let target = format!("http://example.test{target}");
        let (mut client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);
        let mut server = H1Connection::new(server_pipe, Role::Origin, id(), limits());
        client_pipe.write_all(format!("GET {target} HTTP/1.1\r\nHost: example.test\r\n\r\n").as_bytes()).await.expect("the fixture did not write");

        assert_eq!(server.receive().await.is_ok(), valid, "{target:?}");
        if !valid {
            assert!(raw_head(&mut client_pipe).await.starts_with("HTTP/1.1 400 "), "RFC 9112 §3: an invalid target is answered with 400: {target:?}");
        }
    }
}

/// A connection over a boxed transport, as a tunnel takes it over.
fn any(pipe: tokio::io::DuplexStream, role: Role) -> AnyConnection {
    AnyConnection::H1(H1Connection::new(Box::new(pipe) as Box<dyn Transport>, role, id(), limits()))
}

/// RFC 9110 §15.2: "A client MUST be able to parse one or more 1xx responses
/// received prior to a final response, even if the client does not expect
/// one." §7.8: only a 101 switches, whatever version the answer names.
#[tokio::test]
async fn a_tunnel_opens_on_a_101_alone_after_any_interim_responses() {
    let switching = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: example\r\n\r\n";
    let hints = "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n";

    for (answer, opens) in [
        (switching.to_owned(), true),
        (format!("HTTP/1.1 100 Continue\r\n\r\n{hints}{switching}"), true),
        (format!("{}{switching}", hints.repeat(1000)), false),
        ("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n".to_owned(), false),
        ("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_owned(), false),
    ] {
        let (client_pipe, mut server_pipe) = tokio::io::duplex(1 << 20);
        server_pipe.write_all(answer.as_bytes()).await.expect("the fixture did not write");

        let request = Tunnel::request("example", "example.test", "/", Version::V1_1).expect("the request was refused");
        let opened = any(client_pipe, Role::UserAgent).open_tunnel(request, 1.0).await;
        assert_eq!(opened.is_ok(), opens, "{:?}", answer.lines().next());
    }
}

/// RFC 9110 §7.8: the new protocol begins once the request message has been
/// received in full, so the body of an upgrade request, read or not, is
/// finished with before the 101, and the octets after it are the tunnel's.
#[tokio::test]
async fn a_tunnel_begins_where_the_body_of_its_request_ends() {
    for read in [true, false] {
        let (mut client_pipe, server_pipe) = tokio::io::duplex(1 << 20);
        let mut connection = any(server_pipe, Role::Origin);

        client_pipe
            .write_all(b"GET / HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: example\r\nContent-Length: 70000\r\n\r\n")
            .await
            .expect("the fixture did not write");
        let mut request = connection.receive().await.expect("the request did not arrive");
        client_pipe.write_all(&[&[b'x'; 70_000][..], b"tunnelled"].concat()).await.expect("the fixture did not write");
        if read {
            request.collect_body(u64::MAX).await.expect("the body did not arrive");
        } else {
            request.next_body_piece().await.expect("the body failed");
        }

        let response = Tunnel::response(&request).expect("the request asks for no tunnel");
        let (mut transport, buffered) = connection.accept_tunnel(&mut request, response).await.expect("the tunnel was not handed over");

        let mut octets = buffered.map(|buffer| buffer.as_slice().to_vec()).unwrap_or_default();
        while octets.len() < b"tunnelled".len() {
            transport.read_buf(&mut octets).await.expect("the tunnel did not read");
        }
        assert_eq!(octets, b"tunnelled");
    }
}

// ------------------------------------------------------------ staged close

/// Reads what is left on `stream` slowly, in small pieces, and says how much
/// came before the connection ended, and how it ended.
async fn read_slowly(stream: &mut tokio::net::TcpStream) -> (usize, std::io::Result<()>) {
    let (mut received, mut piece) = (0, vec![0u8; 16 * 1024]);
    loop {
        match stream.read(&mut piece).await {
            Ok(0) => return (received, Ok(())),
            Ok(read) => received += read,
            Err(error) => return (received, Err(error)),
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
}

/// RFC 9112 §9.6: a server that closes while the client still sends would
/// draw a reset, which takes what the client has not read yet with it; so it
/// closes its own side, reads on until the client closes, and only then
/// closes in full.
#[tokio::test(flavor = "multi_thread")]
async fn a_response_survives_a_request_body_nobody_read() {
    const LENGTH: usize = 3_000_000;
    async fn ignoring(_request: soyokaze::Request) -> soyokaze::Response {
        soyokaze::PlainTextResponse::new("r".repeat(LENGTH))
    }
    let handle = soyokaze::Server::default().serve(ignoring, &[soyokaze::Port::TCP(0)]).await.expect("no server");
    let mut stream = tokio::net::TcpStream::connect(handle.address().expect("no address")).await.expect("no connection");

    let body = vec![b'a'; 300_000];
    stream.write_all(format!("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes()).await.expect("no head");
    stream.write_all(&body).await.expect("no body");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let (received, ended) = read_slowly(&mut stream).await;
    assert!(ended.is_ok() && received > LENGTH, "{received} octets came, and then {ended:?}");
    handle.close(None).await;
}

/// The same for a request the server refuses while it is still arriving.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_is_not_lost_to_a_reset() {
    let config = soyokaze::ServerConfig {
        limits: soyokaze::ServerLimits { message: Limits { max_message_body_size: 1000, ..limits() }, ..Default::default() },
        ..Default::default()
    };
    async fn never(_request: soyokaze::Request) -> soyokaze::Response {
        soyokaze::Response::new(200)
    }
    let handle = soyokaze::Server::new(config).serve(never, &[soyokaze::Port::TCP(0)]).await.expect("no server");
    let mut stream = tokio::net::TcpStream::connect(handle.address().expect("no address")).await.expect("no connection");

    stream.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4000000\r\n\r\n").await.expect("no head");
    for _ in 0..40 {
        stream.write_all(&[b'a'; 100_000]).await.expect("the connection was reset while the body was going out");
    }
    let mut response = String::new();
    stream.read_to_string(&mut response).await.expect("the response was lost");
    assert!(response.starts_with("HTTP/1.1 413"), "{response}");
}

/// A connection whose client sent nothing more is closed at once: lingering
/// would only hold its place.
#[tokio::test]
async fn closing_with_everything_read_does_not_linger() {
    let (mut client, server) = tokio::io::duplex(4096);
    let mut server = H1Connection::new(server, Role::Origin, id(), limits());
    client.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").await.expect("write");
    server.receive().await.expect("receive");
    server.send(Message::response(200, Version::V1_1)).await.expect("send");

    let started = std::time::Instant::now();
    server.close().await;
    assert!(started.elapsed() < std::time::Duration::from_millis(500), "closed after {:?}", started.elapsed());
}

/// RFC 9112 §9.6: a client closes once it has read the response that says
/// `close`, so with two requests received it goes on the second response.
#[tokio::test]
async fn close_is_announced_on_the_last_response_of_a_pipeline() {
    let (mut client, server) = tokio::io::duplex(4096);
    let mut server = H1Connection::new(server, Role::Origin, id(), limits());
    client.write_all(b"GET /1 HTTP/1.1\r\nHost: a\r\n\r\nGET /2 HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").await.expect("write");
    server.receive().await.expect("first");
    server.receive().await.expect("second");
    server.send(Message::response(200, Version::V1_1)).await.expect("send");
    server.send(Message::response(201, Version::V1_1)).await.expect("send");
    drop(server);

    let mut received = String::new();
    client.read_to_string(&mut received).await.expect("read");
    let (first, second) = received.split_once("\r\n\r\n").expect("two responses");
    assert!(!first.to_lowercase().contains("connection: close"), "{first}");
    assert!(second.to_lowercase().contains("connection: close"), "{second}");
}

/// RFC 9110 §15.2: "A server MUST NOT send a 1xx response to an HTTP/1.0
/// client." The connection still carries the final response.
#[tokio::test]
async fn an_http_1_0_client_is_sent_no_interim_response() {
    let (mut client, server) = tokio::io::duplex(4096);
    let mut server = H1Connection::new(server, Role::Origin, id(), limits());
    client.write_all(b"GET / HTTP/1.0\r\n\r\n").await.expect("write");
    server.receive().await.expect("receive");
    assert!(matches!(server.send(Message::response(103, Version::V1_1)).await, Err(Error::Invalid(_))));
    server.send(Message::response(200, Version::V1_1)).await.expect("the final response was refused");
    drop(server);

    let mut received = String::new();
    client.read_to_string(&mut received).await.expect("read");
    assert!(received.starts_with("HTTP/1.1 200"), "{received}");
}

/// RFC 9110 §5.5: a field value has no whitespace around it. Every version
/// refuses to send one that does.
#[test]
fn a_value_with_whitespace_around_it_is_not_sent() {
    for value in [" a", "a ", "\ta", " "] {
        assert!(h1::Field::encode("x-a", value, HeaderCase::Lower).is_err(), "{value:?}");
    }
    assert!(h1::Field::encode("x-a", "", HeaderCase::Lower).is_ok());
    assert!(h1::Field::encode("x-a", "a b", HeaderCase::Lower).is_ok());
}

/// RFC 9110 §9.3.6: "A server MUST reject a CONNECT request that targets an
/// empty or invalid port number, typically by responding with a 400".
#[test]
fn a_connect_with_an_unusable_port_is_refused() {
    for (target, usable) in [("a:443", true), ("[::1]:1", true), ("a:65535", true), ("a:", false), ("a:0", false), ("a:65536", false), ("a:99999", false)] {
        let mut message = Message::request(Method::CONNECT, target, Version::V1_1);
        message.headers.append("host", "a");
        assert_eq!(h1::Routing::settle(&mut message).is_ok(), usable, "{target}");
    }
}

/// An error that follows octets in one read is reported by the next read,
/// whatever the read size: a reset is not the end of a body.
#[tokio::test]
async fn a_transport_error_behind_octets_is_not_taken_for_the_end() {
    struct Cut(usize);
    impl tokio::io::AsyncRead for Cut {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
            buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.0 += 1;
            std::task::Poll::Ready(match self.0 {
                1 => {
                    let room = buffer.remaining().min(16 * 1024);
                    buffer.put_slice(&vec![b'x'; room]);
                    Ok(())
                }
                2 => Err(std::io::ErrorKind::ConnectionReset.into()),
                _ => Ok(()),
            })
        }
    }

    for size in [16 * 1024, 32 * 1024, 256 * 1024] {
        // A buffer already ramped up to its full read size.
        let mut buffer = Buffer::with_chunk_size(size);
        for _ in 0..8 {
            buffer.fill(&mut &vec![b'x'; 2 * size][..], 0.0).await.expect("fill");
            buffer.consume(buffer.len());
        }
        buffer.reclaim(0);

        let mut cut = Cut(0);
        assert!(buffer.fill(&mut cut, 0.0).await.expect("the octets came first"));
        assert!(matches!(buffer.fill(&mut cut, 0.0).await, Err(Error::IO(_))), "read size {size}");
    }
}
