//! What a server offers beyond answering requests, checked against the
//! RFCs that define it: interim responses (RFC 9110 §15.2, RFC 8297), the
//! 100-continue handshake (RFC 9110 §10.1.1), forms (RFC 7578, RFC 2046
//! §5.1), `Forwarded` (RFC 7239), the PROXY protocol, multiple ranges
//! (RFC 9110 §14.6), HTTP/2 keepalive PINGs (RFC 9113 §6.7), the observer,
//! and, with TLS, the certificate chosen by server name (RFC 6066 §3) and the
//! OCSP response stapled to it (RFC 6066 §8).
//!
//! Every server listens on a kernel-chosen loopback port and is closed by
//! the test that started it. Where the wire is what the RFC speaks of, the
//! test speaks HTTP over a plain socket, so nothing a client does could hide
//! what the server sent.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use soyokaze::forwarded::{Forwarded, ForwardedElement, ForwardingFields, TrustedProxies};
use soyokaze::multipart::{Form, MultipartEvent, MultipartLimits, MultipartParser};
use soyokaze::proxyprotocol::{ProxyHeader, ProxyProtocol};
use soyokaze::responses::{ByteRange, ByteRanges};
use soyokaze::types::{Headers, Port};
use soyokaze::versions::connection::Connection;
use soyokaze::{Error, EventKind, Handler, Request, Response, Server, ServerConfig, ServerEvent, Version};

const WAIT: Duration = Duration::from_secs(5);

/// Writes `octets` to the server on `port` and reads until the server
/// closes, `until` has been read, or [`WAIT`] passes.
async fn exchange(port: u16, octets: &[u8], until: &[u8]) -> Vec<u8> {
    let mut stream = tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await.expect("no connection");
    stream.write_all(octets).await.expect("the request did not go out");

    let mut received = Vec::new();
    let deadline = tokio::time::Instant::now() + WAIT;
    let mut buffer = [0u8; 4096];
    while until.is_empty() || !contains(&received, until) {
        match tokio::time::timeout_at(deadline, stream.read(&mut buffer)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(read)) => received.extend_from_slice(&buffer[..read]),
        }
    }
    received
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

fn position(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

async fn start<H: Handler + Clone>(handler: H, config: ServerConfig) -> (Server, soyokaze::api::server::ServerHandle, u16) {
    let server = Server::new(config);
    let handle = server.serve(handler, &[Port::TCP(0)]).await.expect("the port did not bind");
    let port = handle.address().expect("no address").port();
    (server, handle, port)
}

fn http1() -> ServerConfig {
    ServerConfig { versions: vec![Version::V1_1], ..ServerConfig::default() }
}

// ----------------------------------------------------------- interim responses

#[derive(Clone, Default)]
struct Hinting {
    sent: Arc<Mutex<Vec<Result<bool, String>>>>,
}

impl Handler for Hinting {
    async fn on_request(&self, request: Request) -> Response {
        let hint = Response::new(103).with_header("link", "</style.css>; rel=preload; as=style");
        let sent = request.send_interim(hint).await.map_err(|error| error.to_string());
        self.sent.lock().expect("poisoned").push(sent);
        Response::new(200).with_body("final")
    }
}

/// RFC 8297 §2 and RFC 9110 §15.2: a 103 goes out ahead of the final
/// response, carrying the fields it was given.
#[tokio::test(flavor = "multi_thread")]
async fn an_early_hint_goes_out_ahead_of_the_final_response() {
    let hinting = Hinting::default();
    let (_server, handle, port) = start(hinting.clone(), http1()).await;

    let received = exchange(port, b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", b"final").await;
    handle.close(Some(5.0)).await;

    assert_eq!(hinting.sent.lock().expect("poisoned").clone(), vec![Ok(true)]);
    assert!(received.starts_with(b"HTTP/1.1 103 "), "{}", String::from_utf8_lossy(&received));
    let hint = position(&received, b"HTTP/1.1 103").expect("no 103");
    let last = position(&received, b"HTTP/1.1 200").expect("no 200");
    assert!(hint < last, "RFC 9110 §15.2: an interim response precedes the final one");
    assert!(contains(&received[..last].to_ascii_lowercase(), b"link: </style.css>; rel=preload; as=style"));
}

/// RFC 9110 §15.2: "A server MUST NOT send a 1xx response to an HTTP/1.0
/// client."
#[tokio::test(flavor = "multi_thread")]
async fn an_http_1_0_client_is_sent_no_interim_response() {
    let hinting = Hinting::default();
    let config = ServerConfig { versions: vec![Version::V1_1, Version::V1_0], ..ServerConfig::default() };
    let (_server, handle, port) = start(hinting.clone(), config).await;

    let received = exchange(port, b"GET / HTTP/1.0\r\nHost: a\r\n\r\n", b"final").await;
    handle.close(Some(5.0)).await;

    assert_eq!(hinting.sent.lock().expect("poisoned").clone(), vec![Ok(false)]);
    assert!(!contains(&received, b" 103 "), "{}", String::from_utf8_lossy(&received));
    assert!(contains(&received, b" 200 "));
}

/// RFC 9113 §8.1: an HTTP/2 response is any number of 1xx HEADERS, then
/// the final HEADERS, on the request's stream.
#[tokio::test(flavor = "multi_thread")]
async fn an_early_hint_arrives_on_the_request_stream_over_http_2() {
    let hinting = Hinting::default();
    let (_server, handle, port) = start(hinting.clone(), ServerConfig { versions: vec![Version::V2_0], ..ServerConfig::default() }).await;

    let client = soyokaze::Client::new(soyokaze::ClientConfig { versions: vec![Version::V2_0], secure: false, ..soyokaze::ClientConfig::default() });
    let mut connection = client.connect("127.0.0.1", Port::TCP(port)).await.expect("no connection");
    let mut request = soyokaze::types::Message::request(soyokaze::Method::GET, "/", Version::V2_0);
    request.headers.set("host", "a");
    connection.send(request).await.expect("the request did not go out");

    let hint = tokio::time::timeout(WAIT, connection.receive()).await.expect("nothing arrived").expect("no message");
    let last = tokio::time::timeout(WAIT, connection.receive()).await.expect("nothing arrived").expect("no message");
    connection.close().await;
    handle.close(Some(5.0)).await;

    assert_eq!(hint.status_code, Some(103));
    assert_eq!(hint.headers.get("link"), Some("</style.css>; rel=preload; as=style"));
    assert_eq!(last.status_code, Some(200));
    assert_eq!(hint.stream_id, last.stream_id);
}

/// RFC 9110 §15.2: 101 is final for the connection it switches, and
/// anything outside 1xx is a final response.
/// RFC 9110 §15.2: a 1xx is "an interim response", and the client goes on
/// waiting for the final one, so a handler's answer is never sent as one.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_is_always_given_a_final_response() {
    async fn informational(request: Request) -> Response {
        Response::new(if request.path() == "/101" { 101 } else { 103 })
    }

    let (_server, handle, port) = start(informational, http1()).await;
    for target in ["/101", "/103"] {
        let received = exchange(port, format!("GET {target} HTTP/1.1\r\nHost: a\r\n\r\n").as_bytes(), b"\r\n\r\n").await;
        assert!(received.starts_with(b"HTTP/1.1 500"), "{target}: {:?}", String::from_utf8_lossy(&received));
    }
    handle.close(Some(5.0)).await;
}

#[tokio::test]
async fn only_an_informational_status_other_than_101_is_interim() {
    let (interim, _receiver) = soyokaze::Interim::channel();
    for status in [101, 200, 404] {
        assert!(matches!(interim.send(Response::new(status)).await, Err(Error::Invalid(_))), "{status}");
    }

    let request = Request::new(soyokaze::Method::GET, "/");
    assert!(!request.send_interim(Response::new(103)).await.expect("refused"), "a request a server did not receive has nowhere to send one");
}

// -------------------------------------------------------------- 100-continue

#[derive(Clone)]
struct Reading;

impl Handler for Reading {
    async fn on_request(&self, mut request: Request) -> Response {
        let body = request.bytes().await.unwrap_or_default();
        Response::new(200).with_body(body)
    }
}

/// RFC 9110 §10.1.1: a client that sent `Expect: 100-continue` may wait for
/// the 100 before sending the body, so a server that reads it sends one.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_that_is_read_is_invited_with_100_continue() {
    let (_server, handle, port) = start(Reading, http1()).await;

    let mut stream = tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await.expect("no connection");
    stream.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").await.expect("no write");

    let mut invitation = Vec::new();
    let mut octet = [0u8; 1];
    while !invitation.ends_with(b"\r\n\r\n") {
        tokio::time::timeout(WAIT, stream.read_exact(&mut octet)).await.expect("no 100 came").expect("closed");
        invitation.push(octet[0]);
    }
    assert!(invitation.starts_with(b"HTTP/1.1 100 "), "{}", String::from_utf8_lossy(&invitation));

    stream.write_all(b"hello").await.expect("no write");
    let mut rest = Vec::new();
    tokio::time::timeout(WAIT, stream.read_to_end(&mut rest)).await.expect("no answer").expect("closed");
    handle.close(Some(5.0)).await;

    assert!(rest.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&rest));
    assert!(rest.ends_with(b"hello"));
}

/// RFC 9110 §10.1.1: a server may answer with a final status instead, and a
/// handler that never reads the body never asks for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_handler_that_does_not_read_the_body_never_invites_it() {
    async fn refuse(_request: Request) -> Response {
        Response::new(413)
    }

    let (_server, handle, port) = start(refuse, http1()).await;
    let received = exchange(port, b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 100000\r\nExpect: 100-continue\r\n\r\n", b"\r\n\r\n").await;
    handle.close(Some(5.0)).await;

    assert!(received.starts_with(b"HTTP/1.1 413"), "{}", String::from_utf8_lossy(&received));
    assert!(!contains(&received, b" 100 "));
}

#[derive(Clone)]
struct Continuing;

impl Handler for Continuing {
    async fn on_request(&self, mut request: Request) -> Response {
        let first = request.send_interim(Response::new(100)).await.unwrap_or(false);
        let body = request.bytes().await.unwrap_or_default();
        Response::new(200).with_body(format!("{first} {}", body.len()))
    }
}

/// RFC 9110 §15.2.1: one 100 is all a client needs; a handler that sent it
/// itself is not followed by another when it reads the body.
#[tokio::test(flavor = "multi_thread")]
async fn a_100_continue_is_sent_once() {
    let (_server, handle, port) = start(Continuing, http1()).await;

    let mut stream = tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await.expect("no connection");
    stream.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").await.expect("no write");
    let mut first = [0u8; 12];
    tokio::time::timeout(WAIT, stream.read_exact(&mut first)).await.expect("no 100 came").expect("closed");
    assert_eq!(&first, b"HTTP/1.1 100");
    stream.write_all(b"ok").await.expect("no write");
    let mut rest = Vec::new();
    tokio::time::timeout(WAIT, stream.read_to_end(&mut rest)).await.expect("no answer").expect("closed");
    handle.close(Some(5.0)).await;

    assert!(!contains(&rest, b"HTTP/1.1 100"), "{}", String::from_utf8_lossy(&rest));
    assert!(rest.ends_with(b"true 2"), "{}", String::from_utf8_lossy(&rest));
}

// ------------------------------------------------------------------- forms

/// RFC 7578 §4.2 and RFC 2046 §5.1.1: each part names its field; the CRLF
/// before a delimiter belongs to the delimiter.
#[test]
fn a_multipart_form_carries_names_files_and_types() {
    let body = b"preamble\r\n--XyZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--XyZ\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nline one\r\nline two\r\n--XyZ--\r\nepilogue";
    let form = Form::multipart("XyZ", body, &MultipartLimits::default()).expect("the form did not parse");

    assert_eq!(form.text("title"), Some("hello"));
    let upload = form.get("upload").expect("no upload");
    assert_eq!(upload.filename.as_deref(), Some("a.txt"));
    assert_eq!(upload.content_type.as_deref(), Some("text/plain"));
    assert_eq!(&upload.value[..], b"line one\r\nline two");
}

/// The WHATWG URL standard's urlencoded parser: `+` is a space, escapes are
/// UTF-8, a name without `=` has an empty value, and order is kept.
#[test]
fn a_urlencoded_form_reads_as_the_whatwg_parser_reads_it() {
    let form = Form::urlencoded(b"a=1&b=x+y&a=%E3%81%82&flag", &MultipartLimits::default()).expect("the form did not parse");
    let fields: Vec<(&str, &str)> = form.fields.iter().map(|field| (field.name.as_str(), field.text().unwrap_or("?"))).collect();
    assert_eq!(fields, vec![("a", "1"), ("b", "x y"), ("a", "\u{3042}"), ("flag", "")]);
}

#[test]
fn a_form_past_its_limits_or_without_its_close_delimiter_is_refused() {
    let few = MultipartLimits { max_parts: 2, ..MultipartLimits::default() };
    assert!(matches!(Form::urlencoded(b"a=1&b=2&c=3", &few), Err(Error::Limit(_))));
    let small = MultipartLimits { max_part_size: 3, ..MultipartLimits::default() };
    assert!(matches!(Form::multipart("b", b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1234\r\n--b--", &small), Err(Error::Limit(_))));
    assert!(matches!(
        Form::multipart("b", b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n", &MultipartLimits::default()),
        Err(Error::Protocol(_))
    ));
}

/// RFC 2046 §5.1.1: `boundary := 0*69<bchars> bcharsnospace`.
#[test]
fn only_a_boundary_rfc_2046_allows_makes_a_parser() {
    for refused in ["", "trailing ", "semi;colon", &"a".repeat(71)] {
        assert!(MultipartParser::new(refused, MultipartLimits::default()).is_err(), "{refused:?}");
    }
    assert!(MultipartParser::new(&"a".repeat(70), MultipartLimits::default()).is_ok());
    assert_eq!(MultipartParser::boundary("Multipart/Form-Data; Boundary=\"a b\"", "form-data").as_deref(), Some("a b"));
    assert_eq!(MultipartParser::boundary("multipart/mixed; boundary=a", "form-data"), None);
}

/// However the body is split, the parts read the same.
#[test]
fn a_backslash_in_a_field_or_file_name_is_read_from_browsers_and_others() {
    // HTML "Multipart form data": a browser writes a quote in a name as %22,
    // CR and LF as %0D and %0A, and "must not perform any other escapes", so
    // a backslash comes as it is. RFC 9110 §5.6.4: others write \" and \\.
    let cases = [
        (r#"name="f"; filename="a\b.txt""#, "f", r"a\b.txt"),
        (r#"name="f"; filename="trail\""#, "f", r"trail\"),
        (r#"name="trail\"; filename="b""#, r"trail\", "b"),
        (r#"name="f"; filename="a\\b""#, "f", r"a\b"),
        (r#"name="f"; filename="say \"hi\"""#, "f", r#"say "hi""#),
        (r#"name="a\"; b"; filename="c""#, r#"a"; b"#, "c"),
        (r#"name="f"; filename="a%22b""#, "f", "a%22b"),
    ];

    for (parameters, name, filename) in cases {
        let body = format!("--XyZ\r\nContent-Disposition: form-data; {parameters}\r\n\r\nx\r\n--XyZ--\r\n");
        let form = Form::multipart("XyZ", body.as_bytes(), &MultipartLimits::default()).expect(parameters);
        assert_eq!((form.fields[0].name.as_str(), form.fields[0].filename.as_deref()), (name, Some(filename)), "{parameters}");
    }

    let open = b"--XyZ\r\nContent-Disposition: form-data; name=\"open\r\n\r\nx\r\n--XyZ--\r\n";
    assert!(Form::multipart("XyZ", open, &MultipartLimits::default()).is_err(), "a value that is never closed names nothing");
}

#[test]
fn a_multipart_body_parses_the_same_however_it_is_split() {
    let body = b"--b\r\nX-A: 1\r\n\r\nfirst\r\n--b\r\n\r\nsecond\r\n--b--\r\n";
    let mut results = Vec::new();
    for size in [1, 2, 7, body.len()] {
        let mut parser = MultipartParser::new("b", MultipartLimits::default()).expect("no parser");
        let mut kinds = Vec::new();
        let mut content = Vec::new();
        let mut take = |parser: &mut MultipartParser| {
            while let Some(event) = parser.next_event().expect("the body did not parse") {
                match event {
                    MultipartEvent::Data(piece) => content.extend_from_slice(&piece),
                    MultipartEvent::Part(headers) => kinds.push(format!("part {}", headers.len())),
                    MultipartEvent::PartEnd => kinds.push("end of part".to_owned()),
                    MultipartEvent::End => kinds.push("end".to_owned()),
                }
            }
        };
        for piece in body.chunks(size) {
            parser.push(piece).expect("refused");
            take(&mut parser);
        }
        parser.finish().expect("refused");
        take(&mut parser);
        results.push((kinds, content));
    }

    assert!(results.iter().all(|result| *result == results[0]));
    assert_eq!(results[0].0, vec!["part 1", "end of part", "part 0", "end of part", "end"]);
    assert_eq!(results[0].1, b"firstsecond");
}

/// Every event `chunks` yield, pushed in order and then finished, or the
/// first error.
fn multipart_events(boundary: &str, chunks: &[&[u8]]) -> Result<Vec<MultipartEvent>, Error> {
    let mut parser = MultipartParser::new(boundary, MultipartLimits::default())?;
    let mut events = Vec::new();
    for chunk in chunks {
        parser.push(chunk)?;
        while let Some(event) = parser.next_event()? {
            events.push(event);
        }
    }
    parser.finish()?;
    while let Some(event) = parser.next_event()? {
        events.push(event);
    }
    Ok(events)
}

/// RFC 2046 §5.1.1: a boundary delimiter "MUST occur at the beginning of a
/// line"; the first may begin the body, but one later on the first line of
/// the preamble is only preamble, however the body is split.
#[test]
fn a_delimiter_in_the_middle_of_a_preamble_line_is_not_one() {
    let body: &[u8] = b"zzz--XyZ--\r\n";
    for size in 1..=body.len() {
        let chunks: Vec<&[u8]> = body.chunks(size).collect();
        let result = multipart_events("XyZ", &chunks);
        assert!(matches!(result, Err(Error::Protocol(_))), "split every {size} octets: {result:?}");
    }

    let real: &[u8] = b"zzz--XyZ--\r\n--XyZ\r\n\r\nbody\r\n--XyZ--\r\n";
    for size in 1..=real.len() {
        let chunks: Vec<&[u8]> = real.chunks(size).collect();
        let events = multipart_events("XyZ", &chunks).expect("the body did not parse");
        let content: Vec<u8> = events
            .iter()
            .filter_map(|event| match event {
                MultipartEvent::Data(piece) => Some(piece.to_vec()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(content, b"body", "split every {size} octets");
        assert!(matches!(events.last(), Some(MultipartEvent::End)), "split every {size} octets");
    }
}

/// A field section split anywhere, its blank line included, reads the same.
#[test]
fn a_part_field_section_split_anywhere_reads_the_same() {
    let body: &[u8] = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain\r\n\r\nx\r\n--b--";
    for at in 0..body.len() {
        let events = multipart_events("b", &[&body[..at], &body[at..]]).expect("the body did not parse");
        let Some(MultipartEvent::Part(headers)) = events.first() else {
            panic!("split at {at}: no part came first: {events:?}");
        };
        assert_eq!(headers.get("content-type"), Some("text/plain"), "split at {at}");
        assert_eq!(headers.len(), 2, "split at {at}");
    }
}

#[derive(Clone, Default)]
struct FormReader {
    seen: Arc<Mutex<Vec<Option<String>>>>,
}

impl Handler for FormReader {
    async fn on_request(&self, mut request: Request) -> Response {
        let form = request.form(&MultipartLimits::default()).await;
        self.seen.lock().expect("poisoned").push(form.ok().and_then(|form| form.text("name").map(str::to_owned)));
        Response::new(200)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_handler_reads_the_form_a_request_carries() {
    let reader = FormReader::default();
    let (_server, handle, port) = start(reader.clone(), http1()).await;

    let multipart = b"--q\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nmulti\r\n--q--\r\n";
    let mut request = format!(
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Type: multipart/form-data; boundary=q\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        multipart.len()
    )
    .into_bytes();
    request.extend_from_slice(multipart);

    exchange(
        port,
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\nConnection: close\r\n\r\nname=url+",
        b"\r\n\r\n",
    )
    .await;
    exchange(port, &request, b"\r\n\r\n").await;
    handle.close(Some(5.0)).await;

    assert_eq!(reader.seen.lock().expect("poisoned").clone(), vec![Some("url ".to_owned()), Some("multi".to_owned())]);
}

// --------------------------------------------------------------- forwarding

/// RFC 7239 §4: comma-separated elements of semicolon-separated pairs, the
/// names case-insensitive, a quoted IPv6 node.
#[test]
fn a_forwarded_field_reads_as_rfc_7239_writes_it() {
    let elements = Forwarded::parse("for=192.0.2.60;proto=http;by=203.0.113.43, For=\"[2001:db8:cafe::17]:4711\"", Forwarded::MAX_ELEMENTS).expect("refused");
    assert_eq!(
        elements,
        vec![
            ForwardedElement { forwarded_by: Some("203.0.113.43".into()), forwarded_for: Some("192.0.2.60".into()), host: None, proto: Some("http".into()) },
            ForwardedElement { forwarded_for: Some("[2001:db8:cafe::17]:4711".into()), ..ForwardedElement::default() },
        ]
    );

    for broken in ["for", "for=a b", "for=1;for=2", "for=\"unterminated"] {
        assert!(Forwarded::parse(broken, Forwarded::MAX_ELEMENTS).is_err(), "{broken:?}");
    }
}

/// RFC 7239 §8.1: anyone can write the field, so it counts only as far back
/// as each hop was added by a proxy the server trusts.
#[test]
fn forwarding_fields_count_only_from_trusted_peers() {
    let proxies = TrustedProxies { fields: ForwardingFields::Forwarded, ..TrustedProxies::parse(&["10.0.0.0/8"]).expect("refused") };
    let mut headers = Headers::new();
    headers.append("forwarded", "for=198.51.100.7, for=10.0.0.2;proto=https;host=example.com");
    let peer: SocketAddr = "10.0.0.1:443".parse().expect("not an address");

    let client = proxies.resolve(Some(peer), &headers);
    assert_eq!(client.address, Some("198.51.100.7".parse().expect("not an address")));
    assert_eq!(client.hops, 2);

    let stranger: SocketAddr = "203.0.113.9:443".parse().expect("not an address");
    let direct = proxies.resolve(Some(stranger), &headers);
    assert_eq!(direct.address, Some(stranger.ip()), "an untrusted peer's fields are ignored");
    assert_eq!((direct.proto, direct.host, direct.hops), (None, None, 0));

    let mut forged = Headers::new();
    forged.append("x-forwarded-for", "192.0.2.1, 203.0.113.50");
    let legacy = TrustedProxies { fields: ForwardingFields::XForwarded, ..proxies.clone() };
    let through = legacy.resolve(Some(peer), &forged);
    assert_eq!(through.address, Some("203.0.113.50".parse().expect("not an address")), "the walk stops at the first hop no trusted proxy added");
}

/// A proxy appends to the field it writes and passes the rest through as the
/// client sent them (RFC 7239 §8.1), so only that field is read: a
/// `Forwarded` the client wrote must not outrank the proxy's
/// `X-Forwarded-For`, nor the other way round.
#[test]
fn only_the_field_the_proxies_write_is_read() {
    let peer: SocketAddr = "10.0.0.1:443".parse().expect("not an address");
    let mut headers = Headers::new();
    headers.append("forwarded", "for=192.0.2.66");
    headers.append("x-forwarded-for", "198.51.100.7");

    let legacy = TrustedProxies::parse(&["10.0.0.0/8"]).expect("refused");
    assert_eq!(legacy.fields, ForwardingFields::XForwarded, "X-Forwarded-For is what most proxies write");
    assert_eq!(legacy.resolve(Some(peer), &headers).address, Some("198.51.100.7".parse().expect("not an address")));

    let standard = TrustedProxies { fields: ForwardingFields::Forwarded, ..legacy };
    assert_eq!(standard.resolve(Some(peer), &headers).address, Some("192.0.2.66".parse().expect("not an address")));

    // A trusted proxy that sent nothing of its field is the client itself.
    let mut only_legacy = Headers::new();
    only_legacy.append("x-forwarded-for", "198.51.100.7");
    assert_eq!(standard.resolve(Some(peer), &only_legacy).address, Some(peer.ip()));
}

/// Entries a client wrote ahead of the proxy's own are never reached when
/// the proxy's is not trusted, however many the client wrote: only the
/// nearest `max_hops` are read, and the answer is the proxy's entry.
#[test]
fn a_long_list_is_read_from_the_nearest_hop() {
    let peer: SocketAddr = "10.0.0.1:443".parse().expect("not an address");
    let proxies = TrustedProxies { max_hops: 4, ..TrustedProxies::parse(&["10.0.0.0/8"]).expect("refused") };

    let mut forged = vec!["192.0.2.1"; 40];
    forged.push("198.51.100.7");
    let mut headers = Headers::new();
    headers.append("x-forwarded-for", forged.join(", "));

    let client = proxies.resolve(Some(peer), &headers);
    assert_eq!(client.address, Some("198.51.100.7".parse().expect("not an address")));
    assert_eq!(client.hops, 1);

    // Every hop read is a trusted proxy: whoever is beyond is not known, and
    // is not passed off as the proxy.
    let mut chain = Headers::new();
    chain.append("x-forwarded-for", "198.51.100.7, 10.0.0.5, 10.0.0.4, 10.0.0.3, 10.0.0.2");
    let unknown = proxies.resolve(Some(peer), &chain);
    assert_eq!(unknown.address, None);
    assert_eq!(unknown.hops, 4);
}

/// A trusted proxy's field that does not parse says nothing about who the
/// client is; the answer is "not known", not the proxy's own address.
#[test]
fn an_unreadable_field_from_a_trusted_proxy_leaves_the_client_unknown() {
    let peer: SocketAddr = "10.0.0.1:443".parse().expect("not an address");
    let standard = TrustedProxies { fields: ForwardingFields::Forwarded, ..TrustedProxies::parse(&["10.0.0.0/8"]).expect("refused") };

    let mut broken = Headers::new();
    broken.append("forwarded", "for=\"unterminated");
    let client = standard.resolve(Some(peer), &broken);
    assert_eq!((client.address, client.hops), (None, 0));

    let legacy = TrustedProxies::parse(&["10.0.0.0/8"]).expect("refused");
    let mut junk = Headers::new();
    junk.append("x-forwarded-for", "not an address");
    assert_eq!(legacy.resolve(Some(peer), &junk).address, None);
}

/// Each proxy adds to the end of the list (RFC 7239 §4), so what comes
/// before a trusted proxy's entry is the client's to write, and no octet of
/// it may hide the address the proxy reported.
#[test]
fn what_a_client_writes_cannot_hide_the_address_its_proxy_adds() {
    let peer: SocketAddr = "10.0.0.1:443".parse().expect("not an address");
    let expected = Some("198.51.100.7".parse().expect("not an address"));

    let legacy = TrustedProxies::parse(&["10.0.0.0/8"]).expect("refused");
    for forged in [&b"\xff"[..], b"junk", b"\"", b",,", b"10.0.0.9, \xff"] {
        let mut headers = Headers::new();
        headers.append("x-forwarded-for", [forged, b", 198.51.100.7"].concat());
        let client = legacy.resolve(Some(peer), &headers);
        assert_eq!((client.address, client.hops), (expected, 1), "{forged:?}");
    }

    let mut headers = Headers::new();
    headers.append("x-forwarded-for", "198.51.100.7");
    headers.append("x-forwarded-proto", "not a scheme");
    headers.append("x-forwarded-host", "not/a/host");
    let client = legacy.resolve(Some(peer), &headers);
    assert_eq!((client.address, client.proto, client.host), (expected, None, None));

    let standard = TrustedProxies { fields: ForwardingFields::Forwarded, ..legacy };
    for forged in [&b"\xff"[..], b"junk", b"for=\"", b"for=\"\\", b"for=\"a\\\"", b"for=\"x, for=10.0.0.9"] {
        let added = b"for=198.51.100.7;ext=\"a, \\\"b\\\\\"";

        let mut one_line = Headers::new();
        one_line.append("forwarded", [forged, b", ", added].concat());
        assert_eq!(standard.resolve(Some(peer), &one_line).address, expected, "{forged:?} on the same line");

        let mut two_lines = Headers::new();
        two_lines.append("forwarded", forged.to_vec());
        two_lines.append("forwarded", added.to_vec());
        assert_eq!(standard.resolve(Some(peer), &two_lines).address, expected, "{forged:?} on a line of its own");
    }

    // Beyond a trusted hop, what cannot be read is still not known.
    let mut beyond = Headers::new();
    beyond.append("forwarded", "junk, for=10.0.0.2");
    let client = standard.resolve(Some(peer), &beyond);
    assert_eq!((client.address, client.hops), (None, 1));
}

// ----------------------------------------------------------- PROXY protocol

/// PROXY protocol §2.1 and §2.2: the text form and the binary one.
#[test]
fn a_proxy_header_reads_and_round_trips() {
    let (header, used) =
        ProxyHeader::parse(b"PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\nGET", ProxyProtocol::MAX_SIZE).expect("refused").expect("incomplete");
    assert_eq!((header.version, header.relayed, used), (1, true, 45));
    assert_eq!(header.source, Some("192.0.2.1:56324".parse().expect("not an address")));

    let header = ProxyHeader {
        version: 2,
        relayed: true,
        source: Some("[2001:db8::1]:56324".parse().expect("not an address")),
        destination: Some("[2001:db8::2]:443".parse().expect("not an address")),
        tlvs: vec![(0x01, Bytes::from_static(b"h2"))],
    };
    let encoded = header.encode_v2().expect("not encoded");
    assert_eq!(&encoded[..12], &ProxyHeader::SIGNATURE);
    assert_eq!((encoded[12], encoded[13]), (0x21, 0x21), "version 2 PROXY, AF_INET6 over STREAM");
    let (again, used) = ProxyHeader::parse(&encoded, ProxyProtocol::MAX_SIZE).expect("refused").expect("incomplete");
    assert_eq!(used, encoded.len());
    assert_eq!((again.source, again.destination, again.tlvs), (header.source, header.destination, header.tlvs));

    assert!(ProxyHeader::parse(b"PROXY TCP4 192.0.2.1", ProxyProtocol::MAX_SIZE).expect("refused").is_none());
    assert!(ProxyHeader::parse(b"GET / HTTP/1.1\r\n\r\n", ProxyProtocol::MAX_SIZE).is_err());
}

/// PROXY protocol §2.2: a receiver "must accept this connection as valid" for
/// a LOCAL command and "discard the protocol block including the family which
/// is ignored".
#[test]
fn a_local_header_is_taken_whatever_its_block_holds() {
    for (family, block) in [(0x00, &b""[..]), (0x11, b""), (0x50, b""), (0x00, b"\x01\x02"), (0x11, &[7; 12])] {
        let mut octets = ProxyHeader::SIGNATURE.to_vec();
        octets.extend_from_slice(&[0x20, family, 0, block.len() as u8]);
        octets.extend_from_slice(block);
        octets.extend_from_slice(b"GET");

        let (header, used) = ProxyHeader::parse(&octets, ProxyProtocol::MAX_SIZE).expect("refused").expect("incomplete");
        assert_eq!((header.relayed, header.source, header.destination, used), (false, None, None, 16 + block.len()), "family {family:#x}");
    }
}

/// Behind a load balancer the per-address ceiling is the client's its PROXY
/// header names: the balancer's own address stands for all of them.
#[tokio::test(flavor = "multi_thread")]
async fn a_relayed_client_is_counted_by_its_own_address() {
    let limits = soyokaze::ServerLimits { max_connections_per_ip: 1, ..soyokaze::ServerLimits::default() };
    let (_server, handle, port) = start(Clients::default(), ServerConfig { limits, proxy_protocol: Some(ProxyProtocol::default()), ..http1() }).await;

    let mut open = Vec::new();
    for (client, served) in [("192.0.2.1", true), ("192.0.2.2", true), ("192.0.2.3", true), ("192.0.2.1", false)] {
        let mut stream = tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await.expect("no connection");
        stream.write_all(format!("PROXY TCP4 {client} 198.51.100.1 1000 80\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n").as_bytes()).await.expect("not sent");

        let mut buffer = [0u8; 1024];
        let read = tokio::time::timeout(WAIT, stream.read(&mut buffer)).await.expect("neither answered nor closed").unwrap_or(0);
        assert_eq!(read > 0, served, "{client}");
        open.push(stream);
    }

    drop(open);
    handle.close(Some(5.0)).await;
}

#[derive(Clone, Default)]
struct Clients(Arc<Mutex<Vec<Option<SocketAddr>>>>);

impl Handler for Clients {
    async fn on_request(&self, request: Request) -> Response {
        self.0.lock().expect("poisoned").push(request.client);
        Response::new(200).with_body("ok")
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_takes_the_client_from_a_proxy_header_and_only_from_its_sources() {
    let clients = Clients::default();
    let proxy_protocol = ProxyProtocol { sources: Some(TrustedProxies::parse(&["127.0.0.1"]).expect("refused")), ..ProxyProtocol::default() };
    let (_server, handle, port) = start(clients.clone(), ServerConfig { proxy_protocol: Some(proxy_protocol), ..http1() }).await;

    let request = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    let mut v1 = b"PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n".to_vec();
    v1.extend_from_slice(request);
    let header = ProxyHeader {
        version: 2,
        relayed: true,
        source: Some("192.0.2.2:1000".parse().expect("no")),
        destination: Some("198.51.100.1:443".parse().expect("no")),
        tlvs: Vec::new(),
    };
    let mut v2 = header.encode_v2().expect("not encoded");
    v2.extend_from_slice(request);

    assert!(exchange(port, &v1, b"ok").await.starts_with(b"HTTP/1.1 200"));
    assert!(exchange(port, &v2, b"ok").await.starts_with(b"HTTP/1.1 200"));
    assert!(!exchange(port, request, b"").await.starts_with(b"HTTP/1.1 200"), "a connection without the header is not served");
    handle.close(Some(5.0)).await;

    assert_eq!(clients.0.lock().expect("poisoned").clone(), vec![Some("192.0.2.1:56324".parse().expect("no")), Some("192.0.2.2:1000".parse().expect("no"))]);

    let elsewhere = ProxyProtocol { sources: Some(TrustedProxies::parse(&["10.0.0.0/8"]).expect("refused")), ..ProxyProtocol::default() };
    let (_server, handle, port) = start(Clients::default(), ServerConfig { proxy_protocol: Some(elsewhere), ..http1() }).await;
    assert!(!contains(&exchange(port, &v1, b"").await, b"200"), "a header from a peer that is not a source is refused");
    handle.close(Some(5.0)).await;
}

// -------------------------------------------------------------- byte ranges

/// RFC 9110 §14.1.1 and §14.2: ranges may come in any order and overlap; a
/// set is unsatisfiable only when every range is, and an unknown unit is
/// ignored. §14.6: overlapping ranges may be coalesced "regardless of the
/// order", and the parts that remain SHOULD keep the order the request
/// named them in.
#[test]
fn several_ranges_are_merged_kept_in_order_or_refused_as_rfc_9110_says() {
    // 0-99 and 50-149 overlap and become one, which stands where the first
    // of them (0-99, named second) stood: after 500-599.
    assert_eq!(ByteRange::parse_set("bytes=500-599,0-99,50-149", 10_000, 8), ByteRanges::Satisfiable(vec![(500, 599), (0, 149)]));
    assert_eq!(ByteRange::parse_set("bytes=1000-", 1000, 8), ByteRanges::Unsatisfiable);
    assert_eq!(ByteRange::parse_set("bytes=1000-,0-0", 1000, 8), ByteRanges::Satisfiable(vec![(0, 0)]));
    assert_eq!(ByteRange::parse_set("items=0-1", 1000, 8), ByteRanges::Ignored);
    assert_eq!(ByteRange::parse_set("bytes=0-1,500-501,900-901", 1000, 2), ByteRanges::Ignored);
}

/// RFC 9110 §14.6: "A server that generates a multipart response SHOULD send
/// the parts in the same order that the corresponding range-spec appeared in
/// the received Range header field, excluding those ranges that were deemed
/// unsatisfiable or that were coalesced into other ranges."
#[test]
fn ranges_that_are_not_merged_keep_the_order_they_were_asked_in() {
    assert_eq!(ByteRange::parse_set("bytes=900-901,0-1,500-501", 1000, 8), ByteRanges::Satisfiable(vec![(900, 901), (0, 1), (500, 501)]));
    assert_eq!(ByteRange::parse_set("bytes=-10,0-1", 1000, 8), ByteRanges::Satisfiable(vec![(990, 999), (0, 1)]));
    // The unsatisfiable range is left out, and the rest keep their order.
    assert_eq!(ByteRange::parse_set("bytes=500-501,2000-,0-1", 1000, 8), ByteRanges::Satisfiable(vec![(500, 501), (0, 1)]));
    // A range absorbed into one named earlier leaves that one in place.
    assert_eq!(ByteRange::parse_set("bytes=900-950,0-1,920-999", 1000, 8), ByteRanges::Satisfiable(vec![(900, 999), (0, 1)]));
}

/// RFC 9110 §14.1.1: "When a selected representation has zero length, the
/// only satisfiable form of range-spec in a GET request is a suffix-range
/// with a non-zero suffix-length." It selects no octets, which no
/// Content-Range can describe (§14.4), so the set must not be answered 416.
#[test]
fn a_non_zero_suffix_of_an_empty_representation_is_not_unsatisfiable() {
    assert_ne!(ByteRange::parse_set("bytes=-5", 0, 8), ByteRanges::Unsatisfiable);
    assert_ne!(ByteRange::parse_set("bytes=0-1,-5", 0, 8), ByteRanges::Unsatisfiable);
    assert_eq!(ByteRange::parse_set("bytes=-0", 0, 8), ByteRanges::Unsatisfiable, "a zero suffix is satisfiable by nothing");
    assert_eq!(ByteRange::parse_set("bytes=0-", 0, 8), ByteRanges::Unsatisfiable, "§14.1.1: a first-pos is satisfiable only below the length");
}

#[derive(Clone)]
struct Files(String);

impl Handler for Files {
    async fn on_request(&self, request: Request) -> Response {
        soyokaze::responses::FileResponse::serve(&request, self.0.clone()).await
    }
}

/// RFC 9110 §14.6 and RFC 2046 §5.1: several ranges are answered with a 206
/// of `multipart/byteranges`, each part with its own `Content-Range`.
#[tokio::test(flavor = "multi_thread")]
async fn several_ranges_of_a_file_are_answered_as_multipart_byteranges() {
    let path = std::env::temp_dir().join(format!("soyokaze-ranges-{}.txt", std::process::id()));
    let content: Vec<u8> = (0..1000u32).map(|index| b'a' + (index % 26) as u8).collect();
    std::fs::write(&path, &content).expect("no file");

    let (_server, handle, port) = start(Files(path.to_string_lossy().into_owned()), http1()).await;
    let received = exchange(port, b"GET / HTTP/1.1\r\nHost: a\r\nRange: bytes=0-1,900-901\r\nConnection: close\r\n\r\n", b"").await;
    handle.close(Some(5.0)).await;
    let _ = std::fs::remove_file(&path);

    let text = String::from_utf8_lossy(&received).into_owned();
    assert!(text.starts_with("HTTP/1.1 206"), "{text}");
    let lower = text.to_ascii_lowercase();
    let boundary = lower
        .split("content-type: multipart/byteranges; boundary=")
        .nth(1)
        .expect("not multipart/byteranges")
        .split("\r\n")
        .next()
        .expect("no boundary")
        .trim_matches('"')
        .to_owned();
    let body = &text[text.find("\r\n\r\n").expect("no body") + 4..];
    assert!(body.contains(&format!("--{boundary}\r\n")));
    assert!(body.trim_end().ends_with(&format!("--{boundary}--")), "{body}");
    assert!(lower.contains("content-range: bytes 0-1/1000\r\n") && lower.contains("content-range: bytes 900-901/1000\r\n"), "{text}");
    assert!(body.contains("\r\n\r\nab\r\n") && body.contains(&format!("\r\n\r\n{}\r\n", String::from_utf8_lossy(&content[900..902]))), "{body}");
    if let Some(length) = lower.split("content-length: ").nth(1) {
        let length: usize = length.split("\r\n").next().expect("no value").parse().expect("not a number");
        assert_eq!(length, body.len(), "Content-Length counts the whole multipart body");
    }
}

// -------------------------------------------------------- HTTP/2 keepalive

/// RFC 9113 §6.7: a PING (type 6) carries eight octets on stream 0; a peer
/// that answers nothing within the timeout is gone.
#[tokio::test(flavor = "multi_thread")]
async fn an_idle_http_2_connection_is_pinged_and_closed_when_silent() {
    async fn ok(_request: Request) -> Response {
        Response::new(200)
    }

    let mut limits = soyokaze::ServerLimits::default();
    limits.message.keepalive_interval = 0.2;
    limits.message.keepalive_timeout = 0.5;
    let config = ServerConfig { versions: vec![Version::V2_0], limits, ..ServerConfig::default() };
    let (_server, handle, port) = start(ok, config).await;

    let mut stream = tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await.expect("no connection");
    stream.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00").await.expect("no preface");

    let started = tokio::time::Instant::now();
    let mut pinged = None;
    let mut closed = false;
    let mut header = [0u8; 9];
    while started.elapsed() < WAIT {
        match tokio::time::timeout(WAIT, stream.read_exact(&mut header)).await {
            Ok(Ok(_)) => {}
            _ => {
                closed = true;
                break;
            }
        }
        let length = usize::from(header[0]) << 16 | usize::from(header[1]) << 8 | usize::from(header[2]);
        let mut payload = vec![0u8; length];
        if stream.read_exact(&mut payload).await.is_err() {
            closed = true;
            break;
        }
        if header[3] == 0x6 && header[4] & 0x1 == 0 {
            assert_eq!(length, 8, "a PING carries eight octets");
            assert_eq!(&header[5..9], &[0, 0, 0, 0], "a PING is on stream 0");
            pinged.get_or_insert(started.elapsed());
        }
    }
    handle.close(Some(5.0)).await;

    let pinged = pinged.expect("an idle connection was never pinged");
    assert!(pinged >= Duration::from_millis(150), "pinged before the interval: {pinged:?}");
    assert!(closed, "a peer that never answered was not let go");
}

// ------------------------------------------------------------------ observer

/// Every connection opens and closes once, and every exchange starts and
/// finishes once, with what it was.
#[tokio::test(flavor = "multi_thread")]
async fn the_observer_is_told_of_each_connection_and_exchange() {
    async fn hello(_request: Request) -> Response {
        Response::new(200).with_body("hello")
    }

    let events: Arc<Mutex<Vec<ServerEvent>>> = Arc::default();
    let log = events.clone();
    let observer: Arc<dyn soyokaze::Observer> = Arc::new(move |event: &ServerEvent| log.lock().expect("poisoned").push(event.clone()));
    let (_server, handle, port) = start(hello, ServerConfig { observer: Some(observer), ..http1() }).await;

    let received = exchange(port, b"GET /path?q HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", b"hello").await;
    assert!(received.starts_with(b"HTTP/1.1 200"));
    handle.close(Some(5.0)).await;

    let events = events.lock().expect("poisoned").clone();
    let kinds: Vec<EventKind> = events.iter().map(|event| event.kind).collect();
    assert_eq!(kinds, vec![EventKind::ConnectionOpened, EventKind::RequestStarted, EventKind::RequestFinished, EventKind::ConnectionClosed]);
    let finished = &events[2];
    assert_eq!(finished.method, Some(soyokaze::Method::GET));
    assert_eq!(finished.target.as_deref(), Some("/path?q"));
    assert_eq!((finished.status_code, finished.response_bytes, finished.error.as_deref()), (Some(200), Some(5), None));
    assert!(events.iter().all(|event| event.connection_id == events[0].connection_id));
    assert_eq!(events[0].client.map(|client| client.ip()), Some([127, 0, 0, 1].into()));
}

/// A connection still running when a shutdown's grace period ends is
/// aborted, and its observer is told it closed all the same, once: every
/// connection that opened ends in a close, so a count of open connections
/// kept from the events returns to zero.
#[tokio::test(flavor = "multi_thread")]
async fn the_observer_is_told_of_a_connection_aborted_at_shutdown() {
    async fn never(_request: Request) -> Response {
        std::future::pending::<()>().await;
        Response::new(200)
    }

    let events: Arc<Mutex<Vec<ServerEvent>>> = Arc::default();
    let log = events.clone();
    let observer: Arc<dyn soyokaze::Observer> = Arc::new(move |event: &ServerEvent| log.lock().expect("poisoned").push(event.clone()));
    let (_server, handle, port) = start(never, ServerConfig { observer: Some(observer), ..http1() }).await;

    let mut stream = tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await.expect("no connection");
    stream.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").await.expect("the request did not go out");

    let started = async {
        while !events.lock().expect("poisoned").iter().any(|event| event.kind == EventKind::RequestStarted) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(WAIT, started).await.expect("the request never reached the handler");

    handle.close(Some(0.2)).await;

    let kinds: Vec<EventKind> = events.lock().expect("poisoned").iter().map(|event| event.kind).collect();
    assert_eq!(kinds.iter().filter(|kind| **kind == EventKind::ConnectionOpened).count(), 1);
    assert_eq!(kinds.iter().filter(|kind| **kind == EventKind::ConnectionClosed).count(), 1, "the aborted connection must be told closed, once: {kinds:?}");
    assert_eq!(kinds.last(), Some(&EventKind::ConnectionClosed));
    drop(stream);
}

/// Every request started is finished once, also when its handler panics, and
/// the finish says what was sent rather than what the handler gave: a status
/// that cannot be sent goes out as `500` (RFC 9110 §15), and a `205` has no
/// content (§15.3.6).
#[tokio::test(flavor = "multi_thread")]
async fn the_observer_is_told_how_each_exchange_ended() {
    async fn handler(mut request: Request) -> Response {
        match request.path() {
            "/panic" => panic!("on purpose"),
            "/999" => Response::new(999),
            "/205" => Response::new(205).with_body("dropped"),
            _ => {
                let _ = request.bytes().await;
                Response::new(200)
            }
        }
    }

    let events: Arc<Mutex<Vec<ServerEvent>>> = Arc::default();
    let log = events.clone();
    let observer: Arc<dyn soyokaze::Observer> = Arc::new(move |event: &ServerEvent| log.lock().expect("poisoned").push(event.clone()));
    let (_server, handle, port) = start(handler, ServerConfig { observer: Some(observer), ..http1() }).await;

    for (target, fields) in [("/panic", ""), ("/999", ""), ("/205", ""), ("/malformed", "Transfer-Encoding: chunked\r\n")] {
        let request = format!("POST {target} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n{fields}\r\nnot a chunk\r\n");
        exchange(port, request.as_bytes(), b"").await;
    }
    handle.close(Some(5.0)).await;

    let events = events.lock().expect("poisoned").clone();
    let started = events.iter().filter(|event| event.kind == EventKind::RequestStarted).count();
    let finished: Vec<_> = events
        .iter()
        .filter(|event| event.kind == EventKind::RequestFinished)
        .map(|event| (event.target.as_deref().unwrap_or_default().to_string(), event.status_code, event.response_bytes, event.error.is_some()))
        .collect();

    assert_eq!(started, 4);
    assert_eq!(
        finished,
        vec![
            ("/panic".into(), None, None, true),
            ("/999".into(), Some(500), None, false),
            ("/205".into(), Some(205), None, false),
            ("/malformed".into(), Some(400), None, false)
        ],
    );
}

/// A connection ID tells connections apart, over a Unix socket too, whose
/// peers have no address to do it by.
#[tokio::test(flavor = "multi_thread")]
async fn unix_socket_connections_are_told_apart() {
    async fn hello(_request: Request) -> Response {
        Response::new(200)
    }

    let path = std::env::temp_dir().join(format!("soyokaze-ids-{}.sock", std::process::id()));
    let events: Arc<Mutex<Vec<ServerEvent>>> = Arc::default();
    let log = events.clone();
    let observer: Arc<dyn soyokaze::Observer> = Arc::new(move |event: &ServerEvent| log.lock().expect("poisoned").push(event.clone()));
    let server = Server::new(ServerConfig { observer: Some(observer), ..http1() });
    let handle = server.serve(hello, &[Port::UDS(path.to_string_lossy().into_owned())]).await.expect("the port did not bind");

    for _ in 0..3 {
        let mut stream = tokio::net::UnixStream::connect(&path).await.expect("no connection");
        stream.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").await.expect("not sent");
        stream.read_to_end(&mut Vec::new()).await.expect("not answered");
    }
    handle.close(Some(5.0)).await;
    let _ = std::fs::remove_file(&path);

    let events = events.lock().expect("poisoned");
    let ids: std::collections::HashSet<_> =
        events.iter().filter(|event| event.kind == EventKind::ConnectionOpened).map(|event| event.connection_id.clone()).collect();
    assert_eq!(ids.len(), 3, "{ids:?}");
}

// ----------------------------------------------------------------------- TLS

#[cfg(feature = "tls")]
mod tls {
    use super::*;

    use boring::ssl::{SslConnector, SslMethod, SslVerifyMode, StatusType};
    use soyokaze::tls::{Identity, NamedIdentity};

    fn issue(name: &str) -> (Identity, Vec<u8>) {
        let issued = rcgen::generate_simple_self_signed(vec![name.to_owned()]).expect("no certificate");
        let der = issued.cert.der().to_vec();
        (Identity::new(vec![issued.cert.pem().into_bytes()], issued.signing_key.serialize_pem().into_bytes()), der)
    }

    /// The certificate the server presents to a client naming `name`, and
    /// the OCSP response stapled to it.
    async fn presented(port: u16, name: &str) -> Result<(Vec<u8>, Option<Vec<u8>>), String> {
        let mut builder = SslConnector::builder(SslMethod::tls()).expect("no connector");
        builder.set_verify(SslVerifyMode::NONE);
        builder.set_alpn_protos(b"\x08http/1.1").expect("refused");
        let connector = builder.build();
        let mut config = connector.configure().map_err(|error| error.to_string())?;
        config.set_status_type(StatusType::OCSP).map_err(|error| error.to_string())?;
        let transport = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.map_err(|error| error.to_string())?;
        let stream = tokio_boring::connect(config, name, transport).await.map_err(|error| error.to_string())?;
        let certificate = stream.ssl().peer_certificate().ok_or("no certificate")?.to_der().map_err(|error| error.to_string())?;
        Ok((certificate, stream.ssl().ocsp_status().map(<[u8]>::to_vec)))
    }

    async fn ok(_request: Request) -> Response {
        Response::new(200)
    }

    /// RFC 6066 §3: the certificate follows the server_name the client
    /// sent; a wildcard covers exactly one more label; a reload replaces
    /// every name for handshakes that start after it.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_certificate_follows_the_name_and_a_reload() {
        let (default, default_der) = issue("default.test");
        let (named, named_der) = issue("a.test");
        let config = ServerConfig {
            identity: Some(default.clone()),
            server_names: vec![NamedIdentity::new("a.test", named.clone()), NamedIdentity::new("*.b.test", named.clone())],
            ..http1()
        };
        let (server, handle, port) = start(ok, config).await;

        assert_eq!(presented(port, "a.test").await.expect("refused").0, named_der);
        assert_eq!(presented(port, "x.b.test").await.expect("refused").0, named_der);
        assert_eq!(presented(port, "y.x.b.test").await.expect("refused").0, default_der, "a wildcard covers one label, not two");
        assert_eq!(presented(port, "other.test").await.expect("refused").0, default_der);

        server.reload(Some(named), vec![NamedIdentity::new("a.test", default)]).expect("the reload was refused");
        assert_eq!(presented(port, "a.test").await.expect("refused").0, default_der);
        assert_eq!(presented(port, "x.b.test").await.expect("refused").0, named_der);
        handle.close(Some(5.0)).await;
    }

    /// RFC 6066 §8: a server with a response staples it when the client
    /// asks with status_request, and never otherwise sends one unasked.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_ocsp_response_is_stapled_and_can_be_replaced() {
        // OCSPResponse ::= SEQUENCE { responseStatus ENUMERATED tryLater(3) }
        // (RFC 6960 §4.2.1): the smallest DER a stapling client accepts.
        let first = vec![0x30, 0x03, 0x0a, 0x01, 0x03];
        let second = vec![0x30, 0x03, 0x0a, 0x01, 0x02];
        let (identity, _) = issue("a.test");
        let (server, handle, port) = start(ok, ServerConfig { identity: Some(identity.clone().with_ocsp(first.clone())), ..http1() }).await;

        assert_eq!(presented(port, "a.test").await.expect("refused").1, Some(first));
        server.reload(Some(identity.clone().with_ocsp(second.clone())), Vec::new()).expect("refused");
        assert_eq!(presented(port, "a.test").await.expect("refused").1, Some(second));

        assert!(server.reload(Some(identity.with_ocsp(vec![0x04, 0x00])), Vec::new()).is_err(), "a response that is not a DER SEQUENCE is refused");
        handle.close(Some(5.0)).await;
    }

    /// With no default identity, a name that matches nothing is refused.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_name_that_matches_nothing_is_refused_without_a_default() {
        let (named, named_der) = issue("a.test");
        let (_server, handle, port) = start(ok, ServerConfig { server_names: vec![NamedIdentity::new("a.test", named)], ..http1() }).await;
        assert_eq!(presented(port, "a.test").await.expect("refused").0, named_der);
        assert!(presented(port, "other.test").await.is_err());
        handle.close(Some(5.0)).await;
    }
}

#[tokio::test]
async fn reloading_a_plaintext_server_is_refused() {
    let server = Server::new(ServerConfig::default());
    assert!(matches!(server.reload(None, Vec::new()), Err(Error::Invalid(_))));
}

// ------------------------------------------------------- graceful shutdown

#[derive(Clone)]
struct Held {
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl Handler for Held {
    async fn on_request(&self, _request: Request) -> Response {
        self.entered.notify_one();
        self.release.notified().await;
        Response::new(200).with_body("finished")
    }
}

/// RFC 9113 §6.8: a server shutting down sends GOAWAY "to initiate graceful
/// connection shutdown" and goes on to finish the streams it already took.
/// The GOAWAY goes out at once, not after the last of those streams: until
/// it arrives the peer goes on opening streams that will never be answered.
#[tokio::test(flavor = "multi_thread")]
async fn shutting_down_sends_goaway_before_the_streams_in_flight_finish() {
    use soyokaze::types::StreamID;
    use soyokaze::versions::common::Buffer;
    use soyokaze::versions::h2::{self, Frame, Settings};

    let held = Held { entered: Arc::new(tokio::sync::Notify::new()), release: Arc::new(tokio::sync::Notify::new()) };
    let (_server, handle, port) = start(held.clone(), ServerConfig { versions: vec![Version::V2_0], ..ServerConfig::default() }).await;

    let mut stream = tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await.expect("no connection");
    let block = soyokaze::codecs::hpack::Encoder::new().encode(&[
        soyokaze::codecs::fields::HeaderField::new(":method", "GET"),
        soyokaze::codecs::fields::HeaderField::new(":scheme", "http"),
        soyokaze::codecs::fields::HeaderField::new(":authority", "example.test"),
        soyokaze::codecs::fields::HeaderField::new(":path", "/"),
    ]);
    let mut opening = bytes::BytesMut::new();
    opening.extend_from_slice(h2::PREFACE);
    Frame::Settings { ack: false, params: Vec::new() }.encode_into(&mut opening);
    Frame::Headers { stream_id: StreamID(1), end_stream: true, end_headers: true, dependency: None, block: block.into() }.encode_into(&mut opening);
    stream.write_all(&opening).await.expect("the request did not go out");

    tokio::time::timeout(WAIT, held.entered.notified()).await.expect("the handler was never reached");

    let closing = tokio::spawn(handle.close(Some(5.0)));

    let mut inbox = Buffer::new();
    let mut frames = Vec::new();
    let deadline = tokio::time::Instant::now() + WAIT;
    let goaway = |frames: &[Frame]| frames.iter().any(|frame| matches!(frame, Frame::GoAway { .. }));
    while !goaway(&frames) {
        match tokio::time::timeout_at(deadline, inbox.fill(&mut stream, 0.0)).await {
            Ok(Ok(true)) => {}
            _ => break,
        }
        while let Ok(Some((frame, _))) = Frame::take(inbox.as_bytes_mut(), Settings::MAXIMUM_FRAME_SIZE) {
            frames.extend(frame.ok());
        }
    }

    assert!(goaway(&frames), "no GOAWAY while a stream was still being answered: {frames:?}");
    assert!(
        !frames.iter().any(|frame| matches!(frame, Frame::Headers { stream_id: StreamID(1), .. })),
        "the stream was answered before its handler finished: {frames:?}"
    );

    // The stream taken before the GOAWAY is still answered.
    held.release.notify_one();
    let mut answered = false;
    while !answered {
        match tokio::time::timeout_at(deadline, inbox.fill(&mut stream, 0.0)).await {
            Ok(Ok(true)) => {}
            _ => break,
        }
        while let Ok(Some((frame, _))) = Frame::take(inbox.as_bytes_mut(), Settings::MAXIMUM_FRAME_SIZE) {
            answered |= matches!(frame, Ok(Frame::Headers { stream_id: StreamID(1), .. }));
        }
    }
    assert!(answered, "the stream in flight was not answered after the GOAWAY");

    closing.await.expect("the close failed");
}

/// RFC 4291 §2.5.5.2: an IPv4-mapped address carries the IPv4 one in its
/// last 32 bits, so a mapped network's prefix counts 96 bits before them.
#[test]
fn a_network_written_in_the_mapped_form_holds_its_ipv4_addresses() {
    use soyokaze::forwarded::IPNetwork;
    let holds = |network: &str, address: &str| IPNetwork::parse(network).expect("a network").contains(address.parse().expect("an address"));

    for address in ["10.1.2.3", "::ffff:10.1.2.3"] {
        assert!(holds("::ffff:10.0.0.0/104", address), "{address}");
        assert!(!holds("::ffff:11.0.0.0/104", address), "{address}");
        assert!(holds("::ffff:0:0/96", address), "{address}");

        assert!(holds("10.0.0.0/8", address), "{address}");
    }
    assert!(!holds("::ffff:10.0.0.0/104", "2001:db8::1"));
    assert!(IPNetwork::parse("::ffff:10.0.0.0/8").is_err(), "every IPv4 address, where 10.0.0.0/8 was meant");
}

/// RFC 7239 §4: pairs are separated by `;`, and whitespace alone separates
/// nothing.
#[test]
fn whitespace_does_not_separate_forwarded_pairs() {
    use soyokaze::forwarded::Forwarded;
    assert!(Forwarded::parse("for=192.0.2.1 proto=https", 9).is_err());
    assert_eq!(Forwarded::parse("for=192.0.2.1 ; proto=https , for=b \t", 9).map(|elements| elements.len()).ok(), Some(2));
}

/// The PROXY protocol, §2.1: a receiver must ignore anything after
/// `UNKNOWN` up to the CRLF, which need not be text.
#[test]
fn whatever_follows_an_unknown_proxy_line_is_ignored() {
    use soyokaze::proxyprotocol::ProxyHeader;
    for line in [&b"PROXY UNKNOWN\r\n"[..], b"PROXY UNKNOWN \xff\xfe anything\r\n"] {
        let (header, used) = ProxyHeader::parse(line, 4096).expect("refused").expect("short");
        assert!(!header.relayed);
        assert_eq!(used, line.len());
    }
    assert!(ProxyHeader::parse(b"PROXY UNKNOWNS\r\n", 4096).is_err());
}
