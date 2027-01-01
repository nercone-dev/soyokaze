//! What a client, and so a proxy built on one, needs to pass messages on
//! as they come, checked against the RFCs over HTTP/1.1, HTTP/2 and
//! HTTP/3: interim responses delivered as they arrive (RFC 9110 §15.2,
//! RFC 8297), a trailer section at the end of a streamed body (RFC 9110
//! §6.5; RFC 9112 §7.1.2, RFC 9113 §8.1, RFC 9114 §4.1), and a client whose
//! connections act as a proxy rather than a user agent (RFC 9110 §7.7).
//!
//! Every server listens on a kernel-chosen loopback port and is closed by
//! the test that started it.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use soyokaze::{
    Body, BodyReader, BodyStream, Client, ClientConfig, Error, Handler, Headers, Identity, Interim, Method, Piece, Port, Request, Response, Role, Server,
    ServerConfig, ServerHandle, Version,
};

const WAIT: Duration = Duration::from_secs(5);

const VERSIONS: &[Version] = &[
    Version::V1_1,
    Version::V2_0,
    #[cfg(feature = "http3")]
    Version::V3_0,
];

struct Certificate {
    der: Vec<u8>,
    key: Vec<u8>,
}

fn certificate() -> Certificate {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("no certificate");
    Certificate { der: issued.cert.der().to_vec(), key: issued.signing_key.serialize_der() }
}

/// A server speaking `version` alone with `handler`, a client for it
/// configured from `config`, and the base URL to reach it at.
async fn serve<H: Handler + Clone>(version: Version, handler: H, config: ClientConfig) -> (ServerHandle, Client, String) {
    let base = ClientConfig { versions: vec![version], request_timeout: 5.0, ..config };
    match version {
        Version::V3_0 => {
            let certificate = certificate();
            let server = Server::new(ServerConfig {
                versions: vec![Version::V3_0],
                identity: Some(Identity::new(vec![certificate.der.clone()], certificate.key)),
                ..ServerConfig::default()
            });
            let handle = server.serve(handler, &[Port::QUIC(0)]).await.expect("the QUIC port did not bind");
            let port = handle.address().expect("no address").port();
            let client = Client::new(ClientConfig { roots: Some(vec![certificate.der]), ..base });
            (handle, client, format!("https://localhost:{port}"))
        }
        version => {
            let server = Server::new(ServerConfig { versions: vec![version], ..ServerConfig::default() });
            let handle = server.serve(handler, &[Port::TCP(0)]).await.expect("the port did not bind");
            let port = handle.address().expect("no address").port();
            let client = Client::new(ClientConfig { secure: false, ..base });
            (handle, client, format!("http://127.0.0.1:{port}"))
        }
    }
}

/// Reads a body to its end, keeping the trailer section it ends with.
async fn drain(body: &mut Option<Body>, trailers: &mut Option<Headers>) -> Result<Vec<u8>, Error> {
    let mut read = Vec::new();
    while let Some(piece) = Body::next_piece(body, trailers).await? {
        read.extend_from_slice(&piece);
    }
    Ok(read)
}

fn fields(pairs: &[(&str, &str)]) -> Headers {
    let mut headers = Headers::new();
    for (name, value) in pairs {
        headers.append(*name, *value);
    }
    headers
}

// ---------------------------------------------------------- interim responses

/// Sends a `103 Early Hints`, then holds the final response until it is
/// let go.
#[derive(Clone, Default)]
struct Hinting {
    release: Arc<tokio::sync::Notify>,
}

impl Handler for Hinting {
    async fn on_request(&self, request: Request) -> Response {
        let hint = Response::new(103).with_header("link", "</style.css>; rel=preload; as=style");
        let _ = request.send_interim(hint).await;
        self.release.notified().await;
        Response::new(200).with_body("final")
    }
}

/// RFC 9110 §15.2 and RFC 8297 §2: a 1xx precedes the final response, and
/// an early hint is of use only if the client has it before the final one
/// arrives. A request's `interim` is handed each one as it arrives, while
/// the server still holds the final response back; the final one still
/// lists it in `informational`.
#[tokio::test(flavor = "multi_thread")]
async fn an_interim_response_is_delivered_before_the_final_one() {
    for &version in VERSIONS {
        let hinting = Hinting::default();
        let (handle, client, base) = serve(version, hinting.clone(), ClientConfig::default()).await;

        let (seen, mut hints) = tokio::sync::mpsc::unbounded_channel();
        let mut request = Request::new(Method::GET, format!("{base}/"));
        request.interim = Some(Interim::hook(move |response| {
            let _ = seen.send(response);
        }));

        let sending = tokio::spawn(async move { client.send(request).await });

        let hint = tokio::time::timeout(WAIT, hints.recv())
            .await
            .unwrap_or_else(|_| panic!("{version}: no interim response before the final one"))
            .expect("the hook is gone");
        assert_eq!(hint.status_code, 103, "{version}");
        assert_eq!(hint.headers.get("link"), Some("</style.css>; rel=preload; as=style"), "{version}");
        assert!(hint.body.is_none(), "{version}: a 1xx carries no content (RFC 9110 §15.2)");
        assert!(!sending.is_finished(), "{version}: the final response was held back, so the request is still waiting");

        hinting.release.notify_one();
        let mut response = tokio::time::timeout(WAIT, sending).await.expect("no final response").expect("the task failed").expect("the request failed");
        assert_eq!(response.status_code, 200, "{version}");
        assert_eq!(response.informational.iter().map(|interim| interim.status_code).collect::<Vec<_>>(), vec![103], "{version}");
        assert_eq!(drain(&mut response.body, &mut response.trailers).await.expect("no body"), b"final", "{version}");
        assert!(hints.try_recv().is_err(), "{version}: one interim response, delivered once");

        handle.close(Some(1.0)).await;
    }
}

/// Forwards each request to `upstream` through `client`, its `interim`
/// with it, as a proxy that passes 1xx responses on must (RFC 9110 §15.2).
#[derive(Clone)]
struct Gateway {
    client: Arc<Client>,
    upstream: String,
}

impl Handler for Gateway {
    async fn on_request(&self, request: Request) -> Response {
        let mut forwarded = Request::new(request.method, format!("{}{}", self.upstream, request.target));
        forwarded.interim = request.interim.clone();
        match self.client.send(forwarded).await {
            Ok(mut response) => {
                let body = drain(&mut response.body, &mut response.trailers).await.unwrap_or_default();
                Response::new(response.status_code).with_body(body)
            }
            Err(error) => Response::new(502).with_body(error.to_string()),
        }
    }
}

/// RFC 9110 §15.2: a proxy MUST forward 1xx responses unless the request
/// was HTTP/1.0 or the proxy itself asked for them. A request a gateway
/// received, sent on with its own `interim`, passes the next hop's early
/// hint to the gateway's client while the next hop still holds its final
/// response back.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_passes_an_interim_response_on_as_it_arrives() {
    for &version in VERSIONS {
        let hinting = Hinting::default();
        let (origin, client, base) = serve(version, hinting.clone(), ClientConfig { role: Role::Proxy, ..ClientConfig::default() }).await;

        let gateway = Server::new(ServerConfig { versions: vec![Version::V1_1], ..ServerConfig::default() });
        let front = gateway.serve(Gateway { client: Arc::new(client), upstream: base }, &[Port::TCP(0)]).await.expect("the port did not bind");
        let port = front.address().expect("no address").port();

        let mut stream = tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await.expect("no connection");
        stream.write_all(b"GET / HTTP/1.1\r\nHost: gateway\r\n\r\n").await.expect("the request did not go out");

        let mut received = Vec::new();
        let mut buffer = [0u8; 4096];
        while !received.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = tokio::time::timeout(WAIT, stream.read(&mut buffer))
                .await
                .unwrap_or_else(|_| panic!("{version}: the hint was not passed on before the final response"))
                .expect("the read failed");
            assert_ne!(read, 0, "{version}: the gateway closed");
            received.extend_from_slice(&buffer[..read]);
        }
        let head = String::from_utf8_lossy(&received).into_owned();
        assert!(head.starts_with("HTTP/1.1 103 "), "{version}: {head}");
        assert!(head.to_ascii_lowercase().contains("link: </style.css>; rel=preload; as=style"), "{version}: {head}");

        hinting.release.notify_one();
        let deadline = tokio::time::Instant::now() + WAIT;
        while !String::from_utf8_lossy(&received).contains("final") {
            match tokio::time::timeout_at(deadline, stream.read(&mut buffer)).await {
                Ok(Ok(read)) if read > 0 => received.extend_from_slice(&buffer[..read]),
                _ => break,
            }
        }
        let whole = String::from_utf8_lossy(&received).into_owned();
        assert!(whole.contains("HTTP/1.1 200 "), "{version}: {whole}");
        assert!(whole.find("HTTP/1.1 103 ") < whole.find("HTTP/1.1 200 "), "{version}: the hint comes first");

        front.close(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    }
}

/// `Interim::post` queues without waiting, keeps the order responses were
/// posted in, and refuses what is not an interim response: a status outside
/// 1xx, and `101`, which only an upgrade answers with (RFC 9110 §15.2.2).
#[test]
fn interim_responses_are_posted_in_order_and_only_1xx_other_than_101() {
    let (interim, receiver) = Interim::channel();

    assert!(matches!(interim.post(Response::new(200)), Err(Error::Invalid(_))));
    assert!(matches!(interim.post(Response::new(101)), Err(Error::Invalid(_))));
    assert!(receiver.try_receive().is_none(), "nothing refused is queued");

    let _first = interim.post(Response::new(103).with_header("link", "</a.css>; rel=preload")).expect("refused");
    let _second = interim.post(Response::new(103).with_header("link", "</b.css>; rel=preload").with_body("ignored")).expect("refused");

    let (first, _) = receiver.try_receive().expect("the first is queued");
    let (second, _) = receiver.try_receive().expect("the second is queued");
    assert_eq!(first.headers.get("link"), Some("</a.css>; rel=preload"));
    assert_eq!(second.headers.get("link"), Some("</b.css>; rel=preload"));
    assert!(second.body.is_none(), "a 1xx has no content (RFC 9110 §15.2)");
    assert!(receiver.try_receive().is_none());

    drop(receiver);
    assert!(matches!(interim.post(Response::new(103)), Err(Error::Closed)), "nothing is queued once the final response went");
}

/// A hook sees every interim response it is given, without a body, and
/// what it refuses is refused as a channel refuses it.
#[test]
fn a_hook_is_handed_each_interim_response_without_its_body() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&seen);
    let interim = Interim::hook(move |response| kept.lock().expect("poisoned").push((response.status_code, response.body.is_some())));

    interim.post(Response::new(100)).expect("refused");
    interim.post(Response::new(103).with_body("x")).expect("refused");

    // As it arrives over HTTP/2 or HTTP/3, a response still carries its
    // `:status`, which belongs to that framing (RFC 9113 §8.3.2, RFC 9114
    // §4.3.2) and is not handed on.
    let fields = Arc::new(Mutex::new(Vec::new()));
    let names = Arc::clone(&fields);
    let stripping = Interim::hook(move |response| names.lock().expect("poisoned").extend(response.headers.fields().iter().map(|field| field.name.to_string())));
    stripping.post(Response::new(103).with_header(":status", "103").with_header("link", "</a.css>")).expect("refused");
    assert_eq!(*fields.lock().expect("poisoned"), vec!["link".to_owned()]);

    // RFC 9110 §7.6.1: connection-specific fields, and those `Connection`
    // names, belonged to the connection it arrived on and are not handed on.
    fields.lock().expect("poisoned").clear();
    let hop =
        Response::new(103).with_header("connection", "x-hop").with_header("x-hop", "1").with_header("keep-alive", "timeout=5").with_header("link", "</b.css>");
    stripping.post(hop).expect("refused");
    assert_eq!(*fields.lock().expect("poisoned"), vec!["link".to_owned()]);
    assert!(matches!(interim.post(Response::new(204)), Err(Error::Invalid(_))));

    assert_eq!(*seen.lock().expect("poisoned"), vec![(100, false), (103, false)]);
    assert!(!interim.continued());
}

// ------------------------------------------------------------------ trailers

/// Answers with the request's body, followed by a line per trailer field
/// that came with it.
#[derive(Clone)]
struct TrailerEcho;

impl Handler for TrailerEcho {
    async fn on_request(&self, request: Request) -> Response {
        let mut request = request;
        let mut text = match drain(&mut request.body, &mut request.trailers).await {
            Ok(body) => String::from_utf8_lossy(&body).into_owned(),
            Err(error) => return Response::new(400).with_body(error.to_string()),
        };
        for field in request.trailers.iter().flat_map(Headers::fields) {
            text.push_str(&format!("\n{}: {}", field.name, String::from_utf8_lossy(field.value.as_bytes())));
        }
        Response::new(200).with_body(text)
    }
}

/// RFC 9110 §6.5: a trailer section follows the content. Set on a streamed
/// body through its sender, it goes out after the last piece — chunked
/// trailers over HTTP/1.1 (RFC 9112 §7.1.2), a trailing HEADERS over HTTP/2
/// (RFC 9113 §8.1) and HTTP/3 (RFC 9114 §4.1) — after the message's own.
#[tokio::test(flavor = "multi_thread")]
async fn a_streamed_body_ends_with_the_trailer_section_its_sender_set() {
    for &version in VERSIONS {
        let (handle, client, base) = serve(version, TrailerEcho, ClientConfig::default()).await;

        let (sender, stream) = BodyStream::channel(4, None);
        let mut request = Request::new(Method::POST, format!("{base}/"));
        request.body = Some(Body::Stream(stream));
        request.trailers = Some(fields(&[("x-first", "message")]));

        let producing = tokio::spawn(async move {
            sender.send("hello, ").await?;
            sender.send("world").await?;
            sender.set_trailers(fields(&[("x-checksum", "abc123")]))
        });

        let mut response = tokio::time::timeout(WAIT, client.send(request)).await.expect("no response").expect("the request failed");
        producing.await.expect("the producer failed").expect("the producer was refused");
        let body = drain(&mut response.body, &mut response.trailers).await.expect("no body");
        assert_eq!(String::from_utf8_lossy(&body), "hello, world\nx-first: message\nx-checksum: abc123", "{version}");

        handle.close(Some(1.0)).await;
    }
}

/// Answers with the request's own body, as it arrives, as a proxy streams
/// a body through.
#[derive(Clone)]
struct BodyEcho;

impl Handler for BodyEcho {
    async fn on_request(&self, request: Request) -> Response {
        // A small body may have arrived whole, its trailer section beside
        // it; a larger one brings its own at its end. Both are passed on.
        let mut response = Response::new(200);
        response.body = request.body;
        response.trailers = request.trailers;
        response
    }
}

/// RFC 9110 §6.5 and §7.6: a body passed on as it arrives is passed on
/// whole, trailer section included, without being held. A response whose
/// body is a request's body still arriving ends with that request's
/// trailers, over each version.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_passed_on_as_it_arrives_brings_its_trailer_section() {
    for &version in VERSIONS {
        let (handle, client, base) = serve(version, BodyEcho, ClientConfig::default()).await;

        let (sender, stream) = BodyStream::channel(4, None);
        let mut request = Request::new(Method::POST, format!("{base}/"));
        request.body = Some(Body::Stream(stream));
        let producing = tokio::spawn(async move {
            sender.send("streamed").await?;
            sender.set_trailers(fields(&[("grpc-status", "0"), ("grpc-message", "ok")]))
        });

        let mut response = tokio::time::timeout(WAIT, client.send(request)).await.expect("no response").expect("the request failed");
        producing.await.expect("the producer failed").expect("the producer was refused");
        let body = tokio::time::timeout(WAIT, drain(&mut response.body, &mut response.trailers)).await.expect("the body never ended").expect("no body");
        assert_eq!(body, b"streamed", "{version}");
        let trailers = response.trailers.unwrap_or_else(|| panic!("{version}: no trailer section came back"));
        assert_eq!(trailers.get("grpc-status"), Some("0"), "{version}");
        assert_eq!(trailers.get("grpc-message"), Some("ok"), "{version}");

        handle.close(Some(1.0)).await;
    }
}

/// RFC 9113 §8.1 and RFC 9114 §4.1 let a message with `Content-Length`
/// carry a trailer section after its DATA. Over HTTP/1.1 a body framed with
/// `Content-Length` has no place for one (RFC 9112 §6.1, §7.1.2): the
/// message goes out complete, without it.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_with_a_length_carries_its_trailers_only_where_the_framing_allows() {
    for &version in VERSIONS {
        let (handle, client, base) = serve(version, TrailerEcho, ClientConfig::default()).await;

        let (sender, stream) = BodyStream::channel(4, Some(5));
        // Set before the last piece: a stream with a length ends as soon as
        // it has all been read.
        sender.set_trailers(fields(&[("x-digest", "d")])).expect("refused");
        let mut request = Request::new(Method::POST, format!("{base}/"));
        request.body = Some(Body::Stream(stream));
        let producing = tokio::spawn(async move { sender.send("12345").await });

        let mut response = tokio::time::timeout(WAIT, client.send(request)).await.expect("no response").expect("the request failed");
        producing.await.expect("the producer failed").expect("the producer was refused");
        let body = String::from_utf8_lossy(&drain(&mut response.body, &mut response.trailers).await.expect("no body")).into_owned();
        match version {
            Version::V1_1 => assert_eq!(body, "12345", "Content-Length framing carries no trailer section"),
            _ => assert_eq!(body, "12345\nx-digest: d", "{version}"),
        }

        handle.close(Some(1.0)).await;
    }
}

/// RFC 9110 §6.5.1: a sender MUST NOT generate a trailer field unless it
/// knows the field may be one; framing, routing, request modifiers,
/// authentication and response control fields may not. A sender refuses
/// them, and refuses a second section, before anything is sent.
#[test]
fn a_sender_refuses_a_trailer_field_that_may_not_trail_and_a_second_section() {
    let (sender, _stream) = BodyStream::channel(1, None);

    for name in ["content-length", "transfer-encoding", "host", "authorization", "content-type", "cache-control", "set-cookie"] {
        let refused = sender.set_trailers(fields(&[(name, "1")]));
        assert!(matches!(refused, Err(Error::Invalid(_))), "{name} may not be a trailer field: {refused:?}");
    }

    sender.set_trailers(fields(&[("x-ok", "1")])).expect("an extension field may trail");
    assert!(matches!(sender.set_trailers(fields(&[("x-again", "1")])), Err(Error::Invalid(_))), "one trailer section per body");
}

/// A sender whose stream is gone has nowhere to put a trailer section.
#[test]
fn a_sender_whose_stream_is_gone_takes_no_trailer_section() {
    let (sender, stream) = BodyStream::channel(1, None);
    drop(stream);
    assert!(matches!(sender.set_trailers(fields(&[("x-late", "1")])), Err(Error::Closed)));
}

/// The trailer section is the body's last part, so it is not handed out
/// before the body has ended, and it is handed out once.
#[tokio::test]
async fn a_reader_hands_the_trailer_section_over_once_and_only_at_the_end() {
    let (sender, stream) = BodyStream::channel(2, None);
    sender.send("piece").await.expect("refused");
    sender.set_trailers(fields(&[("x-end", "1")])).expect("refused");
    drop(sender);

    let mut reader = BodyReader::new(stream, 1024).expect("no reader");
    assert_eq!(reader.next(true).await.expect("no piece"), Piece::Data(Bytes::from_static(b"piece")));
    assert!(reader.trailers().is_none(), "not before the end");
    assert_eq!(reader.next(true).await.expect("no end"), Piece::End);

    let held = fields(&[("x-own", "0")]);
    let trailers = reader.end_trailers(Some(held)).expect("no trailer section");
    let names: Vec<&str> = trailers.fields().iter().map(|field| field.name.as_str()).collect();
    assert_eq!(names, vec!["x-own", "x-end"], "the message's own section comes first");
    assert!(reader.trailers().is_none(), "handed over once");
}

// --------------------------------------------------------------------- roles

// The gzip representation of "plain text", also served by builds without a codec.
const GZIP: &[u8] = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\x2b\xc8\x49\xcc\xcc\x53\x28\x49\xad\x28\x01\x00\xb8\x0f\x0b\x44\x0a\x00\x00\x00";

/// Records the request's `Accept-Encoding`, and answers with a gzip-coded
/// body labelled as such.
#[derive(Clone, Default)]
struct Coded {
    accepted: Arc<Mutex<Vec<Option<String>>>>,
}

impl Handler for Coded {
    async fn on_request(&self, request: Request) -> Response {
        self.accepted.lock().expect("poisoned").push(request.headers.get("accept-encoding").map(str::to_owned));
        Response::new(200).with_header("content-encoding", "gzip").with_body(Bytes::from_static(GZIP))
    }
}

/// RFC 9110 §7.7: a proxy that forwards a message must not transform its
/// content on its own account, and RFC 9110 §12.5.3 makes
/// `Accept-Encoding` the user agent's to send. A client acting as a proxy
/// adds no `Accept-Encoding` and hands back a coded response as it came; one
/// acting as a user agent does both when the codec is available.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_acting_as_a_proxy_neither_asks_for_nor_decodes_a_coding() {
    for &version in VERSIONS {
        for role in [Role::Proxy, Role::UserAgent] {
            let coded = Coded::default();
            let (handle, client, base) = serve(version, coded.clone(), ClientConfig { role, ..ClientConfig::default() }).await;

            let mut response =
                tokio::time::timeout(WAIT, client.send(Request::new(Method::GET, format!("{base}/")))).await.expect("no response").expect("the request failed");
            let body = drain(&mut response.body, &mut response.trailers).await.expect("no body");
            let accepted = coded.accepted.lock().expect("poisoned").pop().expect("no request arrived");

            match role {
                Role::Proxy => {
                    assert_eq!(accepted, None, "{version}: a proxy adds no Accept-Encoding");
                    assert_eq!(response.headers.get("content-encoding"), Some("gzip"), "{version}: the coding is left as it came");
                    assert_eq!(body, GZIP, "{version}");
                }
                _ if !cfg!(feature = "gzip") => {
                    assert!(!accepted.is_some_and(|value| value.contains("gzip")), "{version}: gzip is unavailable");
                    assert_eq!(response.headers.get("content-encoding"), Some("gzip"), "{version}");
                    assert_eq!(body, GZIP, "{version}");
                }
                _ => {
                    assert!(accepted.is_some_and(|value| value.contains("gzip")), "{version}: a user agent names the codings it reads");
                    assert_eq!(response.headers.get("content-encoding"), None, "{version}: the coding was taken off");
                    assert_eq!(body, b"plain text", "{version}");
                }
            }

            handle.close(Some(1.0)).await;
        }
    }
}

/// A client sends requests, so its connections can act only as a user
/// agent or a proxy (`Role::is_client`); any other role is refused when a
/// connection is opened, rather than taken for one of those.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_refuses_a_role_that_sends_no_requests() {
    for role in [Role::Origin, Role::Gateway, Role::Tunnel] {
        let (handle, client, base) = serve(Version::V1_1, BodyEcho, ClientConfig { role, ..ClientConfig::default() }).await;
        let refused = tokio::time::timeout(WAIT, client.send(Request::new(Method::GET, format!("{base}/")))).await.expect("no answer");
        assert!(matches!(refused, Err(Error::Invalid(_))), "{role:?}: {refused:?}");
        handle.close(Some(1.0)).await;
    }
}

/// Answers with a body held in memory and a trailer section.
#[derive(Clone)]
struct Trailing;

impl Handler for Trailing {
    async fn on_request(&self, _request: Request) -> Response {
        let mut response = Response::new(200).with_body("abc");
        response.trailers = Some(fields(&[("x-sum", "6")]));
        response
    }
}

/// RFC 9112 §7.1.2: a trailer section goes only after a chunked body, so a
/// message carrying one is chunked to an HTTP/1.1 peer even when its length
/// is known; an HTTP/1.0 peer has no chunked coding (RFC 9112 §7) and gets
/// the body framed by its length, without the section.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_with_trailers_is_chunked_where_the_peer_can_read_chunks() {
    let server = Server::new(ServerConfig { versions: vec![Version::V1_1], ..ServerConfig::default() });
    let handle = server.serve(Trailing, &[Port::TCP(0)]).await.expect("the port did not bind");
    let port = handle.address().expect("no address").port();

    for (request, chunked) in [(&b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"[..], true), (&b"GET / HTTP/1.0\r\n\r\n"[..], false)] {
        let mut stream = tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await.expect("no connection");
        stream.write_all(request).await.expect("the request did not go out");
        let mut received = Vec::new();
        let _ = tokio::time::timeout(WAIT, stream.read_to_end(&mut received)).await;
        let text = String::from_utf8_lossy(&received).to_ascii_lowercase();

        match chunked {
            true => {
                assert!(text.contains("transfer-encoding: chunked\r\n"), "{text}");
                assert!(!text.contains("content-length"), "{text}");
                assert!(text.ends_with("\r\n\r\n3\r\nabc\r\n0\r\nx-sum: 6\r\n\r\n"), "{text}");
            }
            false => {
                assert!(text.contains("content-length: 3\r\n"), "{text}");
                assert!(text.ends_with("\r\n\r\nabc"), "{text}");
            }
        }
    }

    handle.close(Some(1.0)).await;
}
