//! Bodies read a piece at a time while they are sent: files, readers and
//! channels, over every version, end to end through a real server and client.
//!
//! What is checked is what the specifications require of the bytes on the
//! wire and of the message the peer reads, not how the crate gets there.

use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use soyokaze::types::{Body, BodyStream, Headers, Method, Port, Version};
use soyokaze::{Client, ClientConfig, Compression, FileResponse, Handler, Identity, Request, Response, Server, ServerConfig};

/// A file of `size` octets that are not all alike, so a piece sent out of
/// place or twice shows up as a mismatch.
struct Fixture {
    path: std::path::PathBuf,
    content: Vec<u8>,
}

impl Fixture {
    fn new(name: &str, size: usize) -> Self {
        let content: Vec<u8> = (0..size).map(|index| (index * 7 + index / 251) as u8).collect();
        let path = std::env::temp_dir().join(format!("soyokaze-streaming-{}-{name}", std::process::id()));
        std::fs::write(&path, &content).expect("the fixture did not write");
        Self { path, content }
    }

    fn path(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The pieces the channel routes send, in order.
const PIECES: [&[u8]; 4] = [b"first piece|", b"second piece|", b"third piece|", b"last piece"];

fn joined() -> Vec<u8> {
    PIECES.concat()
}

/// A body sent through a channel, one piece at a time, by a task of its own.
fn channel_body() -> BodyStream {
    let (sender, stream) = BodyStream::channel(1, None);

    tokio::spawn(async move {
        for piece in PIECES {
            if sender.send(Bytes::from_static(piece)).await.is_err() {
                return;
            }
            tokio::task::yield_now().await;
        }
    });

    stream
}

#[derive(Clone)]
struct Streamer {
    file: Arc<Fixture>,
}

impl Handler for Streamer {
    async fn on_request(&self, request: Request) -> Response {
        match request.path() {
            "/file" => FileResponse::new(self.file.path()),
            "/serve" => FileResponse::serve(&request, self.file.path()).await,
            "/channel" => Response::new(200).with_body(Body::Stream(channel_body())),
            "/coded" => Response::new(200).with_body(Body::Stream(channel_body())).with_compression(Compression::Auto),
            "/coded-file" => FileResponse::new(self.file.path()).with_compression(Compression::Auto),
            "/trailers" => {
                let mut response = Response::new(200).with_body(Body::Stream(channel_body()));
                response.trailers = Some(Headers::from([("x-checksum", "done")]));
                response
            }
            // Claims 100 octets and delivers 10.
            "/short" => Response::new(200).with_body(Body::Stream(BodyStream::new(&b"ten octets"[..], Some(100)))),
            "/declared-short" => {
                let stream = BodyStream::new(&b"ten octets"[..], None);
                Response::new(200).with_header("content-length", "100").with_body(Body::Stream(stream))
            }
            _ => Response::new(404),
        }
    }
}

struct Certificate {
    der: Vec<u8>,
    key: Vec<u8>,
}

fn certificate() -> Certificate {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("no certificate");
    Certificate { der: issued.cert.der().to_vec(), key: issued.signing_key.serialize_der() }
}

/// A server for `version` with `handler`, and a client that reaches it, and
/// the URL prefix that names it.
async fn serve(version: Version, handler: Streamer) -> (soyokaze::ServerHandle, Client, String) {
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

            let client = Client::new(ClientConfig { versions: vec![Version::V3_0], roots: Some(vec![certificate.der]), ..ClientConfig::default() });
            (handle, client, format!("https://localhost:{port}"))
        }
        version => {
            let server = Server::new(ServerConfig { versions: vec![version], ..ServerConfig::default() });
            let handle = server.serve(handler, &[Port::TCP(0)]).await.expect("the port did not bind");
            let port = handle.address().expect("no address").port();

            let client = Client::new(ClientConfig { versions: vec![version], secure: false, ..ClientConfig::default() });
            (handle, client, format!("http://127.0.0.1:{port}"))
        }
    }
}

const VERSIONS: [Version; 3] = [Version::V1_1, Version::V2_0, Version::V3_0];

/// Sends `request` and reads the whole response, body and trailers, in.
async fn fetch(client: &Client, request: Request) -> Result<Response, soyokaze::Error> {
    let exchange = async {
        let mut response = client.send(request).await?;
        response.bytes().await?;
        Ok(response)
    };

    tokio::time::timeout(std::time::Duration::from_secs(20), exchange).await.expect("the exchange hung")
}

fn get(url: String) -> Request {
    Request::new(Method::GET, url)
}

fn inline(response: &Response) -> Bytes {
    response.body.as_ref().and_then(Body::inline).unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_larger_than_any_piece_arrives_whole_with_its_length() {
    // Several times Limits::stream_chunk_size, so it cannot go out as one piece.
    let file = Arc::new(Fixture::new("large", 3 * 1024 * 1024 + 17));

    for version in VERSIONS {
        let (handle, client, base) = serve(version, Streamer { file: Arc::clone(&file) }).await;

        // Bound stalls, including a missing end of stream. A large QUIC
        // transfer can make steady progress for longer than this on QEMU.
        let stall = std::time::Duration::from_secs(20);
        let mut response = tokio::time::timeout(stall, client.send(get(format!("{base}/file"))))
            .await
            .unwrap_or_else(|_| panic!("{version}: no response head"))
            .unwrap_or_else(|error| panic!("{version}: {error}"));

        assert_eq!(response.status_code, 200, "{version}");
        // RFC 9110 §8.6: a sender that knows the length ahead of time should
        // send Content-Length, and it must be the length of the content.
        assert_eq!(response.headers.get("content-length"), Some(file.content.len().to_string().as_str()), "{version}");

        let mut received = 0;
        while let Some(piece) = tokio::time::timeout(stall, response.chunk())
            .await
            .unwrap_or_else(|_| panic!("{version}: stalled after {received} octets"))
            .unwrap_or_else(|error| panic!("{version}: {error}"))
        {
            let end = received + piece.len();
            assert!(!piece.is_empty(), "{version}: empty piece at {received}");
            assert!(file.content.get(received..end) == Some(&piece[..]), "{version}: file differs at or after {received}");
            received = end;
        }
        assert_eq!(received, file.content.len(), "{version}: the file ended short");

        handle.close(Some(2.0)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_response_to_head_carries_the_length_but_no_content() {
    let file = Arc::new(Fixture::new("head", 70_000));

    for version in VERSIONS {
        let (handle, client, base) = serve(version, Streamer { file: Arc::clone(&file) }).await;

        let response = fetch(&client, Request::new(Method::HEAD, format!("{base}/file"))).await.unwrap_or_else(|error| panic!("{version}: {error}"));

        // RFC 9110 §9.3.2: HEAD carries the fields GET would have, and no content.
        assert_eq!(response.status_code, 200, "{version}");
        assert_eq!(response.headers.get("content-length"), Some("70000"), "{version}");
        assert!(inline(&response).is_empty(), "{version}: a response to HEAD carried content");

        handle.close(Some(2.0)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_of_unknown_length_arrives_whole() {
    let file = Arc::new(Fixture::new("unused-channel", 1));

    for version in VERSIONS {
        let (handle, client, base) = serve(version, Streamer { file: Arc::clone(&file) }).await;

        let response = fetch(&client, get(format!("{base}/channel"))).await.unwrap_or_else(|error| panic!("{version}: {error}"));

        assert_eq!(response.status_code, 200, "{version}");
        assert_eq!(&inline(&response)[..], &joined()[..], "{version}");
        assert!(!response.headers.contains("content-length"), "{version}: a length nobody knew was claimed");

        handle.close(Some(2.0)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_streamed_body_is_coded_as_the_peer_accepts() {
    let file = Arc::new(Fixture::new("coded", 300_000));

    for version in VERSIONS {
        let (handle, client, base) = serve(version, Streamer { file: Arc::clone(&file) }).await;

        for (path, expected) in [("/coded", joined()), ("/coded-file", file.content.clone())] {
            let request = get(format!("{base}{path}")).with_header("accept-encoding", "gzip");
            let response = fetch(&client, request).await.unwrap_or_else(|error| panic!("{version} {path}: {error}"));

            // The client takes the coding off; what it took off is recorded.
            assert_eq!(response.compression, Some(Compression::Gzip), "{version} {path}: the body was not coded as accepted");
            assert!(inline(&response)[..] == expected[..], "{version} {path}: the decoded body differs");
            // RFC 9110 §12.5.5: a response chosen by Accept-Encoding says so.
            assert!(response.headers.get_all("vary").any(|value| value.eq_ignore_ascii_case("accept-encoding")), "{version} {path}");
        }

        handle.close(Some(2.0)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn trailers_follow_a_streamed_body() {
    let file = Arc::new(Fixture::new("unused-trailers", 1));

    for version in VERSIONS {
        let (handle, client, base) = serve(version, Streamer { file: Arc::clone(&file) }).await;

        let response = fetch(&client, get(format!("{base}/trailers"))).await.unwrap_or_else(|error| panic!("{version}: {error}"));

        assert_eq!(&inline(&response)[..], &joined()[..], "{version}");
        assert_eq!(response.trailers.as_ref().and_then(|trailers| trailers.get("x-checksum")), Some("done"), "{version}: the trailer section was lost");

        handle.close(Some(2.0)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_that_ends_short_of_its_length_never_looks_complete() {
    let file = Arc::new(Fixture::new("unused-short", 1));

    for version in VERSIONS {
        let (handle, client, base) = serve(version, Streamer { file: Arc::clone(&file) }).await;

        for path in ["/short", "/declared-short"] {
            // RFC 9112 §8 and RFC 9113 §8.1.1: a message that ends before its
            // declared length is incomplete, and must not be taken for whole.
            let outcome = fetch(&client, get(format!("{base}{path}"))).await;
            assert!(outcome.is_err(), "{version} {path}: a short body was delivered as complete: {outcome:?}");
        }

        handle.close(Some(2.0)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_stream_leaves_the_connection_usable_on_multiplexed_versions() {
    let file = Arc::new(Fixture::new("reuse", 5_000));

    for version in [Version::V2_0, Version::V3_0] {
        let (handle, client, base) = serve(version, Streamer { file: Arc::clone(&file) }).await;

        let url = soyokaze::URL::parse(&format!("{base}/")).expect("the URL did not parse");
        let mut connection = client.open(&url).await.expect("the dial failed");

        // The head arrives first; that the body is short shows when it is read.
        let short = soyokaze::Message::request(Method::GET, "/short", version);
        let outcome = match client.request(&mut connection, short).await {
            Ok(mut response) => response.collect_body(u64::MAX).await.map(|()| response),
            Err(error) => Err(error),
        };
        assert!(outcome.is_err(), "{version}: a short body was delivered as complete");

        // Only that stream was reset; RFC 9113 §5.4.2 and RFC 9114 §8 keep
        // the connection and its other streams going.
        let next = soyokaze::Message::request(Method::GET, "/file", version);
        let mut response = client.request(&mut connection, next).await.unwrap_or_else(|error| panic!("{version}: the connection did not survive: {error}"));
        response.collect_body(u64::MAX).await.unwrap_or_else(|error| panic!("{version}: the body did not arrive: {error}"));
        assert_eq!(response.body.as_ref().and_then(Body::inline).as_deref(), Some(&file.content[..]), "{version}");

        soyokaze::versions::connection::Connection::close(&mut connection).await;
        handle.close(Some(2.0)).await;
    }
}

/// Reads from a raw HTTP/1.x connection until `needle` has arrived.
async fn read_until(stream: &mut tokio::net::TcpStream, seen: &mut Vec<u8>, needle: &[u8]) {
    let mut buffer = [0u8; 4096];
    while !seen.windows(needle.len()).any(|window| window == needle) {
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut buffer))
            .await
            .expect("the piece did not arrive while the source was still open")
            .expect("the read failed");
        assert!(read > 0, "the connection closed before {:?} arrived", String::from_utf8_lossy(needle));
        seen.extend_from_slice(&buffer[..read]);
    }
}

#[derive(Clone)]
struct Paused {
    release: Arc<tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>>,
}

impl Handler for Paused {
    async fn on_request(&self, _request: Request) -> Response {
        let (sender, stream) = BodyStream::channel(1, None);
        let release = self.release.lock().await.take();

        tokio::spawn(async move {
            let _ = sender.send(Bytes::from_static(b"data: one\n\n")).await;
            if let Some(release) = release {
                let _ = release.await;
            }
            let _ = sender.send(Bytes::from_static(b"data: two\n\n")).await;
        });

        Response::new(200).with_header("content-type", "text/event-stream").with_body(Body::Stream(stream))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_piece_reaches_the_peer_while_the_source_is_still_producing() {
    // A body produced over time — Server-Sent Events, say — is only useful
    // if each piece goes out when it is produced, not when the body ends.
    let (release, released) = tokio::sync::oneshot::channel();
    let handler = Paused { release: Arc::new(tokio::sync::Mutex::new(Some(released))) };

    let server = Server::new(ServerConfig { versions: vec![Version::V1_1], ..ServerConfig::default() });
    let handle = server.serve(handler, &[Port::TCP(0)]).await.expect("the port did not bind");
    let port = handle.address().expect("no address").port();

    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.expect("the dial failed");
    stream.write_all(b"GET /events HTTP/1.1\r\nHost: localhost\r\n\r\n").await.expect("the request did not go out");

    let mut seen = Vec::new();
    read_until(&mut stream, &mut seen, b"data: one").await;

    let head = String::from_utf8_lossy(&seen).to_ascii_lowercase();
    // RFC 9112 §6.1: a body of unknown length to an HTTP/1.1 peer is chunked.
    assert!(head.contains("transfer-encoding: chunked"), "{head}");
    assert!(!head.contains("content-length"), "{head}");
    assert!(!seen.windows(9).any(|window| window == b"data: two"), "the second piece came before it was produced");

    release.send(()).expect("the producer is gone");
    // RFC 9112 §7.1: the body ends with the last chunk.
    read_until(&mut stream, &mut seen, b"data: two\n\n\r\n0\r\n\r\n").await;

    handle.close(Some(2.0)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_of_unknown_length_to_http_1_0_is_ended_by_closing() {
    let file = Arc::new(Fixture::new("unused-1-0", 1));

    let server = Server::new(ServerConfig { versions: vec![Version::V1_1], ..ServerConfig::default() });
    let handle = server.serve(Streamer { file }, &[Port::TCP(0)]).await.expect("the port did not bind");
    let port = handle.address().expect("no address").port();

    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.expect("the dial failed");
    stream.write_all(b"GET /channel HTTP/1.0\r\n\r\n").await.expect("the request did not go out");

    let mut seen = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut seen))
        .await
        .expect("the connection was not closed to end the body")
        .expect("the read failed");

    let text = String::from_utf8_lossy(&seen);
    let (head, body) = text.split_once("\r\n\r\n").expect("no head arrived");
    let head = head.to_ascii_lowercase();

    // RFC 9112 §6.1: HTTP/1.0 has no chunked coding, so a body of unknown
    // length is delimited by closing the connection (§6.3, rule 8).
    assert!(!head.contains("transfer-encoding"), "{head}");
    assert!(!head.contains("content-length"), "{head}");
    assert!(head.contains("connection: close"), "{head}");
    assert_eq!(body.as_bytes(), &joined()[..]);

    handle.close(Some(2.0)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_streamed_request_body_reaches_the_server() {
    // A client sends a file as a request body without reading it into memory,
    // and the server sees exactly its octets, on every version.
    #[derive(Clone)]
    struct Measure;

    impl Handler for Measure {
        async fn on_request(&self, request: Request) -> Response {
            let mut request = request;
            let body = request.bytes().await.unwrap_or_default();
            let digest = body.iter().fold(0u64, |sum, octet| sum.wrapping_mul(31).wrapping_add(u64::from(*octet)));
            Response::new(200).with_body(format!("{} {digest}", body.len()))
        }
    }

    let file = Fixture::new("upload", 1024 * 1024 + 3);
    let digest = file.content.iter().fold(0u64, |sum, octet| sum.wrapping_mul(31).wrapping_add(u64::from(*octet)));

    for version in VERSIONS {
        let (handle, client, base) = match version {
            Version::V3_0 => {
                let certificate = certificate();
                let server = Server::new(ServerConfig {
                    versions: vec![version],
                    identity: Some(Identity::new(vec![certificate.der.clone()], certificate.key)),
                    ..ServerConfig::default()
                });
                let handle = server.serve(Measure, &[Port::QUIC(0)]).await.expect("the QUIC port did not bind");
                let port = handle.address().expect("no address").port();
                let client = Client::new(ClientConfig { versions: vec![version], roots: Some(vec![certificate.der]), ..ClientConfig::default() });
                (handle, client, format!("https://localhost:{port}"))
            }
            version => {
                let server = Server::new(ServerConfig { versions: vec![version], ..ServerConfig::default() });
                let handle = server.serve(Measure, &[Port::TCP(0)]).await.expect("the port did not bind");
                let port = handle.address().expect("no address").port();
                let client = Client::new(ClientConfig { versions: vec![version], secure: false, ..ClientConfig::default() });
                (handle, client, format!("http://127.0.0.1:{port}"))
            }
        };

        let request = Request::new(Method::POST, format!("{base}/upload")).with_body(Body::file(file.path()));
        let mut response = fetch(&client, request).await.unwrap_or_else(|error| panic!("{version}: {error}"));
        assert_eq!(response.text().await.expect("no text"), format!("{} {digest}", file.content.len()), "{version}");

        // And a body of unknown length, which HTTP/1.1 sends chunked.
        let request = Request::new(Method::POST, format!("{base}/upload")).with_body(Body::Stream(channel_body()));
        let mut response = fetch(&client, request).await.unwrap_or_else(|error| panic!("{version}: {error}"));
        let expected = joined();
        let expected_digest = expected.iter().fold(0u64, |sum, octet| sum.wrapping_mul(31).wrapping_add(u64::from(*octet)));
        assert_eq!(response.text().await.expect("no text"), format!("{} {expected_digest}", expected.len()), "{version}");

        handle.close(Some(2.0)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_response_that_needs_no_request_body_arrives_while_the_body_is_still_open() {
    // RFC 9113 §8.1 and RFC 9114 §4.1: a server may send a complete response
    // before the request has all been sent. The client hands it over as soon
    // as it arrives, rather than waiting for a request body that — here —
    // never ends. HTTP/1.1 sends a request before it reads, so it is left out.
    #[derive(Clone)]
    struct Early;

    impl Handler for Early {
        async fn on_request(&self, _request: Request) -> Response {
            Response::new(200).with_body("early")
        }
    }

    for version in [Version::V2_0, Version::V3_0] {
        let (handle, client, base) = match version {
            Version::V3_0 => {
                let certificate = certificate();
                let server = Server::new(ServerConfig {
                    versions: vec![version],
                    identity: Some(Identity::new(vec![certificate.der.clone()], certificate.key)),
                    ..ServerConfig::default()
                });
                let handle = server.serve(Early, &[Port::QUIC(0)]).await.expect("the QUIC port did not bind");
                let port = handle.address().expect("no address").port();
                let client = Client::new(ClientConfig { versions: vec![version], roots: Some(vec![certificate.der]), ..ClientConfig::default() });
                (handle, client, format!("https://localhost:{port}"))
            }
            version => {
                let server = Server::new(ServerConfig { versions: vec![version], ..ServerConfig::default() });
                let handle = server.serve(Early, &[Port::TCP(0)]).await.expect("the port did not bind");
                let port = handle.address().expect("no address").port();
                let client = Client::new(ClientConfig { versions: vec![version], secure: false, ..ClientConfig::default() });
                (handle, client, format!("http://127.0.0.1:{port}"))
            }
        };

        let (sender, stream) = BodyStream::channel(1, None);
        sender.send(Bytes::from_static(b"the first piece")).await.expect("the body did not take its first piece");

        let request = Request::new(Method::POST, format!("{base}/upload")).with_body(Body::Stream(stream));
        let exchange = async {
            let mut response = client.send(request).await?;
            let text = response.text().await?;
            Ok::<_, soyokaze::Error>((response.status_code, text))
        };
        let answered = tokio::time::timeout(std::time::Duration::from_secs(5), exchange).await;
        let (status, text) = answered
            .unwrap_or_else(|_| panic!("{version}: the response waited for a request body that never ends"))
            .unwrap_or_else(|error| panic!("{version}: {error}"));
        assert_eq!((status, text.as_str()), (200, "early"), "{version}");

        drop(sender);
        handle.close(Some(2.0)).await;
    }
}

mod serve {
    //! `FileResponse::serve`, against RFC 9110 §13 (conditional requests)
    //! and §14 (range requests).

    use super::*;

    async fn ask(handle_base: &(soyokaze::ServerHandle, Client, String), method: Method, headers: &[(&str, &str)]) -> Response {
        let (_, client, base) = handle_base;
        let mut request = Request::new(method, format!("{base}/serve"));
        for (name, value) in headers {
            request.headers.append(*name, *value);
        }
        fetch(client, request).await.expect("the exchange failed")
    }

    /// RFC 9110 §9.1: a method the server does not recognise SHOULD be
    /// answered 501; §15.5.6 keeps 405 for one it knows but the resource
    /// does not allow. The extension method reaches the handler, and the
    /// file server answers it.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_extension_method_is_not_implemented_on_every_version() {
        let file = Arc::new(Fixture::new("serve-extension", 16));

        for version in VERSIONS {
            let served = serve(version, Streamer { file: Arc::clone(&file) }).await;

            let unknown = ask(&served, "PROPFIND".parse().expect("PROPFIND is a token"), &[]).await;
            assert_eq!(unknown.status_code, 501, "{version}");

            let known = ask(&served, Method::PUT, &[]).await;
            assert_eq!(known.status_code, 405, "{version}");

            served.0.close(Some(2.0)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ranges_and_preconditions_on_every_version() {
        let file = Arc::new(Fixture::new("serve", 10_000));
        let content = &file.content;

        for version in VERSIONS {
            let served = serve(version, Streamer { file: Arc::clone(&file) }).await;

            let whole = ask(&served, Method::GET, &[]).await;
            assert_eq!(whole.status_code, 200, "{version}");
            assert_eq!(whole.headers.get("accept-ranges"), Some("bytes"), "{version}");
            assert!(inline(&whole)[..] == content[..], "{version}");
            let tag = whole.headers.get("etag").expect("no ETag").to_owned();
            let modified = whole.headers.get("last-modified").expect("no Last-Modified").to_owned();
            // RFC 9110 §8.8.3: entity-tag = [ weak ] opaque-tag, opaque-tag = DQUOTE *etagc DQUOTE.
            assert!(tag.starts_with('"') && tag.ends_with('"') && tag.len() >= 2, "{version}: {tag}");

            // §14.2: one satisfiable range is answered with 206 and Content-Range.
            let part = ask(&served, Method::GET, &[("range", "bytes=100-199")]).await;
            assert_eq!(part.status_code, 206, "{version}");
            assert_eq!(part.headers.get("content-range"), Some("bytes 100-199/10000"), "{version}");
            assert_eq!(part.headers.get("content-length"), Some("100"), "{version}");
            assert!(inline(&part)[..] == content[100..200], "{version}");

            // §14.1.2: a last-pos past the end is the end; a suffix is the last N.
            let open = ask(&served, Method::GET, &[("range", "bytes=9990-20000")]).await;
            assert_eq!(open.headers.get("content-range"), Some("bytes 9990-9999/10000"), "{version}");
            assert!(inline(&open)[..] == content[9990..], "{version}");

            let suffix = ask(&served, Method::GET, &[("range", "bytes=-5")]).await;
            assert_eq!(suffix.headers.get("content-range"), Some("bytes 9995-9999/10000"), "{version}");
            assert!(inline(&suffix)[..] == content[9995..], "{version}");

            // §15.5.17: no satisfiable range is 416 with the complete length.
            let beyond = ask(&served, Method::GET, &[("range", "bytes=10000-")]).await;
            assert_eq!(beyond.status_code, 416, "{version}");
            assert_eq!(beyond.headers.get("content-range"), Some("bytes */10000"), "{version}");

            // §14.2: a server may ignore Range; one it cannot parse is ignored.
            // (Several ranges are answered; tests/serving.rs checks how.)
            for ignored in ["bytes=abc", "lines=1-2", "bytes=5-1"] {
                let response = ask(&served, Method::GET, &[("range", ignored)]).await;
                assert_eq!(response.status_code, 200, "{version} {ignored}");
                assert!(inline(&response)[..] == content[..], "{version} {ignored}");
            }

            // §14.2: Range is ignored on anything but GET.
            let head = ask(&served, Method::HEAD, &[("range", "bytes=0-9")]).await;
            assert_eq!(head.status_code, 200, "{version}");

            // §13.1.5: If-Range that still matches lets the range through,
            // one that does not gets the whole representation.
            let kept = ask(&served, Method::GET, &[("range", "bytes=0-9"), ("if-range", &tag)]).await;
            assert_eq!(kept.status_code, 206, "{version}");
            let stale = ask(&served, Method::GET, &[("range", "bytes=0-9"), ("if-range", "\"another\"")]).await;
            assert_eq!(stale.status_code, 200, "{version}");
            let weak = format!("W/{tag}");
            let weakened = ask(&served, Method::GET, &[("range", "bytes=0-9"), ("if-range", &weak)]).await;
            assert_eq!(weakened.status_code, 200, "{version}: a weak validator in If-Range must not match");

            // §13.1.2: If-None-Match uses the weak comparison; a match is 304.
            let cached = ask(&served, Method::GET, &[("if-none-match", &weak)]).await;
            assert_eq!(cached.status_code, 304, "{version}");
            assert_eq!(cached.headers.get("etag"), Some(tag.as_str()), "{version}: §15.4.5 requires the ETag on a 304");
            assert!(inline(&cached).is_empty(), "{version}");
            let listed = ask(&served, Method::GET, &[("if-none-match", &format!("\"x\", {tag}"))]).await;
            assert_eq!(listed.status_code, 304, "{version}");
            let changed = ask(&served, Method::GET, &[("if-none-match", "\"x\"")]).await;
            assert_eq!(changed.status_code, 200, "{version}");

            // §13.1.3: If-Modified-Since at the modification date is 304, and is
            // ignored when If-None-Match is present (§13.2.2).
            let since = ask(&served, Method::GET, &[("if-modified-since", &modified)]).await;
            assert_eq!(since.status_code, 304, "{version}");
            let overridden = ask(&served, Method::GET, &[("if-modified-since", &modified), ("if-none-match", "\"x\"")]).await;
            assert_eq!(overridden.status_code, 200, "{version}");
            let earlier = ask(&served, Method::GET, &[("if-modified-since", "Sat, 01 Jan 2000 00:00:00 GMT")]).await;
            assert_eq!(earlier.status_code, 200, "{version}");

            // §13.1.1: If-Match uses the strong comparison; a failure is 412.
            let matched = ask(&served, Method::GET, &[("if-match", &tag)]).await;
            assert_eq!(matched.status_code, 200, "{version}");
            let any = ask(&served, Method::GET, &[("if-match", "*")]).await;
            assert_eq!(any.status_code, 200, "{version}");
            let mismatched = ask(&served, Method::GET, &[("if-match", "\"x\"")]).await;
            assert_eq!(mismatched.status_code, 412, "{version}");
            let weakly = ask(&served, Method::GET, &[("if-match", &weak)]).await;
            assert_eq!(weakly.status_code, 412, "{version}: a weak tag never matches strongly");

            // §13.1.4: If-Unmodified-Since before the modification date is 412.
            let unmodified = ask(&served, Method::GET, &[("if-unmodified-since", "Sat, 01 Jan 2000 00:00:00 GMT")]).await;
            assert_eq!(unmodified.status_code, 412, "{version}");
            let unmodified = ask(&served, Method::GET, &[("if-unmodified-since", &modified)]).await;
            assert_eq!(unmodified.status_code, 200, "{version}");

            // §15.5.6: a method the resource does not support is 405 with Allow.
            let posted = ask(&served, Method::POST, &[]).await;
            assert_eq!(posted.status_code, 405, "{version}");
            assert!(posted.headers.get("allow").is_some_and(|allow| allow.contains("GET")), "{version}");

            served.0.close(Some(2.0)).await;
        }
    }

    #[tokio::test]
    async fn a_missing_file_is_not_found() {
        let request = Request::new(Method::GET, "/");
        let response = FileResponse::serve(&request, "/nonexistent/soyokaze/file").await;
        assert_eq!(response.status_code, 404);

        let directory = FileResponse::serve(&request, std::env::temp_dir().to_string_lossy()).await;
        assert_eq!(directory.status_code, 404, "a directory has no content to serve");
    }
}

mod reader {
    //! `BodyReader` and `BodySender` on their own, without a connection.

    use super::*;
    use soyokaze::types::{BodyReader, Piece};

    #[tokio::test]
    async fn a_coded_piece_is_flushed_out_when_the_source_pauses() {
        // The connection is told the source paused only after the encoder has
        // given up what it holds, so a coded body produced over time arrives
        // as it is produced — whatever version carries it.
        for &coding in Compression::CODINGS {
            let (sender, mut stream) = BodyStream::channel(4, None);
            stream.set_coding(Some(coding));
            let mut reader = BodyReader::new(stream, 1024).expect("the reader did not build");

            sender.send(&b"data: one\n\n"[..]).await.expect("the reader is gone");

            let mut out = Vec::new();
            loop {
                match reader.next(false).await.expect("the read failed") {
                    Piece::Data(data) => out.extend_from_slice(&data),
                    Piece::Pending => break,
                    Piece::End => panic!("{coding}: the body ended early"),
                }
            }

            let mut decoded = Vec::new();
            let mut window = [0u8; 64];
            let mut decoder: Box<dyn std::io::Read> = match coding {
                Compression::Gzip => Box::new(flate2::read::GzDecoder::new(&out[..])),
                Compression::Deflate => Box::new(flate2::read::ZlibDecoder::new(&out[..])),
                Compression::Brotli => Box::new(brotli::Decompressor::new(&out[..], 4096)),
                Compression::Zstd => Box::new(zstd::stream::read::Decoder::new(&out[..]).expect("no decoder")),
                Compression::Auto => unreachable!(),
            };
            while let Ok(read) = std::io::Read::read(&mut decoder, &mut window) {
                if read == 0 {
                    break;
                }
                decoded.extend_from_slice(&window[..read]);
            }

            assert_eq!(&decoded[..], b"data: one\n\n", "{coding}: the piece stayed in the encoder");
            drop(sender);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_coded_piece_does_not_wait_for_the_next_one() {
        // HTML §9.2: an event stream delivers events as they happen, so an
        // event must reach the peer while the source waits for the next. A
        // connection asks without waiting first (HTTP/1.1) or waits at once
        // (HTTP/2); neither may leave the event in the encoder.
        for &coding in Compression::CODINGS {
            for asks_first in [false, true] {
                let (sender, mut stream) = BodyStream::channel(4, None);
                stream.set_coding(Some(coding));
                let mut reader = BodyReader::new(stream, 1024).expect("the reader did not build");
                let mut decoder = soyokaze::codecs::compression::Decoder::new(coding, 1024).expect("no decoder");

                for event in ["data: one\n\n", "data: two\n\n"] {
                    if asks_first {
                        while reader.next(false).await.expect("the read failed") != Piece::Pending {}
                    }

                    sender.send(event).await.expect("the reader is gone");
                    let mut decoded = Vec::new();
                    while decoded.len() < event.len() {
                        let piece = tokio::time::timeout(std::time::Duration::from_secs(1), reader.next(true)).await;
                        let Ok(Ok(Piece::Data(data))) = piece else { panic!("{coding}: the event stayed in the encoder: {piece:?}") };
                        let mut window = [0u8; 64];
                        let (_, written) = decoder.decode(&data, &mut window).expect("the piece did not decode");
                        decoded.extend_from_slice(&window[..written]);
                    }
                    assert_eq!(decoded, event.as_bytes());
                }
            }
        }
    }

    #[tokio::test]
    async fn a_coded_body_is_not_flushed_while_its_source_is_ready() {
        // Flushing costs compression, so a source that has more at once is
        // coded as one run whichever way it is asked.
        let pieces: Vec<Bytes> = (0..200).map(|index| Bytes::from(format!("data: {index}\n\n"))).collect();
        let (sender, mut stream) = BodyStream::channel(pieces.len(), None);
        for piece in &pieces {
            sender.send(piece.clone()).await.expect("the reader is gone");
        }
        drop(sender);
        stream.set_coding(Some(Compression::Gzip));

        let mut reader = BodyReader::new(stream, 1024).expect("the reader did not build");
        let mut sent = 0;
        while let Piece::Data(data) = reader.next(true).await.expect("the read failed") {
            sent += data.len();
        }
        let whole = Compression::Gzip.encode(&pieces.concat()).expect("the body did not encode").len();
        assert!(sent < whole * 2, "{sent} octets for what codes to {whole}");
    }

    #[tokio::test]
    async fn an_abort_never_waits_for_room_and_fails_the_body() {
        let (sender, stream) = BodyStream::channel(1, None);
        sender.send(&b"queued"[..]).await.expect("the reader is gone");

        // The channel is full; an abort must still return at once.
        let keeper = sender.clone();
        tokio::time::timeout(std::time::Duration::from_secs(1), async move { sender.abort("the producer failed") })
            .await
            .expect("an abort waited for room in the channel");
        drop(keeper);

        let read = stream.collect().await;
        assert!(read.is_err(), "an aborted body must not read as complete: {read:?}");
    }

    /// Reads `stream` to its end, held to `held` octets as a message's
    /// `Content-Length` would hold it, with pieces of up to `piece` octets.
    async fn read_held(stream: BodyStream, held: Option<u64>, piece: usize) -> Result<Bytes, std::io::Error> {
        let mut reader = BodyReader::new(stream, piece).expect("the reader did not build");
        if let Some(held) = held {
            reader.hold_to(held);
        }
        reader.collect().await
    }

    /// A channel stream fed `pieces` and then closed.
    async fn fed(pieces: &[&'static [u8]], length: Option<u64>) -> BodyStream {
        let (sender, stream) = BodyStream::channel(pieces.len().max(1), length);
        for piece in pieces {
            sender.send(*piece).await.expect("the reader is gone");
        }
        stream
    }

    /// An incoming body that arrived as `pieces`, declared `length` long.
    fn arrived(pieces: &[&'static [u8]], length: Option<u64>) -> BodyStream {
        let (feed, body) = soyokaze::body::BodyFeed::channel(soyokaze::StreamID(0), soyokaze::body::BodySignal::new(), length);
        for piece in pieces {
            assert!(feed.push(Bytes::from_static(piece)));
        }
        feed.finish(None);
        BodyStream::incoming(body)
    }

    /// RFC 9110 §8.6: `Content-Length` is the length of the content, so a
    /// source that runs past it would send something other than what it
    /// produced. Octets past the length are refused — never cut to fit —
    /// when they come in the piece that reaches the length, when a reader
    /// already has them ready at the end, and when a channel was sent them
    /// before its length was set. (A channel given its length first refuses
    /// them to the sender; see below. A body arriving from a peer is bounded
    /// by the peer's framing.)
    #[tokio::test]
    async fn a_source_that_delivers_more_than_its_length_is_refused_whatever_it_is() {
        let refused = |read: Result<Bytes, std::io::Error>, what: &str| {
            let error = read.expect_err(&format!("{what}: a body longer than its length was sent cut to fit"));
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{what}: {error}");
        };

        // A reader held to a length, read in pieces smaller and larger than it.
        for piece in [1, 4, 5, 1024] {
            refused(read_held(BodyStream::new(&b"12345678"[..], None), Some(4), piece).await, &format!("reader held, pieces of {piece}"));
            refused(read_held(BodyStream::new(&b"12345678"[..], Some(4)), None, piece).await, &format!("reader with a length, pieces of {piece}"));
        }

        // A channel, with the extra octets in the same piece and in a later one.
        refused(read_held(fed(&[b"12345678"], None).await, Some(4), 1024).await, "channel, one piece");
        refused(read_held(fed(&[b"1234", b"5678"], None).await, Some(4), 1024).await, "channel, a later piece sent before the length was set");

        // A body arriving from a peer.
        refused(read_held(arrived(&[b"12345678"], Some(4)), None, 1024).await, "incoming, one piece");
    }

    /// A channel with a length refuses the producer a piece that would run
    /// past it, so the producer learns of it, rather than the piece being
    /// dropped at the other end. What fits is still sent.
    #[tokio::test]
    async fn a_send_past_the_length_fails_for_the_sender() {
        let (sender, stream) = BodyStream::channel(4, Some(4));
        sender.send(&b"12"[..]).await.expect("a piece within the length was refused");
        assert!(matches!(sender.send(&b"345"[..]).await, Err(soyokaze::Error::Limit(_))), "a piece past the length was accepted");
        sender.send(&b"34"[..]).await.expect("a piece that fits after a refused one was refused");
        assert!(matches!(sender.send(&b"5"[..]).await, Err(soyokaze::Error::Limit(_))), "an octet past the length was accepted");
        sender.send(Bytes::new()).await.expect("an empty piece never runs past anything");

        // A length set later — from a message's Content-Length — holds the
        // sender to it from then on.
        let (late, unheld) = BodyStream::channel(4, None);
        let mut reader = BodyReader::new(unheld, 1024).expect("the reader did not build");
        reader.hold_to(2);
        assert!(matches!(late.send(&b"123"[..]).await, Err(soyokaze::Error::Limit(_))), "a piece past a length set later was accepted");

        // The blocking form, from a thread of its own.
        let (blocking, _held) = BodyStream::channel(4, Some(1));
        let refused = std::thread::spawn(move || blocking.blocking_send(&b"12"[..])).join().expect("the producer thread panicked");
        assert!(matches!(refused, Err(soyokaze::Error::Limit(_))), "a blocking send past the length was accepted");

        let read = read_held(stream, None, 1024).await;
        assert_eq!(read.expect("the body within its length failed").as_ref(), b"1234");
        drop(sender);
    }

    /// A body ends once its length has been read, whether or not the source
    /// has: a producer that keeps its sender, or a reader left open, must not
    /// hold the message — and every message behind it — open for good.
    #[tokio::test]
    async fn a_body_of_exactly_its_length_ends_while_its_source_is_still_open() {
        let within = |read| tokio::time::timeout(std::time::Duration::from_secs(5), read);

        let (sender, stream) = BodyStream::channel(4, Some(4));
        sender.send(&b"1234"[..]).await.expect("the reader is gone");
        let read = within(read_held(stream, None, 1024)).await.expect("the body waited for its sender to be dropped");
        assert_eq!(read.expect("an exact-length channel body failed").as_ref(), b"1234");
        assert!(sender.is_closed(), "the stream is gone once read, so the producer can tell");

        let (sender, stream) = BodyStream::channel(4, None);
        sender.send(&b"1234"[..]).await.expect("the reader is gone");
        let read = within(read_held(stream, Some(4), 1024)).await.expect("a held channel body waited for its sender to be dropped");
        assert_eq!(read.expect("a held exact-length channel body failed").as_ref(), b"1234");
        drop(sender);

        let (mut writer, open) = tokio::io::duplex(64);
        writer.write_all(b"1234").await.expect("the fixture did not write");
        let read = within(read_held(BodyStream::new(open, None), Some(4), 1024)).await.expect("the body waited for its reader to end");
        assert_eq!(read.expect("an exact-length reader body failed").as_ref(), b"1234");
        drop(writer);
    }

    #[tokio::test]
    async fn a_source_that_delivers_exactly_its_length_reads_whole() {
        for piece in [1, 4, 1024] {
            let read = read_held(BodyStream::new(&b"1234"[..], None), Some(4), piece).await;
            assert_eq!(read.expect("a reader of exactly its length failed").as_ref(), b"1234");
        }

        let read = read_held(fed(&[b"12", b"34"], None).await, Some(4), 1024).await;
        assert_eq!(read.expect("a channel of exactly its length failed").as_ref(), b"1234");

        let read = read_held(arrived(&[b"12", b"34"], Some(4)), None, 1024).await;
        assert_eq!(read.expect("an incoming body of exactly its length failed").as_ref(), b"1234");

        let read = read_held(BodyStream::new(&b""[..], None), Some(0), 1024).await;
        assert_eq!(read.expect("an empty reader held to nothing failed").as_ref(), b"");
    }

    #[tokio::test]
    async fn a_source_that_ends_short_of_its_length_is_refused_whatever_it_is() {
        let short = |read: Result<Bytes, std::io::Error>, what: &str| {
            let error = read.expect_err(&format!("{what}: a body shorter than its length read as complete"));
            assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof, "{what}: {error}");
        };

        short(read_held(BodyStream::new(&b"12"[..], None), Some(4), 1024).await, "reader");
        short(read_held(fed(&[b"12"], None).await, Some(4), 1024).await, "channel");
        short(read_held(arrived(&[b"12"], Some(4)), None, 1024).await, "incoming");
    }

    #[test]
    fn a_capacity_past_what_a_channel_holds_is_held_to_it() {
        // Must not panic, which across the C ABI would abort the process.
        let (_sender, _stream) = BodyStream::channel(usize::MAX, None);
        let (_sender, _stream) = BodyStream::channel(0, None);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_204_carries_no_content_length_whatever_its_body() {
    #[derive(Clone)]
    struct NoContent;

    impl Handler for NoContent {
        async fn on_request(&self, _request: Request) -> Response {
            Response::new(204).with_body(Body::Stream(BodyStream::new(&b"ignored"[..], Some(7))))
        }
    }

    for version in VERSIONS {
        let (handle, client, base) = match version {
            Version::V3_0 => {
                let certificate = certificate();
                let server = Server::new(ServerConfig {
                    versions: vec![version],
                    identity: Some(Identity::new(vec![certificate.der.clone()], certificate.key)),
                    ..ServerConfig::default()
                });
                let handle = server.serve(NoContent, &[Port::QUIC(0)]).await.expect("the QUIC port did not bind");
                let port = handle.address().expect("no address").port();
                let client = Client::new(ClientConfig { versions: vec![version], roots: Some(vec![certificate.der]), ..ClientConfig::default() });
                (handle, client, format!("https://localhost:{port}"))
            }
            version => {
                let server = Server::new(ServerConfig { versions: vec![version], ..ServerConfig::default() });
                let handle = server.serve(NoContent, &[Port::TCP(0)]).await.expect("the port did not bind");
                let port = handle.address().expect("no address").port();
                let client = Client::new(ClientConfig { versions: vec![version], secure: false, ..ClientConfig::default() });
                (handle, client, format!("http://127.0.0.1:{port}"))
            }
        };

        let response = fetch(&client, get(format!("{base}/"))).await.unwrap_or_else(|error| panic!("{version}: {error}"));
        // RFC 9110 §8.6: a server MUST NOT send Content-Length in a 204.
        assert_eq!(response.status_code, 204, "{version}");
        assert!(!response.headers.contains("content-length"), "{version}: a 204 claimed a length");
        assert!(inline(&response).is_empty(), "{version}");

        handle.close(Some(2.0)).await;
    }
}

#[tokio::test]
async fn an_http_1_send_cut_off_part_way_leaves_the_connection_unusable() {
    use soyokaze::versions::connection::Connection;
    use soyokaze::versions::h1::H1Connection;

    let (near, mut far) = tokio::io::duplex(1 << 20);
    let mut connection = H1Connection::new(near, soyokaze::Role::Origin, soyokaze::ConnectionID(Bytes::from_static(b"cut")), soyokaze::Limits::default());

    // A request first, so the response has an exchange to answer.
    far.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").await.expect("the request did not go in");
    let request = connection.receive().await.expect("the request did not parse");

    let (sender, stream) = BodyStream::channel(1, None);
    sender.send(&b"started"[..]).await.expect("the reader is gone");

    let mut response = soyokaze::Message::response(200, Version::V1_1);
    response.stream_id = request.stream_id;
    response.body = Some(Body::Stream(stream));

    // The producer never finishes; the deadline drops the send part way.
    let cut = tokio::time::timeout(std::time::Duration::from_millis(200), connection.send(response)).await;
    assert!(cut.is_err(), "the send should still have been waiting on the source");

    // RFC 9112 §9.6 / §8: the peer is partway through a message, so nothing
    // else may follow on this connection.
    assert!(!connection.reusable(), "a half-written body left the connection usable");
    drop(sender);
}

/// A floor on the rate a body arrives at, as a server holds a request body
/// to (`Limits::min_body_rate`).
mod pace {
    use bytes::Bytes;
    use soyokaze::body::{BodyFeed, BodySignal};
    use soyokaze::helpers::sync::Pace;
    use soyokaze::{Error, StreamID};

    /// A body that stops arriving is ended with a timeout once its wait
    /// runs past the grace plus what the octets so far earned, and the
    /// connection's half learns that nobody will read the rest.
    #[tokio::test(start_paused = true)]
    async fn a_body_that_stalls_is_ended_with_a_timeout() {
        let (feed, mut body) = BodyFeed::channel(StreamID(0), BodySignal::new(), None);
        body.pace(Pace::new(100, 1.0));

        assert!(feed.push(Bytes::from_static(&[0; 10])));
        let piece = body.next().await.expect("the piece did not arrive").expect("the piece failed");
        assert_eq!(piece.len(), 10);

        // 1 s of grace and 0.1 s earned by 10 octets at 100 a second.
        let start = tokio::time::Instant::now();
        let error = body.next().await.expect("the body ended whole").expect_err("a stalled body was waited on for ever");
        assert!(matches!(error, Error::Timeout(_)), "{error:?}");
        let waited = start.elapsed();
        assert!(waited >= std::time::Duration::from_millis(1100) && waited < std::time::Duration::from_millis(1200), "waited {waited:?}");

        assert!(feed.abandoned(), "the connection was not told the body is no longer read");
        assert!(body.next().await.is_none(), "the body went on after its timeout");
    }

    /// A body that keeps up with the floor is read whole, however long it
    /// takes in all.
    #[tokio::test(start_paused = true)]
    async fn a_body_that_keeps_up_is_read_whole() {
        let (feed, mut body) = BodyFeed::channel(StreamID(0), BodySignal::new(), None);
        body.pace(Pace::new(100, 1.0));

        let sender = tokio::spawn(async move {
            // 100 octets every 0.9 s: always a little ahead of the floor,
            // for 30 s in all.
            for _ in 0..33 {
                tokio::time::sleep(std::time::Duration::from_millis(900)).await;
                assert!(feed.push(Bytes::from_static(&[0; 100])));
            }
            feed.finish(None);
        });

        let mut read = 0;
        while let Some(piece) = body.next().await {
            read += piece.expect("a body that kept up was cut off").len();
        }
        assert_eq!(read, 3300);
        sender.await.expect("the sender panicked");
    }

    /// Without a pace a body may wait as long as it likes.
    #[tokio::test(start_paused = true)]
    async fn a_body_without_a_pace_is_waited_on() {
        let (feed, mut body) = BodyFeed::channel(StreamID(0), BodySignal::new(), None);
        body.pace(Pace::new(0, 1.0));

        let sender = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            assert!(feed.push(Bytes::from_static(b"late")));
            feed.finish(None);
        });

        let piece = body.next().await.expect("the piece did not arrive").expect("an unpaced body timed out");
        assert_eq!(&piece[..], b"late");
        sender.await.expect("the sender panicked");
    }
}

mod body_lifecycle {
    use super::*;
    use soyokaze::body::{BodyFeed, BodySignal};
    use soyokaze::types::{BodyReader, Piece};
    use soyokaze::{Error, StreamID};
    use std::time::Duration;
    use tokio::time::{advance, timeout};

    #[tokio::test(start_paused = true)]
    async fn cancelling_a_blocked_send_leaves_room_in_the_declared_length() {
        let (sender, stream) = BodyStream::channel(1, Some(2));
        sender.send(&b"a"[..]).await.unwrap();
        assert!(timeout(Duration::from_secs(1), sender.send(&b"b"[..])).await.is_err());
        let mut reader = BodyReader::new(stream, 8).unwrap();
        assert_eq!(reader.next(true).await.unwrap(), Piece::Data(Bytes::from_static(b"a")));
        sender.send(&b"c"[..]).await.unwrap();
        assert_eq!(reader.collect().await.unwrap(), &b"c"[..]);
    }

    #[tokio::test(start_paused = true)]
    async fn abort_wakes_a_waiting_reader_even_with_another_sender_alive() {
        let (sender, stream) = BodyStream::channel(1, None);
        let other = sender.clone();
        let reading = tokio::spawn(stream.collect());
        tokio::task::yield_now().await;
        sender.abort("source failed");
        let error = timeout(Duration::from_secs(1), reading).await.unwrap().unwrap().unwrap_err();
        assert_eq!(error.to_string(), "source failed");
        assert!(other.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn collecting_a_channel_stops_at_the_first_excess_piece() {
        let (sender, stream) = BodyStream::channel(2, None);
        sender.send(&b"abc"[..]).await.unwrap();
        sender.send(&b"d"[..]).await.unwrap();
        let mut body = Body::Stream(stream);
        let result = timeout(Duration::from_secs(1), body.read_in(3)).await.expect("waited for EOF past the limit");
        assert!(matches!(result, Err(Error::Limit(_))));
        assert!(sender.is_closed());
        assert!(body.read_in(3).await.is_err(), "a body that was let go is not an empty one");
    }

    /// The limit of the call that finishes is the one it promises to keep.
    #[tokio::test]
    async fn a_read_carried_on_under_a_lower_limit_is_held_to_it() {
        let (sender, channel) = BodyStream::channel(4, None);
        sender.send(Bytes::from(vec![0; 80])).await.unwrap();
        let (feed, incoming) = BodyFeed::channel(soyokaze::StreamID(1), BodySignal::new(), None);
        assert!(feed.push(Bytes::from(vec![0; 80])));

        let (mut channel, mut incoming) = (Body::Stream(channel), Body::Stream(BodyStream::incoming(incoming)));
        for body in [&mut channel, &mut incoming] {
            assert!(timeout(Duration::from_millis(20), body.read_in(100)).await.is_err(), "the body has not ended");
        }
        drop(sender);
        feed.finish(None);
        for body in [&mut channel, &mut incoming] {
            assert!(matches!(body.read_in(50).await, Err(soyokaze::Error::Limit(_))));
        }
    }

    #[tokio::test]
    async fn collecting_a_channel_at_the_limit_keeps_its_trailers() {
        let (sender, stream) = BodyStream::channel(2, None);
        let mut trailers = Headers::new();
        trailers.append("x-end", "yes");
        sender.set_trailers(trailers.clone()).unwrap();
        sender.send(&b"a"[..]).await.unwrap();
        sender.send(&b"bc"[..]).await.unwrap();
        drop(sender);
        let mut body = Body::Stream(stream);
        assert_eq!(body.read_in(3).await.unwrap(), Some(trailers));
        assert_eq!(body.bytes().await.unwrap(), &b"abc"[..]);
    }

    /// RFC 9112 §8, RFC 9113 §8.1: a message that was cut short must not be
    /// taken for a complete one. A cancelled read has taken octets the caller
    /// never saw, so they, and the rest of the body, are still to be read.
    #[tokio::test(start_paused = true)]
    async fn cancelling_a_read_of_the_whole_body_loses_none_of_it() {
        const WAIT: Duration = Duration::from_secs(1);
        let mut trailers = Headers::new();
        trailers.append("x-end", "yes");

        for by_piece in [false, true] {
            // One arriving from a peer.
            let (feed, incoming) = BodyFeed::channel(StreamID(1), BodySignal::new(), Some(9));
            let mut request = soyokaze::Request::new(Method::POST, "/").with_body(Body::Stream(BodyStream::incoming(incoming)));
            for piece in ["one", "two"] {
                feed.push(Bytes::from_static(piece.as_bytes()));
                assert!(timeout(WAIT, request.bytes()).await.is_err());
            }
            assert_eq!(request.body.as_ref().and_then(Body::len), Some(9), "the body is as long as it was");
            feed.push(Bytes::from_static(b"end"));
            feed.finish(Some(trailers.clone()));
            assert_eq!(whole(&mut request, by_piece).await, "onetwoend");
            assert_eq!(request.trailers.as_ref(), Some(&trailers));

            // One the program produces, coded or not.
            for coding in std::iter::once(None).chain(Compression::CODINGS.iter().copied().map(Some)) {
                let (sender, mut stream) = BodyStream::channel(4, None);
                stream.set_coding(coding);
                let mut request = soyokaze::Request::new(Method::POST, "/").with_body(Body::Stream(stream));
                for piece in ["one", "two"] {
                    sender.send(piece).await.unwrap();
                    assert!(timeout(WAIT, request.bytes()).await.is_err());
                }
                sender.send("end").await.unwrap();
                sender.set_trailers(trailers.clone()).unwrap();
                drop(sender);
                if let Some(coding) = coding {
                    let coded = request.bytes().await.unwrap();
                    assert_eq!(coding.decode(&coded, 1024).unwrap(), &b"onetwoend"[..], "{coding}");
                } else {
                    assert_eq!(whole(&mut request, by_piece).await, "onetwoend");
                }
                assert_eq!(request.trailers.as_ref(), Some(&trailers));
            }
        }
    }

    async fn whole(request: &mut soyokaze::Request, by_piece: bool) -> String {
        if !by_piece {
            return request.text().await.unwrap();
        }
        let mut text = String::new();
        while let Some(piece) = request.chunk().await.unwrap() {
            text.push_str(std::str::from_utf8(&piece).unwrap());
        }
        text
    }

    /// A body whose read was cut off can still be sent on: what was read goes
    /// first, inside the coding when there is one, and the length holds.
    #[tokio::test(start_paused = true)]
    async fn a_body_partly_read_is_sent_whole() {
        for coding in std::iter::once(None).chain(Compression::CODINGS.iter().copied().map(Some)) {
            let (feed, incoming) = BodyFeed::channel(StreamID(1), BodySignal::new(), Some(6));
            let mut message = soyokaze::Message::request(Method::POST, "/", Version::V1_1);
            message.body = Some(Body::Stream(BodyStream::incoming(incoming)));
            feed.push(Bytes::from_static(b"one"));
            assert!(timeout(Duration::from_secs(1), message.collect_body(100)).await.is_err());
            feed.push(Bytes::from_static(b"two"));
            feed.finish(None);

            message.compression = coding;
            message.compress(None).unwrap();
            let reader = message.take_stream(1024).unwrap().unwrap();
            assert_eq!(reader.length(), coding.is_none().then_some(6));
            let sent = reader.collect().await.unwrap();
            assert_eq!(coding.map_or(sent.clone(), |coding| coding.decode(&sent, 100).unwrap()), &b"onetwo"[..], "{coding:?}");
        }
    }

    /// A body that ended short is never reported as whole, however often it
    /// is asked for (RFC 9112 §8: an incomplete message is not a complete one).
    #[tokio::test]
    async fn a_failed_body_fails_every_later_read() {
        for by_piece in [false, true] {
            for incoming in [false, true] {
                let body = if incoming {
                    let (feed, incoming) = BodyFeed::channel(StreamID(1), BodySignal::new(), None);
                    feed.push(Bytes::from_static(b"one"));
                    feed.fail(Error::Closed);
                    BodyStream::incoming(incoming)
                } else {
                    BodyStream::new(&b"one"[..], Some(9))
                };
                let mut request = soyokaze::Request::new(Method::POST, "/").with_body(Body::Stream(body));

                let mut failures = 0;
                for _ in 0..5 {
                    failures += match by_piece {
                        true => u32::from(request.chunk().await.map(|piece| assert!(piece.is_some())).is_err()),
                        false => u32::from(request.bytes().await.is_err()),
                    };
                }
                assert!(failures >= 4, "{failures} of 5 reads failed");
                assert!(request.text().await.is_err() && request.body.is_some());
            }
        }

        let mut file = soyokaze::Request::new(Method::POST, "/").with_body(Body::File("/no/such/file".into()));
        assert!(file.chunk().await.is_err() && file.chunk().await.is_err());
    }

    /// A small piece read from an `AsyncRead` is queued without the room it
    /// was read into, which is a whole chunk.
    #[tokio::test]
    async fn a_small_piece_does_not_hold_the_chunk_it_was_read_into() {
        let mut reader = BodyReader::new(BodyStream::new(&b"small"[..], None), 64 * 1024).unwrap();
        let Piece::Data(piece) = reader.next(true).await.unwrap() else { panic!("no piece") };
        assert_eq!(piece, &b"small"[..]);
        let held = piece.try_into_mut().map_or(usize::MAX, |piece| piece.capacity());
        assert!(held <= 4096, "five octets hold {held}");
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_a_chunk_read_keeps_the_incoming_body() {
        let (feed, incoming) = BodyFeed::channel(StreamID(1), BodySignal::new(), None);
        let mut body = Some(Body::Stream(BodyStream::incoming(incoming)));
        let mut trailers = None;
        assert!(timeout(Duration::from_secs(1), Body::next_piece(&mut body, &mut trailers)).await.is_err());
        assert!(feed.push(Bytes::from_static(b"next")));
        feed.finish(None);
        assert_eq!(Body::next_piece(&mut body, &mut trailers).await.unwrap().unwrap(), &b"next"[..]);
        assert!(Body::next_piece(&mut body, &mut trailers).await.unwrap().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn demand_wakes_every_observer() {
        let (feed, mut body) = BodyFeed::channel(StreamID(1), BodySignal::new(), None);
        let first = feed.progress();
        let second = first.clone();
        feed.finish(None);
        let observers = async { tokio::join!(first.wait_demand(), second.wait_demand()) };
        let wait = async { tokio::join!(biased; observers, body.next()) };
        timeout(Duration::from_secs(1), wait).await.expect("one observer missed demand");
    }

    #[tokio::test(start_paused = true)]
    async fn the_deadline_also_bounds_output_already_in_the_decoder() {
        let (feed, mut body) = BodyFeed::channel(StreamID(1), BodySignal::new(), None);
        body.decode(Compression::Gzip, 1024, 1).unwrap();
        body.deadline(Some((tokio::time::Instant::now() + Duration::from_secs(1)).into_std()));
        feed.push(Compression::Gzip.encode(&[42; 512]).unwrap());
        feed.finish(None);
        assert_eq!(body.next().await.unwrap().unwrap().as_ref(), &[42]);
        advance(Duration::from_secs(2)).await;
        assert!(matches!(body.next().await, Some(Err(Error::Timeout(_)))));
        assert!(body.next().await.is_none());
        assert!(feed.abandoned());
    }

    #[tokio::test(start_paused = true)]
    async fn a_deadline_cannot_reopen_a_completed_or_failed_body() {
        for failed in [false, true] {
            let (feed, mut body) = BodyFeed::channel(StreamID(1), BodySignal::new(), None);
            body.deadline(Some((tokio::time::Instant::now() + Duration::from_secs(1)).into_std()));
            if failed {
                feed.fail(Error::Closed);
                assert!(matches!(body.next().await, Some(Err(Error::Closed))));
            } else {
                feed.finish(None);
                assert!(body.next().await.is_none());
            }
            advance(Duration::from_secs(2)).await;
            assert!(body.next().await.is_none());
        }
    }
}

#[tokio::test]
async fn queued_pieces_keep_their_boundaries_and_release_credit_exactly_once() {
    use soyokaze::body::{BodyFeed, BodySignal};
    let (feed, mut body) = BodyFeed::channel(soyokaze::StreamID(1), BodySignal::new(), None);
    let mut expected = std::collections::VecDeque::new();
    let mut queued = 0;
    for i in 0..3000 {
        let len = [1, 3, 17, 64, 511, 4095, 4096, 4097][i % 8];
        let piece = Bytes::from(vec![i as u8; len]);
        expected.push_back(piece.clone());
        assert!(feed.push(piece));
        queued += len as u64;
        if i % 3 == 2 {
            let piece = expected.pop_front().unwrap();
            assert_eq!(body.next().await.unwrap().unwrap(), piece);
            assert_eq!(feed.take_consumed(), piece.len() as u64);
            queued -= piece.len() as u64;
        }
        assert_eq!(feed.queued(), queued);
    }
    feed.finish(None);
    for piece in expected {
        assert_eq!(body.next().await.unwrap().unwrap(), piece);
    }
    assert!(body.next().await.is_none());
    assert_eq!(feed.take_consumed(), queued);
    assert_eq!(feed.take_consumed(), 0);
    assert_eq!(feed.queued(), 0);
}

#[tokio::test]
async fn collecting_an_already_finished_body_checks_the_limit_and_returns_credit() {
    use soyokaze::body::{BodyFeed, BodySignal};
    let expected = (0..65536).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    for size in [1, 64, 3071, 4095, 4096, 16385, 65536] {
        for limit in [65535, 65536] {
            let (feed, incoming) = BodyFeed::channel(soyokaze::StreamID(1), BodySignal::new(), None);
            for piece in expected.chunks(size) {
                assert!(feed.push(Bytes::copy_from_slice(piece)));
            }
            let mut trailers = Headers::new();
            trailers.append("x-end", "yes");
            feed.finish(Some(trailers.clone()));
            let mut body = Body::Stream(BodyStream::incoming(incoming));
            let result = body.read_in(limit).await;
            if limit < expected.len() as u64 {
                assert!(matches!(result, Err(soyokaze::Error::Limit(_))));
                assert!(body.read_in(u64::MAX).await.is_err(), "a body that was let go is not an empty one");
            } else {
                assert_eq!(result.unwrap(), Some(trailers));
                assert_eq!(body.bytes().await.unwrap(), expected);
            }
            assert!(feed.progress().demanded());
            assert_eq!(feed.queued(), 0);
            assert_eq!(feed.take_consumed(), expected.len() as u64);
            assert_eq!(feed.take_consumed(), 0);
        }
    }
}

#[tokio::test]
async fn a_decoder_never_needs_a_buffer_as_large_as_an_unlimited_piece() {
    use soyokaze::body::{BodyFeed, BodySignal};
    for limit in [2, 3, u64::MAX] {
        let (feed, mut incoming) = BodyFeed::channel(soyokaze::StreamID(1), BodySignal::new(), None);
        incoming.decode(Compression::Gzip, limit, usize::MAX).unwrap();
        feed.push(Compression::Gzip.encode(b"abc").unwrap());
        feed.finish(None);
        let first = incoming.next().await.unwrap();
        if limit == 2 {
            assert!(matches!(first, Err(soyokaze::Error::Limit(_))));
        } else {
            assert_eq!(first.unwrap(), &b"abc"[..]);
        }
        assert!(incoming.next().await.is_none());
    }
}

#[tokio::test]
async fn a_bounded_collection_reads_only_one_octet_past_the_limit() {
    use soyokaze::types::BodyReader;
    let mut stream = BodyStream::new(&b"abcdef"[..], None);
    let count = stream.tally();
    let result = BodyReader::new(stream, usize::MAX).unwrap().collect_within(3).await;
    assert!(matches!(result, Err(soyokaze::Error::Limit(_))));
    assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 4);
}
