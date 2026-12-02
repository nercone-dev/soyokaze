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

        let response = fetch(&client, get(format!("{base}/file"))).await.unwrap_or_else(|error| panic!("{version}: {error}"));

        assert_eq!(response.status_code, 200, "{version}");
        // RFC 9110 §8.6: a sender that knows the length ahead of time should
        // send Content-Length, and it must be the length of the content.
        assert_eq!(response.headers.get("content-length"), Some(file.content.len().to_string().as_str()), "{version}");
        assert!(inline(&response)[..] == file.content[..], "{version}: the file arrived altered");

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
            for ignored in ["bytes=0-1,5-6", "bytes=abc", "lines=1-2", "bytes=5-1"] {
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
