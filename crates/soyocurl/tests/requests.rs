//! What soyocurl puts on the wire, read by a server that decodes the frames
//! itself. Each expectation is what the RFC says.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::time::{Duration, Instant};

use boring::pkey::PKey;
use boring::ssl::{AlpnError, SslAcceptor, SslMethod, select_next_proto};
use boring::x509::X509;
use bytes::BytesMut;
use soyokaze::codecs::hpack::Decoder;
use soyokaze::versions::h2::{Frame, PREFACE, Settings};

/// A server that takes one HTTP/2 request on loopback.
struct Listener(TcpListener);

impl Listener {
    /// Long enough for a client under emulation.
    const PATIENCE: Duration = Duration::from_secs(30);

    fn new() -> Self {
        Self(TcpListener::bind("127.0.0.1:0").expect("no port"))
    }

    fn port(&self) -> u16 {
        self.0.local_addr().expect("no address").port()
    }

    /// The next connection. A client that never comes, or never writes,
    /// fails the test rather than hanging it.
    fn accept(&self) -> TcpStream {
        self.0.set_nonblocking(true).expect("still blocking");
        let started = Instant::now();
        let stream = loop {
            match self.0.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == ErrorKind::WouldBlock && started.elapsed() < Self::PATIENCE => std::thread::sleep(Duration::from_millis(5)),
                Err(error) => panic!("nobody connected: {error}"),
            }
        };
        stream.set_nonblocking(false).expect("not blocking");
        stream.set_read_timeout(Some(Self::PATIENCE)).expect("no timeout");
        stream
    }

    /// The same over TLS, agreeing on `h2` by ALPN.
    fn accept_tls(&self) -> impl Read + Write {
        let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("no certificate");
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).expect("no context");
        acceptor.set_certificate(&X509::from_der(issued.cert.der()).expect("bad certificate")).expect("certificate refused");
        acceptor.set_private_key(&PKey::private_key_from_der(&issued.signing_key.serialize_der()).expect("bad key")).expect("key refused");
        acceptor.set_alpn_select_callback(|_, offered| select_next_proto(b"\x02h2", offered).ok_or(AlpnError::NOACK));
        acceptor.build().accept(self.accept()).expect("no handshake")
    }

    /// The fields of the first request on `stream`, which is then dropped.
    fn request(mut stream: impl Read + Write) -> Vec<(String, String)> {
        stream.write_all(&Frame::Settings { ack: false, params: Vec::new() }.encode()).expect("nothing sent");
        let mut preface = [0; PREFACE.len()];
        stream.read_exact(&mut preface).expect("no preface");
        assert_eq!(preface, PREFACE);

        let mut buffer = BytesMut::new();
        let mut chunk = [0; 4096];
        loop {
            while let Some(frame) = Frame::parse(&mut buffer, Settings::DEFAULT_MAX_FRAME_SIZE).expect("a malformed frame") {
                if let Frame::Headers { end_headers, block, .. } = frame {
                    assert!(end_headers, "a short field section fits one frame");
                    let fields = Decoder::new().decode(&block).expect("a malformed field section");
                    return fields.iter().map(|field| (field.name.to_string(), field.value.to_str().expect("not text").to_owned())).collect();
                }
            }
            let read = stream.read(&mut chunk).expect("no request arrived");
            assert_ne!(read, 0, "the client left before its request");
            buffer.extend_from_slice(&chunk[..read]);
        }
    }
}

/// The values the fields named `name` have.
fn values<'a>(fields: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    fields.iter().filter(|(field, _)| field == name).map(|(_, value)| value.as_str()).collect()
}

/// Runs soyocurl with `arguments` while `serve` answers it.
fn against<T>(arguments: &[&str], serve: impl FnOnce() -> T) -> T {
    let mut client = Command::new(env!("CARGO_BIN_EXE_soyocurl")).args(["-q", "-sS", "--noproxy", "*", "--max-time", "30"]).args(arguments).spawn().expect("soyocurl did not start");
    let served = serve();
    // The server hangs up without an answer, so the exit status says nothing.
    client.wait().expect("soyocurl did not end");
    served
}

/// RFC 9113 §8.3.1: ":scheme" is the scheme portion of the request target,
/// which for an "https" URL is "https".
#[test]
fn an_https_request_over_http2_says_https() {
    let listener = Listener::new();
    let url = format!("https://localhost:{}/path", listener.port());
    let fields = against(&["-k", "--http2", "--resolve", &format!("localhost:{}:127.0.0.1", listener.port()), &url], || Listener::request(listener.accept_tls()));

    assert_eq!(values(&fields, ":scheme"), ["https"]);
    assert_eq!(values(&fields, ":authority"), [format!("localhost:{}", listener.port())]);
    assert_eq!(values(&fields, ":path"), ["/path"]);
}

/// RFC 9113 §8.3.1 and §3.3: an "http" URL is "http" over prior knowledge.
#[test]
fn an_http_request_over_http2_says_http() {
    let listener = Listener::new();
    let url = format!("http://127.0.0.1:{}/", listener.port());
    let fields = against(&["--http2-prior-knowledge", &url], || Listener::request(listener.accept()));

    assert_eq!(values(&fields, ":scheme"), ["http"]);
}
