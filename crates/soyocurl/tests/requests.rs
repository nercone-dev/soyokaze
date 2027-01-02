//! What soyocurl puts on the wire, read by a server that decodes the frames
//! itself. Each expectation is what the RFC says.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::{Arc, Mutex};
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
    let mut client = Command::new(env!("CARGO_BIN_EXE_soyocurl"))
        .args(["-q", "-sS", "--noproxy", "*", "--max-time", "30"])
        .args(arguments)
        .spawn()
        .expect("soyocurl did not start");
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
    let fields =
        against(&["-k", "--http2", "--resolve", &format!("localhost:{}:127.0.0.1", listener.port()), &url], || Listener::request(listener.accept_tls()));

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

/// A request a [`Site`] read.
#[derive(Clone, Debug)]
struct Received {
    /// The start line and fields, lower case but for the start line.
    head: String,
    body: Vec<u8>,
}

impl Received {
    /// The target of the start line.
    fn target(&self) -> &str {
        self.head.split(' ').nth(1).unwrap_or("")
    }

    /// Whether a field named `name` came.
    fn has(&self, name: &str) -> bool {
        self.head.lines().skip(1).any(|line| line.split(':').next() == Some(name))
    }
}

/// An HTTP/1.1 server on loopback that answers each request with what
/// `answer` writes, and keeps the connection while it says so.
struct Site {
    port: u16,
    seen: Arc<Mutex<Vec<Received>>>,
}

impl Site {
    fn new(answer: impl Fn(&Received, &mut TcpStream) -> bool + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("no port");
        let port = listener.local_addr().expect("no address").port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (answer, log) = (Arc::new(answer), Arc::clone(&seen));
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (answer, log) = (Arc::clone(&answer), Arc::clone(&log));
                std::thread::spawn(move || Self::serve(stream, &*answer, &log));
            }
        });
        Self { port, seen }
    }

    fn serve(stream: TcpStream, answer: &dyn Fn(&Received, &mut TcpStream) -> bool, log: &Mutex<Vec<Received>>) {
        let mut reader = std::io::BufReader::new(stream.try_clone().expect("no second handle"));
        let mut stream = stream;
        while let Some(received) = Self::read(&mut reader) {
            log.lock().expect("poisoned").push(received.clone());
            if !answer(&received, &mut stream) {
                let _ = stream.shutdown(std::net::Shutdown::Both);
                return;
            }
        }
    }

    /// One request, its content framed as RFC 9112 §6.3 says.
    fn read(reader: &mut impl std::io::BufRead) -> Option<Received> {
        let mut line = String::new();
        reader.read_line(&mut line).ok().filter(|count| *count > 0)?;
        let mut head = line;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).ok().filter(|count| *count > 0)?;
            if line == "\r\n" {
                break;
            }
            head.push_str(&line.to_ascii_lowercase());
        }
        let mut body = Vec::new();
        if head.contains("transfer-encoding: chunked") {
            loop {
                let mut size = String::new();
                reader.read_line(&mut size).ok()?;
                let size = usize::from_str_radix(size.trim(), 16).ok()?;
                let mut chunk = vec![0; size + 2];
                reader.read_exact(&mut chunk).ok()?;
                if size == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..size]);
            }
        } else if let Some(length) = head.lines().find_map(|line| line.strip_prefix("content-length: ")) {
            body.resize(length.trim().parse().ok()?, 0);
            reader.read_exact(&mut body).ok()?;
        }
        Some(Received { head, body })
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn seen(&self) -> Vec<Received> {
        self.seen.lock().expect("poisoned").clone()
    }
}

/// Writes a response of `status` with `fields`, each ending in CRLF.
fn respond(stream: &mut TcpStream, status: u16, fields: &str, body: &str) -> bool {
    stream.write_all(format!("HTTP/1.1 {status} X\r\n{fields}Content-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).is_ok()
}

/// Runs soyocurl with `arguments` and `input`, and gives its exit status and
/// output.
fn curl(arguments: &[&str], input: &str) -> (i32, String) {
    let mut client = Command::new(env!("CARGO_BIN_EXE_soyocurl"))
        .args(["-q", "-s"])
        .args(arguments)
        .env("NO_PROXY", "")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("soyocurl did not start");
    // Closed once written, so what reads it to the end gets there.
    let _ = client.stdin.take().expect("no stdin").write_all(input.as_bytes());
    let output = client.wait_with_output().expect("soyocurl did not end");
    (output.status.code().expect("killed"), String::from_utf8_lossy(&output.stdout).into_owned())
}

/// A fresh directory for one test.
fn directory(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("soyocurl-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("no directory");
    path
}

/// curl's --pinnedpubkey: "if it does not exactly match the public key
/// provided to this option, curl aborts the connection before sending or
/// receiving any data", over whichever version; and its --crlfile.
#[test]
fn http3_is_held_to_the_pinned_key_and_the_revocation_list() {
    use soyokaze::{Identity, Port, Request, Server, ServerConfig, Version};

    let directory = directory("http3");
    let key = rcgen::KeyPair::generate().expect("no key");
    let mut parameters = rcgen::CertificateParams::new(vec!["h3.test".to_owned()]).expect("bad parameters");
    parameters.serial_number = Some(rcgen::SerialNumber::from(7u64));
    parameters.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    parameters.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::CrlSign, rcgen::KeyUsagePurpose::DigitalSignature];
    let certificate = parameters.self_signed(&key).expect("no certificate");
    let authority = rcgen::Issuer::from_params(&parameters, &key);
    let leaf_key = rcgen::KeyPair::generate().expect("no key");
    let mut leaf = rcgen::CertificateParams::new(vec!["h3.test".to_owned()]).expect("bad parameters");
    leaf.distinguished_name.push(rcgen::DnType::CommonName, "leaf");
    leaf.serial_number = Some(rcgen::SerialNumber::from(9u64));
    let leaf = leaf.signed_by(&leaf_key, &authority).expect("no certificate");
    let list = |revoked: u64| {
        let now = rcgen::date_time_ymd(2020, 1, 1);
        rcgen::CertificateRevocationListParams {
            this_update: now,
            next_update: rcgen::date_time_ymd(4000, 1, 1),
            crl_number: rcgen::SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: vec![rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from(revoked),
                revocation_time: now,
                reason_code: None,
                invalidity_date: None,
            }],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&authority)
        .expect("no list")
        .pem()
        .expect("no PEM")
    };
    let write = |name: &str, text: String| {
        let path = directory.join(name);
        std::fs::write(&path, text).expect("not written");
        path.display().to_string()
    };
    let (root, revoked, other) = (write("root.pem", certificate.pem()), write("revoked.pem", list(9)), write("other.pem", list(8)));

    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_stack_size(8 << 20).enable_all().build().expect("no runtime");
    let served = Arc::new(Mutex::new(0));
    let count = Arc::clone(&served);
    let identity = Identity::new(vec![leaf.pem().into_bytes()], leaf_key.serialize_pem().into_bytes());
    let config = ServerConfig { versions: vec![Version::V3_0], identity: Some(identity), ..ServerConfig::default() };
    let handle = runtime
        .block_on(Server::new(config).serve(
            move |_request: Request| {
                *count.lock().expect("poisoned") += 1;
                async { soyokaze::PlainTextResponse::new("served") }
            },
            &[Port::QUIC(0)],
        ))
        .expect("no server");
    let port = handle.address().expect("no address").port();

    let der = PKey::private_key_from_pem(leaf_key.serialize_pem().as_bytes()).and_then(|key| key.public_key_to_der()).expect("no public key");
    let pin = |der: &[u8]| format!("sha256//{}", soyokaze::codecs::base64::Base64::encode(&soyokaze::helpers::sha256::SHA256::digest(der)));
    let fetch = |more: &[&str]| {
        let mut arguments = vec!["--noproxy", "*", "-m", "30", "--http3-only", "--cacert", &root];
        let resolve = format!("h3.test:{port}:127.0.0.1");
        let url = format!("https://h3.test:{port}/");
        arguments.extend(["--resolve", &resolve, &url]);
        arguments.extend(more);
        curl(&arguments, "").0
    };
    assert_eq!(fetch(&["--pinnedpubkey", &pin(&der)]), 0);
    assert_eq!(fetch(&["--crlfile", &other]), 0);
    let before = *served.lock().expect("poisoned");
    // CURLE_SSL_PINNEDPUBKEYNOTMATCH.
    assert_eq!(fetch(&["--pinnedpubkey", &pin(b"another")]), 90);
    assert_ne!(fetch(&["--crlfile", &revoked]), 0, "the certificate is revoked");
    // RFC 9001 §4.2: QUIC carries TLS 1.3 or later; curl's vtls refuses
    // with CURLE_SSL_CONNECT_ERROR.
    assert_eq!(fetch(&["--tls-max", "1.2"]), 35);
    assert_eq!(*served.lock().expect("poisoned"), before, "nothing was asked of the server");
}

/// curl's --proto "tells curl to limit what protocols it may use for
/// transfers"; a redirect is one, whatever --proto-redir also allows.
#[test]
fn a_redirect_is_held_to_proto() {
    let site = Site::new(|_, stream| respond(stream, 302, "Location: https://127.0.0.1:1/\r\n", ""));
    for more in [&[][..], &["--proto-redir", "=http,https"]] {
        let url = site.url("/");
        let mut arguments = vec!["--noproxy", "*", "-L", "--proto", "=http", &url];
        arguments.extend(more);
        // CURLE_UNSUPPORTED_PROTOCOL.
        assert_eq!(curl(&arguments, "").0, 1);
    }
}

/// RFC 6797 §8.3: the rewriting applies to every http URI a user agent is
/// about to load, one a redirect names included.
#[test]
fn a_redirect_to_an_hsts_host_is_made_over_tls() {
    let site = Site::new(|request, stream| match request.target() {
        "/go" => respond(stream, 302, &format!("Location: http://hsts.test:{}/plain\r\n", stream.local_addr().expect("no address").port()), ""),
        _ => respond(stream, 200, "", "clear"),
    });
    let cache = directory("hsts").join("cache");
    std::fs::write(&cache, "hsts.test \"20991231 00:00:00\"\n").expect("not written");
    let (_, output) = curl(
        &[
            "--noproxy",
            "*",
            "-m",
            "2",
            "-L",
            "--hsts",
            &cache.display().to_string(),
            "--resolve",
            &format!("hsts.test:{}:127.0.0.1", site.port),
            &site.url("/go"),
        ],
        "",
    );
    assert_eq!(output, "");
    assert!(site.seen().iter().all(|request| request.target() != "/plain"), "asked for in the clear");
}

/// What this build does not do, and would matter if it were passed over in
/// silence, is refused as curl refuses what it was built without: exit 4.
#[test]
fn proxy_options_that_cannot_be_honored_are_refused() {
    for option in [&["--preproxy", "socks5://127.0.0.1:1"][..], &["--proxy-digest"], &["--proxy-anyauth"], &["--doh-cert-status"]] {
        let site = Site::new(|_, stream| respond(stream, 200, "", "sent"));
        let url = site.url("/");
        let mut arguments = option.to_vec();
        arguments.push(&url);
        assert_eq!(curl(&arguments, ""), (4, String::new()), "{option:?}");
        assert!(site.seen().is_empty());
    }
    let site = Site::new(|_, stream| respond(stream, 200, "", ""));
    assert_eq!(curl(&["--no-proxy-basic", "-U", "user:pw", "-x", &site.url(""), "http://origin.test/"], "").0, 0);
    assert!(!site.seen()[0].has("proxy-authorization"));
}

/// RFC 9112 §3.2.2: a request to a proxy MUST be in absolute form, the
/// second over a connection as the first.
#[test]
fn every_request_over_a_proxy_connection_is_the_proxys() {
    let site = Site::new(|_, stream| respond(stream, 200, "", ""));
    assert_eq!(curl(&["-m", "30", "-U", "user:pw", "-x", &site.url(""), "http://origin.test/1", "http://origin.test/2"], "").0, 0);
    let seen = site.seen();
    assert_eq!(seen.iter().map(Received::target).collect::<Vec<_>>(), ["http://origin.test/1", "http://origin.test/2"]);
    assert!(seen.iter().all(|request| request.has("proxy-authorization")));
}

/// RFC 9112 §9.3.1 and §9.5: a server may close an idle connection at any
/// time; curl notices, or asks again on a new one when it may (RFC 9110
/// §9.2.2).
#[test]
fn a_connection_the_server_closed_is_not_a_failure() {
    // Closed before the next request, and just as it arrives.
    let before = Site::new(|_, stream| respond(stream, 200, "", "ok") && false);
    let url = before.url("/");
    assert_eq!(curl(&["--noproxy", "*", "-m", "30", "--fail-early", "--rate", "5/s", &url, &url, &url], ""), (0, "okokok".to_owned()));
    let answered = Mutex::new(std::collections::HashSet::new());
    let during = Site::new(move |_, stream| answered.lock().expect("poisoned").insert(stream.peer_addr().expect("no peer")) && respond(stream, 200, "", "ok"));
    let url = during.url("/");
    assert_eq!(curl(&["--noproxy", "*", "-m", "30", "--fail-early", "-X", "PUT", "-d", "x", &url, &url], ""), (0, "okok".to_owned()));
    assert!(during.seen().iter().all(|request| request.body == b"x"));
    // CURLE_GOT_NOTHING: a POST may have been acted on, so it is not repeated.
    assert_eq!(curl(&["--noproxy", "*", "-m", "30", "--fail-early", "-d", "x", &url, &url], ""), (52, "ok".to_owned()));
}

/// curl's --speed-limit: slower than this many bytes per second "for
/// speed-time seconds"; a transfer above it goes on.
#[test]
fn a_transfer_is_too_slow_only_by_its_octets() {
    let site = Site::new(|request, stream| {
        let _ = stream.write_all(b"HTTP/1.1 200 X\r\nContent-Length: 2500000\r\n\r\n");
        // Every pause outlasts what is left of some window.
        for _ in 0..if request.target() == "/steady" { 25 } else { 1 } {
            if stream.write_all(&[b'x'; 100_000]).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        std::thread::sleep(Duration::from_secs(if request.target() == "/steady" { 0 } else { 10 }));
        false
    });
    assert_eq!(curl(&["--noproxy", "*", "--out-null", "-Y", "1000", "-y", "1", &site.url("/steady")], "").0, 0);
    // CURLE_OPERATION_TIMEDOUT.
    assert_eq!(curl(&["--noproxy", "*", "--out-null", "-Y", "1000", "-y", "1", &site.url("/stuck")], "").0, 28);
    // A short body is counted as it comes, too.
    let short = Site::new(|_, stream| {
        let _ = stream.write_all(b"HTTP/1.1 200 X\r\nContent-Length: 250\r\n\r\n");
        for _ in 0..25 {
            let _ = stream.write_all(b"0123456789");
            std::thread::sleep(Duration::from_millis(100));
        }
        true
    });
    assert_eq!(curl(&["--noproxy", "*", "--out-null", "-Y", "20", "-y", "1", &short.url("/")], "").0, 0);
}

/// curl's --retry-max-time covers a server's Retry-After too.
#[test]
fn a_retry_after_past_the_retry_time_is_not_waited_for() {
    let site = Site::new(|_, stream| respond(stream, 503, "Retry-After: 20\r\n", ""));
    let started = Instant::now();
    assert_eq!(curl(&["--noproxy", "*", "--retry", "1", "--retry-max-time", "2", &site.url("/")], "").0, 0);
    assert!(started.elapsed() < Duration::from_secs(15));
    assert_eq!(site.seen().len(), 1);
}

/// RFC 9110 §15.4.8: a 307 keeps the content. Standard input cannot be read
/// twice, so curl fails with CURLE_SEND_FAIL_REWIND rather than send none.
#[test]
fn standard_input_is_not_sent_again_empty() {
    let site = Site::new(|request, stream| match request.target() {
        "/go" => respond(stream, 307, "Location: /there\r\n", ""),
        _ => respond(stream, 200, "", ""),
    });
    assert_eq!(curl(&["--noproxy", "*", "-m", "30", "-L", "-T", "-", &site.url("/go")], "hello").0, 65);
    assert_eq!(site.seen().len(), 1);
    // A form is read before it is sent, and so can be.
    assert_eq!(curl(&["--noproxy", "*", "-m", "30", "-L", "-F", "f=@-", &site.url("/go")], "hello").0, 0);
    let seen = site.seen();
    assert_eq!(seen.len(), 3);
    assert!(seen[1..].iter().all(|request| String::from_utf8_lossy(&request.body).contains("hello")));
}

/// One cookie that cannot be read costs no other, and `-c` rewrites the
/// file without them all being lost.
#[test]
fn a_cookie_file_keeps_what_can_be_read() {
    use std::os::unix::fs::PermissionsExt;

    let site = Site::new(|_, stream| respond(stream, 200, "", ""));
    let file = directory("cookies").join("jar");
    std::fs::write(&file, b"127.0.0.1\tFALSE\t/\tFALSE\t0\tbad\t\xe9\n127.0.0.1\tFALSE\t/\tFALSE\t0\tgood\t1\n").expect("not written");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("no mode");
    let path = file.display().to_string();
    assert_eq!(curl(&["--noproxy", "*", "-b", &path, "-c", &path, &site.url("/")], "").0, 0);
    assert!(site.seen()[0].head.contains("cookie: good=1"));
    assert!(std::fs::read_to_string(&file).expect("not text").contains("\tgood\t1\n"));
    assert_eq!(std::fs::metadata(&file).expect("gone").permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::read_dir(file.parent().expect("no parent")).expect("no directory").count(), 1, "nothing is left beside it");
}

/// curl's --remove-on-error: "remove output file if an error occurs", the
/// one -m makes included.
#[test]
fn a_partial_file_is_removed_when_time_runs_out() {
    let site = Site::new(|_, stream| {
        let _ = stream.write_all(b"HTTP/1.1 200 X\r\nContent-Length: 2000000\r\n\r\n");
        let _ = stream.write_all(&[b'x'; 1_000_000]);
        std::thread::sleep(Duration::from_secs(10));
        false
    });
    let file = directory("partial").join("out");
    let path = file.display().to_string();
    assert_eq!(curl(&["--noproxy", "*", "-m", "1", "-o", &path, &site.url("/")], "").0, 28);
    assert!(file.exists(), "kept without the option");
    assert_eq!(curl(&["--noproxy", "*", "-m", "1", "--remove-on-error", "-o", &path, &site.url("/")], "").0, 28);
    assert!(!file.exists());
}

/// curl's --parallel-max-host.
#[test]
fn parallel_transfers_to_one_host_are_limited() {
    let running = Arc::new(Mutex::new((0u32, 0u32)));
    let counter = Arc::clone(&running);
    let site = Site::new(move |_, stream| {
        {
            let mut running = counter.lock().expect("poisoned");
            running.0 += 1;
            running.1 = running.1.max(running.0);
        }
        std::thread::sleep(Duration::from_millis(50));
        counter.lock().expect("poisoned").0 -= 1;
        respond(stream, 200, "", "")
    });
    assert_eq!(curl(&["--noproxy", "*", "-Z", "--parallel-max-host", "2", &site.url("/[1-10]")], "").0, 0);
    assert_eq!(site.seen().len(), 10);
    assert!(running.lock().expect("poisoned").1 <= 2);
}

/// curl's FILE protocol: -r, -C and --max-filesize when reading, -T to
/// write.
#[test]
fn files_are_read_in_part_and_written() {
    let directory = directory("file");
    let source = directory.join("source");
    std::fs::write(&source, "0123456789").expect("not written");
    let url = format!("file://{}", source.display());
    for (arguments, output) in
        [(&[][..], "0123456789"), (&["-r", "2-4"], "234"), (&["-r", "7-"], "789"), (&["-r", "-3"], "789"), (&["-C", "8"], "89"), (&["-I"], "")]
    {
        let mut arguments = arguments.to_vec();
        arguments.push(&url);
        assert_eq!(curl(&arguments, ""), (0, output.to_owned()), "{arguments:?}");
    }
    // CURLE_BAD_DOWNLOAD_RESUME and CURLE_FILESIZE_EXCEEDED.
    assert_eq!(curl(&["-C", "11", &url], "").0, 36);
    assert_eq!(curl(&["--max-filesize", "9", &url], "").0, 63);
    let copy = directory.join("copy");
    assert_eq!(curl(&["-T", &source.display().to_string(), &format!("file://{}", copy.display())], ""), (0, String::new()));
    assert_eq!(std::fs::read_to_string(&copy).expect("not written"), "0123456789");
}

/// curl has no time limit of its own: -m and --connect-timeout set them.
#[test]
fn a_session_sets_no_time_limit_of_its_own() {
    let mut invocation = soyocurl::operation::Invocation::new();
    let operation = invocation.current();
    let trace = Arc::new(soyocurl::trace::Trace::none());
    let session = soyocurl::transfer::Session::new(operation, trace, Arc::new(soyocurl::cookiefile::CookieEngine::default()))
        .unwrap_or_else(|failure| panic!("{}", failure.message));
    let limits = session.client.config.limits.message;
    assert_eq!([limits.read_timeout, limits.write_timeout, limits.receive_timeout, limits.send_timeout], [0.0; 4]);
}

/// RFC 9110 §9.2.2: a client should not send a request again by itself when
/// its method is not idempotent and the server may have acted on it.
#[test]
fn a_post_the_server_began_to_answer_is_not_sent_again() {
    let site = Site::new(|request, stream| match request.target() {
        "/first" => respond(stream, 200, "", ""),
        _ => {
            let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            false
        }
    });
    let (code, _) = curl(&["--noproxy", "*", "-d", "amount=1", &site.url("/first"), &site.url("/pay")], "");
    assert_ne!(code, 0, "a payment that was not answered is no success");
    assert_eq!(site.seen().iter().filter(|request| request.target() == "/pay").count(), 1);
}

#[test]
fn a_file_is_not_copied_onto_itself() {
    let directory = directory("itself");
    let (file, link) = (directory.join("file"), directory.join("link"));
    std::fs::write(&file, "0123456789").expect("not written");
    std::os::unix::fs::symlink(&file, &link).expect("not linked");
    let (file_name, link_name) = (file.display().to_string(), link.display().to_string());
    // CURLE_WRITE_ERROR.
    assert_eq!(curl(&[&format!("file://{file_name}"), "-o", &link_name], "").0, 23);
    assert_eq!(curl(&["-T", &file_name, &format!("file://{link_name}")], "").0, 23);
    assert_eq!(std::fs::read_to_string(&file).expect("not read"), "0123456789");
}

/// curl's --fail is "fail fast with no output on server errors"; running out
/// of --retry does not make one a success.
#[test]
fn a_failure_is_still_one_when_no_retry_is_left() {
    let site = Site::new(|_, stream| respond(stream, 503, "", "down"));
    let url = site.url("/");
    for (fail, output) in [("--fail", ""), ("--fail-with-body", "downdown")] {
        // CURLE_HTTP_RETURNED_ERROR.
        assert_eq!(curl(&["--noproxy", "*", fail, "--retry", "1", "--retry-delay", "0.01", &url], ""), (22, output.to_owned()), "{fail}");
    }
    assert_eq!(site.seen().len(), 4);
    assert_eq!(curl(&["--noproxy", "*", "--retry", "1", "--retry-delay", "0.01", &url], "").0, 0, "a response is a success without --fail");
}

/// RFC 9110 §15.4.5: a 304 says the client's copy is still good; curl leaves
/// the output file alone when a condition is not met, and writes an empty
/// one for an empty document.
#[test]
fn a_file_is_opened_only_for_what_goes_into_it() {
    let site = Site::new(|request, stream| match request.target() {
        "/304" => stream.write_all(b"HTTP/1.1 304 X\r\nETag: \"a\"\r\n\r\n").is_ok(),
        "/empty" => respond(stream, 200, "", ""),
        _ => respond(stream, 200, "", &"x".repeat(1000)),
    });
    let directory = directory("lazy");
    let (file, tag) = (directory.join("out").display().to_string(), directory.join("tag").display().to_string());
    std::fs::write(&tag, "\"a\"\n").expect("not written");
    for (arguments, code) in
        [(vec!["-z", "2020-01-01", "/304"], 0), (vec!["--etag-compare", &tag, "/304"], 0), (vec!["--max-filesize", "10", "/big"], 63), (vec!["/empty"], 0)]
    {
        std::fs::write(&file, "keepme").expect("not written");
        let (path, options) = arguments.split_last().expect("no path");
        let url = site.url(path);
        let mut all = vec!["--noproxy", "*", "-o", &file, &url];
        all.extend(options);
        assert_eq!(curl(&all, "").0, code, "{arguments:?}");
        assert_eq!(std::fs::read_to_string(&file).expect("gone"), if *path == "/empty" { "" } else { "keepme" }, "{arguments:?}");
    }
}

/// RFC 9110 §14.4 and §15.3.7: what a 206 carries is where its Content-Range
/// says. Nothing else may be put after a partial file; a file that is whole
/// leaves nothing to do, which curl counts as a success.
#[test]
fn only_the_rest_of_a_file_is_put_after_it() {
    let site = Site::new(|request, stream| match request.target() {
        "/rest" => respond(stream, 206, "Content-Range: bytes 5-9/10\r\n", "56789"),
        "/wrong" => respond(stream, 206, "Content-Range: bytes 0-9/10\r\n", "0123456789"),
        "/unsaid" => respond(stream, 206, "", "56789"),
        "/missing" => respond(stream, 404, "", "no such page"),
        "/whole" => respond(stream, 200, "", "01234"),
        "/longer" => respond(stream, 200, "", "0123456789"),
        _ => respond(stream, 416, "Content-Range: bytes */5\r\n", "no such range"),
    });
    let file = directory("resume").join("out");
    let path = file.display().to_string();
    for (target, more, code) in [
        ("/rest", &[][..], 0),
        ("/wrong", &[], 33),
        ("/unsaid", &[], 33),
        ("/missing", &[], 33),
        ("/missing", &["-f"], 22),
        ("/missing", &["--fail-with-body"], 22),
        ("/whole", &[], 0),
        ("/longer", &[], 33),
        ("/416", &[], 0),
        ("/416", &["-f"], 0),
        ("/416", &["--fail-with-body"], 22),
    ] {
        std::fs::write(&file, "01234").expect("not written");
        let url = site.url(target);
        let mut arguments = vec!["--noproxy", "*", "-C", "-", "-o", &path, &url];
        arguments.extend(more);
        assert_eq!(curl(&arguments, "").0, code, "{target} {more:?}");
        assert_eq!(std::fs::read_to_string(&file).expect("gone"), if target == "/rest" { "0123456789" } else { "01234" }, "{target} {more:?}");
    }
    // CURLE_BAD_FUNCTION_ARGUMENT: an upload is not resumed, nor sent whole.
    let before = site.seen().len();
    assert_eq!(curl(&["--noproxy", "*", "-C", "2", "-T", &path, &site.url("/rest")], "").0, 43);
    assert_eq!(site.seen().len(), before);
}

/// RFC 3986 §2.1: what a URI cannot hold is percent-encoded. curl does so
/// for a Location, follows one on any 3xx, and fails on one it cannot read.
#[test]
fn a_redirect_is_followed_or_fails() {
    let site = Site::new(|request, stream| match request.target() {
        "/spaces" => stream.write_all(b"HTTP/1.1 302 X\r\nLocation: /to/a b/\xe9?c d\r\nContent-Length: 0\r\n\r\n").is_ok(),
        "/bad" => respond(stream, 302, "Location: http://[bad/\r\n", ""),
        "/ftp" => respond(stream, 302, "Location: ftp://127.0.0.1/\r\n", ""),
        "/300" => respond(stream, 300, "Location: /to\r\n", ""),
        _ => respond(stream, 200, "", "there"),
    });
    for (target, outcome) in [("/spaces", (0, "there")), ("/300", (0, "there")), ("/bad", (3, "")), ("/ftp", (1, ""))] {
        let (code, output) = curl(&["--noproxy", "*", "-L", &site.url(target)], "");
        assert_eq!((code, output.as_str()), outcome, "{target}");
    }
    assert_eq!(site.seen()[1].target(), "/to/a%20b/%E9?c+d");
}

/// curl's --skip-existing: "if there is a local file present when a download
/// is requested, the operation is skipped", whatever named the file.
#[test]
fn an_existing_file_is_skipped_by_its_url_too() {
    let site = Site::new(|_, stream| respond(stream, 200, "", "new"));
    let directory = directory("skip");
    std::fs::write(directory.join("page"), "old").expect("not written");
    let place = directory.display().to_string();
    assert_eq!(curl(&["--noproxy", "*", "--skip-existing", "--output-dir", &place, "-O", &site.url("/page"), "-O", &site.url("/other")], "").0, 0);
    assert_eq!(std::fs::read_to_string(directory.join("page")).expect("gone"), "old");
    assert_eq!(std::fs::read_to_string(directory.join("other")).expect("not fetched"), "new");
    assert_eq!(site.seen().len(), 1);
}

/// What --ech asks for and this build cannot do is refused (curl built
/// without it does the same), never sent in the clear.
#[test]
fn ech_that_cannot_be_honored_is_refused() {
    let site = Site::new(|_, stream| respond(stream, 200, "", "sent"));
    for value in ["hard", "true", "grease", "pn:outer.test"] {
        assert_eq!(curl(&["--noproxy", "*", "--ech", value, &site.url("/")], ""), (4, String::new()), "{value}");
    }
    assert!(site.seen().is_empty());
    assert_eq!(curl(&["--noproxy", "*", "--ech", "false", &site.url("/")], "").0, 0);
}

/// curl's --connect-to HOST1:PORT1:HOST2:PORT2, where "PORT2 may be empty",
/// and its --resolve, where a later entry replaces an earlier one and `*` is
/// for hosts no entry names.
#[test]
fn a_request_goes_where_the_overrides_say() {
    let site = Site::new(|_, stream| respond(stream, 200, "", "here"));
    let here = (0, "here".to_owned());
    let (port, elsewhere) = (site.port, Site::new(|_, stream| respond(stream, 200, "", "elsewhere")));
    let origin = format!("http://origin.test:{port}/");
    for entry in ["::127.0.0.1", "::127.0.0.1:", &format!("origin.test:{port}:127.0.0.1:{port}"), &format!("::[::ffff:127.0.0.1]:{port}")] {
        assert_eq!(curl(&["--noproxy", "*", "--connect-to", entry, &origin], ""), here, "{entry}");
    }
    // CURLE_SETOPT_OPTION_SYNTAX, rather than the server it was to avoid.
    assert_eq!(curl(&["--noproxy", "*", "--connect-to", "::localhost:bad", &elsewhere.url("/")], "").0, 49);
    assert!(elsewhere.seen().is_empty());
    let (right, wrong, any) = (format!("origin.test:{port}:127.0.0.1"), format!("origin.test:{port}:127.0.0.99"), format!("*:{port}:127.0.0.99"));
    for entries in [[&wrong, &right], [&any, &right], [&right, &any]] {
        let (first, second) = (entries[0].as_str(), entries[1].as_str());
        assert_eq!(curl(&["--noproxy", "*", "--connect-timeout", "2", "--resolve", first, "--resolve", second, &origin], ""), here, "{entries:?}");
    }
}

/// RFC 9110 §7.2: Host names the target's own host. curl sends one given
/// with -H only to the host first asked for.
#[test]
fn a_host_field_is_for_the_first_host() {
    let site = Site::new(|request, stream| match request.target() {
        "/go" => respond(stream, 302, &format!("Location: http://other.test:{}/there\r\n", stream.local_addr().expect("no address").port()), ""),
        "/there" => respond(stream, 302, &format!("Location: http://127.0.0.1:{}/back\r\n", stream.local_addr().expect("no address").port()), ""),
        _ => respond(stream, 200, "", ""),
    });
    let resolve = format!("other.test:{}:127.0.0.1", site.port);
    assert_eq!(curl(&["--noproxy", "*", "-L", "-H", "Host: custom.test", "--resolve", &resolve, &site.url("/go")], "").0, 0);
    let hosts: Vec<bool> = site.seen().iter().map(|request| request.head.contains("host: custom.test\r\n")).collect();
    assert_eq!(hosts, [true, false, true]);
    assert!(site.seen()[1].head.contains(&format!("host: other.test:{}\r\n", site.port)));
}

/// RFC 7838 §2: an alternative service is reached at its own host and port,
/// and §2.1: its certificate is checked for the origin. The address reported
/// is the one that answered.
#[test]
fn an_alternative_service_is_reached_where_it_is() {
    use soyokaze::{Identity, Port, Request, Server, ServerConfig, Version};

    let issued = rcgen::generate_simple_self_signed(vec!["origin.test".to_owned()]).expect("no certificate");
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_stack_size(8 << 20).enable_all().build().expect("no runtime");
    let identity = Identity::new(vec![issued.cert.pem().into_bytes()], issued.signing_key.serialize_pem().into_bytes());
    let config = ServerConfig { versions: vec![Version::V3_0], identity: Some(identity), ..ServerConfig::default() };
    let server = Server::new(config);
    let handle =
        runtime.block_on(server.serve(|_request: Request| async { soyokaze::PlainTextResponse::new("alternative ") }, &[Port::QUIC(0)])).expect("no server");
    let port = handle.address().expect("no address").port();
    let directory = directory("alternative");
    let (cache, root) = (directory.join("cache").display().to_string(), directory.join("root.pem").display().to_string());
    std::fs::write(&cache, format!("h2 origin.test 1 h3 other.test {port} \"20991231 00:00:00\" 0 0\n")).expect("not written");
    std::fs::write(&root, issued.cert.pem()).expect("not written");
    // Nothing listens on ::1, which is tried first.
    let resolve = format!("other.test:{port}:[::1],127.0.0.1");
    let arguments = [
        "--noproxy",
        "*",
        "-m",
        "30",
        "--cacert",
        &root,
        "--alt-svc",
        &cache,
        "--resolve",
        &resolve,
        "-w",
        "%{remote_ip} %{remote_port}",
        "https://origin.test:1/",
    ];
    assert_eq!(curl(&arguments, ""), (0, format!("alternative 127.0.0.1 {port}")));
}

/// AWS's Signature Version 4: the payload hash is that of the body sent, or
/// UNSIGNED-PAYLOAD for S3, which is what curl says of an upload.
#[test]
fn a_signature_is_for_the_body_sent() {
    let site = Site::new(|_, stream| respond(stream, 200, "", ""));
    let file = directory("sigv4").join("body");
    std::fs::write(&file, "hello").expect("not written");
    let path = file.display().to_string();
    let url = site.url("/key");
    let sign = |service: &str, more: &[&str]| {
        let service = format!("aws:amz:us-east-1:{service}");
        let mut arguments = vec!["--noproxy", "*", "--aws-sigv4", &service, "-u", "id:secret", &url];
        arguments.extend(more);
        curl(&arguments, "").0
    };
    let hash = |index: usize| {
        let head = site.seen()[index].head.clone();
        head.lines().find_map(|line| line.strip_prefix("x-amz-content-sha256: ").map(str::to_owned)).expect("no hash")
    };
    assert_eq!(sign("s3", &["-T", &path]), 0);
    assert_eq!(hash(0), "unsigned-payload");
    assert_eq!(sign("s3", &["-d", "hello"]), 0);
    // SHA-256 of "hello".
    assert_eq!(hash(1), "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
    // Elsewhere a body of a file is signed as the same octets in -d are.
    let signer = soyocurl::aws::AWSSigner::parse("aws:amz:us-east-1:es", "127.0.0.1").expect("no signer");
    assert!(!signer.unsigned_allowed());
    assert_eq!(sign("es", &["-T", &path]), 0);
    // A form's octets are not known before they are sent.
    assert_eq!(sign("es", &["-F", "a=b"]), 4);
    assert_eq!(site.seen().len(), 3);
}

/// curl's --speed-time covers the whole transfer: a server that takes the
/// request and says nothing is too slow as well.
#[test]
fn a_silent_server_is_too_slow() {
    let site = Site::new(|request, stream| {
        if request.target() == "/redirect" {
            let _ = stream.write_all(b"HTTP/1.1 302 X\r\nLocation: /\r\nContent-Length: 5\r\n\r\n");
        }
        std::thread::sleep(Duration::from_secs(10));
        false
    });
    for target in ["/silent", "/redirect"] {
        let started = Instant::now();
        assert_eq!(curl(&["--noproxy", "*", "-L", "-y", "1", "-Y", "10", &site.url(target)], "").0, 28);
        assert!(started.elapsed() < Duration::from_secs(8));
    }
}

/// curl's --max-time is for "the entire operation", standard input that
/// never ends included.
#[test]
fn time_runs_out_while_standard_input_is_open() {
    let site = Site::new(|_, stream| respond(stream, 200, "", ""));
    let mut client = Command::new(env!("CARGO_BIN_EXE_soyocurl"))
        .args(["-q", "-s", "--noproxy", "*", "-m", "1", "-T", "-", &site.url("/")])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("soyocurl did not start");
    let open = client.stdin.take();
    let started = Instant::now();
    let status = loop {
        if let Some(status) = client.try_wait().expect("lost") {
            break status;
        }
        if started.elapsed() > Duration::from_secs(10) {
            let _ = client.kill();
            panic!("still waiting for standard input");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    drop(open);
    assert_eq!(status.code(), Some(28));
}

/// What a FIFO gives is uploaded, as the shell's <(command) has curl do; RFC
/// 9112 §6.1: its length is not known, so it goes chunked.
#[test]
fn a_fifo_is_uploaded() {
    let site = Site::new(|_, stream| respond(stream, 200, "", ""));
    let fifo = directory("fifo").join("pipe");
    assert!(Command::new("mkfifo").arg(&fifo).status().expect("no mkfifo").success());
    let path = fifo.display().to_string();
    for option in [["-T", &path], ["-F", &format!("f=@{path}")]] {
        let writer = std::thread::spawn({
            let fifo = fifo.clone();
            move || std::fs::write(fifo, "from a pipe")
        });
        assert_eq!(curl(&["--noproxy", "*", "-m", "30", option[0], option[1], &site.url("/")], "").0, 0, "{option:?}");
        writer.join().expect("panicked").expect("not written");
    }
    let seen = site.seen();
    assert_eq!(seen[0].body, b"from a pipe");
    assert!(String::from_utf8_lossy(&seen[1].body).contains("\r\n\r\nfrom a pipe\r\n"));
    // CURLE_READ_ERROR: a directory has no content to send.
    assert_eq!(curl(&["--noproxy", "*", "-T", &fifo.parent().expect("no parent").display().to_string(), &site.url("/")], "").0, 26);
}

/// curl's --limit-rate is "for both downloads and uploads".
#[test]
fn an_upload_is_held_to_the_rate() {
    let site = Site::new(|_, stream| respond(stream, 200, "", ""));
    let file = directory("rate").join("body");
    let content = "x".repeat(3000);
    std::fs::write(&file, &content).expect("not written");
    for option in [["-T", &file.display().to_string()], ["-d", &content]] {
        let started = Instant::now();
        assert_eq!(curl(&["--noproxy", "*", "--limit-rate", "4000", option[0], option[1], &site.url("/")], "").0, 0);
        assert!(started.elapsed() > Duration::from_millis(400), "sent in {:?}", started.elapsed());
    }
    assert!(site.seen().iter().all(|request| request.body == content.as_bytes() && request.head.contains("content-length: 3000\r\n")));
}

/// CURLE_PARTIAL_FILE for a body cut short, however it was framed (RFC 9112
/// §8), and CURLE_BAD_CONTENT_ENCODING for one that does not decode.
#[test]
fn a_broken_body_has_its_own_exit_status() {
    let site = Site::new(|request, stream| match request.target() {
        "/chunked" => stream.write_all(b"HTTP/1.1 200 X\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n").is_ok() && false,
        "/length" => stream.write_all(b"HTTP/1.1 200 X\r\nContent-Length: 10\r\n\r\nhello").is_ok() && false,
        _ => respond(stream, 200, "Content-Encoding: gzip\r\n", "not gzip at all"),
    });
    assert_eq!(curl(&["--noproxy", "*", &site.url("/chunked")], ""), (18, "hello".to_owned()));
    assert_eq!(curl(&["--noproxy", "*", &site.url("/length")], ""), (18, "hello".to_owned()));
    assert_eq!(curl(&["--noproxy", "*", "--compressed", &site.url("/gzip")], ""), (61, String::new()));
}

/// An argument this build cannot hold is refused, not sent as something else.
#[test]
fn octets_that_are_not_text_are_not_replaced() {
    use std::os::unix::ffi::OsStrExt;

    let site = Site::new(|_, stream| respond(stream, 200, "", ""));
    let run = |arguments: &[&std::ffi::OsStr]| {
        let output = Command::new(env!("CARGO_BIN_EXE_soyocurl")).args(["-q", "-s", "--noproxy", "*"]).args(arguments).arg(site.url("/")).output();
        output.expect("soyocurl did not start").status.code()
    };
    let text = std::ffi::OsStr::new;
    assert_eq!(run(&[text("--data-raw"), std::ffi::OsStr::from_bytes(b"\xff\xfe")]), Some(2));
    let directory = directory("octets");
    let (config, data) = (directory.join("config"), directory.join("data"));
    std::fs::write(&config, b"data-raw = \"\xff\"\n").expect("not written");
    assert_eq!(run(&[text("-K"), config.as_os_str()]), Some(26));
    assert!(site.seen().is_empty());
    // A comment is not read, and a file's octets go as they are.
    std::fs::write(&config, b"# \xff\n").expect("not written");
    std::fs::write(&data, b"\xff\xfe").expect("not written");
    assert_eq!(run(&[text("-K"), config.as_os_str(), text("--data-binary"), text(&format!("@{}", data.display()))]), Some(0));
    assert_eq!(site.seen()[0].body, b"\xff\xfe");
}

/// curl's -A: "if you give an empty argument to this option, it removes the
/// header"; -H "Name;" sends the field without content, in place of curl's
/// own.
#[test]
fn an_empty_field_replaces_the_built_in_one() {
    let site = Site::new(|_, stream| respond(stream, 200, "", ""));
    assert_eq!(curl(&["--noproxy", "*", "-A", "", "-H", "Accept;", &site.url("/")], "").0, 0);
    let seen = site.seen();
    assert!(!seen[0].has("user-agent"));
    let accepts: Vec<&str> = seen[0].head.lines().filter(|line| line.starts_with("accept:")).map(str::trim_end).collect();
    assert_eq!(accepts, ["accept:"]);
}

/// curl's -G: "if used in combination with -I, the POST data is instead
/// appended to the URL with a HEAD request", in whichever order.
#[test]
fn get_and_head_take_data_into_the_url() {
    let site = Site::new(|_, stream| stream.write_all(b"HTTP/1.1 200 X\r\nContent-Length: 0\r\n\r\n").is_ok());
    for order in [["-G", "-I", "-d", "a=b"], ["-I", "-d", "a=b", "-G"], ["-d", "a=b", "-I", "-G"]] {
        let mut arguments = vec!["--noproxy", "*"];
        arguments.extend(order);
        let url = site.url("/");
        arguments.push(&url);
        assert_eq!(curl(&arguments, "").0, 0, "{order:?}");
    }
    assert!(site.seen().iter().all(|request| request.head.starts_with("HEAD /?a=b ") && request.body.is_empty()));
    assert_eq!(curl(&["--noproxy", "*", "-I", "-d", "a=b", "--next", &site.url("/")], "").0, 2);
}

/// curl's --netrc: a URL that names a user takes the password from the file,
/// and a redirect's host its own entry; -u is for the first host alone.
#[test]
fn netrc_is_asked_for_each_host() {
    let site = Site::new(|request, stream| match request.target() {
        "/go" => respond(stream, 302, &format!("Location: http://other.test:{}/there\r\n", stream.local_addr().expect("no address").port()), ""),
        _ => respond(stream, 200, "", ""),
    });
    let file = directory("netrc").join("netrc");
    std::fs::write(&file, "machine 127.0.0.1 login me password mine\nmachine other.test login you password yours\n").expect("not written");
    let (path, resolve) = (file.display().to_string(), format!("other.test:{}:127.0.0.1", site.port));
    let fetch = |more: &[&str]| {
        let mut arguments = vec!["--noproxy", "*", "-L", "--netrc-file", &path, "--resolve", &resolve];
        arguments.extend(more);
        let before = site.seen().len();
        assert_eq!(curl(&arguments, "").0, 0);
        let sent = |request: &Received| request.head.lines().find_map(|line| line.strip_prefix("authorization: basic ").map(str::to_owned));
        site.seen()[before..].iter().map(sent).collect::<Vec<_>>()
    };
    let basic = |text: &str| Some(soyokaze::codecs::base64::Base64::encode(text.as_bytes()).to_ascii_lowercase());
    assert_eq!(fetch(&[&format!("http://me@127.0.0.1:{}/", site.port)]), [basic("me:mine")]);
    assert_eq!(fetch(&[&site.url("/go")]), [basic("me:mine"), basic("you:yours")]);
    assert_eq!(fetch(&["-u", "a:b", &site.url("/go")]), [basic("a:b"), basic("you:yours")]);
}

/// curl's --no-keepalive turns off TCP's keepalive probes; connections are
/// still used again (RFC 9112 §9.3).
#[test]
fn no_keepalive_is_about_probes() {
    let site = Site::new(|_, stream| respond(stream, 200, "", ""));
    let url = site.url("/");
    assert_eq!(curl(&["--noproxy", "*", "--no-keepalive", "-w", "%{num_connects} ", &url, &url], ""), (0, "1 0 ".to_owned()));
}

/// curl shares its cookies between what --next separates, where the cookie
/// engine is on.
#[test]
fn cookies_outlast_next() {
    let site = Site::new(|_, stream| respond(stream, 200, "Set-Cookie: a=1\r\n", ""));
    let url = site.url("/");
    assert_eq!(curl(&["--noproxy", "*", "-b", "", &url, "--next", "-s", "--noproxy", "*", "-b", "", &url, "--next", "-s", "--noproxy", "*", &url], "").0, 0);
    assert_eq!(site.seen().iter().map(|request| request.has("cookie")).collect::<Vec<_>>(), [false, true, false]);
}

/// curl's -w writes 0 for the version when there was no response.
#[test]
fn no_response_has_version_zero() {
    assert_eq!(curl(&["--noproxy", "*", "-w", "%{http_version}", "http://127.0.0.1:1/"], ""), (7, "0".to_owned()));
}

/// curl's --retry writes the output file anew: what a failed attempt put
/// after a file resumed at a given offset, or into one that was not there, is
/// taken off it. With `-C -` the next attempt goes on from it instead.
#[test]
fn a_retry_does_not_add_to_what_a_failed_attempt_left() {
    const CONTENT: &str = "0123456789";
    let tries = Mutex::new(std::collections::HashMap::<String, u32>::new());
    let site = Site::new(move |request, stream| {
        let attempt = *tries.lock().expect("poisoned").entry(request.target().to_owned()).and_modify(|count| *count += 1).or_insert(1);
        let from = request.head.lines().find_map(|line| line.strip_prefix("range: bytes=")?.trim_end_matches('-').parse::<usize>().ok());
        let rest = &CONTENT[from.unwrap_or(0)..];
        let range = from.map_or(String::new(), |from| format!("Content-Range: bytes {from}-9/10\r\n"));
        let status = if from.is_some() { 206 } else { 200 };
        match (request.target(), attempt) {
            ("/busy", 1) => respond(stream, 503, "", "busybusybusybusy"),
            ("/gone", 2) => false,
            (_, 1) => {
                let head = format!("HTTP/1.1 {status} X\r\n{range}Content-Length: {}\r\n\r\n{}", rest.len(), &rest[..3]);
                stream.write_all(head.as_bytes()).is_ok() && false
            }
            _ => respond(stream, status, &range, rest),
        }
    });
    let file = directory("retry").join("out");
    let path = file.display().to_string();
    for (target, held, resume, code, left) in [
        ("/offset", Some("0123"), &["-C", "4"][..], 0, CONTENT),
        ("/measured", Some("0123"), &["-C", "-"], 0, CONTENT),
        ("/busy", None, &["-C", "-"], 0, CONTENT),
        ("/whole", Some("old"), &[], 0, CONTENT),
        ("/gone", Some("0123"), &["-C", "4"], 52, "0123"),
    ] {
        match held {
            Some(held) => std::fs::write(&file, held).expect("not written"),
            None => std::fs::remove_file(&file).expect("not removed"),
        }
        let url = site.url(target);
        let mut arguments = vec!["--noproxy", "*", "--retry", "1", "--retry-delay", "0.01", "--retry-all-errors", "-o", &path, &url];
        arguments.extend(resume);
        assert_eq!(curl(&arguments, "").0, code, "{target}");
        assert_eq!(std::fs::read_to_string(&file).expect("gone"), left, "{target}");
    }
    let ranges: Vec<bool> = site.seen().iter().filter(|request| request.target() == "/measured").map(|request| request.head.contains("bytes=7-")).collect();
    assert_eq!(ranges, [false, true]);
}

/// curl's --no-clobber gives a file that exists another name once, not once
/// for each --retry.
#[test]
fn a_retry_writes_the_same_file_again() {
    let first = std::sync::atomic::AtomicBool::new(true);
    let site = Site::new(move |_, stream| match first.swap(false, std::sync::atomic::Ordering::Relaxed) {
        true => respond(stream, 503, "", "busy, come back"),
        false => respond(stream, 200, "", "good"),
    });
    let place = directory("clobber");
    std::fs::write(place.join("out"), "mine").expect("not written");
    let path = place.join("out").display().to_string();
    let named =
        curl(&["--noproxy", "*", "--no-clobber", "--retry", "1", "--retry-delay", "0.01", "-w", "%{filename_effective}", "-o", &path, &site.url("/")], "");
    assert_eq!(named, (0, format!("{path}.1")));
    let held = |name: &str| std::fs::read_to_string(place.join(name)).ok();
    assert_eq!((held("out").as_deref(), held("out.1").as_deref(), held("out.2")), (Some("mine"), Some("good"), None));
}

/// CURLE_PARTIAL_FILE for a redirect's or a challenge's body that is cut
/// short too; under --fail the status is the failure already.
#[test]
fn an_unwanted_body_has_to_come_whole() {
    let site = Site::new(|request, stream| {
        let head = match request.target() {
            "/302" => "302 X\r\nLocation: /to",
            "/401" => "401 X\r\nWWW-Authenticate: Digest realm=\"r\", nonce=\"n\"",
            "/404" => "404 X",
            _ => return respond(stream, 200, "", "there"),
        };
        stream.write_all(format!("HTTP/1.1 {head}\r\nContent-Length: 50\r\n\r\nabc").as_bytes()).is_ok() && false
    });
    for (target, code) in [("/302", 18), ("/401", 18), ("/404", 22)] {
        assert_eq!(curl(&["--noproxy", "*", "-f", "-L", "--digest", "-u", "a:b", &site.url(target)], ""), (code, String::new()), "{target}");
    }
    assert_eq!(site.seen().len(), 3);
}

/// curl's operations share their cookies, and what a server said of one
/// stands against a cookie file read after it.
#[test]
fn a_cookie_file_does_not_undo_what_a_server_said() {
    let site = Site::new(|request, stream| match request.target() {
        "/set" => respond(stream, 200, "Set-Cookie: a=live; Path=/\r\n", ""),
        "/delete" => respond(stream, 200, "Set-Cookie: a=; Path=/; Max-Age=0\r\n", ""),
        _ => respond(stream, 200, "", ""),
    });
    let place = directory("cookies-shared");
    let file = |name: &str, value: &str| {
        let path = place.join(name);
        std::fs::write(&path, format!("127.0.0.1\tFALSE\t/\tFALSE\t0\ta\t{value}\n")).expect("not written");
        path.display().to_string()
    };
    let (first, second) = (file("first", "one"), file("second", "two"));
    for (target, sent) in [("/set", Some("a=live")), ("/delete", None), ("/neither", Some("a=two"))] {
        let arguments = ["--noproxy", "*", "-b", &first, &site.url(target), "--next", "--noproxy", "*", "-b", &second, &site.url("/then")];
        assert_eq!(curl(&arguments, "").0, 0);
        let seen = site.seen();
        let cookie = seen.last().expect("nothing sent").head.lines().find_map(|line| line.strip_prefix("cookie: ").map(str::to_owned));
        assert_eq!(cookie.as_deref(), sent, "{target}");
    }
}

/// curl sends an Authorization given with -H (or --oauth2-bearer) to the
/// host first asked for, whenever it is asked, and nothing in its place to
/// another.
#[test]
fn a_stated_authorization_is_for_the_first_host_alone() {
    let site = Site::new(|request, stream| {
        let port = stream.local_addr().expect("no address").port();
        match request.target() {
            "/go" => respond(stream, 302, &format!("Location: http://other.test:{port}/back\r\n"), ""),
            "/back" => respond(stream, 302, &format!("Location: http://127.0.0.1:{port}/there\r\n"), ""),
            _ => respond(stream, 200, "", ""),
        }
    });
    let file = directory("stated").join("netrc");
    std::fs::write(&file, "machine 127.0.0.1 login me password mine\nmachine other.test login you password yours\n").expect("not written");
    let (path, resolve) = (file.display().to_string(), format!("other.test:{}:127.0.0.1", site.port));
    for (option, value, sent) in [("-H", "Authorization: own", Some("own")), ("--oauth2-bearer", "own", Some("bearer own")), ("-H", "Authorization:", None)] {
        let before = site.seen().len();
        assert_eq!(curl(&["--noproxy", "*", "-L", "--netrc-file", &path, "--resolve", &resolve, option, value, &site.url("/go")], "").0, 0);
        let fields: Vec<Option<String>> =
            site.seen()[before..].iter().map(|request| request.head.lines().find_map(|line| line.strip_prefix("authorization: ").map(str::to_owned))).collect();
        assert_eq!(fields, [sent.map(str::to_owned), None, sent.map(str::to_owned)], "{option} {value}");
    }
}

/// curl's --digest sends no body until the challenge is met, so one that can
/// be read only once goes out once; credentials in the URL are kept for a
/// path the server redirects to.
#[test]
fn digest_holds_the_body_back() {
    let site = Site::new(|request, stream| match request.target() {
        "/go" => respond(stream, 307, "Location: /digest\r\n", ""),
        "/digest" if !request.has("authorization") => respond(stream, 401, "WWW-Authenticate: Digest realm=\"r\", nonce=\"n\", qop=\"auth\"\r\n", "no"),
        "/refused" => respond(stream, 403, "", "refused"),
        _ => respond(stream, 200, "", "in"),
    });
    for (target, output, bodies) in
        [("/digest", "in", &["", "stdin"][..]), ("/open", "in", &["", "stdin"]), ("/go", "in", &["", "", "stdin"]), ("/refused", "refused", &[""])]
    {
        let before = site.seen().len();
        let url = format!("http://u:p@127.0.0.1:{}{target}", site.port);
        assert_eq!(curl(&["--noproxy", "*", "-L", "--digest", "-T", "-", &url], "stdin"), (0, output.to_owned()), "{target}");
        let sent: Vec<String> = site.seen()[before..].iter().map(|request| String::from_utf8_lossy(&request.body).into_owned()).collect();
        assert_eq!(sent, bodies, "{target}");
    }
}

/// curl takes the body of -d from a request a 301, 302 or 303 makes another
/// of, whatever -X calls it, and keeps the method; that of -T it takes on a
/// 303 alone.
#[test]
fn a_redirect_takes_the_body_whatever_the_method() {
    let site = Site::new(|request, stream| match request.target()[1..].parse() {
        Ok(status) => respond(stream, status, "Location: /to\r\n", ""),
        Err(_) => respond(stream, 200, "", ""),
    });
    let file = directory("method").join("body");
    std::fs::write(&file, "x").expect("not written");
    let path = file.display().to_string();
    for (status, method, option, value, body) in [
        (302, "PUT", "-d", "x", ""),
        (303, "POST", "-d", "x", ""),
        (307, "POST", "-d", "x", "x"),
        (302, "POST", "-T", path.as_str(), "x"),
        (303, "POST", "-T", &path, ""),
    ] {
        assert_eq!(curl(&["--noproxy", "*", "-L", "-X", method, option, value, &site.url(&format!("/{status}"))], "").0, 0);
        let last = site.seen().pop().expect("nothing sent");
        assert!(last.head.starts_with(&format!("{method} /to ")), "{status} {option}: {}", last.head);
        assert_eq!(last.body, body.as_bytes(), "{status} {option} {method}");
    }
}

/// RFC 3986 §3.1 begins a URL with its scheme. As curl reads one, up to three
/// slashes may follow; an empty Location leads nowhere.
#[test]
fn a_scheme_may_have_one_to_three_slashes() {
    let locations = ["http:/", "http:///", "http:////", "http:", "mailto:", ""];
    let site = Site::new(move |request, stream| match request.target()[1..].parse::<usize>() {
        Ok(index) => {
            let host =
                if locations[index].starts_with("http") { format!("127.0.0.1:{}/to", stream.local_addr().expect("no address").port()) } else { String::new() };
            respond(stream, 302, &format!("Location: {}{host}\r\n", locations[index]), "here")
        }
        Err(_) => respond(stream, 200, "", "there"),
    });
    for (index, outcome) in [(0, "there"), (0, "there"), (3, ""), (3, ""), (1, ""), (0, "here")].into_iter().enumerate() {
        let before = site.seen().len();
        assert_eq!(curl(&["--noproxy", "*", "-L", &site.url(&format!("/{index}"))], ""), (outcome.0, outcome.1.to_owned()), "{:?}", locations[index]);
        assert_eq!(site.seen().len() - before, if outcome.1 == "there" { 2 } else { 1 }, "{:?}", locations[index]);
        if index < 4 {
            let given = curl(&["--noproxy", "*", &format!("{}127.0.0.1:{}/to", locations[index], site.port)], "");
            assert_eq!(given, (outcome.0, outcome.1.to_owned()), "{:?} on the command line", locations[index]);
        }
    }
}

/// curl's -T is a method of its own: "you can only select one".
#[test]
fn an_upload_goes_with_no_other_method() {
    let site = Site::new(|_, stream| respond(stream, 200, "", ""));
    let url = site.url("/");
    for more in [&["-d", "x"][..], &["-F", "a=b"], &["-I"], &["-G", "-d", "x"]] {
        for upload in [["-T", "/dev/null"], ["-T", ""]] {
            let mut arguments = vec!["--noproxy", "*", &url];
            arguments.extend(more.iter().chain(&upload));
            // An empty name uploads nothing, and so conflicts with nothing.
            assert_eq!(curl(&arguments, "").0, if upload[1].is_empty() { 0 } else { 2 }, "{more:?} {upload:?}");
        }
    }
    assert_eq!(site.seen().len(), 4);
}

/// curl's --max-filesize 0 sets no limit, --etag-compare with no file sends
/// an empty tag, and --compressed fails on a coding it does not know
/// (CURLE_BAD_CONTENT_ENCODING) once there is content in it.
#[test]
fn options_mean_what_curl_says_at_their_edges() {
    let site = Site::new(|request, stream| match request.target() {
        "/coded" => respond(stream, 200, "Content-Encoding: gzip, weird\r\n", "octets"),
        "/plain" => respond(stream, 200, "Content-Encoding: identity\r\n", "octets"),
        "/empty" => respond(stream, 200, "Content-Encoding: weird\r\n", ""),
        _ => respond(stream, 200, "", "octets"),
    });
    assert_eq!(curl(&["--noproxy", "*", "--max-filesize", "0", &site.url("/")], ""), (0, "octets".to_owned()));
    let absent = directory("edges").join("absent").display().to_string();
    assert_eq!(curl(&["--noproxy", "*", "--etag-compare", &absent, &site.url("/")], "").0, 0);
    assert!(site.seen()[1].head.contains("if-none-match: \"\"\r\n"));
    for (target, more, code, output) in [
        ("/coded", "--compressed", 61, ""),
        ("/plain", "--compressed", 0, "octets"),
        ("/empty", "--compressed", 0, ""),
        ("/coded", "--no-compressed", 0, "octets"),
    ] {
        assert_eq!(curl(&["--noproxy", "*", more, &site.url(target)], ""), (code, output.to_owned()), "{target} {more}");
    }
}

/// CURLE_SEND_ERROR for an upload the server cut off, though it had answered;
/// but a refusal is an answer to what was sent, and curl sends no more of it.
#[test]
fn an_upload_cut_off_after_the_answer_is_a_failure() {
    let file = directory("cut").join("body");
    std::fs::write(&file, vec![b'x'; 32 << 20]).expect("not written");
    let listener = TcpListener::bind("127.0.0.1:0").expect("no listener");
    let url = format!("http://{}/", listener.local_addr().expect("no address"));
    std::thread::spawn(move || {
        for (status, pause) in [("200 OK", 200), ("403 Forbidden", 200)].into_iter().chain([("403 Forbidden", 0); 6]) {
            let (mut stream, _) = listener.accept().expect("no connection");
            let _ = stream.read(&mut [0; 4096]);
            let _ = stream.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\n\r\nhi").as_bytes());
            std::thread::sleep(Duration::from_millis(pause));
        }
    });
    let upload = ["--noproxy", "*", "-T", &file.display().to_string(), &url];
    assert_eq!(curl(&upload, ""), (55, "hi".to_owned()));
    // However soon the server closes, and so whether the upload has failed
    // by the time the answer is read or not.
    for _ in 0..7 {
        assert_eq!(curl(&upload, ""), (0, "hi".to_owned()));
    }
}

/// --speed-limit is for the whole transfer: what is left of an upload once
/// the server has answered as well.
#[test]
fn an_upload_that_stalls_after_the_answer_is_too_slow() {
    let file = directory("stall").join("body");
    std::fs::write(&file, vec![b'x'; 32 << 20]).expect("not written");
    let listener = TcpListener::bind("127.0.0.1:0").expect("no listener");
    let url = format!("http://{}/", listener.local_addr().expect("no address"));
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("no connection");
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
        std::thread::sleep(Duration::from_secs(20));
    });
    let started = Instant::now();
    assert_eq!(curl(&["--noproxy", "*", "-Y", "1000", "-y", "1", "-T", &file.display().to_string(), &url], "").0, 28);
    assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
}

/// A connection is used again after a large answer whatever its status, and
/// an upload the server stops taking, having said it would close, succeeded as
/// far as curl is concerned.
#[test]
fn an_answer_of_any_status_leaves_the_connection_in_use() {
    let connections = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").expect("no listener");
    let url = format!("http://{}/", listener.local_addr().expect("no address"));
    let counted = connections.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("no connection");
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::thread::spawn(move || {
                let mut buffer = [0; 4096];
                while stream.read(&mut buffer).is_ok_and(|read| read > 0) {
                    let body = "x".repeat(200_000);
                    let _ = stream.write_all(format!("HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes());
                }
            });
        }
    });
    assert_eq!(curl(&["--noproxy", "*", &url, &url, &url], "").0, 0);
    assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 1);

    let file = directory("closing").join("body");
    std::fs::write(&file, vec![b'x'; 8 << 20]).expect("not written");
    let listener = TcpListener::bind("127.0.0.1:0").expect("no listener");
    let url = format!("http://{}/", listener.local_addr().expect("no address"));
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("no connection");
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi");
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let _ = std::io::copy(&mut stream, &mut std::io::sink());
    });
    assert_eq!(curl(&["--noproxy", "*", "-T", &file.display().to_string(), &url], ""), (0, "hi".to_owned()));
}
