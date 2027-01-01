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
    let session = soyocurl::transfer::Session::new(operation, trace).unwrap_or_else(|failure| panic!("{}", failure.message));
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
