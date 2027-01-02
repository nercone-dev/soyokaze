use std::collections::HashSet;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::thread::ThreadId;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use soyokaze::api::server::{AcceptBackoff, AcceptFailure, Socket};
use soyokaze::types::{Message, Port};
use soyokaze::versions::connection::{AnyConnection, Connection};
use soyokaze::{Cluster, Handler, Request, Response, Server, ServerConfig};

#[derive(Clone)]
struct Recorder {
    threads: Arc<Mutex<HashSet<ThreadId>>>,
}

impl Recorder {
    fn new() -> Self {
        Self { threads: Arc::new(Mutex::new(HashSet::new())) }
    }

    fn threads(&self) -> usize {
        self.threads.lock().expect("the recorder was poisoned").len()
    }
}

impl Handler for Recorder {
    async fn on_request(&self, _request: Request) -> Response {
        self.threads.lock().expect("the recorder was poisoned").insert(std::thread::current().id());

        Response::new(200).with_body(Bytes::from_static(b"ok"))
    }
}

async fn probe(port: u16) -> String {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = tokio::net::TcpStream::connect(address).await.expect("the worker refused a connection");

    stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.expect("the request did not go out");

    let mut response = Vec::new();
    let read = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut response));
    read.await.expect("the worker never answered").expect("the response did not come back");

    String::from_utf8_lossy(&response).into_owned()
}

fn socket_path(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("soyokaze-{name}-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

fn mode_of(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).expect("the socket was not created").mode() & 0o7777
}

fn exercise(cluster: &Cluster, requests: usize) {
    let port = cluster.address().expect("the cluster has no address").port();

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async move {
        for _ in 0..requests {
            let response = probe(port).await;
            assert!(response.starts_with("HTTP/1.1 200"), "unexpected response: {response:?}");
            assert!(response.ends_with("ok"), "unexpected body: {response:?}");
        }
    });
}

#[test]
fn reuseport_is_the_default() {
    assert!(ServerConfig::default().reuseport);
}

#[test]
fn workers_share_one_reused_port() {
    let recorder = Recorder::new();
    let server = Server::new(ServerConfig { versions: vec![soyokaze::Version::V1_1], ..ServerConfig::default() });

    let cluster = server.run(recorder.clone(), &[Port::TCP(0)], 4).expect("the cluster did not start");

    assert_eq!(cluster.workers(), 4);
    assert_eq!(cluster.addresses().len(), 1);

    exercise(&cluster, 32);
    cluster.close(Some(5.0));

    assert!(recorder.threads() >= 1);
}

#[test]
fn workers_share_one_descriptor_without_reuseport() {
    let recorder = Recorder::new();
    let server = Server::new(ServerConfig { versions: vec![soyokaze::Version::V1_1], reuseport: false, ..ServerConfig::default() });

    let cluster = server.run(recorder.clone(), &[Port::TCP(0)], 2).expect("the cluster did not start");

    assert_eq!(cluster.workers(), 2);

    exercise(&cluster, 16);
    cluster.close(Some(5.0));

    assert!(recorder.threads() >= 1);
}

#[test]
fn a_shared_listener_does_not_block_in_accept() {
    // A runtime adopts a listener as it is, so a duplicate that blocks in
    // accept stops the worker thread where no timer or shutdown reaches it.
    let server = Server::new(ServerConfig { versions: vec![soyokaze::Version::V1_1], reuseport: false, ..ServerConfig::default() });

    let original = server.open_with(&Port::TCP(0), false).expect("no socket was opened");
    let shared = original.share().expect("the socket was not duplicated");

    for socket in [original, shared] {
        let soyokaze::RawSocket::TCP(listener) = socket else { panic!("a TCP port gave another kind of socket") };
        let error = listener.accept().expect_err("nothing connected, yet accept returned");

        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    }
}

#[test]
fn a_single_worker_still_serves() {
    let recorder = Recorder::new();
    let server = Server::new(ServerConfig { versions: vec![soyokaze::Version::V1_1], ..ServerConfig::default() });

    let cluster = server.run(recorder.clone(), &[Port::TCP(0)], 1).expect("the cluster did not start");

    exercise(&cluster, 4);
    cluster.close(None);

    assert_eq!(recorder.threads(), 1);
}

#[test]
fn a_quic_port_needs_reuseport_across_workers() {
    let server = Server::new(ServerConfig { reuseport: false, ..ServerConfig::default() });
    assert!(server.run(Recorder::new(), &[Port::QUIC(0)], 2).is_err());
}

/// A port must only ever settle on a version it offered.
///
/// RFC 9113 §3.4 makes the preface the only way to reach HTTP/2 without ALPN,
/// so a plaintext port has exactly two outcomes: the preface arrives and the
/// port speaks HTTP/2, or it does not and the port speaks HTTP/1.x. Neither is
/// available unless the port offered it, and a port left with no outcome must
/// refuse the connection rather than settle on something unnegotiated.
async fn sniff(versions: Vec<soyokaze::Version>, first: &[u8]) -> Result<AnyConnection, soyokaze::Error> {
    let negotiation = soyokaze::versions::Negotiation {
        versions,
        limits: soyokaze::Limits::default(),
        acceptor: None,
        response_finalizer: soyokaze::finalizer::ResponseFinalizer::default(),
        proxy_protocol: None,
    };

    let (mut peer, port) = tokio::io::duplex(4096);
    peer.write_all(first).await.expect("the peer could not write");

    let id = soyokaze::ConnectionID(Bytes::from_static(b"test"));
    negotiation.assemble_plain(Box::new(port), id, None).await
}

#[tokio::test]
async fn a_plaintext_port_speaks_http_2_only_when_the_preface_arrives() {
    let versions = vec![soyokaze::Version::V2_0, soyokaze::Version::V1_1];

    let connection = sniff(versions.clone(), b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await.expect("the preface was refused");
    assert_eq!(connection.version(), soyokaze::Version::V2_0);

    let connection = sniff(versions, b"GET / HTTP/1.1\r\n\r\n").await.expect("a request was refused");
    assert_eq!(connection.version(), soyokaze::Version::V1_1);
}

#[tokio::test]
async fn a_plaintext_port_offering_only_http_2_refuses_a_peer_that_sends_no_preface() {
    let outcome = sniff(vec![soyokaze::Version::V2_0], b"GET / HTTP/1.1\r\n\r\n").await;

    assert!(matches!(outcome, Err(soyokaze::Error::Version(_))), "a port offering only HTTP/2 must refuse a peer that did not send the preface",);
}

#[tokio::test]
async fn a_plaintext_port_offering_only_http_1_never_settles_on_http_2() {
    let connection = sniff(vec![soyokaze::Version::V1_1], b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await.expect("a port offering HTTP/1.1 refused a connection");

    assert_eq!(connection.version(), soyokaze::Version::V1_1);
}

#[test]
fn a_stream_port_offered_no_stream_version_is_refused_at_bind() {
    let server = Server::new(ServerConfig { versions: vec![soyokaze::Version::V3_0], ..ServerConfig::default() });

    assert!(
        server.run(Recorder::new(), &[Port::TCP(0)], 1).is_err(),
        "a TCP port offered only HTTP/3 must fail to bind, as a QUIC port offered no HTTP/3 does",
    );
}

/// A version the caller pinned is spoken or refused, never exchanged.
///
/// A plaintext port and a Unix socket carry no ALPN, so the version has to be
/// settled in advance. One stream version configured is prior knowledge — h2c
/// included, since RFC 9113 §3.4 lets a client that knows send the preface
/// unprompted. Several configured leaves only HTTP/1.x assumable of a peer that
/// was never asked.
#[test]
fn a_client_pins_the_one_stream_version_it_was_configured_with() {
    for pinned in [soyokaze::Version::V1_0, soyokaze::Version::V1_1, soyokaze::Version::V2_0] {
        let client = soyokaze::Client::new(soyokaze::ClientConfig { versions: vec![pinned], ..soyokaze::ClientConfig::default() });

        assert_eq!(client.prior_version().expect("a stream version was refused"), pinned);
    }
}

#[test]
fn a_client_offered_several_versions_falls_back_to_http_1_x_only() {
    let client = soyokaze::Client::new(soyokaze::ClientConfig {
        versions: vec![soyokaze::Version::V3_0, soyokaze::Version::V2_0, soyokaze::Version::V1_1],
        ..soyokaze::ClientConfig::default()
    });

    assert_eq!(client.prior_version().expect("the default versions were refused"), soyokaze::Version::V1_1);
}

#[test]
fn a_client_pinned_to_http_3_refuses_a_stream_rather_than_speaking_http_1_1() {
    let client = soyokaze::Client::new(soyokaze::ClientConfig { versions: vec![soyokaze::Version::V3_0], ..soyokaze::ClientConfig::default() });

    assert!(matches!(client.prior_version(), Err(soyokaze::Error::Version(_))), "a client pinned to HTTP/3 must not silently speak HTTP/1.1 over a stream",);
}

#[test]
fn http_3_being_configured_does_not_stop_a_stream_version_being_pinned() {
    let client =
        soyokaze::Client::new(soyokaze::ClientConfig { versions: vec![soyokaze::Version::V3_0, soyokaze::Version::V2_0], ..soyokaze::ClientConfig::default() });

    assert_eq!(
        client.prior_version().expect("the only stream version was refused"),
        soyokaze::Version::V2_0,
        "HTTP/3 cannot run over a stream, so HTTP/2 is the one version left to know in advance",
    );
}

#[test]
fn several_stream_versions_prefer_the_configured_order() {
    let client = soyokaze::Client::new(soyokaze::ClientConfig {
        versions: vec![soyokaze::Version::V2_0, soyokaze::Version::V1_0, soyokaze::Version::V1_1],
        ..soyokaze::ClientConfig::default()
    });

    assert_eq!(
        client.prior_version().expect("the configured versions were refused"),
        soyokaze::Version::V1_0,
        "the most preferred HTTP/1.x wins, not merely the last one listed",
    );
}

#[derive(Clone)]
struct Authorities(Arc<Mutex<Vec<String>>>);

impl Handler for Authorities {
    async fn on_request(&self, request: Request) -> Response {
        let authority = request.headers.get("host").unwrap_or("<none>").to_owned();
        self.0.lock().expect("the recorder was poisoned").push(format!("{} {}", request.version, authority));

        Response::new(200).with_body("ok")
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_supplies_the_authority_it_dialled_on_every_version() {
    // RFC 9112 §3.2 requires Host on an HTTP/1.1 request, and RFC 9113 §8.3.1
    // requires :authority (or Host) on an HTTP/2 one. A caller that never sets
    // the field is still owed it, whichever way the connection was opened.
    for version in [soyokaze::Version::V1_1, soyokaze::Version::V2_0] {
        let seen = Authorities(Arc::new(Mutex::new(Vec::new())));

        let server = Server::new(ServerConfig { versions: vec![version], ..ServerConfig::default() });
        let handle = server.serve(seen.clone(), &[Port::TCP(0)]).await.expect("the port did not bind");
        let port = handle.address().expect("the port reported no address").port();

        let client = soyokaze::Client::new(soyokaze::ClientConfig { versions: vec![version], secure: false, ..soyokaze::ClientConfig::default() });

        let mut connection = client.connect("127.0.0.1", Port::TCP(port)).await.expect("the dial failed");
        let request = Message::request(soyokaze::Method::GET, "/", connection.version());
        let response = client.request(&mut connection, request).await.expect("no response came back");
        assert_eq!(response.status_code, Some(200));
        connection.close().await;

        client.get(&format!("http://127.0.0.1:{port}/")).await.expect("the one-off request failed");

        handle.close(Some(5.0)).await;

        let seen = seen.0.lock().expect("the recorder was poisoned").clone();
        assert_eq!(seen.len(), 2, "{version}: the server did not see both requests: {seen:?}");

        for line in &seen {
            assert_eq!(line, &format!("{version} 127.0.0.1:{port}"), "{version}: a request left without the authority the connection was dialled with",);
        }
    }
}

/// Answers every request with what the connection was told about its peer, and
/// codes the answer as the request asked.
#[derive(Clone)]
struct Reflector;

impl Handler for Reflector {
    async fn on_request(&self, request: Request) -> Response {
        let seen = request.client.map_or_else(|| "none".to_owned(), |client| client.to_string());

        Response::new(200).with_body(format!("{seen}|{}", "x".repeat(4096))).with_compression(soyokaze::Compression::Auto)
    }
}

/// A handler must be able to see where a request came from, and it must be the
/// address the peer actually dialled from rather than anything reconstructed.
#[test]
fn a_served_request_carries_the_address_it_came_from() {
    let server = Server::new(ServerConfig::default());
    let cluster = server.run(Reflector, &[Port::TCP(0)], 1).expect("the TCP port did not open");
    let port = cluster.address().expect("the cluster has no address").port();

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");

    runtime.block_on(async move {
        let address = SocketAddr::from(([127, 0, 0, 1], port));
        let mut stream = tokio::net::TcpStream::connect(address).await.expect("the worker refused a connection");
        let dialled = stream.local_addr().expect("the socket has no local address");

        stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n").await.expect("the request did not go out");

        let mut response = Vec::new();
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut response));
        read.await.expect("the worker never answered").expect("the response did not come back");

        let split = response.windows(4).position(|window| window == b"\r\n\r\n").expect("the response carried no field section");
        let head = String::from_utf8_lossy(&response[..split]).into_owned();
        let body = &response[split + 4..];

        assert!(head.contains("Content-Encoding: gzip"), "a request that accepts gzip must be answered in it: {head}");
        assert!(head.contains("Vary: Accept-Encoding"), "a response coded from Accept-Encoding must vary on it: {head}");
        assert!(body.len() < 4096, "{} octets crossed the wire, which is the identity body", body.len());

        let decoded = soyokaze::Compression::Gzip.decode(body, 1 << 20).expect("the body did not decode");
        let seen = String::from_utf8_lossy(&decoded).into_owned();
        let seen = seen.split('|').next().unwrap_or_default().to_owned();

        assert_eq!(seen, dialled.to_string(), "the handler saw {seen:?} rather than the address the peer dialled from");
    });
}

/// The address of an accepted Unix socket names nothing, so there is nothing to
/// report and nothing for the gate to limit by.
#[test]
fn a_unix_socket_connection_reports_no_client_address() {
    let path = std::env::temp_dir().join(format!("soyokaze-client-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);

    let server = Server::new(ServerConfig::default());
    let cluster = server.run(Reflector, &[Port::UDS(path.to_string_lossy().into_owned())], 1).expect("the unix socket did not open");

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");

    runtime.block_on(async {
        let mut stream = tokio::net::UnixStream::connect(&path).await.expect("the worker refused a connection");

        stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.expect("the request did not go out");

        let mut response = Vec::new();
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut response));
        read.await.expect("the worker never answered").expect("the response did not come back");

        let text = String::from_utf8_lossy(&response).into_owned();
        let (_, body) = text.split_once("\r\n\r\n").expect("the response carried no field section");

        assert!(body.starts_with("none|"), "a unix socket connection must report no address: {body:.32?}");
    });

    drop(cluster);
    let _ = std::fs::remove_file(&path);
}

/// Connecting to a Unix socket asks for write permission on it, so its mode
/// is who may talk to the server. By default that is the owner and the
/// owner's group — a reverse proxy running as another user is let in by
/// group — and never every local user.
#[test]
fn a_unix_socket_is_bound_at_the_default_mode() {
    let path = socket_path("mode-default");
    let server = Server::new(ServerConfig::default());
    let socket = server.open(&Port::UDS(path.to_string_lossy().into_owned())).expect("the unix socket did not open");

    assert_eq!(mode_of(&path), 0o660, "a unix socket must be reachable by its owner and group by default");
    assert_eq!(mode_of(&path) & 0o007, 0, "a unix socket must not be reachable by every local user by default");

    drop(socket);
    let _ = std::fs::remove_file(&path);
}

/// The mode is the caller's to pick, for a socket that is nobody else's business.
#[test]
fn a_unix_socket_is_bound_at_the_configured_mode() {
    let path = socket_path("mode-configured");
    let server = Server::new(ServerConfig { uds_mode: 0o600, ..ServerConfig::default() });
    let socket = server.open(&Port::UDS(path.to_string_lossy().into_owned())).expect("the unix socket did not open");

    assert_eq!(mode_of(&path), 0o600, "a unix socket must be bound at the mode it was configured with");

    drop(socket);
    let _ = std::fs::remove_file(&path);
}

/// Zero asks for no mode of its own, so the socket keeps the one the process
/// umask gave it, exactly as a bare bind leaves it.
#[test]
fn a_unix_socket_mode_of_zero_leaves_the_umask_its_say() {
    let bare = socket_path("mode-bare");
    let listener = std::os::unix::net::UnixListener::bind(&bare).expect("the reference socket did not bind");

    let path = socket_path("mode-umask");
    let server = Server::new(ServerConfig { uds_mode: 0, ..ServerConfig::default() });
    let socket = server.open(&Port::UDS(path.to_string_lossy().into_owned())).expect("the unix socket did not open");

    assert_eq!(mode_of(&path), mode_of(&bare), "a mode of zero must leave the socket as the umask made it");

    drop(socket);
    drop(listener);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&bare);
}

/// Everything a test needs to watch a port admit: the gate it admits through,
/// the port the kernel gave it, and the connections it hands out.
struct Watched {
    gate: Arc<soyokaze::Gate>,
    port: u16,
    admitted: tokio::sync::mpsc::UnboundedReceiver<soyokaze::api::server::Admitted>,
    held: Vec<soyokaze::api::server::Admitted>,
}

impl Watched {
    /// How many more connections the port has handed out since it was last
    /// asked, keeping every one of them alive — a connection dropped here
    /// would give its slot back and take the count with it.
    fn served(&mut self) -> usize {
        let mut served = 0;

        while let Ok(connection) = self.admitted.try_recv() {
            self.held.push(connection);
            served += 1;
        }

        served
    }

    /// Waits for the port to have handed out `expected` connections, and
    /// reports how many it actually did. Negotiation finishes on another task,
    /// so a tally is only meaningful once it has had the chance to settle.
    async fn handed(&mut self, expected: usize) -> usize {
        let mut served = 0;

        for _ in 0..400 {
            served += self.served();

            if served >= expected {
                break;
            }

            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        served
    }
}

/// Binds `port` on `server`, drives its accept loop in the background, and
/// watches what it admits. Everything the port hands out is kept alive in the
/// channel, so a connection stays counted until the watcher is dropped.
async fn watch(server: Server, port: Port) -> Watched {
    let listener = server.bind(port).await.expect("the port did not bind");
    let bound = listener.address().expect("the port has no address").port();
    let gate = Arc::clone(listener.gate());

    let (sender, admitted) = tokio::sync::mpsc::unbounded_channel();

    tokio::spawn(async move {
        let mut listener = listener;

        while let Ok(connection) = listener.accept().await {
            if sender.send(connection).is_err() {
                break;
            }
        }
    });

    Watched { gate, port: bound, admitted, held: Vec::new() }
}

/// A plaintext HTTP/1.1 server holding to `limits`.
fn plaintext(limits: soyokaze::ServerLimits) -> Server {
    Server::new(ServerConfig { versions: vec![soyokaze::Version::V1_1], limits, ..ServerConfig::default() })
}

/// Limits that leave a silent connection pending for as long as a test runs,
/// so what refuses it is the gate rather than the handshake deadline.
fn patient(limits: soyokaze::ServerLimits) -> soyokaze::ServerLimits {
    soyokaze::ServerLimits { message: soyokaze::Limits { handshake_timeout: 30.0, ..limits.message }, ..limits }
}

/// Opens a connection and says nothing on it, as a flood does.
async fn silent(port: u16) -> tokio::net::TcpStream {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    tokio::net::TcpStream::connect(address).await.expect("the port would not take a connection")
}

/// Whether a connection is turned away: closed by the server, or never taken
/// at all. A connection left open and waiting is neither, and is what a gate
/// that failed to refuse looks like.
async fn refused(port: u16) -> bool {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = tokio::net::TcpStream::connect(address).await else {
        return true;
    };

    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut byte));

    matches!(read.await, Ok(Ok(0)) | Ok(Err(_)))
}

/// Waits for the gate to hold `expected` connections, and reports what it
/// actually holds. Admission happens on another task, so a count is only
/// meaningful once it has had the chance to settle.
async fn settles(gate: &soyokaze::Gate, expected: u32) -> u32 {
    for _ in 0..400 {
        if gate.count() == expected {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }

    gate.count()
}

/// A connection must be admitted before it is negotiated.
///
/// A peer that connects and then says nothing has negotiated nothing, so a
/// gate consulted after negotiation never sees it — and a flood of exactly
/// those connections is what admission control exists to bound. Counting one
/// from the moment it is accepted is what makes every limit below mean
/// anything at all.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_that_has_not_negotiated_is_already_counted() {
    let watched = watch(plaintext(patient(soyokaze::ServerLimits::default())), Port::TCP(0)).await;

    let held = silent(watched.port).await;

    assert_eq!(settles(&watched.gate, 1).await, 1, "a connection that has not negotiated must still be counted");

    drop(held);
}

/// The per-address ceiling must bound silent connections too.
///
/// One address holding the ceiling in unnegotiated connections is over it, and
/// the next connection from that address is refused — closed without a
/// handshake being spent on it.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_connection_counts_against_the_per_address_ceiling() {
    let limits = patient(soyokaze::ServerLimits { max_connections_per_ip: 1, ..soyokaze::ServerLimits::default() });
    let watched = watch(plaintext(limits), Port::TCP(0)).await;

    let held = silent(watched.port).await;
    assert_eq!(settles(&watched.gate, 1).await, 1, "the first connection must be admitted");

    assert!(refused(watched.port).await, "an address at its ceiling must be refused even while its connection is silent");
    assert_eq!(watched.gate.count(), 1, "a refused connection must not be counted");

    drop(held);
}

/// The total ceiling must bound silent connections too, exactly as the
/// per-address one does.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_connection_counts_against_the_total_ceiling() {
    let limits = patient(soyokaze::ServerLimits { max_connections: 1, ..soyokaze::ServerLimits::default() });
    let watched = watch(plaintext(limits), Port::TCP(0)).await;

    let held = silent(watched.port).await;
    assert_eq!(settles(&watched.gate, 1).await, 1, "the first connection must be admitted");

    assert!(refused(watched.port).await, "a server at its ceiling must refuse, whether or not what fills it has spoken");
    assert_eq!(watched.gate.count(), 1, "a refused connection must not be counted");

    drop(held);
}

/// A rate limit must be spent by connecting, not by negotiating.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_connection_spends_the_rate_limit() {
    let limits = patient(soyokaze::ServerLimits { max_connection_rate: vec![(60.0, 1)], ..soyokaze::ServerLimits::default() });
    let watched = watch(plaintext(limits), Port::TCP(0)).await;

    let held = silent(watched.port).await;
    assert_eq!(settles(&watched.gate, 1).await, 1, "the first connection must be admitted");

    assert!(refused(watched.port).await, "a rate limit spent by a silent connection must refuse the next one");

    drop(held);
}

/// Refusing must be cheaper than admitting, or a flood is served by the
/// refusal itself.
///
/// A refused connection is turned away before a handshake slot is reserved, so
/// it never takes one of the [`Limits::max_pending_handshakes`]. Were it to
/// take one, a flood would exhaust the slots through refusals alone, the accept
/// loop would stop accepting, and connections after that would be left waiting
/// rather than refused — which is what this checks does not happen.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_connection_spends_no_handshake_slot() {
    let limits = soyokaze::ServerLimits {
        max_connections_per_ip: 1,
        message: soyokaze::Limits { max_pending_handshakes: 2, handshake_timeout: 30.0, ..soyokaze::Limits::default() },
        ..soyokaze::ServerLimits::default()
    };

    let watched = watch(plaintext(limits), Port::TCP(0)).await;

    let held = silent(watched.port).await;
    assert_eq!(settles(&watched.gate, 1).await, 1, "the first connection must be admitted");

    for attempt in 0..8 {
        assert!(refused(watched.port).await, "refusal {attempt} was left waiting, so refusing is spending a handshake slot");
    }

    drop(held);
}

/// A handshake that never finishes must give its slot back.
///
/// The permit is taken at the accept and belongs to the connection from then
/// on, so a negotiation that fails or times out has to release it as surely as
/// a connection that ran to completion does. A permit lost on the handshake
/// path would leak the ceiling away one silent connection at a time.
#[tokio::test(flavor = "multi_thread")]
async fn a_handshake_that_times_out_gives_its_slot_back() {
    let limits =
        soyokaze::ServerLimits { message: soyokaze::Limits { handshake_timeout: 0.25, ..soyokaze::Limits::default() }, ..soyokaze::ServerLimits::default() };

    let watched = watch(plaintext(limits), Port::TCP(0)).await;

    let held = silent(watched.port).await;
    assert_eq!(settles(&watched.gate, 1).await, 1, "the connection must be admitted");
    assert_eq!(settles(&watched.gate, 0).await, 0, "a handshake that timed out must release the slot it held");

    drop(held);
}

/// A connection that did negotiate stays counted until the connection itself
/// is done with, not until its peer's socket goes.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_that_negotiated_is_counted_until_it_is_dropped() {
    let mut watched = watch(plaintext(soyokaze::ServerLimits::default()), Port::TCP(0)).await;

    let mut stream = silent(watched.port).await;
    stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await.expect("the request did not go out");

    assert_eq!(settles(&watched.gate, 1).await, 1, "a negotiated connection must be counted");
    assert_eq!(watched.handed(1).await, 1, "a negotiated connection must be handed out");

    drop(stream);
    assert_eq!(watched.gate.count(), 1, "the permit belongs to the connection, not to the peer's socket");
}

/// A request on a new connection to `address`, answered within five seconds.
async fn answered(watched: &mut Watched, address: SocketAddr) -> bool {
    let mut stream = tokio::net::TcpStream::connect(address).await.expect("no connection");
    stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await.expect("the request did not go out");
    watched.handed(1).await == 1
}

/// Connections that never speak hold handshake slots until the deadline; one
/// address opening them must not leave the others none.
#[tokio::test(flavor = "multi_thread")]
async fn one_address_cannot_hold_every_handshake_slot() {
    let message = soyokaze::Limits { max_pending_handshakes: 8, handshake_timeout: 30.0, ..soyokaze::Limits::default() };
    let limits = soyokaze::ServerLimits { message, ..soyokaze::ServerLimits::default() };
    let config = ServerConfig { versions: vec![soyokaze::Version::V1_1], limits, address: "::".parse().expect("not an address"), ..ServerConfig::default() };
    let mut watched = watch(Server::new(config), Port::TCP(0)).await;

    let mut held = Vec::new();
    for _ in 0..16 {
        held.push(silent(watched.port).await);
    }
    assert_eq!(settles(&watched.gate, 16).await, 16, "the silent connections must be admitted");

    let other = SocketAddr::new("::1".parse().expect("not an address"), watched.port);
    assert!(answered(&mut watched, other).await, "another address was left waiting behind silent connections");
    drop(held);
}

/// An address past its share is served in turn rather than refused: many
/// clients may share one, behind a NAT.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_past_its_address_share_waits_its_turn() {
    let limits = patient(soyokaze::ServerLimits { max_pending_handshakes_per_ip: 1, ..soyokaze::ServerLimits::default() });
    let mut watched = watch(plaintext(limits), Port::TCP(0)).await;
    let request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";

    let mut first = silent(watched.port).await;
    assert_eq!(settles(&watched.gate, 1).await, 1);
    let mut second = silent(watched.port).await;
    let mut third = silent(watched.port).await;
    second.write_all(request).await.expect("not sent");
    third.write_all(request).await.expect("not sent");
    assert_eq!(settles(&watched.gate, 3).await, 3, "a connection that waits is counted");
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(watched.served(), 0, "the address's one handshake is still under way");

    first.write_all(request).await.expect("not sent");
    assert_eq!(watched.handed(3).await, 3, "those waiting must follow once it is done");
}

/// Without a limit per address, those that wait are bounded all the same, or
/// one address could hold every connection the server takes.
#[tokio::test]
async fn one_address_does_not_queue_without_bound() {
    let mut limits = patient(soyokaze::ServerLimits { max_pending_handshakes_per_ip: 1, max_connections_per_ip: 0, ..soyokaze::ServerLimits::default() });
    limits.message.max_pending_handshakes = 4;
    let watched = watch(plaintext(limits), Port::TCP(0)).await;

    let mut held = Vec::new();
    for _ in 0..12 {
        held.push(silent(watched.port).await);
    }
    // One under way and four waiting.
    assert_eq!(settles(&watched.gate, 5).await, 5);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(settles(&watched.gate, 5).await, 5, "more than the share and the queue are held");
}

/// The default share is a quarter of the slots, and applies only where
/// addresses are limited at all.
#[test]
fn the_default_handshake_share_leaves_room_for_others() {
    let limits = soyokaze::ServerLimits::default();
    assert_eq!(limits.handshake_share(), limits.message.max_pending_handshakes / 4);
    assert_eq!(soyokaze::ServerLimits { max_connections_per_ip: 0, ..limits.clone() }.handshake_share(), u32::MAX);
    assert_eq!(soyokaze::ServerLimits { max_pending_handshakes_per_ip: 7, max_connections_per_ip: 0, ..limits }.handshake_share(), 7);
}

/// Negotiating is given less patience than reading.
///
/// The handshake deadline bounds how long one of the
/// [`Limits::max_pending_handshakes`] slots may be held, so a peer that has not
/// begun speaking must not be given the same patience as one that has: were
/// they the same, a silent connection would hold a slot for as long as a
/// working one holds a read.
#[test]
fn negotiating_is_given_less_patience_than_reading() {
    let limits = soyokaze::Limits::default();

    assert!(limits.handshake_timeout > 0.0, "a handshake left without a deadline holds its slot forever");
    assert!(limits.handshake_timeout <= limits.read_timeout, "a peer that has not begun speaking must not be given more patience than one that has",);
}

/// Admission must reach a QUIC port too.
///
/// What refusing costs there is not what it costs a stream: a QUIC connection
/// dropped unstarted tells its client nothing, so it would wait out its whole
/// handshake deadline. That is why [`Negotiation::refuse`] starts and closes a
/// QUIC connection rather than dropping it, and why this checks the ceiling
/// reaches a QUIC port at all.
#[tokio::test(flavor = "multi_thread")]
async fn a_quic_connection_over_the_ceiling_is_refused() {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("no certificate was issued");
    let identity = soyokaze::Identity::new(vec![issued.cert.pem().into_bytes()], issued.signing_key.serialize_pem().into_bytes());

    let server = Server::new(ServerConfig {
        versions: vec![soyokaze::Version::V3_0],
        identity: Some(identity),
        limits: soyokaze::ServerLimits { max_connections_per_ip: 1, ..soyokaze::ServerLimits::default() },
        ..ServerConfig::default()
    });

    let mut watched = watch(server, Port::QUIC(0)).await;

    let client = soyokaze::Client::new(soyokaze::ClientConfig {
        versions: vec![soyokaze::Version::V3_0],
        roots: Some(vec![issued.cert.der().to_vec()]),
        ..soyokaze::ClientConfig::default()
    });

    let held = client.connect("localhost", Port::QUIC(watched.port)).await.expect("the first connection was refused");
    assert_eq!(settles(&watched.gate, 1).await, 1, "the first connection must be admitted");
    assert_eq!(watched.handed(1).await, 1, "the first connection must be handed out");

    let over = client.connect("localhost", Port::QUIC(watched.port)).await;
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;

    assert_eq!(watched.gate.count(), 1, "a refused connection must not be counted");
    assert_eq!(watched.served(), 0, "an address at its ceiling must have its QUIC connection refused, not served");

    drop(over);
    drop(held);
}

/// A socket file left behind by a server that has exited is not a reason to
/// refuse to start: nothing answers on it, so it is replaced.
#[test]
fn a_stale_unix_socket_is_replaced() {
    let path = socket_path("stale");
    drop(std::os::unix::net::UnixListener::bind(&path).expect("the stale socket did not bind"));
    assert!(path.exists(), "dropping a listener leaves its socket file behind");

    let server = Server::new(ServerConfig::default());
    let socket = server.open(&Port::UDS(path.to_string_lossy().into_owned())).expect("a stale socket must be replaced");

    drop(socket);
    let _ = std::fs::remove_file(&path);
}

/// A socket something still answers on belongs to a running server, and
/// taking it over would cut that server off.
#[test]
fn a_live_unix_socket_is_not_taken_over() {
    let path = socket_path("live");
    let live = std::os::unix::net::UnixListener::bind(&path).expect("the live socket did not bind");

    let server = Server::new(ServerConfig::default());
    assert!(server.open(&Port::UDS(path.to_string_lossy().into_owned())).is_err(), "a socket in use must not be replaced");
    assert!(std::os::unix::net::UnixStream::connect(&path).is_ok(), "the running server must keep its socket");

    drop(live);
    let _ = std::fs::remove_file(&path);
}

/// A server that is not taking connections, so that its backlog is full, is
/// still there: a second one must be told so, at once, and leave it alone.
#[test]
fn a_live_unix_socket_with_a_full_backlog_is_not_taken_over() {
    let path = socket_path("full");
    let address = socket2::SockAddr::unix(&path).expect("not a path");
    let stream = || {
        let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).expect("no socket");
        socket.set_nonblocking(true).expect("not made non-blocking");
        socket
    };

    let live = stream();
    live.bind(&address).expect("the live socket did not bind");
    live.listen(1).expect("not listening");
    let mut waiting = Vec::new();
    loop {
        let client = stream();
        if client.connect(&address).is_err() {
            break;
        }
        waiting.push(client);
    }

    for uds_mode in [ServerConfig::UDS_MODE, 0] {
        let (sender, opened) = std::sync::mpsc::channel();
        let port = Port::UDS(path.to_string_lossy().into_owned());
        std::thread::spawn(move || {
            let server = Server::new(ServerConfig { uds_mode, ..ServerConfig::default() });
            let _ = sender.send(server.open(&port).map(drop));
        });
        let opened = opened.recv_timeout(std::time::Duration::from_secs(5)).expect("opening waited on the other server");
        assert!(matches!(opened, Err(soyokaze::Error::IO(error)) if error.kind() == std::io::ErrorKind::AddrInUse), "mode {uds_mode:o}");
    }

    waiting.clear();
    while live.accept().is_ok() {}
    assert!(stream().connect(&address).is_ok(), "the running server must keep its socket");
    let _ = std::fs::remove_file(&path);
}

/// Only a socket is ever removed to make way: a file of any other kind at the
/// path is left exactly as it was.
#[test]
fn a_file_that_is_not_a_socket_is_never_removed() {
    let path = socket_path("not-a-socket");
    std::fs::write(&path, b"precious").expect("the file was not written");

    let server = Server::new(ServerConfig::default());
    assert!(server.open(&Port::UDS(path.to_string_lossy().into_owned())).is_err(), "a path that is not a socket must not be bound over");
    assert_eq!(std::fs::read(&path).expect("the file was removed"), b"precious");

    let _ = std::fs::remove_file(&path);
}

/// A link to a stale socket is not itself a socket, so it is not followed
/// and nothing is removed through it.
#[test]
fn a_link_to_a_stale_socket_is_not_followed() {
    let target = socket_path("link-target");
    drop(std::os::unix::net::UnixListener::bind(&target).expect("the stale socket did not bind"));

    let path = socket_path("link");
    std::os::unix::fs::symlink(&target, &path).expect("the link was not made");

    let server = Server::new(ServerConfig::default());
    assert!(server.open(&Port::UDS(path.to_string_lossy().into_owned())).is_err(), "a link must not be replaced");
    assert!(target.exists(), "nothing may be removed through a link");

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&target);
}

/// [`ServerHandle`] promises that dropping it leaves the server running; only
/// [`ServerHandle::close`] winds it down.
#[tokio::test(flavor = "multi_thread")]
async fn dropping_a_server_handle_leaves_the_server_running() {
    let server = Server::new(ServerConfig { versions: vec![soyokaze::Version::V1_1], ..ServerConfig::default() });
    let handle = server.serve(Recorder::new(), &[Port::TCP(0)]).await.expect("the server did not start");
    let port = handle.address().expect("the server has no address").port();

    drop(handle);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let response = probe(port).await;
    assert!(response.starts_with("HTTP/1.1 200"), "a dropped handle must not stop the server: {response:?}");
}

/// [`Cluster`] promises the same: dropping it leaves the workers running.
#[test]
fn dropping_a_cluster_leaves_the_workers_running() {
    let server = Server::new(ServerConfig { versions: vec![soyokaze::Version::V1_1], ..ServerConfig::default() });
    let cluster = server.run(Recorder::new(), &[Port::TCP(0)], 2).expect("the cluster did not start");
    let port = cluster.address().expect("the cluster has no address").port();

    drop(cluster);
    std::thread::sleep(std::time::Duration::from_millis(50));

    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
    let response = runtime.block_on(probe(port));
    assert!(response.starts_with("HTTP/1.1 200"), "a dropped cluster must not stop its workers: {response:?}");
}

/// [`ServerHandle::close`] still winds the server down.
#[tokio::test(flavor = "multi_thread")]
async fn closing_a_server_handle_stops_accepting() {
    let server = Server::new(ServerConfig { versions: vec![soyokaze::Version::V1_1], ..ServerConfig::default() });
    let handle = server.serve(Recorder::new(), &[Port::TCP(0)]).await.expect("the server did not start");
    let port = handle.address().expect("the server has no address").port();

    tokio::time::timeout(std::time::Duration::from_secs(5), handle.close(Some(1.0))).await.expect("closing did not finish");

    let address = SocketAddr::from(([127, 0, 0, 1], port));
    assert!(tokio::net::TcpStream::connect(address).await.is_err(), "a closed server must not accept");
}

/// A port bound to a named address serves on that address alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_port_binds_the_configured_address() {
    let loopback = std::net::IpAddr::from([127, 0, 0, 1]);
    let server = Server::new(ServerConfig { versions: vec![soyokaze::Version::V1_1], address: loopback, ..ServerConfig::default() });

    let listener = server.bind(Port::TCP(0)).await.expect("the port did not bind");
    let address = listener.address().expect("the port has no address");

    assert_eq!(address.ip(), loopback, "the port must be bound to the configured address");
    let other = tokio::net::TcpStream::connect(SocketAddr::from((Ipv6Addr::LOCALHOST, address.port()))).await;
    assert!(other.is_err(), "an IPv4 port must not answer on IPv6");
}

/// With no address named, a port is bound to the IPv4 loopback address: a
/// server is reachable from this machine alone until it is told otherwise.
#[tokio::test(flavor = "multi_thread")]
async fn the_default_address_is_loopback() {
    assert!(ServerConfig::default().address.is_loopback());

    let server = Server::new(ServerConfig { versions: vec![soyokaze::Version::V1_1], ..ServerConfig::default() });
    let listener = server.bind(Port::TCP(0)).await.expect("the port did not bind");
    let address = listener.address().expect("the port has no address");

    assert!(address.ip().is_loopback(), "the default port must be bound to loopback: {address}");
    assert!(tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], address.port()))).await.is_ok(), "a local peer must reach the default port");
}

/// The unspecified IPv6 address, named, binds with `IPV6_V6ONLY` cleared, so
/// IPv4 peers reach it as well, whatever the system default is.
#[tokio::test(flavor = "multi_thread")]
async fn the_unspecified_ipv6_address_serves_both_families() {
    let server = Server::new(ServerConfig {
        versions: vec![soyokaze::Version::V1_1],
        address: std::net::IpAddr::from(Ipv6Addr::UNSPECIFIED),
        ..ServerConfig::default()
    });
    let listener = server.bind(Port::TCP(0)).await.expect("the port did not bind");
    let port = listener.address().expect("the port has no address").port();

    let Socket::TCP(tcp) = listener.socket() else {
        panic!("a TCP port must have a TCP socket");
    };
    assert!(!socket2::SockRef::from(tcp).only_v6().expect("the option did not read"), "IPV6_V6ONLY must be cleared");

    assert!(tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await.is_ok(), "an IPv4 peer must reach the port");
    assert!(tokio::net::TcpStream::connect(SocketAddr::from((Ipv6Addr::LOCALHOST, port))).await.is_ok(), "an IPv6 peer must reach the port");
}

/// A port that is alone on its socket is not opened with `SO_REUSEPORT`:
/// with it, another process of the same user could bind the same port and
/// take a share of its connections.
#[tokio::test(flavor = "multi_thread")]
async fn a_lone_port_is_not_opened_with_reuseport() {
    let server = Server::new(ServerConfig { versions: vec![soyokaze::Version::V1_1], ..ServerConfig::default() });
    let listener = server.bind(Port::TCP(0)).await.expect("the port did not bind");

    let Socket::TCP(tcp) = listener.socket() else {
        panic!("a TCP port must have a TCP socket");
    };
    assert!(!socket2::SockRef::from(tcp).reuse_port().expect("the option did not read"), "a lone port must not allow another bind");
}

/// The accept backoff starts at its initial pause, doubles, and never passes
/// its maximum.
#[test]
fn the_accept_backoff_doubles_up_to_its_maximum() {
    let backoff = AcceptBackoff { initial: 0.01, maximum: 0.05 };

    assert_eq!(backoff.next(None), 0.01);
    assert_eq!(backoff.next(Some(0.01)), 0.02);
    assert_eq!(backoff.next(Some(0.02)), 0.04);
    assert_eq!(backoff.next(Some(0.04)), 0.05);
    assert_eq!(backoff.next(Some(0.05)), 0.05);
}

/// Running out of descriptors or buffers is a condition that clears, so it
/// pauses a port rather than ending it; a connection aborted before it was
/// taken is that connection's failure alone; and only an endpoint that has
/// shut down ends the loop.
#[test]
fn an_accept_failure_ends_a_port_only_when_the_endpoint_is_closed() {
    use soyokaze::Error;

    // EMFILE and ENFILE have these numbers on Linux and the BSDs alike.
    let emfile = Error::IO(std::io::Error::from_raw_os_error(24));
    let enfile = Error::IO(std::io::Error::from_raw_os_error(23));
    let aborted = Error::IO(std::io::Error::from(std::io::ErrorKind::ConnectionAborted));

    assert_eq!(AcceptFailure::of(&emfile), AcceptFailure::Pause);
    assert_eq!(AcceptFailure::of(&enfile), AcceptFailure::Pause);
    assert_eq!(AcceptFailure::of(&aborted), AcceptFailure::Retry);
    assert_eq!(AcceptFailure::of(&Error::Closed), AcceptFailure::Closed);
}

/// One subscriber is routinely given a whole IPv6 /64, so the per-address
/// ceiling counts the /64 rather than each address in it.
#[test]
fn ipv6_peers_are_counted_by_their_prefix() {
    let gate = soyokaze::Gate::new(0, 1, Vec::new(), 16);
    let now = std::time::Instant::now();
    let ip = |text: &str| text.parse::<std::net::IpAddr>().expect("not an address");

    let held = gate.admit(Some(ip("2001:db8::1")), now).expect("the first address must be admitted");
    assert!(gate.admit(Some(ip("2001:db8::2")), now).is_none(), "another address in the same /64 is the same peer");
    assert!(gate.admit(Some(ip("2001:db8:0:1::1")), now).is_some(), "an address in another /64 is another peer");

    drop(held);
}

/// The grouping is configurable, down to counting every address apart.
#[test]
fn the_ipv6_prefix_is_configurable() {
    let gate = soyokaze::Gate::with_prefix(0, 1, Vec::new(), 16, 128);
    let now = std::time::Instant::now();
    let ip = |text: &str| text.parse::<std::net::IpAddr>().expect("not an address");

    let held = gate.admit(Some(ip("2001:db8::1")), now).expect("the first address must be admitted");
    assert!(gate.admit(Some(ip("2001:db8::2")), now).is_some(), "with /128 every address is its own peer");

    drop(held);
}

/// A dual-stack socket reports an IPv4 peer as `::ffff:a.b.c.d`; that is the
/// same peer as `a.b.c.d`, and must not get a second allowance.
#[test]
fn an_ipv4_mapped_address_is_counted_as_its_ipv4_address() {
    let gate = soyokaze::Gate::new(0, 1, Vec::new(), 16);
    let now = std::time::Instant::now();
    let ip = |text: &str| text.parse::<std::net::IpAddr>().expect("not an address");

    let held = gate.admit(Some(ip("192.0.2.1")), now).expect("the first address must be admitted");
    assert!(gate.admit(Some(ip("::ffff:192.0.2.1")), now).is_none(), "a mapped address is the IPv4 peer it carries");
    assert!(gate.admit(Some(ip("192.0.2.2")), now).is_some(), "IPv4 addresses are counted one by one");

    drop(held);
}

/// When history has to be forgotten, the address seen least recently goes
/// first. An address that is still connecting must be remembered, or the
/// rate limit forgets exactly the peer it is limiting.
#[test]
fn rate_history_forgets_the_least_recently_seen_address() {
    let gate = soyokaze::Gate::new(0, 0, vec![(60.0, 2)], 2);
    let start = std::time::Instant::now();
    let at = |seconds: u64| start + std::time::Duration::from_secs(seconds);
    let ip = |text: &str| text.parse::<std::net::IpAddr>().expect("not an address");

    let abuser = ip("192.0.2.1");

    assert!(gate.admit(Some(abuser), at(0)).is_some());
    assert!(gate.admit(Some(ip("192.0.2.2")), at(1)).is_some());
    assert!(gate.admit(Some(abuser), at(2)).is_some(), "the second attempt is within the limit");
    assert!(gate.admit(Some(ip("192.0.2.3")), at(3)).is_some(), "a new address must be admitted");

    assert!(gate.admit(Some(abuser), at(4)).is_none(), "the address still connecting must be remembered, and refused");
}

/// Each rate limit counts only the attempts within its own period, however
/// many older ones the address's history still holds for a longer period.
#[test]
fn each_rate_limit_counts_only_its_own_period() {
    let gate = soyokaze::Gate::new(0, 0, vec![(1.0, 2), (10.0, 3)], 16);
    let start = std::time::Instant::now();
    let at = |milliseconds: u64| start + std::time::Duration::from_millis(milliseconds);
    let ip: std::net::IpAddr = "192.0.2.1".parse().expect("not an address");

    for (milliseconds, admitted) in [
        (0, true),
        (500, true),
        (900, false), // two within a second
        (2_000, true),
        (3_500, false), // three within ten seconds
        (10_400, true), // the first has left the ten seconds
        (10_600, true),
        (10_700, false), // two within a second again
    ] {
        assert_eq!(gate.admit(Some(ip), at(milliseconds)).is_some(), admitted, "at {milliseconds} ms");
    }
}

/// A gate with no per-address limit has nothing to remember per address.
#[test]
fn a_gate_without_per_address_limits_remembers_no_address() {
    let gate = soyokaze::Gate::new(0, 0, Vec::new(), 16);
    let permit = gate.admit(Some("192.0.2.1".parse().expect("not an address")), std::time::Instant::now()).expect("must be admitted");

    assert_eq!(permit.ip(), None, "nothing must be counted against the address");
    assert_eq!(gate.remembered(), 0);
    assert_eq!(gate.count_for("192.0.2.1".parse().expect("not an address")), 0);
    assert_eq!(gate.count(), 1);
}

/// A rate limit of zero refuses every address, and so has nothing to remember
/// about any of them: refused attempts must not grow the history.
#[test]
fn a_zero_rate_limit_refuses_without_remembering() {
    let gate = soyokaze::Gate::new(0, 0, vec![(60.0, 0)], 16);
    let now = std::time::Instant::now();

    for last in 1..=100u8 {
        let address = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, last));
        assert!(gate.admit(Some(address), now).is_none(), "a limit of zero admits nobody");
    }

    assert_eq!(gate.remembered(), 0, "refused addresses must not be remembered");
    assert_eq!(gate.count(), 0, "every refused slot must be given back");
}

/// History that has aged out is forgotten by later admissions, without anyone
/// calling `sweep`.
#[test]
fn admissions_forget_addresses_that_aged_out() {
    let gate = soyokaze::Gate::new(0, 0, vec![(1.0, 10)], 1024);
    let start = std::time::Instant::now();
    let at = |seconds: u64| start + std::time::Duration::from_secs(seconds);

    for last in 1..=50u8 {
        drop(gate.admit(Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, last))), at(0)));
    }
    assert_eq!(gate.remembered(), 50);

    drop(gate.admit(Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1))), at(10)));
    assert_eq!(gate.remembered(), 1, "only the address seen within the window is remembered");
    assert_eq!(gate.count(), 0, "every dropped permit gives its slot back");
}

/// A directory of its own under the temporary directory, so a test can look
/// at everything in it without other tests' files getting in the way.
fn private_parent(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("soyokaze-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir(&path).expect("the test directory was not made");
    path
}

/// The socket is bound in a private directory and linked into place, and
/// the private directory is gone once the socket is: only the socket is left
/// beside it, at its mode, and it answers.
#[test]
fn a_unix_socket_leaves_nothing_but_itself_behind() {
    let parent = private_parent("uds-tidy");
    let path = parent.join("server.sock");

    let server = Server::new(ServerConfig { uds_mode: 0o600, ..ServerConfig::default() });
    let socket = server.open(&Port::UDS(path.to_string_lossy().into_owned())).expect("the unix socket did not open");

    let entries: Vec<String> =
        std::fs::read_dir(&parent).expect("unreadable").map(|entry| entry.expect("unreadable").file_name().to_string_lossy().into_owned()).collect();
    assert_eq!(entries, vec!["server.sock".to_owned()], "only the socket may be left behind");
    assert_eq!(mode_of(&path), 0o600);
    assert!(std::os::unix::net::UnixStream::connect(&path).is_ok(), "the socket linked into place must be the one listening");

    drop(socket);
    let _ = std::fs::remove_dir_all(&parent);
}

/// The private directory is only trusted when it is one: a link in its place,
/// or a directory others may enter, is refused rather than used.
#[test]
fn a_private_directory_must_be_private_and_not_a_link() {
    use std::os::unix::fs::PermissionsExt;

    let parent = private_parent("uds-private");

    let open = parent.join("open");
    std::fs::create_dir(&open).expect("no directory");
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).expect("no mode");
    assert!(soyokaze::api::server::PrivateDirectory::open(&open).is_err(), "a directory others may enter is not private");

    let private = parent.join("private");
    std::fs::create_dir(&private).expect("no directory");
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).expect("no mode");
    assert!(soyokaze::api::server::PrivateDirectory::open(&private).is_ok());

    let link = parent.join("link");
    std::os::unix::fs::symlink(&private, &link).expect("no link");
    assert!(soyokaze::api::server::PrivateDirectory::open(&link).is_err(), "a link must not be followed to a private directory");

    let _ = std::fs::remove_dir_all(&parent);
}

/// An entry name cannot reach outside the private directory.
#[test]
fn a_private_directory_entry_cannot_name_another_directory() {
    assert!(soyokaze::api::server::PrivateDirectory::entry("../escape").is_err());
    assert!(soyokaze::api::server::PrivateDirectory::entry("s").is_ok());
}

/// A socket path with no room left for the private directory's longer name
/// fails rather than being bound some other way.
#[test]
fn a_unix_socket_path_too_long_for_the_private_name_is_refused() {
    let parent = private_parent("uds-long");
    let name = "s".repeat(100 - parent.as_os_str().len().min(90));
    let path = parent.join(name);

    let server = Server::new(ServerConfig::default());
    let opened = server.open(&Port::UDS(path.to_string_lossy().into_owned()));
    if opened.is_err() {
        assert!(!path.exists(), "a refused bind must leave nothing at the path");
    }

    let leftovers = std::fs::read_dir(&parent)
        .expect("unreadable")
        .filter(|entry| entry.as_ref().is_ok_and(|entry| entry.file_name().to_string_lossy().starts_with(".uds-")))
        .count();
    assert_eq!(leftovers, 0, "the private directory must be removed whatever happened");

    drop(opened);
    let _ = std::fs::remove_dir_all(&parent);
}

/// The default handler stops waiting on an idle keep-alive connection once
/// the server starts closing, so `close(None)` returns rather than waiting on
/// the peer.
#[tokio::test(flavor = "multi_thread")]
async fn closing_without_a_timeout_ends_idle_keep_alive_connections() {
    struct Default;
    impl Handler for Default {
        async fn on_request(&self, _request: Request) -> Response {
            Response::new(200)
        }
    }

    let server = Server::new(ServerConfig { versions: vec![soyokaze::Version::V1_1], ..ServerConfig::default() });
    let handle = server.serve(Default, &[Port::TCP(0)]).await.expect("the server did not start");
    let port = handle.address().expect("no address").port();

    let mut stream = tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await.expect("no connection");
    stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await.expect("the request did not go out");
    let mut first = [0u8; 12];
    stream.read_exact(&mut first).await.expect("no response");
    assert_eq!(&first, b"HTTP/1.1 200");

    tokio::time::timeout(std::time::Duration::from_secs(5), handle.close(None)).await.expect("close(None) waited on an idle connection");

    let mut rest = Vec::new();
    let read = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut rest)).await;
    assert!(read.is_ok(), "the connection must be closed by the server");
}

/// A handler that is mid-exchange when the server starts closing finishes
/// it, and over HTTP/1.1 says `Connection: close` (RFC 9112 §9.6).
#[tokio::test(flavor = "multi_thread")]
async fn an_exchange_in_progress_finishes_with_connection_close() {
    struct Slow;
    impl Handler for Slow {
        async fn on_request(&self, _request: Request) -> Response {
            assert!(soyokaze::api::server::Shutdown::current().is_some(), "a connection task must see its server's signal");
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;

            Response::new(200).with_body(Bytes::from_static(b"ok"))
        }
    }

    let server = Server::new(ServerConfig { versions: vec![soyokaze::Version::V1_1], ..ServerConfig::default() });
    let handle = server.serve(Slow, &[Port::TCP(0)]).await.expect("the server did not start");
    let port = handle.address().expect("no address").port();

    let mut stream = tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await.expect("no connection");
    stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await.expect("the request did not go out");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let closing = tokio::spawn(handle.close(None));

    let mut response = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut response)).await.expect("the response never ended").expect("unreadable");
    let response = String::from_utf8_lossy(&response).to_lowercase();
    assert!(response.starts_with("http/1.1 200"), "the exchange in progress must be answered: {response:?}");
    assert!(response.contains("connection: close"), "the last response must say the connection closes: {response:?}");

    tokio::time::timeout(std::time::Duration::from_secs(5), closing).await.expect("close did not finish").expect("close panicked");
}

/// Outside a connection task there is no server to be told about.
#[tokio::test]
async fn no_shutdown_signal_outside_a_connection_task() {
    assert!(soyokaze::api::server::Shutdown::current().is_none());
}

/// RFC 9110 §9.3.6: any 2xx to CONNECT switches the connection to a tunnel.
/// The default loop has no tunnel to offer, so a handler that answers every
/// request with 200 must not end up promising one.
#[tokio::test(flavor = "multi_thread")]
async fn a_success_to_connect_is_never_sent_by_the_default_loop() {
    async fn always_ok(_request: Request) -> Response {
        Response::new(200)
    }

    let server = Server::new(ServerConfig { versions: vec![soyokaze::Version::V1_1], ..ServerConfig::default() });
    let handle = server.serve(always_ok, &[Port::TCP(0)]).await.expect("the server did not start");
    let port = handle.address().expect("no address").port();

    let mut stream = tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await.expect("no connection");
    stream.write_all(b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n").await.expect("the request did not go out");

    let mut head = [0u8; 12];
    stream.read_exact(&mut head).await.expect("no response");
    assert_ne!(&head[9..10], b"2", "a 2xx to CONNECT would open a tunnel: {:?}", String::from_utf8_lossy(&head));

    handle.close(Some(5.0)).await;
}

/// A default gate, from one address: the per-address ceiling is reached
/// first, and other addresses are still admitted until the total ceiling.
#[test]
fn the_default_limits_bound_connections_per_address_and_in_total() {
    let limits = soyokaze::ServerLimits::default();
    assert!(limits.max_connections > 0, "a default server must not take connections without bound");
    assert!(limits.max_connections_per_ip > 0, "one address must not take every connection by default");
    assert!(limits.max_connections_per_ip < limits.max_connections, "one address must leave room for others");

    let gate = limits.gate();
    let now = std::time::Instant::now();
    let one: std::net::IpAddr = [192, 0, 2, 1].into();

    let held: Vec<_> = (0..limits.max_connections_per_ip).map(|_| gate.admit(Some(one), now).expect("under the per-address ceiling")).collect();
    assert!(gate.admit(Some(one), now).is_none(), "the address at its ceiling must be refused");

    let other: std::net::IpAddr = [192, 0, 2, 2].into();
    assert!(gate.admit(Some(other), now).is_some(), "another address is not held to the first one's count");

    // RFC 6177: one end site is a /64, so the addresses inside it are one peer.
    let site = |host: u16| std::net::IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 1, 0, 0, 0, host));
    let in_site: Vec<_> =
        (0..limits.max_connections_per_ip).map(|host| gate.admit(Some(site(host as u16)), now).expect("under the per-address ceiling")).collect();
    assert!(gate.admit(Some(site(0xffff)), now).is_none(), "a /64 is one peer by default");

    drop((held, in_site));
}

#[test]
fn the_default_total_ceiling_holds_across_addresses() {
    let limits = soyokaze::ServerLimits::default();
    let gate = limits.gate();
    let now = std::time::Instant::now();

    let per_ip = limits.max_connections_per_ip;
    let addresses = limits.max_connections.div_ceil(per_ip);
    let mut held = Vec::new();

    for index in 0..addresses {
        let address: std::net::IpAddr = std::net::Ipv4Addr::from(0x0a00_0000 + index).into();
        for _ in 0..per_ip.min(limits.max_connections - held.len() as u32) {
            held.push(gate.admit(Some(address), now).expect("under both ceilings"));
        }
    }

    assert_eq!(held.len() as u32, limits.max_connections);
    let fresh: std::net::IpAddr = [198, 51, 100, 1].into();
    assert!(gate.admit(Some(fresh), now).is_none(), "a server at its total ceiling must refuse even a new address");

    held.pop();
    assert!(gate.admit(Some(fresh), now).is_some(), "a slot given back admits the next connection");
}

/// RFC 6052 §2.2: in `64:ff9b::/96` the IPv4 address is the last 32 bits, so
/// the clients a NAT64 translator maps there are as many peers as there are
/// IPv4 addresses, and the same peer as that IPv4 address.
#[test]
fn a_nat64_address_counts_as_the_ipv4_client_it_carries() {
    let gate = soyokaze::ServerLimits::default().gate();
    let embedded =
        |a: u8, b: u8, c: u8, d: u8| std::net::IpAddr::V6(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d])));

    assert_eq!(gate.key(embedded(192, 0, 2, 33)), std::net::IpAddr::from([192, 0, 2, 33]));
    assert_ne!(gate.key(embedded(192, 0, 2, 33)), gate.key(embedded(198, 51, 100, 7)), "two IPv4 clients behind the translator are two peers");

    let outside = std::net::IpAddr::V6(Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0xc000, 0x0221));
    assert!(outside.is_ipv6() && gate.key(outside).is_ipv6(), "a network-specific prefix is not the well-known one");
}

/// A server asked to listen nowhere could never be reached, so the request
/// is refused rather than answered with a server nothing can connect to.
#[tokio::test]
async fn a_server_with_no_ports_is_refused() {
    async fn hello(_: Request) -> Response {
        Response::new(200)
    }

    let served = Server::default().serve(hello, &[]).await;
    assert!(matches!(served, Err(soyokaze::Error::Invalid(_))), "serving no ports was accepted");

    let ran = Server::default().run(hello, &[], 1);
    assert!(matches!(ran, Err(soyokaze::Error::Invalid(_))), "running on no ports was accepted");
}

/// RFC 9110 §15.5.1: a message the server cannot take for a request — no
/// method, or a method and no target — is a client error, and is owed a
/// `400 Bad Request` rather than a connection that just ends.
#[tokio::test]
async fn a_message_that_is_not_a_request_is_answered_with_400() {
    use soyokaze::api::server::Exchange;
    use soyokaze::types::{Method, Version};
    use soyokaze::versions::connection::Transport;
    use soyokaze::versions::h1::H1Connection;

    let mut no_target = Message::new(Version::V1_1);
    no_target.method = Some(Method::GET);

    for message in [Message::new(Version::V1_1), no_target] {
        let (mut peer, transport) = tokio::io::duplex(64 * 1024);
        let transport: Box<dyn Transport> = Box::new(transport);
        let id = soyokaze::ConnectionID(Bytes::from_static(b"test"));
        let connection = AnyConnection::H1(H1Connection::new(transport, soyokaze::Role::Origin, id, soyokaze::Limits::default()));

        let handler = Arc::new(|_: Request| async { Response::new(200) });
        let exchange = Exchange::answer(handler, connection, message, None).await;
        assert!(matches!(exchange, Exchange::Stop(Some(_))), "the connection is to be closed after the answer");
        drop(exchange);

        let mut answer = Vec::new();
        peer.read_to_end(&mut answer).await.expect("the answer did not arrive");
        assert!(answer.starts_with(b"HTTP/1.1 400 "), "{:?}", String::from_utf8_lossy(&answer));
        // RFC 9112 §9.6: the client is told the connection closes after it.
        assert!(String::from_utf8_lossy(&answer).to_ascii_lowercase().contains("\r\nconnection: close\r\n"), "{:?}", String::from_utf8_lossy(&answer));
    }
}

/// An `on_connection` override that ignores the shutdown signal cannot hold
/// a close open: what is still running when `shutdown_timeout` passes is
/// aborted.
#[tokio::test(flavor = "multi_thread")]
async fn a_custom_connection_loop_cannot_hold_a_close_open() {
    struct Stubborn;
    impl Handler for Stubborn {
        async fn on_request(&self, _request: Request) -> Response {
            Response::new(200)
        }

        async fn on_connection(self: Arc<Self>, connection: AnyConnection) {
            let _held = connection;
            std::future::pending::<()>().await;
        }
    }

    let server = Server::new(ServerConfig { versions: vec![soyokaze::Version::V1_1], shutdown_timeout: 0.5, ..ServerConfig::default() });
    let handle = server.serve(Stubborn, &[Port::TCP(0)]).await.expect("the server did not start");
    let port = handle.address().expect("no address").port();

    let _stream = tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await.expect("no connection");
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    tokio::time::timeout(std::time::Duration::from_secs(10), handle.close(None)).await.expect("close(None) was held open past shutdown_timeout");
}

#[test]
fn a_close_is_bounded_by_default() {
    let config = ServerConfig::default();
    assert!(config.shutdown_timeout > 0.0 && config.shutdown_timeout.is_finite());
    assert_eq!(config.shutdown_timeout, ServerConfig::SHUTDOWN_TIMEOUT);
}

/// An override answers with `respond`, and learns of the close through the
/// signal `Shutdown::receive` watches; the handle's own signal reads the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_custom_connection_loop_responds_and_sees_the_close() {
    struct Raw;
    impl Handler for Raw {
        async fn on_request(&self, _request: Request) -> Response {
            Response::new(500)
        }

        async fn on_connection(self: Arc<Self>, connection: AnyConnection) {
            let mut connection = connection;
            let mut shutdown = soyokaze::Shutdown::current();

            while let Some(Ok(request)) = soyokaze::Shutdown::receive(&mut shutdown, &mut connection).await {
                if connection.respond(&request, Response::new(200).with_body(Bytes::from_static(b"raw"))).await.is_err() || !connection.reusable() {
                    break;
                }
            }

            connection.close().await;
        }
    }

    let server = Server::new(ServerConfig { versions: vec![soyokaze::Version::V1_1], ..ServerConfig::default() });
    let handle = server.serve(Raw, &[Port::TCP(0)]).await.expect("the server did not start");
    let port = handle.address().expect("no address").port();
    let signal = handle.signal();
    assert!(!signal.signalled());

    let mut stream = tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await.expect("no connection");
    stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await.expect("the request did not go out");
    let mut head = vec![0u8; 12];
    stream.read_exact(&mut head).await.expect("no response");
    assert_eq!(&head, b"HTTP/1.1 200");

    tokio::time::timeout(std::time::Duration::from_secs(5), handle.close(None)).await.expect("the override did not stop on the signal");
    assert!(signal.signalled(), "the signal outlives the handle and reads raised");

    let mut rest = Vec::new();
    let read = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut rest)).await;
    assert!(read.is_ok(), "the connection must be closed by the server");
    assert!(String::from_utf8_lossy(&rest).ends_with("raw"), "{rest:?}");
}

/// RFC 6455 §7.4.1: 1001 "indicates that an endpoint is going away, such as
/// a server going down". A WebSocket open when the server closes is sent a
/// close frame with that code, even while its handler is not reading.
#[tokio::test(flavor = "multi_thread")]
async fn an_open_websocket_is_closed_with_1001_when_the_server_closes() {
    struct Idle;
    impl Handler for Idle {
        async fn on_request(&self, _request: Request) -> Response {
            Response::new(404)
        }

        async fn accept_websocket(&self, _request: &Request) -> bool {
            true
        }

        async fn on_websocket(&self, _websocket: soyokaze::websocket::WebSocketConnection, _request: Request) {
            std::future::pending::<()>().await;
        }
    }

    let server = Server::new(ServerConfig { versions: vec![soyokaze::Version::V1_1], shutdown_timeout: 1.0, ..ServerConfig::default() });
    let handle = server.serve(Idle, &[Port::TCP(0)]).await.expect("the server did not start");
    let port = handle.address().expect("no address").port();

    let mut stream = tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await.expect("no connection");
    stream
        .write_all(b"GET /chat HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
        .await
        .expect("the handshake did not go out");

    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.expect("the handshake was not answered");
        head.push(byte[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 101"), "{:?}", String::from_utf8_lossy(&head));

    let closing = tokio::spawn(handle.close(None));

    // RFC 6455 §5.5.1: FIN and opcode 0x8, unmasked from a server, with the
    // status code in the first two octets of the payload.
    let mut frame = [0u8; 4];
    tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_exact(&mut frame)).await.expect("no close frame arrived").expect("unreadable");
    assert_eq!(frame[0], 0x88, "a close frame: {frame:?}");
    assert!(frame[1] & 0x80 == 0 && frame[1] & 0x7f >= 2, "an unmasked close with a code: {frame:?}");
    assert_eq!(u16::from_be_bytes([frame[2], frame[3]]), 1001);

    tokio::time::timeout(std::time::Duration::from_secs(10), closing).await.expect("close did not finish").expect("close panicked");
}

/// The same, for a handler caught part way through a send: closing the
/// socket needs the writer that send holds, so the handler has to go on
/// running until it lets go of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_websocket_part_way_through_a_send_is_closed_when_the_server_closes() {
    struct Pushing;
    impl Handler for Pushing {
        async fn on_request(&self, _request: Request) -> Response {
            Response::new(404)
        }

        async fn accept_websocket(&self, _request: &Request) -> bool {
            true
        }

        async fn on_websocket(&self, websocket: soyokaze::websocket::WebSocketConnection, _request: Request) {
            let mut websocket = websocket;
            while websocket.write(vec![0u8; 1 << 20]).await.is_ok() {}
        }
    }

    let server = Server::new(ServerConfig { versions: vec![soyokaze::Version::V1_1], ..ServerConfig::default() });
    let handle = server.serve(Pushing, &[Port::TCP(0)]).await.expect("the server did not start");

    let mut stream = tokio::net::TcpStream::connect(handle.address().expect("no address")).await.expect("no connection");
    stream
        .write_all(b"GET /chat HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
        .await
        .expect("the handshake did not go out");

    // Nothing is read, so the send under way fills the socket and waits.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let closing = tokio::spawn(handle.close(Some(30.0)));
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let mut received = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(10), stream.read_to_end(&mut received)).await.expect("the socket was not closed").expect("unreadable");
    assert_eq!(&received[received.len() - 4..], &[0x88, 0x02, 0x03, 0xe9], "the last frame is a close with 1001 (RFC 6455 §7.4.1)");
    tokio::time::timeout(std::time::Duration::from_secs(5), closing).await.expect("close did not finish").expect("close panicked");
}

/// An HTTP/2 connection written by hand, so that what it does with its
/// streams is not up to a client.
struct RawHTTP2(tokio::net::TcpStream);

impl RawHTTP2 {
    async fn open(address: SocketAddr) -> Self {
        let mut stream = tokio::net::TcpStream::connect(address).await.expect("no connection");
        stream.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00").await.expect("not sent");
        Self(stream)
    }

    /// HEADERS ending the stream: `GET /` from the static table (RFC 7541
    /// appendix A), and an `:authority` of `a`.
    async fn request(&mut self, stream_id: u32) {
        let mut frame = vec![0, 0, 6, 0x1, 0x5];
        frame.extend_from_slice(&stream_id.to_be_bytes());
        frame.extend_from_slice(&[0x82, 0x86, 0x84, 0x41, 1, b'a']);
        self.0.write_all(&frame).await.expect("not sent");
    }

    /// RST_STREAM with CANCEL.
    async fn reset(&mut self, stream_id: u32) {
        let mut frame = vec![0, 0, 4, 0x3, 0];
        frame.extend_from_slice(&stream_id.to_be_bytes());
        frame.extend_from_slice(&8u32.to_be_bytes());
        self.0.write_all(&frame).await.expect("not sent");
    }
}

/// `SETTINGS_MAX_CONCURRENT_STREAMS` (RFC 9113 §6.5.2) is what a peer is
/// allowed to have worked on at once. A reset frees the stream, but not the
/// handler, so it must not buy another one while that runs (§10.5,
/// CVE-2023-44487); and a connection waiting for one to finish still learns
/// that the server is closing.
#[tokio::test(flavor = "multi_thread")]
async fn resetting_streams_does_not_buy_more_handlers_than_streams() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let running = Arc::new(AtomicUsize::new(0));
    let finish = Arc::new(tokio::sync::Semaphore::new(0));
    let (count, gate) = (running.clone(), finish.clone());
    let handler = move |_request: Request| {
        let (count, gate) = (count.clone(), gate.clone());
        async move {
            count.fetch_add(1, Ordering::SeqCst);
            let _ = gate.acquire().await;
            Response::new(200)
        }
    };

    let message = soyokaze::Limits { max_concurrent_streams: 4, ..soyokaze::Limits::default() };
    let limits = soyokaze::ServerLimits { message, ..soyokaze::ServerLimits::default() };
    let server = Server::new(ServerConfig { versions: vec![soyokaze::Version::V2_0], limits, ..ServerConfig::default() });
    let handle = server.serve(handler, &[Port::TCP(0)]).await.expect("the server did not start");

    let mut peer = RawHTTP2::open(handle.address().expect("no address")).await;
    let pause = std::time::Duration::from_millis(50);
    for round in 0..5u32 {
        for stream in 0..4 {
            peer.request(round * 8 + stream * 2 + 1).await;
        }
        tokio::time::sleep(pause).await;
        for stream in 0..4 {
            peer.reset(round * 8 + stream * 2 + 1).await;
        }
    }
    tokio::time::sleep(pause).await;
    assert_eq!(running.load(Ordering::SeqCst), 4, "handlers started while the first four still run");

    let closing = tokio::spawn(handle.close(Some(30.0)));
    let goaway = async {
        let mut head = [0u8; 9];
        loop {
            peer.0.read_exact(&mut head).await.expect("closed without a GOAWAY");
            if head[3] == 0x7 {
                break;
            }
            let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
            peer.0.read_exact(&mut vec![0u8; length]).await.expect("cut short");
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), goaway).await.expect("the close was not noticed");

    finish.close();
    tokio::time::timeout(std::time::Duration::from_secs(5), closing).await.expect("close did not finish").expect("close panicked");
}

/// The descriptor of a socket one process opened is what another process
/// inherits; taking it up must serve exactly as binding the port would.
#[tokio::test]
async fn a_socket_handed_over_by_descriptor_is_served() {
    use std::os::fd::AsFd;

    let opener = Server::new(ServerConfig::default());
    let opened = opener.open(&Port::TCP(0)).expect("no socket was opened");
    let soyokaze::RawSocket::TCP(listener) = &opened else { panic!("a TCP port gave another kind of socket") };

    let adopted = soyokaze::RawSocket::from_descriptor(soyokaze::TransportKind::Stream, listener.as_fd()).expect("a listening TCP socket must be taken up");
    // The descriptor was duplicated: the original may go, and the copy serves.
    drop(opened);

    let server = Server::new(ServerConfig::default());
    let handle = server.adopt(Recorder::new(), vec![adopted]).await.expect("the adopted socket was not served");
    let port = handle.address().expect("no address").port();

    let response = probe(port).await;
    assert!(response.starts_with("HTTP/1.1 200"), "an adopted socket must answer as a bound one: {response:.64?}");
    assert!(response.ends_with("ok"), "the handler must have answered: {response:.64?}");

    handle.close(Some(5.0)).await;
}

/// A Unix socket cannot be bound twice, which is why it is handed over; the
/// address family, not the caller, says it is one.
#[tokio::test]
async fn a_unix_socket_handed_over_by_descriptor_is_served() {
    use std::os::fd::AsFd;

    let path = socket_path("adopted");
    let opener = Server::new(ServerConfig::default());
    let opened = opener.open(&Port::UDS(path.to_string_lossy().into_owned())).expect("the unix socket did not open");
    let soyokaze::RawSocket::UDS(listener) = &opened else { panic!("a unix port gave another kind of socket") };

    let adopted = soyokaze::RawSocket::from_descriptor(soyokaze::TransportKind::Stream, listener.as_fd()).expect("a listening unix socket must be taken up");
    assert!(matches!(adopted, soyokaze::RawSocket::UDS(_)), "a unix stream socket must be taken up as one");
    assert!(matches!(adopted.target(), Ok(Port::UDS(_))), "a unix socket serves a unix port");

    let server = Server::new(ServerConfig::default());
    let handle = server.adopt(Recorder::new(), vec![adopted]).await.expect("the adopted socket was not served");

    let mut stream = tokio::net::UnixStream::connect(&path).await.expect("the adopted socket refused a connection");
    stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.expect("the request did not go out");
    let mut response = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut response)).await.expect("never answered").expect("no response");
    assert!(response.starts_with(b"HTTP/1.1 200"), "an adopted unix socket must answer: {:.64?}", String::from_utf8_lossy(&response));

    handle.close(Some(5.0)).await;
    drop(opened);
    let _ = std::fs::remove_file(&path);
}

/// A descriptor is checked against what it is to carry, so one handed over by
/// mistake is refused rather than served as something it is not.
#[test]
fn a_descriptor_that_does_not_fit_the_transport_is_refused() {
    use soyokaze::{RawSocket, TransportKind};
    use std::os::fd::AsFd;

    let file = std::fs::File::open("Cargo.toml").expect("no file to hand over");
    assert!(matches!(RawSocket::from_descriptor(TransportKind::Stream, file.as_fd()), Err(soyokaze::Error::Invalid(_))), "a file is not a socket");

    let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("no UDP socket");
    assert!(matches!(RawSocket::from_descriptor(TransportKind::Stream, udp.as_fd()), Err(soyokaze::Error::Invalid(_))), "a UDP socket carries no stream");
    assert!(matches!(RawSocket::from_descriptor(TransportKind::QUIC, udp.as_fd()), Ok(RawSocket::QUIC(_))), "a UDP socket carries QUIC");

    let tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("no TCP socket");
    assert!(matches!(RawSocket::from_descriptor(TransportKind::QUIC, tcp.as_fd()), Err(soyokaze::Error::Invalid(_))), "a TCP socket carries no QUIC");

    let unix = std::os::unix::net::UnixDatagram::unbound().expect("no unix datagram socket");
    assert!(
        matches!(RawSocket::from_descriptor(TransportKind::QUIC, unix.as_fd()), Err(soyokaze::Error::Invalid(_))),
        "a unix datagram socket carries no QUIC"
    );

    let unbound = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).expect("no socket");
    unbound.bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into()).expect("the socket did not bind");
    // Where the platform cannot say (macOS), the socket is let through.
    if let Some(listening) = RawSocket::listening(unbound.as_fd()).expect("SO_ACCEPTCONN could not be read") {
        assert!(!listening, "a bound socket that never listened is not listening");
        assert!(
            matches!(RawSocket::from_descriptor(TransportKind::Stream, unbound.as_fd()), Err(soyokaze::Error::Invalid(_))),
            "a socket that is not listening cannot be accepted from"
        );
    }
}

#[tokio::test]
async fn adopting_no_socket_is_refused() {
    let server = Server::new(ServerConfig::default());
    let result = server.adopt(Recorder::new(), Vec::new()).await;

    assert!(matches!(result, Err(soyokaze::Error::Invalid(_))), "a server that listens nowhere can never be reached");
}

/// RFC 6455 §7.1.1: the side that closes receives until the peer has closed
/// too, "discarding any trailing bytes", so that no reset takes the last
/// messages with it. A handler that leaves frames unread still gets its last
/// message through.
#[tokio::test(flavor = "multi_thread")]
async fn the_last_websocket_message_survives_frames_nobody_read() {
    const LENGTH: usize = 4 << 20;
    struct Parting;
    impl Handler for Parting {
        async fn on_request(&self, _request: Request) -> Response {
            Response::new(404)
        }

        async fn accept_websocket(&self, _request: &Request) -> bool {
            true
        }

        async fn on_websocket(&self, websocket: soyokaze::websocket::WebSocketConnection, _request: Request) {
            let mut websocket = websocket;
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            let _ = websocket.write(vec![7u8; LENGTH]).await;
        }
    }

    let server = Server::new(ServerConfig { versions: vec![soyokaze::Version::V1_1], ..ServerConfig::default() });
    let handle = server.serve(Parting, &[Port::TCP(0)]).await.expect("the server did not start");

    let address = handle.address().expect("no address");
    let runs = (0..6).map(|_| {
        tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(address).await.expect("no connection");
            stream
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
                .await
                .expect("the handshake did not go out");
            // Masked binary frames of 125 octets, RFC 6455 §5.2.
            let frame = [&[0x82, 0x80 | 125, 0, 0, 0, 0][..], &[1; 125]].concat();
            stream.write_all(&frame.repeat(50)).await.expect("the frames did not go out");

            let (mut received, mut piece) = (0, vec![0u8; 64 * 1024]);
            loop {
                match stream.read(&mut piece).await.expect("the connection was reset") {
                    0 => return received,
                    read => received += read,
                }
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
    });
    for run in runs.collect::<Vec<_>>() {
        let received = tokio::time::timeout(std::time::Duration::from_secs(20), run).await.expect("stalled").expect("failed");
        assert!(received > LENGTH, "{received} octets of a {LENGTH} octet message came");
    }
    handle.close(None).await;
}
