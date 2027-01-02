use bytes::Bytes;

use soyokaze::types::Limits;
use soyokaze::types::{Body, ConnectionID, Message, Method, Port, Version};
use soyokaze::versions::connection::Connection;
use soyokaze::versions::quic::{
    AddressTokens, QUICApplication, QUICClientTLS, QUICConfig, QUICConnection, QUICDialer, QUICDriver, QUICHandshake, QUICListener, QUICOutcome, QUICServerTLS,
};
use soyokaze::websocket::{CloseCode, Opcode};
use soyokaze::{Client, ClientConfig, Compression, Handler, Identity, Request, Response, Server, ServerConfig};

#[derive(Clone)]
struct Echo;

impl Handler for Echo {
    async fn on_request(&self, _request: Request) -> Response {
        Response::new(200).with_body(Bytes::from_static(b"Hello, World!"))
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

#[test]
fn many_requests_share_one_quic_connection() {
    const REQUESTS: usize = 512;

    let certificate = certificate();

    let server = Server::new(ServerConfig {
        versions: vec![Version::V3_0],
        identity: Some(Identity::new(vec![certificate.der.clone()], certificate.key)),
        ..ServerConfig::default()
    });

    let cluster = server.run(Echo, &[Port::QUIC(0)], 1).expect("the QUIC port did not open");
    let port = cluster.address().expect("the cluster has no address").port();

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");

    let answered = runtime.block_on(async move {
        let client = Client::new(ClientConfig { versions: vec![Version::V3_0], roots: Some(vec![certificate.der]), ..ClientConfig::default() });

        let id = ConnectionID(Bytes::from_static(b"test"));
        let mut connection = client.connect_quic("localhost", port, id, "localhost").await.expect("the client could not reach the server over QUIC");

        let mut answered = 0;
        for _ in 0..REQUESTS {
            let request = Message::request(Method::GET, "/index.html", Version::V3_0);

            let response = tokio::time::timeout(std::time::Duration::from_secs(10), client.request(&mut connection, request))
                .await
                .expect("the server stopped answering")
                .expect("the exchange failed");

            assert_eq!(response.status_code, Some(200));
            assert_eq!(response.body.as_ref().and_then(Body::inline), Some(Bytes::from_static(b"Hello, World!")));
            answered += 1;
        }

        connection.close().await;
        answered
    });

    cluster.close(Some(1.0));
    assert_eq!(answered, REQUESTS, "the connection stopped serving part way through");
}

#[derive(Clone)]
struct Tunnel;

impl Handler for Tunnel {
    async fn on_request(&self, _request: Request) -> Response {
        Response::new(400)
    }

    async fn accept_websocket(&self, _request: &Request) -> bool {
        true
    }

    async fn on_websocket(&self, socket: soyokaze::WebSocketConnection, _request: Request) {
        let mut socket = socket;

        while let Ok(Some(message)) = socket.read().await {
            if socket.write(message).await.is_err() {
                break;
            }
        }
    }

    fn websocket_limits(&self) -> soyokaze::WebSocketLimits {
        soyokaze::Limits::default().into()
    }
}

#[test]
fn a_websocket_over_quic_survives_more_writes_than_it_can_buffer() {
    let messages = Limits::default().tunnel_backlog as usize * 8;

    let certificate = certificate();

    let server = Server::new(ServerConfig {
        versions: vec![Version::V3_0],
        identity: Some(Identity::new(vec![certificate.der.clone()], certificate.key)),
        ..ServerConfig::default()
    });

    let cluster = server.run(Tunnel, &[Port::QUIC(0)], 1).expect("the QUIC port did not open");
    let port = cluster.address().expect("the cluster has no address").port();

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");

    let echoed = runtime.block_on(async move {
        let client = Client::new(ClientConfig { versions: vec![Version::V3_0], roots: Some(vec![certificate.der]), ..ClientConfig::default() });

        let id = ConnectionID(Bytes::from_static(b"test"));
        let connection = client.connect_quic("localhost", port, id, "localhost").await.expect("the client could not reach the server over QUIC");

        let mut socket = connection.open_websocket("localhost", "/chat", soyokaze::Limits::default()).await.expect("the tunnel did not open");

        let payload = vec![b'x'; 4096];
        let mut echoed = 0;

        for index in 0..messages {
            let sending = socket.send_message(Opcode::Binary, payload.clone());
            tokio::time::timeout(std::time::Duration::from_secs(10), sending)
                .await
                .unwrap_or_else(|_| panic!("message {index} never left the writer"))
                .expect("the message did not send");

            let receiving = socket.receive_message();
            let (opcode, echo) = tokio::time::timeout(std::time::Duration::from_secs(10), receiving)
                .await
                .unwrap_or_else(|_| panic!("message {index} was never echoed"))
                .expect("the echo did not arrive");

            assert_eq!(opcode, Opcode::Binary);
            assert_eq!(echo.len(), payload.len());
            echoed += 1;
        }

        socket.close(CloseCode::Normal, "done").await;
        echoed
    });

    cluster.close(Some(1.0));
    assert_eq!(echoed, messages, "the tunnel stopped carrying messages part way through");
}

#[test]
fn a_connection_is_wound_down_at_its_request_ceiling() {
    const CEILING: u64 = 8;

    let certificate = certificate();

    let mut config = ServerConfig {
        versions: vec![Version::V3_0],
        identity: Some(Identity::new(vec![certificate.der.clone()], certificate.key)),
        ..ServerConfig::default()
    };
    config.limits.message.max_requests_per_connection = CEILING;

    let cluster = Server::new(config).run(Echo, &[Port::QUIC(0)], 1).expect("the QUIC port did not open");
    let port = cluster.address().expect("the cluster has no address").port();

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");

    let served = runtime.block_on(async move {
        let client = Client::new(ClientConfig { versions: vec![Version::V3_0], roots: Some(vec![certificate.der]), ..ClientConfig::default() });

        let id = ConnectionID(Bytes::from_static(b"test"));
        let mut connection = client.connect_quic("localhost", port, id.clone(), "localhost").await.expect("the client could not reach the server over QUIC");

        let mut served = 0u64;
        for _ in 0..CEILING * 2 {
            let request = Message::request(Method::GET, "/index.html", Version::V3_0);

            let outcome = tokio::time::timeout(std::time::Duration::from_secs(10), client.request(&mut connection, request))
                .await
                .expect("the connection neither answered nor wound down");

            match outcome {
                Ok(response) => {
                    assert_eq!(response.status_code, Some(200));
                    served += 1;
                }
                Err(_) => break,
            }
        }

        connection.close().await;

        // Winding one connection down must not cost the peer anything but a
        // reconnect: a fresh connection is served as the first one was.
        let mut fresh = client.connect_quic("localhost", port, id, "localhost").await.expect("a fresh connection was refused after the first wound down");

        let request = Message::request(Method::GET, "/index.html", Version::V3_0);
        let response = tokio::time::timeout(std::time::Duration::from_secs(10), client.request(&mut fresh, request))
            .await
            .expect("the fresh connection never answered")
            .expect("the fresh connection was not served");

        assert_eq!(response.status_code, Some(200));
        fresh.close().await;

        served
    });

    cluster.close(Some(1.0));
    assert_eq!(served, CEILING, "the connection did not serve exactly its ceiling before winding down");
}

/// Answers with what the connection was told about its peer, coded as the
/// request asked.
#[derive(Clone)]
struct Reflector;

impl Handler for Reflector {
    async fn on_request(&self, request: Request) -> Response {
        let seen = request.client.map_or_else(|| "none".to_owned(), |client| client.to_string());

        Response::new(200).with_body(format!("{seen}|{}", "x".repeat(8192))).with_compression(Compression::Auto)
    }
}

/// The whole HTTP/3 path: the client advertises what it decodes, the server
/// codes the answer in one of those, the client hands it back decoded, and the
/// address QUIC reported at accept reaches the handler.
#[test]
fn an_http_3_exchange_is_compressed_and_names_the_peer() {
    let certificate = certificate();

    let server = Server::new(ServerConfig {
        versions: vec![Version::V3_0],
        identity: Some(Identity::new(vec![certificate.der.clone()], certificate.key)),
        ..ServerConfig::default()
    });

    let cluster = server.run(Reflector, &[Port::QUIC(0)], 1).expect("the QUIC port did not open");
    let port = cluster.address().expect("the cluster has no address").port();

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");

    runtime.block_on(async move {
        let client = Client::new(ClientConfig { versions: vec![Version::V3_0], roots: Some(vec![certificate.der]), ..ClientConfig::default() });

        let id = ConnectionID(Bytes::from_static(b"test"));
        let mut connection = client.connect_quic("localhost", port, id, "localhost").await.expect("the client could not reach the server over QUIC");

        let request = Message::request(Method::GET, "/index.html", Version::V3_0);
        let response = tokio::time::timeout(std::time::Duration::from_secs(10), client.request(&mut connection, request))
            .await
            .expect("the server never answered")
            .expect("the exchange failed");

        assert_eq!(response.status_code, Some(200));
        assert_eq!(response.compression, Some(Compression::Zstd), "the answer must come back in the coding the request permitted");
        assert!(!response.is_compressed(), "a decoded body must carry no Content-Encoding");
        assert_eq!(response.headers.get("vary"), Some("Accept-Encoding"));
        assert_eq!(response.client, None, "a response names no access source");

        let body = response.body.as_ref().and_then(Body::inline).expect("the answer carried no body");
        let text = String::from_utf8_lossy(&body).into_owned();
        let (seen, padding) = text.split_once('|').expect("the answer did not name what the handler saw");

        assert_eq!(padding.len(), 8192, "the body must survive the round trip");
        assert!(seen.parse::<std::net::SocketAddr>().is_ok(), "the handler saw {seen:?} rather than the address QUIC reported");

        connection.close().await;
    });

    cluster.close(Some(1.0));
}

/// A QUIC server on 127.0.0.1 with a certificate issued to `names`, and the
/// certificate's DER to trust it by.
fn loopback_quic_server(names: &[&str]) -> (soyokaze::Cluster, u16, Vec<u8>) {
    let issued = rcgen::generate_simple_self_signed(names.iter().map(|name| (*name).to_owned()).collect::<Vec<String>>()).expect("no certificate");
    let der = issued.cert.der().to_vec();

    let server = Server::new(ServerConfig {
        versions: vec![Version::V3_0],
        identity: Some(Identity::new(vec![der.clone()], issued.signing_key.serialize_der())),
        address: std::net::IpAddr::from([127, 0, 0, 1]),
        ..ServerConfig::default()
    });

    let cluster = server.run(Echo, &[Port::QUIC(0)], 1).expect("the QUIC port did not open");
    let port = cluster.address().expect("the cluster has no address").port();

    (cluster, port, der)
}

fn quic_client(roots: Vec<u8>) -> Client {
    Client::new(ClientConfig {
        versions: vec![Version::V3_0],
        roots: Some(vec![roots]),
        limits: soyokaze::ClientLimits { message: Limits { handshake_timeout: 2.0, ..Limits::default() }, ..soyokaze::ClientLimits::default() },
        ..ClientConfig::default()
    })
}

/// RFC 6066 §3 forbids an IP literal in SNI, and RFC 6125 has an address
/// checked against the certificate's IP subject alternative names. A
/// certificate issued to the address dialled is accepted.
#[test]
fn a_quic_dial_to_an_address_verifies_the_address() {
    let (cluster, port, der) = loopback_quic_server(&["127.0.0.1"]);

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async move {
        let client = quic_client(der);
        let id = ConnectionID(Bytes::from_static(b"test"));
        let connection = client.connect_quic("127.0.0.1", port, id, "127.0.0.1").await;
        assert!(connection.is_ok(), "a certificate issued to the address dialled must be accepted: {:?}", connection.err());
    });

    cluster.close(Some(1.0));
}

/// The converse: a certificate that names a host but not the address dialled
/// is refused, so dialling an address is not a way around verification.
#[test]
fn a_quic_dial_to_an_address_refuses_a_certificate_for_another_name() {
    let (cluster, port, der) = loopback_quic_server(&["localhost"]);

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async move {
        let client = quic_client(der);
        let id = ConnectionID(Bytes::from_static(b"test"));
        let connection = client.connect_quic("127.0.0.1", port, id, "127.0.0.1").await;
        assert!(matches!(connection, Err(soyokaze::Error::TLS(_))), "a certificate that does not name the address dialled must be refused");
    });

    cluster.close(Some(1.0));
}

/// A refused dial must learn of the failure while the driver is still
/// closing. The time spent getting the certificate depends on the host.
#[test]
fn a_quic_refusal_is_reported_before_the_closing_period_ends() {
    let (cluster, port, der) = loopback_quic_server(&["localhost"]);
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async move {
        let peer = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
        socket.connect(peer).await.expect("no route");

        let store = quic_client(der).trust_store().expect("no store").clone();
        let tls = QUICClientTLS { store, tls: soyokaze::tls::TLSConfig::default(), ip: Some(peer.ip()), identity: None, session: None, sessions: None };
        let mut config = QUICConfig::default().quiche(tls.context().expect("no TLS context")).expect("no client config");
        let id = quiche::ConnectionId::from_ref(&[0x5c; 16]);
        let conn = quiche::connect(None, &id, socket.local_addr().unwrap(), peer, &mut config).expect("no client connection");
        let (established, outcome) = tokio::sync::oneshot::channel();
        let driver = QUICDriver::client(conn, std::sync::Arc::new(socket), std::time::Instant::now(), None, established).expect("no driver");

        // Poll the driver first so a notification sent only on exit fails
        // even when both futures become ready in the same pass.
        tokio::select! {
            biased;
            () = driver.run(Idle::default()) => panic!("the driver finished closing before reporting the refusal"),
            result = outcome => assert!(matches!(result, Ok(Err(soyokaze::Error::TLS(_)))), "expected a TLS refusal, got {result:?}"),
            () = tokio::time::sleep(std::time::Duration::from_secs(10)) => panic!("no handshake result"),
        }
    });

    cluster.close(Some(1.0));
}

/// A host that resolves to several addresses is tried at each of them: the
/// server here listens on IPv4 alone, so whichever order `localhost`
/// resolves in, the dial reaches it.
#[test]
fn a_quic_dial_falls_back_to_the_next_address() {
    let (cluster, port, der) = loopback_quic_server(&["localhost"]);

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async move {
        let client = quic_client(der);
        let id = ConnectionID(Bytes::from_static(b"test"));
        let connection = client.connect_quic("localhost", port, id, "localhost").await;
        assert!(connection.is_ok(), "the dial must reach the address the server listens on: {:?}", connection.err());
    });

    cluster.close(Some(1.0));
}

/// ECH exists to keep the server name out of the clear. HTTP/3 cannot carry
/// it here, so a dial to a host ECH is configured for must fail rather than
/// silently send the name it was asked to hide.
#[test]
fn a_quic_dial_refuses_to_leak_a_name_configured_for_ech() {
    let keys = soyokaze::tls::ECHKeys::generate("public.test", 1).expect("no ECH keys");

    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async move {
        let mut config = ClientConfig { versions: vec![Version::V3_0], ..ClientConfig::default() };
        config.ech.insert("localhost".to_owned(), keys.config_list().expect("the config fits a list"));
        let client = Client::new(config);

        let id = ConnectionID(Bytes::from_static(b"test"));
        let connection = client.connect_quic("localhost", 9, id, "localhost").await;
        assert!(matches!(connection, Err(soyokaze::Error::TLS(_))), "a host configured for ECH must not be dialled over QUIC");
    });
}

/// The QUIC handshake is held to the handshake deadline, as a stream's is,
/// measured from when the connection's first packet arrived; zero, as
/// everywhere in [`Limits`], means no deadline.
#[test]
fn a_quic_handshake_deadline_runs_from_the_first_packet() {
    let config = QUICConfig { handshake_timeout: 2.5, ..QUICConfig::default() };
    let started = std::time::Instant::now();
    assert_eq!(config.handshake_deadline(started), Some(started + std::time::Duration::from_millis(2500)));

    let unbounded = QUICConfig { handshake_timeout: 0.0, ..config };
    assert_eq!(unbounded.handshake_deadline(started), None, "zero means no deadline");
}

/// A Retry token is honoured only by the endpoint that issued it, only from
/// the address and port it was issued to, only in an Initial sent to the
/// Retry's source connection ID, and only while it is fresh (RFC 9000
/// §8.1.4); it carries back the original destination connection ID the
/// server has to echo in its transport parameters (§7.3).
#[test]
fn an_address_validation_token_is_bound_to_its_issuer_address_retry_and_age() {
    let lifetime = std::time::Duration::from_secs(1);
    let tokens = AddressTokens::new(lifetime).expect("no token issuer");
    let now = std::time::Instant::now();

    let peer: std::net::SocketAddr = "192.0.2.1:4433".parse().unwrap();
    let retry = [0x7e; 16];
    let token = tokens.issue(b"original", &retry, &peer, now).expect("no token");

    assert_eq!(tokens.validate(&token, &retry, &peer, now), Some(&b"original"[..]));

    let other_port: std::net::SocketAddr = "192.0.2.1:5000".parse().unwrap();
    assert_eq!(tokens.validate(&token, &retry, &other_port, now), None, "a Retry token is bound to the port too");

    let elsewhere: std::net::SocketAddr = "192.0.2.2:4433".parse().unwrap();
    assert_eq!(tokens.validate(&token, &retry, &elsewhere, now), None, "a token is bound to its address");

    let mapped: std::net::SocketAddr = "[::ffff:192.0.2.1]:4433".parse().unwrap();
    assert_eq!(tokens.validate(&token, &retry, &mapped, now), None, "a token is bound to its address family too");

    assert_eq!(tokens.validate(&token, &[0x7f; 16], &peer, now), None, "a token is good only in an Initial sent to the Retry's connection ID");

    assert_eq!(tokens.validate(&token, &retry, &peer, now + lifetime * 2), None, "an old token is refused");

    for index in 0..token.len() {
        let mut tampered = token.clone();
        tampered[index] ^= 0x01;
        assert_eq!(tokens.validate(&tampered, &retry, &peer, now), None, "a token altered at octet {index} must be refused");
    }

    for len in 0..token.len() {
        assert_eq!(tokens.validate(&token[..len], &retry, &peer, now), None, "a token truncated to {len} octets must be refused");
    }

    let stranger = AddressTokens::new(lifetime).expect("no token issuer");
    assert_eq!(stranger.validate(&token, &retry, &peer, now), None, "a token is honoured only by its issuer");
}

/// A listener over loopback, with `config`, and the queue it yields
/// connections on.
fn quic_listener(config: QUICConfig) -> (std::net::SocketAddr, soyokaze::versions::quic::QUICIncomingStream) {
    let certificate = certificate();
    let tls = QUICServerTLS {
        identity: Identity::new(vec![certificate.der], certificate.key),
        ech: None,
        tls: soyokaze::tls::TLSConfig::default(),
        tickets: None,
        client_auth: None,
        identities: None,
    };

    let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("no UDP socket");
    let (incoming, address) = QUICListener::bind(udp, &config, &tls).expect("the listener did not bind");
    (address, incoming)
}

/// A client's first Initial, as `quiche` builds it: padded to 1200 octets
/// (RFC 9000 §14.1), with no token.
fn client_initial(peer: std::net::SocketAddr, local: std::net::SocketAddr) -> (quiche::Connection, Vec<u8>) {
    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("no client config");
    config.set_application_protos(&[b"h3"]).expect("no ALPN");
    config.verify_peer(false);

    let scid = [0x5c; 16];
    let mut conn = quiche::connect(Some("localhost"), &quiche::ConnectionId::from_ref(&scid), local, peer, &mut config).expect("no client connection");

    let mut out = vec![0u8; 1500];
    let (len, _) = conn.send(&mut out).expect("no Initial");
    out.truncate(len);
    (conn, out)
}

/// The next datagram `socket` receives, or `None` within half a second.
async fn reply(socket: &tokio::net::UdpSocket) -> Option<Vec<u8>> {
    let mut buffer = vec![0u8; 65535];
    let received = tokio::time::timeout(std::time::Duration::from_millis(500), socket.recv(&mut buffer)).await.ok()?.ok()?;
    buffer.truncate(received);
    Some(buffer)
}

/// An application that does nothing, for driving a bare handshake.
#[derive(Default)]
struct Idle {
    /// The driver holds this receiver until it drops the application.
    _lifetime: Option<tokio::sync::oneshot::Receiver<()>>,
}

impl QUICApplication for Idle {
    fn on_conn_established(&mut self, _qconn: &mut QUICConnection, _handshake: &QUICHandshake) -> QUICOutcome<()> {
        Ok(())
    }

    fn should_act(&self) -> bool {
        false
    }

    async fn wait_for_data(&mut self, _qconn: &mut QUICConnection) -> QUICOutcome<()> {
        std::future::pending().await
    }

    fn process_reads(&mut self, _qconn: &mut QUICConnection) -> QUICOutcome<()> {
        Ok(())
    }

    fn process_writes(&mut self, _qconn: &mut QUICConnection) -> QUICOutcome<()> {
        Ok(())
    }
}

/// The long-header packet type bits of a QUIC version 1 packet (RFC 9000
/// §17.2): 0 Initial, 1 0-RTT, 2 Handshake, 3 Retry.
fn long_type(packet: &[u8]) -> u8 {
    (packet[0] & 0x30) >> 4
}

/// An Initial of a version the server does not speak is answered with
/// Version Negotiation (RFC 9000 §6.1): version zero, the client's
/// connection IDs echoed back swapped (§17.2.1), and a list that offers
/// version 1.
#[test]
fn an_unknown_version_is_answered_with_version_negotiation() {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async {
        let (address, _incoming) = quic_listener(QUICConfig::default());
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
        client.connect(address).await.expect("no route");

        let dcid = [0xd1; 8];
        let scid = [0x5c; 8];
        let mut packet = vec![0xc0];
        packet.extend_from_slice(&0x1a2a_3a4au32.to_be_bytes());
        packet.push(dcid.len() as u8);
        packet.extend_from_slice(&dcid);
        packet.push(scid.len() as u8);
        packet.extend_from_slice(&scid);
        packet.resize(1200, 0);
        client.send(&packet).await.expect("the probe did not go out");

        let answer = reply(&client).await.expect("an unknown version must be answered");
        assert_eq!(answer[0] & 0x80, 0x80, "Version Negotiation has a long header");
        assert_eq!(&answer[1..5], &[0, 0, 0, 0], "Version Negotiation carries version zero");

        let mut at = 5;
        let echoed_dcid = &answer[at + 1..at + 1 + answer[at] as usize];
        at += 1 + answer[at] as usize;
        let echoed_scid = &answer[at + 1..at + 1 + answer[at] as usize];
        at += 1 + answer[at] as usize;

        assert_eq!(echoed_dcid, scid, "the destination is the client's source connection ID");
        assert_eq!(echoed_scid, dcid, "the source is the client's destination connection ID");

        let versions: Vec<u32> = answer[at..].as_chunks::<4>().0.iter().map(|chunk| u32::from_be_bytes(*chunk)).collect();
        assert!(versions.contains(&1), "QUIC version 1 must be offered, got {versions:x?}");
    });
}

/// Version Negotiation answers a datagram of an unknown version whatever its
/// packet type bits say, since those mean something different in each
/// version (RFC 9000 §5.2.2, RFC 8999 §5.1); a datagram under 1200 octets is
/// not answered.
#[test]
fn version_negotiation_reads_only_the_invariant_header() {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async {
        let (address, _incoming) = quic_listener(QUICConfig::default());
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
        client.connect(address).await.expect("no route");

        for first in [0xc0u8, 0xd0, 0xe0, 0xf0] {
            let mut packet = vec![first];
            packet.extend_from_slice(&0x6b33_43cfu32.to_be_bytes());
            packet.extend_from_slice(&[8, 1, 2, 3, 4, 5, 6, 7, 8, 8, 9, 9, 9, 9, 9, 9, 9, 9]);
            packet.resize(1200, 0);
            client.send(&packet).await.expect("the probe did not go out");

            let answer = reply(&client).await.unwrap_or_else(|| panic!("type bits {first:#x} must be answered"));
            assert_eq!(&answer[1..5], &[0, 0, 0, 0], "the answer must be Version Negotiation");
        }

        let mut short = vec![0xc0];
        short.extend_from_slice(&0x6b33_43cfu32.to_be_bytes());
        short.extend_from_slice(&[8, 1, 2, 3, 4, 5, 6, 7, 8, 8, 9, 9, 9, 9, 9, 9, 9, 9]);
        short.resize(1199, 0);
        client.send(&short).await.expect("the probe did not go out");
        assert_eq!(reply(&client).await, None, "a datagram under 1200 octets must not be answered");
    });
}

/// An Initial in a datagram smaller than 1200 octets is discarded unanswered
/// (RFC 9000 §14.1), so a small spoofed datagram cannot be reflected.
#[test]
fn a_short_initial_is_discarded_unanswered() {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async {
        let (address, _incoming) = quic_listener(QUICConfig::default());
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
        client.connect(address).await.expect("no route");

        let (_, initial) = client_initial(address, client.local_addr().unwrap());
        assert!(initial.len() >= 1200, "quiche pads a client Initial");
        client.send(&initial[..1100]).await.expect("the probe did not go out");

        assert_eq!(reply(&client).await, None, "a short Initial must not be answered");
    });
}

/// With address validation on, a tokenless Initial is answered with a
/// Retry and no connection; the Initial that echoes the Retry's token is
/// accepted from the same address, and from any other is refused with
/// INVALID_TOKEN and no connection (RFC 9000 §8.1.2).
#[test]
fn address_validation_answers_with_a_retry_first() {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async {
        let (address, mut incoming) = quic_listener(QUICConfig { handshake_timeout: 10.0, ..QUICConfig::default() });
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
        client.connect(address).await.expect("no route");
        let local = client.local_addr().unwrap();

        let (mut conn, initial) = client_initial(address, local);
        client.send(&initial).await.expect("the Initial did not go out");

        let mut retry = reply(&client).await.expect("a tokenless Initial must be answered");
        assert_eq!(long_type(&retry), 3, "the answer must be a Retry");
        assert!(incoming.try_recv().is_err(), "a Retry keeps no connection");

        conn.recv(&mut retry, quiche::RecvInfo { from: address, to: local }).expect("the client refused the Retry");
        let mut second = vec![0u8; 1500];
        let (len, _) = conn.send(&mut second).expect("no second Initial");
        second.truncate(len);

        // The same token from another address is someone else's.
        let stranger = tokio::net::UdpSocket::bind("127.0.0.2:0").await;
        if let Ok(stranger) = stranger {
            stranger.connect(address).await.expect("no route");
            stranger.send(&second).await.expect("the replay did not go out");
            let refusal = reply(&stranger).await.expect("a token from another address must be refused");
            assert_eq!(long_type(&refusal), 0, "the refusal is an Initial");
            assert!(incoming.try_recv().is_err(), "a token from another address must not start a connection");
        }

        client.send(&second).await.expect("the second Initial did not go out");
        let arrived = tokio::time::timeout(std::time::Duration::from_secs(2), incoming.recv()).await.expect("no connection arrived");
        arrived.expect("the listener closed").start(Idle::default());

        let answer = reply(&client).await.expect("a validated Initial must be answered once its connection starts");
        assert_eq!(long_type(&answer), 0, "the handshake must begin with the server's Initial");
    });
}

/// With address validation off, the first Initial starts a connection at
/// once.
#[test]
fn without_address_validation_the_first_initial_is_accepted() {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async {
        let (address, mut incoming) = quic_listener(QUICConfig { address_validation: false, handshake_timeout: 10.0, ..QUICConfig::default() });
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
        client.connect(address).await.expect("no route");

        let (_, initial) = client_initial(address, client.local_addr().unwrap());
        client.send(&initial).await.expect("the Initial did not go out");

        let arrived = tokio::time::timeout(std::time::Duration::from_secs(2), incoming.recv()).await.expect("no connection arrived");
        assert_eq!(arrived.expect("the listener closed").peer_addr(), client.local_addr().unwrap());
    });
}

/// A dial to an address that never answers fails at the handshake deadline
/// with [`soyokaze::Error::Timeout`], and promptly: the deadline is the
/// driver's, not something the caller has to add.
#[test]
fn a_dial_that_hears_nothing_times_out_at_its_handshake_deadline() {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async {
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no silent socket");
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
        udp.connect(silent.local_addr().unwrap()).await.expect("no route");

        let store = std::sync::Arc::new(boring::x509::store::X509StoreBuilder::new().expect("no store").build());
        let tls = QUICClientTLS { store, tls: soyokaze::tls::TLSConfig::default(), ip: None, identity: None, session: None, sessions: None };
        let config = QUICConfig { handshake_timeout: 0.3, ..QUICConfig::default() };

        let started = std::time::Instant::now();
        let dialled = tokio::time::timeout(std::time::Duration::from_secs(5), QUICDialer::connect(Some("localhost"), udp, &config, &tls, Idle::default()))
            .await
            .expect("the dial outlived its deadline");

        assert!(matches!(dialled, Err(soyokaze::Error::Timeout(_))), "a silent peer must time the dial out, got {dialled:?}");
        assert!(started.elapsed() < std::time::Duration::from_secs(2), "the deadline must be kept, took {:?}", started.elapsed());
    });
}

/// A listener past its backlog drops new connections unanswered, as a full
/// TCP listen queue does.
#[test]
fn a_full_backlog_drops_the_next_connection() {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async {
        let (address, mut incoming) = quic_listener(QUICConfig { address_validation: false, backlog: 1, handshake_timeout: 10.0, ..QUICConfig::default() });

        let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
        first.connect(address).await.expect("no route");
        let (_, initial) = client_initial(address, first.local_addr().unwrap());
        first.send(&initial).await.expect("the Initial did not go out");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        let second = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
        second.connect(address).await.expect("no route");
        let (_, initial) = client_initial(address, second.local_addr().unwrap());
        second.send(&initial).await.expect("the Initial did not go out");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        assert_eq!(incoming.recv().await.expect("the listener closed").peer_addr(), first.local_addr().unwrap());
        assert!(incoming.try_recv().is_err(), "the connection past the backlog must be dropped");
    });
}

/// The case RFC 8305 exists for: a host's first address never answers — here
/// a UDP socket that reads nothing, as an IPv6 address a server does not
/// listen on behaves over QUIC — and the dial must reach the second within
/// the attempt delay, not after the whole handshake timeout.
#[test]
fn a_quic_dial_races_past_an_address_that_never_answers() {
    let (cluster, port, der) = loopback_quic_server(&["localhost"]);
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("no silent socket");
    let silent_address = silent.local_addr().expect("no address");

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async move {
        let client = Client::new(ClientConfig {
            versions: vec![Version::V3_0],
            roots: Some(vec![der]),
            limits: soyokaze::ClientLimits { message: Limits { handshake_timeout: 10.0, ..Limits::default() }, ..soyokaze::ClientLimits::default() },
            ..ClientConfig::default()
        });

        let addresses = [silent_address, std::net::SocketAddr::from(([127, 0, 0, 1], port))];
        let started = std::time::Instant::now();
        let id = ConnectionID(Bytes::from_static(b"test"));
        let connection = client.connect_quic_to("localhost", &addresses, id, "localhost").await;

        assert!(connection.is_ok(), "the live address must be reached: {:?}", connection.err());
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "the silent address held the dial for {:?}", started.elapsed());
    });

    drop(silent);
    cluster.close(Some(1.0));
}

/// Over HTTP/3 a request sent without a stream is given one before it goes
/// out, so `Client::request` takes only its own response — not the answer to
/// another request already in flight on the same connection.
#[test]
fn a_request_without_a_stream_is_matched_to_its_own_response() {
    let (cluster, port, der) = loopback_quic_server(&["localhost"]);

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async move {
        let client = quic_client(der);
        let id = ConnectionID(Bytes::from_static(b"test"));
        let mut connection = client.connect_quic("localhost", port, id, "localhost").await.expect("no connection");

        let opened = match &mut connection {
            soyokaze::versions::AnyConnection::H3(h3) => Some(h3.open().await.expect("a stream must open")),
            _ => panic!("the connection is not HTTP/3"),
        };

        let mut earlier = Message::request(Method::GET, "/earlier", Version::V3_0);
        earlier.stream_id = opened;
        connection.send(earlier).await.expect("the earlier request did not go out");

        let request = Message::request(Method::GET, "/later", Version::V3_0);
        let response = client.request(&mut connection, request).await.expect("no response");
        assert_ne!(response.stream_id, opened, "the response to another stream was taken as this request's");

        connection.close().await;
    });

    cluster.close(Some(1.0));
}

#[test]
fn a_default_quic_config_does_not_wait_forever() {
    let config = QUICConfig::default();
    let limits = soyokaze::types::Limits::default();

    assert!(config.idle_timeout > 0.0, "a silent peer must not hold a connection forever");
    assert!(config.handshake_timeout > 0.0, "a peer that stops mid-handshake must not hold a connection forever");
    assert_eq!(config.idle_timeout, limits.read_timeout, "the same idle bound a Server or Client passes in");
    assert_eq!(config.handshake_timeout, limits.handshake_timeout, "the same handshake bound a Server or Client passes in");
}

mod stateless_resets {
    //! RFC 9000 §10.3: an endpoint answers a short-header packet for a
    //! connection it does not have with a Stateless Reset, which the peer
    //! recognises by the token it was given for that connection ID.

    use std::sync::Arc;

    use super::{Idle, certificate};
    use soyokaze::Identity;
    use soyokaze::versions::quic::{QUICConfig, QUICListener, QUICServerTLS, StatelessResets};

    #[test]
    fn a_token_depends_on_the_key_and_the_connection_id_alone() {
        let key = [7u8; StatelessResets::KEY_LEN];
        let (one, same) = (StatelessResets::with_key(key), StatelessResets::with_key(key));
        let other = StatelessResets::with_key([8u8; StatelessResets::KEY_LEN]);

        assert_eq!(one.token(b"connection").unwrap(), same.token(b"connection").unwrap(), "two endpoints sharing a key derive the same token");
        assert_ne!(one.token(b"connection").unwrap(), one.token(b"other id").unwrap());
        assert_ne!(one.token(b"connection").unwrap(), other.token(b"connection").unwrap());
        assert_eq!(one, same);
        assert_ne!(one, other);
        assert!(!format!("{one:?}").contains('7'), "the key must never be printed");
    }

    /// §10.3: `0 1` and unpredictable bits, at least 21 octets, ending in the
    /// token; §10.3.3: smaller than what provoked it; and one octet shorter
    /// than a packet of 43 octets or fewer.
    #[test]
    fn a_reset_has_the_shape_rfc_9000_gives_it() {
        let resets = StatelessResets::new().expect("no key");
        let token = resets.token(b"id").unwrap().to_be_bytes();
        let mut out = [0u8; StatelessResets::MAX_LEN];

        for received in [0, 1, 20, 21] {
            assert_eq!(resets.packet(b"id", received, &mut out).unwrap(), None, "a packet of {received} octets cannot be answered with something smaller");
        }

        for received in [22, 30, 43, 44, 100, 1200, 1350] {
            let len = resets.packet(b"id", received, &mut out).unwrap().expect("a reset");
            assert!(len < received && len >= StatelessResets::MIN_LEN, "{len} octets answering {received}");
            if received <= 43 {
                assert_eq!(len, received - 1, "§10.3 asks for one octet less");
            }
            assert_eq!(out[0] & 0xc0, 0x40, "a short header with the fixed bit set");
            assert_eq!(&out[len - 16..len], &token[..], "the token ends the packet");
        }

        assert!(resets.packet(b"id", 100, &mut [0u8; 10]).is_err(), "too small a buffer is refused, not overrun");
    }

    fn listener(resets: Option<Arc<StatelessResets>>, idle_timeout: f64) -> (std::net::SocketAddr, soyokaze::versions::quic::QUICIncomingStream) {
        let certificate = certificate();
        let tls = QUICServerTLS {
            identity: Identity::new(vec![certificate.der], certificate.key),
            ech: None,
            tls: soyokaze::tls::TLSConfig::default(),
            tickets: None,
            client_auth: None,
            identities: None,
        };
        let config = QUICConfig { address_validation: false, handshake_timeout: 10.0, idle_timeout, stateless_resets: resets, ..QUICConfig::default() };
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("no UDP socket");
        let (incoming, address) = QUICListener::bind(udp, &config, &tls).expect("the listener did not bind");
        (address, incoming)
    }

    /// Drives a `quiche` client over `socket` until its handshake completes.
    async fn handshake(conn: &mut quiche::Connection, socket: &tokio::net::UdpSocket) {
        let local = socket.local_addr().unwrap();
        let mut buffer = vec![0u8; 65535];

        for _ in 0..200 {
            while let Ok((len, info)) = conn.send(&mut buffer) {
                socket.send_to(&buffer[..len], info.to).await.expect("a packet did not go out");
            }
            if conn.is_established() {
                return;
            }
            if let Ok(Ok((len, from))) = tokio::time::timeout(std::time::Duration::from_millis(50), socket.recv_from(&mut buffer)).await {
                let _ = conn.recv(&mut buffer[..len], quiche::RecvInfo { from, to: local });
            }
        }
        panic!("the handshake did not complete");
    }

    /// The next datagram from `peer`; whatever else arrives meanwhile — the
    /// origin's own packets — goes to `conn`.
    async fn answer_from(conn: &mut quiche::Connection, socket: &tokio::net::UdpSocket, peer: std::net::SocketAddr) -> Vec<u8> {
        let local = socket.local_addr().unwrap();
        let mut buffer = vec![0u8; 65535];

        loop {
            let (len, from) =
                tokio::time::timeout(std::time::Duration::from_secs(2), socket.recv_from(&mut buffer)).await.expect("no answer").expect("no answer");
            if from == peer {
                return buffer[..len].to_vec();
            }
            let _ = conn.recv(&mut buffer[..len], quiche::RecvInfo { from, to: local });
        }
    }

    /// A short-header packet from `conn`, carrying a PING.
    fn ping(conn: &mut quiche::Connection) -> Vec<u8> {
        conn.send_ack_eliciting().expect("no PING could be queued");
        let mut out = vec![0u8; 1500];
        let (len, _) = conn.send(&mut out).expect("no packet");
        out.truncate(len);
        assert_eq!(out[0] & 0x80, 0, "a packet after the handshake has a short header");
        out
    }

    /// A client connected to `origin`, whose connection was accepted there.
    async fn connected(
        origin: std::net::SocketAddr,
        mut incoming: soyokaze::versions::quic::QUICIncomingStream,
        idle: Idle,
    ) -> (quiche::Connection, tokio::net::UdpSocket, soyokaze::versions::quic::QUICIncomingStream) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
        let local = socket.local_addr().unwrap();
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("no client config");
        config.set_application_protos(&[b"h3"]).expect("no ALPN");
        config.verify_peer(false);
        config.set_max_idle_timeout(30_000);
        let mut conn =
            quiche::connect(Some("localhost"), &quiche::ConnectionId::from_ref(&[0x11; 16]), local, origin, &mut config).expect("no client connection");

        let accept = tokio::spawn(async move {
            let arrived = incoming.recv().await.expect("no connection arrived");
            arrived.start(idle);
            incoming
        });
        handshake(&mut conn, &socket).await;
        let incoming = accept.await.expect("the acceptor panicked");
        (conn, socket, incoming)
    }

    /// The next datagram from `peer` within half a second, if any; whatever
    /// else arrives meanwhile goes to `conn`.
    async fn answer_within(conn: &mut quiche::Connection, socket: &tokio::net::UdpSocket, peer: std::net::SocketAddr) -> Option<Vec<u8>> {
        tokio::time::timeout(std::time::Duration::from_millis(500), answer_from(conn, socket, peer)).await.ok()
    }

    #[test]
    fn an_issued_id_carries_a_mac_only_its_key_recognises() {
        let (one, other) = (StatelessResets::new().unwrap(), StatelessResets::new().unwrap());
        let id = one.issue().unwrap();
        let again = one.issue().unwrap();

        assert!(one.issued(&id) && one.issued(&again));
        assert!(!other.issued(&id), "another key does not recognise it");
        let random = StatelessResets::ID_LEN - StatelessResets::ID_MAC_LEN;
        assert_ne!(id[..random], again[..random], "IDs are random");
        assert_ne!(id[random..], again[random..], "and share no fixed octets an observer could link");
        assert!(!one.issued(&[0u8; StatelessResets::ID_LEN]) && !one.issued(&id[..StatelessResets::ID_LEN - 1]));

        let mut altered = id;
        altered[0] ^= 1;
        assert!(!one.issued(&altered));
    }

    /// RFC 9000 §21.11: a reset must never be sent for a connection that is
    /// alive somewhere. Listeners with keys of their own — the default, as
    /// `SO_REUSEPORT` workers have — never answer each other's IDs, so a
    /// packet that reaches the wrong one leaves the connection alone.
    #[test]
    fn a_listener_never_resets_a_connection_another_listener_holds() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
        runtime.block_on(async {
            let (origin, incoming) = listener(None, 30.0);
            let (sibling, _sibling_incoming) = listener(None, 30.0);
            let (mut conn, socket, _incoming) = connected(origin, incoming, Idle::default()).await;

            let packet = ping(&mut conn);
            socket.send_to(&packet, sibling).await.expect("the packet did not go out");
            assert_eq!(answer_within(&mut conn, &socket, sibling).await, None, "an ID another listener issued must go unanswered");
            assert!(!conn.is_closed());
        });
    }

    /// A key shared on purpose — where packets for an ID always reach the
    /// listener holding it — lets one listener reset what another issued.
    #[test]
    fn listeners_given_one_key_reset_each_others_connections() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
        runtime.block_on(async {
            let shared = Arc::new(StatelessResets::with_key([9u8; StatelessResets::KEY_LEN]));
            let (origin, incoming) = listener(Some(shared.clone()), 30.0);
            let (sibling, _sibling_incoming) = listener(Some(shared), 30.0);
            let (mut conn, socket, _incoming) = connected(origin, incoming, Idle::default()).await;
            let local = socket.local_addr().unwrap();

            let packet = ping(&mut conn);
            socket.send_to(&packet, sibling).await.expect("the packet did not go out");
            let mut answer = answer_within(&mut conn, &socket, sibling).await.expect("no reset arrived");
            assert!(answer.len() < packet.len() && answer.len() >= StatelessResets::MIN_LEN);

            // Listeners sharing an address answer from it; these listen on
            // their own ports, so the answer is handed over as though it
            // came from the origin's.
            let _ = conn.recv(&mut answer, quiche::RecvInfo { from: origin, to: local });
            assert!(conn.is_closed(), "a reset under the shared key must close the connection");
        });
    }

    /// The case resets are for: a connection the listener has forgotten —
    /// here, by its own idle timeout — while the client still uses it.
    #[test]
    fn a_listener_resets_a_connection_it_has_forgotten() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
        runtime.block_on(async {
            let (origin, incoming) = listener(None, 0.2);
            let (mut lifetime, guard) = tokio::sync::oneshot::channel();
            let (mut conn, socket, _incoming) = connected(origin, incoming, Idle { _lifetime: Some(guard) }).await;
            let local = socket.local_addr().unwrap();

            // quiche can extend the idle timeout to three probe timeouts.
            // Repeated PINGs would restart that timer and keep the very
            // connection we want the listener to forget alive.
            tokio::time::timeout(std::time::Duration::from_secs(8), lifetime.closed()).await.expect("the server never went idle");

            let packet = ping(&mut conn);
            socket.send_to(&packet, origin).await.expect("the packet did not go out");
            // Handshake datagrams can still be queued ahead of the reset.
            while !conn.is_closed() {
                let mut answer = answer_from(&mut conn, &socket, origin).await;
                let _ = conn.recv(&mut answer, quiche::RecvInfo { from: origin, to: local });
            }
            assert!(conn.peer_error().is_none() && !conn.is_timed_out(), "closed by a reset, not by a CONNECTION_CLOSE or the client's own timeout");
        });
    }
}

mod initial_packets {
    //! RFC 9001 Appendix A: the sample keys and packets every implementation
    //! of Initial packet protection is checked against.

    use soyokaze::versions::quic::{InitialHeader, InitialKeys};

    fn octets(hex: &str) -> Vec<u8> {
        (0..hex.len() / 2).map(|index| u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap()).collect()
    }

    /// The Destination Connection ID every sample in Appendix A uses.
    const DCID: &str = "8394c8f03e515708";

    /// A.2: the client's protected Initial, 1200 octets.
    const CLIENT_INITIAL: &str = concat!(
        "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123dc9bd8bab936b47d92ec356c",
        "0bab7df5976d27cd449f63300099f3991c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c",
        "8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df621230c83711b39343fa028cea7f7fb5ff89",
        "eac2308249a02252155e2347b63d58c5457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208",
        "4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec4e15daf8500a6ef69ec4e3feb6b1d98e",
        "610ac8b7ec3faf6ad760b7bad1db4ba3485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db",
        "059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c7b4378e846d29f37ed7b4ea9ec5d82e7",
        "961b7f25a9323851f681d582363aa5f89937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556",
        "be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c7468449a13d8e3b95811a198f3491de3e7",
        "fe942b330407abf82a4ed7c1b311663ac69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00",
        "f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632291d6a418211cc2962e20fe47feb3edf",
        "330f2c603a9d48c0fcb5699dbfe5896425c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd",
        "14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ffef132eef2fa09346aee33c28eb130ff2",
        "8f5b766953334113211996d20011a198e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd",
        "c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73203a4a13e96f5432ec0fd4a1ee65accd",
        "d5e3904df54c1da510b0ff20dcc0c77fcb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e",
        "fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03adea2e1fbc5aa463d08ca19896d2bf59a07",
        "1b851e6c239052172f296bfb5e72404790a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2",
        "162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f440591f355e12d439ff150aab7613499d",
        "bd49adabc8676eef023b15b65bfc5ca06948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e",
        "8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0be79e2fb8f5d5fbbe2e30ecadd220723",
        "c8c0aea8078cdfcb3868263ff8f0940054da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab",
        "760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9f96f3ca9ec1dde434da7d2d392b905dd",
        "f3d1f9af93d1af5950bd493f5aa731b4056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064",
        "7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241e221af44860018ab0856972e194cd934",
    );

    /// A.1.
    #[test]
    fn the_initial_keys_are_derived_as_appendix_a_gives_them() {
        assert_eq!(&InitialKeys::SALT[..], &octets("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")[..]);
        assert_eq!(&InitialKeys::secret(&octets(DCID)).unwrap()[..], &octets("7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44")[..]);
        assert_eq!(
            &InitialKeys::expand_label::<32>(&octets("7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"), "client in").unwrap()[..],
            &octets("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")[..]
        );
        assert_eq!(
            &InitialKeys::expand_label::<32>(&octets("7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"), "server in").unwrap()[..],
            &octets("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b")[..]
        );

        let client = InitialKeys::client(&octets(DCID)).unwrap();
        assert_eq!(&client.key()[..], &octets("1f369613dd76d5467730efcbe3b1a22d")[..]);
        assert_eq!(&client.iv()[..], &octets("fa044b2f42a3fd3b46fb255c")[..]);
        assert_eq!(&client.hp()[..], &octets("9f50449e04a0e810283a1e9933adedd2")[..]);

        let server = InitialKeys::server(&octets(DCID)).unwrap();
        assert_eq!(&server.key()[..], &octets("cf3a5331653c364c88f0f379b6067e37")[..]);
        assert_eq!(&server.iv()[..], &octets("0ac1493ca1905853b0bba03e")[..]);
        assert_eq!(&server.hp()[..], &octets("c206b8d9b9f0f37644430b490eeaa314")[..]);
    }

    /// A.2: the client's Initial parses and opens to its CRYPTO frame.
    #[test]
    fn the_sample_client_initial_opens() {
        let packet = octets(CLIENT_INITIAL);
        assert_eq!(packet.len(), 1200);
        let header = InitialHeader::parse(&packet).expect("the sample did not parse");
        assert_eq!(header.dcid, octets(DCID));
        assert!(header.scid.is_empty() && header.token.is_empty());
        assert_eq!(header.length, 1182);

        let (pn, payload) = InitialKeys::client(&header.dcid).unwrap().open(&packet, &header).expect("the sample did not open");
        assert_eq!(pn, 2);
        assert_eq!(payload.len(), 1162);
        assert_eq!(&payload[..8], &octets("060040f1010000ed")[..], "the payload opens with the CRYPTO frame");

        let mut tampered = packet.clone();
        tampered[600] ^= 1;
        assert!(InitialKeys::client(&header.dcid).unwrap().open(&tampered, &header).is_err(), "a changed octet must not authenticate");
        assert!(InitialKeys::server(&header.dcid).unwrap().open(&packet, &header).is_err(), "the other direction's keys must not open it");
    }

    /// A.3: the server's Initial protects to exactly the sample.
    #[test]
    fn the_sample_server_initial_protects_exactly() {
        let header = octets("c1000000010008f067a5502a4262b50040750001");
        let payload = octets(concat!(
            "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739",
            "88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94",
            "0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00",
            "020304",
        ));
        let expected = octets(concat!(
            "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a",
            "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3",
            "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84",
            "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4",
            "2158407dd074ee",
        ));

        let protected = InitialKeys::server(&octets(DCID)).unwrap().protect(&header, 2, 1, &payload).expect("the sample did not protect");
        assert_eq!(protected, expected);
    }

    /// RFC 9000 §19.19: a CONNECTION_CLOSE of type 0x1c in an Initial the
    /// client opens with the server keys for the ID it sent to, addressed to
    /// the client's own ID.
    #[test]
    fn a_close_opens_to_a_connection_close_with_its_code() {
        let client = InitialHeader { version: 1, dcid: octets(DCID), scid: vec![0xab; 8], token: vec![1, 2, 3], pn_offset: 0, length: 0 };
        let packet = InitialKeys::close(&client, &[0xcd; 16], 0x0b).expect("no close");

        let header = InitialHeader::parse(&packet).expect("the close did not parse as an Initial");
        assert_eq!(header.dcid, vec![0xab; 8], "sent to the client's own ID");
        assert_eq!(header.scid, vec![0xcd; 16]);
        assert!(header.token.is_empty(), "a server's Initial carries no token");
        assert_eq!(header.pn_offset + header.length, packet.len());

        let (pn, payload) = InitialKeys::server(&octets(DCID)).unwrap().open(&packet, &header).expect("the close did not open");
        assert_eq!(pn, 0);
        assert_eq!(payload, vec![0x1c, 0x0b, 0x00, 0x00]);

        assert!(InitialKeys::close(&InitialHeader { version: 2, ..client }, &[0xcd; 16], 0x0b).is_err(), "only version 1 is written");
    }

    /// RFC 9000 §12.2: long-header packets end at their Length; a short
    /// header runs to the end of the datagram. Only a version 1 0-RTT packet
    /// is reported as one.
    #[test]
    fn coalesced_packets_are_told_apart() {
        // An Initial (token 2 octets, length 3), a 0-RTT (length 4), a
        // Handshake (length 2), then a short header of 5 octets.
        let mut datagram = vec![0xc0, 0, 0, 0, 1, 1, 0xaa, 1, 0xbb, 2, 9, 9, 3, 1, 2, 3];
        let initial = datagram.len();
        datagram.extend_from_slice(&[0xd0, 0, 0, 0, 1, 1, 0xaa, 0, 4, 1, 2, 3, 4]);
        let zero_rtt = datagram.len();
        datagram.extend_from_slice(&[0xe0, 0, 0, 0, 1, 1, 0xaa, 0, 2, 1, 2]);
        let handshake = datagram.len();
        datagram.extend_from_slice(&[0x40, 1, 2, 3, 4]);

        assert_eq!(
            InitialHeader::packets(&datagram),
            vec![(0..initial, false), (initial..zero_rtt, true), (zero_rtt..handshake, false), (handshake..datagram.len(), false)]
        );

        // A Length past the end, and another version, run to the end.
        assert_eq!(InitialHeader::packets(&[0xd0, 0, 0, 0, 1, 0, 0, 9, 1]), vec![(0..9, true)]);
        assert_eq!(InitialHeader::packets(&[0xd0, 0, 0, 0, 2, 0, 0, 1, 1]), vec![(0..9, false)]);
        assert!(InitialHeader::packets(&[]).is_empty());

        // RFC 9000 §17.2: a version 1 connection ID is at most 20 octets, so
        // a header claiming 21 is not one, and its Length is not trusted to
        // split the datagram.
        let mut long_id = vec![0xe0, 0, 0, 0, 1, 21];
        long_id.extend_from_slice(&[0xaa; 21]);
        long_id.extend_from_slice(&[0, 1, 9, 0x40, 1, 2]);
        assert_eq!(InitialHeader::packets(&long_id), vec![(0..long_id.len(), false)]);
    }

    /// The header read in place names the same parts of the RFC 9001 A.2
    /// client Initial as the owned one, borrowed from the packet itself.
    #[test]
    fn a_long_header_read_in_place_agrees_with_the_owned_one() {
        let packet = octets(CLIENT_INITIAL);
        let owned = InitialHeader::parse_long(&packet).expect("the Initial did not parse");
        let borrowed = soyokaze::versions::quic::LongHeader::parse(&packet).expect("the Initial did not parse in place");

        assert_eq!(borrowed.dcid, &owned.dcid[..]);
        assert_eq!(borrowed.scid, &owned.scid[..]);
        assert_eq!(borrowed.token, &owned.token[..]);
        assert_eq!((borrowed.version, borrowed.pn_offset, borrowed.length), (owned.version, owned.pn_offset, owned.length));
        assert!(std::ptr::eq(borrowed.dcid.as_ptr(), packet[6..].as_ptr()), "the connection ID was copied");
    }

    #[test]
    fn only_a_version_1_initial_parses() {
        let packet = octets(CLIENT_INITIAL);
        let mut handshake = packet.clone();
        handshake[0] = (handshake[0] & 0xcf) | 0x20;
        let mut other = packet.clone();
        other[4] = 2;

        assert!(InitialHeader::parse(&handshake).is_none());
        assert!(InitialHeader::parse(&other).is_none());
        assert!(InitialHeader::parse(&packet[..10]).is_none());
        assert!(InitialHeader::parse(&[0x40, 1, 2, 3]).is_none(), "a short header is no Initial");
    }
}

mod invalid_tokens {
    //! RFC 9000 §8.1.2: a Retry token that does not validate is answered
    //! with a CONNECTION_CLOSE carrying INVALID_TOKEN, so the client learns
    //! at once instead of waiting out its handshake deadline; §8.1.3: a
    //! token the server never issued is treated as no token at all.

    use super::{client_initial, long_type, quic_listener, reply};
    use soyokaze::versions::quic::{AddressTokens, InitialHeader, InitialKeys, QUICConfig};

    /// The client's second Initial, carrying the token of the Retry
    /// `address` answered its first with, from `client`.
    async fn after_retry(address: std::net::SocketAddr, client: &tokio::net::UdpSocket) -> (quiche::Connection, Vec<u8>) {
        let local = client.local_addr().unwrap();
        let (mut conn, initial) = client_initial(address, local);
        client.send(&initial).await.expect("the Initial did not go out");

        let mut retry = reply(client).await.expect("no Retry");
        assert_eq!(long_type(&retry), 3);
        conn.recv(&mut retry, quiche::RecvInfo { from: address, to: local }).expect("the client refused the Retry");

        let mut second = vec![0u8; 1500];
        let (len, _) = conn.send(&mut second).expect("no second Initial");
        second.truncate(len);
        (conn, second)
    }

    /// A token presented from another port — a NAT that rebound between the
    /// Retry and the next Initial — closes the client with INVALID_TOKEN.
    #[test]
    fn a_retry_token_from_another_port_closes_the_client_with_invalid_token() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
        runtime.block_on(async {
            let (address, mut incoming) = quic_listener(QUICConfig { handshake_timeout: 10.0, ..QUICConfig::default() });
            let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
            client.connect(address).await.expect("no route");
            let local = client.local_addr().unwrap();
            let (mut conn, second) = after_retry(address, &client).await;

            let rebound = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no second socket");
            rebound.connect(address).await.expect("no route");
            rebound.send(&second).await.expect("the Initial did not go out");

            let mut refusal = reply(&rebound).await.expect("an invalid Retry token must be answered");
            assert!(refusal.len() < second.len(), "the refusal must not amplify");
            assert!(incoming.try_recv().is_err(), "a refused token keeps no connection");

            let header = InitialHeader::parse(&refusal).expect("the refusal is an Initial");
            let sent = InitialHeader::parse(&second).expect("the second Initial parses");
            assert_eq!(header.dcid, sent.scid, "the refusal goes to the client's own connection ID");

            // A real client reads it as a close with INVALID_TOKEN.
            let _ = conn.recv(&mut refusal, quiche::RecvInfo { from: address, to: local });
            let error = conn.peer_error().expect("the client did not take the refusal as a close");
            assert!(!error.is_app, "INVALID_TOKEN is a transport error");
            assert_eq!(error.error_code, 0x0b);
        });
    }

    /// An expired token, and one sent to a connection ID other than the
    /// Retry's, are refused the same way.
    #[test]
    fn a_retry_token_that_no_longer_validates_is_refused() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
        runtime.block_on(async {
            // A deadline of a millisecond makes every token expire at once.
            let (address, mut incoming) = quic_listener(QUICConfig { handshake_timeout: 0.001, ..QUICConfig::default() });
            let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
            client.connect(address).await.expect("no route");

            let (_, second) = after_retry(address, &client).await;
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            client.send(&second).await.expect("the Initial did not go out");

            let refusal = reply(&client).await.expect("an expired token must be answered");
            let header = InitialHeader::parse(&refusal).expect("the refusal is an Initial");
            let sent = InitialHeader::parse(&second).expect("the second Initial parses");
            let (_, payload) =
                InitialKeys::server(&sent.dcid).unwrap().open(&refusal, &header).expect("the refusal does not open with the server's Initial keys");
            assert_eq!(&payload[..2], &[0x1c, 0x0b], "a CONNECTION_CLOSE with INVALID_TOKEN");
            assert!(incoming.try_recv().is_err());
        });
    }

    /// §8.1.2 asks for the close only for an Initial that is otherwise
    /// valid: one that does not authenticate is dropped.
    #[test]
    fn an_initial_that_does_not_authenticate_is_not_answered() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
        runtime.block_on(async {
            let (address, _incoming) = quic_listener(QUICConfig { handshake_timeout: 10.0, ..QUICConfig::default() });
            let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
            client.connect(address).await.expect("no route");

            let (_, mut second) = after_retry(address, &client).await;
            let last = second.len() - 1;
            second[last] ^= 0xff;

            let rebound = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no second socket");
            rebound.connect(address).await.expect("no route");
            rebound.send(&second).await.expect("the Initial did not go out");
            assert_eq!(reply(&rebound).await, None, "an Initial that does not authenticate must go unanswered");
        });
    }

    /// §8.1.3: a token this server never issued — one from NEW_TOKEN, or
    /// from another server once at this address — is as good as none, and
    /// the client is sent a Retry.
    #[test]
    fn a_token_the_server_never_issued_is_answered_with_a_retry() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
        runtime.block_on(async {
            let (address, mut incoming) = quic_listener(QUICConfig { handshake_timeout: 10.0, ..QUICConfig::default() });
            let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
            client.connect(address).await.expect("no route");

            let foreign = b"a token from somewhere else entirely";
            assert!(!AddressTokens::is_retry_token(foreign));

            // `quiche` cannot be handed a token, so its Initial is opened and
            // sealed again with one, as a client holding one would send it.
            let (_, initial) = client_initial(address, client.local_addr().unwrap());
            let header = InitialHeader::parse(&initial).expect("the Initial parses");
            let keys = InitialKeys::client(&header.dcid).unwrap();
            let (pn, payload) = keys.open(&initial, &header).expect("the Initial opens");
            assert!(pn < 256, "a first Initial has a one-octet packet number");

            let mut rebuilt = vec![0xc0, 0, 0, 0, 1, header.dcid.len() as u8];
            rebuilt.extend_from_slice(&header.dcid);
            rebuilt.push(header.scid.len() as u8);
            rebuilt.extend_from_slice(&header.scid);
            rebuilt.push(foreign.len() as u8);
            rebuilt.extend_from_slice(foreign);
            rebuilt.extend_from_slice(&(0x4000 | (1 + payload.len() + InitialKeys::TAG_LEN) as u16).to_be_bytes());
            rebuilt.push(pn as u8);
            let sealed = keys.protect(&rebuilt, 1, pn, &payload).expect("the Initial did not seal");
            client.send(&sealed).await.expect("the Initial did not go out");

            let answer = reply(&client).await.expect("an unknown token must be answered");
            assert_eq!(long_type(&answer), 3, "the answer must be a Retry");
            assert!(incoming.try_recv().is_err());
        });
    }
}

mod early_data {
    //! RFC 8470 and RFC 9114 §10.9: a request that arrived in 0-RTT can be
    //! replayed by anyone who captured it, so a server that accepts early
    //! data has to let its handler see which requests did. Driven by a bare
    //! `quiche` client that resumes a session and sends its request before
    //! the handshake completes.

    use bytes::Bytes;

    use soyokaze::codecs::fields::HeaderField;
    use soyokaze::codecs::qpack;
    use soyokaze::versions::h3::Frame;
    use soyokaze::{Handler, Identity, Port, Request, Response, Server, ServerConfig, Version};

    /// Answers with whether the request said it arrived early.
    #[derive(Clone)]
    struct Early;

    impl Handler for Early {
        async fn on_request(&self, request: Request) -> Response {
            Response::new(200).with_header("x-early", request.security.early_data.to_string()).with_body(Bytes::from_static(b"ok"))
        }
    }

    fn server(early_data: bool, quic_retry: bool) -> (soyokaze::Cluster, std::net::SocketAddr) {
        let certificate = super::certificate();
        let server = Server::new(ServerConfig {
            versions: vec![Version::V3_0],
            identity: Some(Identity::new(vec![certificate.der], certificate.key)),
            address: std::net::IpAddr::from([127, 0, 0, 1]),
            tls: soyokaze::tls::TLSConfig { early_data, ..soyokaze::tls::TLSConfig::default() },
            quic_retry,
            ..ServerConfig::default()
        });

        let cluster = server.run(Early, &[Port::QUIC(0)], 1).expect("the QUIC port did not open");
        let address = cluster.address().expect("the cluster has no address");
        (cluster, address)
    }

    pub(super) fn config() -> quiche::Config {
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("no client config");
        config.set_application_protos(&[b"h3"]).expect("no ALPN");
        config.verify_peer(false);
        config.enable_early_data();
        config.set_max_idle_timeout(5_000);
        config.set_initial_max_data(1_000_000);
        config.set_initial_max_stream_data_bidi_local(1_000_000);
        config.set_initial_max_stream_data_uni(1_000_000);
        config.set_initial_max_streams_uni(16);
        config
    }

    /// The client's control stream: its type, then an empty SETTINGS, so the
    /// server keeps its QPACK encoder to the static table.
    pub(super) fn control() -> Vec<u8> {
        let mut stream = vec![0x00];
        stream.extend_from_slice(&Frame::Settings(Vec::new()).encode());
        stream
    }

    pub(super) fn request() -> Vec<u8> {
        let fields = [
            HeaderField::new(":method", "GET"),
            HeaderField::new(":scheme", "https"),
            HeaderField::new(":authority", "localhost"),
            HeaderField::new(":path", "/"),
        ];
        let block = qpack::Encoder::new().encode(0, &fields);
        Frame::Headers(block.into()).encode().to_vec()
    }

    /// The response head on `stream`, once it has arrived whole.
    pub(super) fn head(conn: &mut quiche::Connection, stream: u64, received: &mut Vec<u8>) -> Option<Vec<HeaderField>> {
        let mut buffer = [0u8; 4096];
        while let Ok((len, _)) = conn.stream_recv(stream, &mut buffer) {
            received.extend_from_slice(&buffer[..len]);
        }

        let (used, kind) = soyokaze::versions::quic::Varint::decode(received);
        let (sized, length) = soyokaze::versions::quic::Varint::decode(received.get(used..)?);
        let start = used + sized;
        if used == 0 || sized == 0 || received.len() < start + length as usize {
            return None;
        }
        assert_eq!(kind, 0x01, "a response starts with HEADERS");

        let (fields, _) = qpack::Decoder::new().decode(stream, &received[start..start + length as usize]).expect("the response head did not decode");
        Some(fields)
    }

    /// Exchanges packets until `done` holds, or panics after five seconds.
    pub(super) async fn drive(conn: &mut quiche::Connection, socket: &tokio::net::UdpSocket, mut done: impl FnMut(&mut quiche::Connection) -> bool) {
        let local = socket.local_addr().unwrap();
        let mut buffer = vec![0u8; 65535];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);

        loop {
            while let Ok((len, info)) = conn.send(&mut buffer) {
                socket.send_to(&buffer[..len], info.to).await.expect("a packet did not go out");
            }
            if done(conn) {
                return;
            }
            assert!(tokio::time::Instant::now() < deadline, "the exchange did not finish");
            let wait = conn.timeout().unwrap_or(std::time::Duration::from_millis(20)).min(std::time::Duration::from_millis(20));
            match tokio::time::timeout(wait, socket.recv_from(&mut buffer)).await {
                Ok(Ok((len, from))) => drop(conn.recv(&mut buffer[..len], quiche::RecvInfo { from, to: local })),
                _ => conn.on_timeout(),
            }
        }
    }

    fn early(fields: &[HeaderField]) -> Option<String> {
        fields.iter().find(|field| field.name == "x-early").map(|field| field.value.to_str().unwrap_or_default().to_owned())
    }

    /// A first connection, which leaves a session behind to resume.
    async fn session(server: std::net::SocketAddr) -> Vec<u8> {
        session_with(server, config()).await
    }

    async fn session_with(server: std::net::SocketAddr, mut config: quiche::Config) -> Vec<u8> {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
        let mut conn = quiche::connect(Some("localhost"), &quiche::ConnectionId::from_ref(&[0x21; 16]), socket.local_addr().unwrap(), server, &mut config)
            .expect("no client connection");

        drive(&mut conn, &socket, |conn| conn.is_established()).await;
        conn.stream_send(2, &control(), false).expect("no control stream");
        conn.stream_send(0, &request(), true).expect("no request");

        let mut received = Vec::new();
        let mut answered = None;
        drive(&mut conn, &socket, |conn| {
            answered = answered.take().or_else(|| head(conn, 0, &mut received));
            answered.is_some() && conn.session().is_some()
        })
        .await;

        assert_eq!(early(&answered.unwrap()).as_deref(), Some("false"), "a request after the handshake is not early");
        conn.session().expect("no session to resume").to_vec()
    }

    /// Resumes `session` and sends a request in 0-RTT, then another once the
    /// handshake has completed; returns what each said of itself, and
    /// whether the client was in early data when it sent the first.
    async fn resumed(server: std::net::SocketAddr, session: &[u8]) -> (bool, Option<String>, Option<String>) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
        let mut config = config();
        let mut conn = quiche::connect(Some("localhost"), &quiche::ConnectionId::from_ref(&[0x22; 16]), socket.local_addr().unwrap(), server, &mut config)
            .expect("no client connection");
        conn.set_session(session).expect("the session was refused");

        conn.stream_send(2, &control(), false).expect("no control stream in 0-RTT");
        conn.stream_send(0, &request(), true).expect("no request in 0-RTT");

        // The first flight: the ClientHello, and the request in 0-RTT
        // packets beside it.
        let mut buffer = vec![0u8; 65535];
        while let Ok((len, info)) = conn.send(&mut buffer) {
            socket.send_to(&buffer[..len], info.to).await.expect("a packet did not go out");
        }
        let sent_early = conn.is_in_early_data();

        let mut received = Vec::new();
        let mut first = None;
        drive(&mut conn, &socket, |conn| {
            first = first.take().or_else(|| head(conn, 0, &mut received));
            first.is_some() && conn.is_established()
        })
        .await;

        conn.stream_send(4, &request(), true).expect("no second request");
        let mut received = Vec::new();
        let mut second = None;
        drive(&mut conn, &socket, |conn| {
            second = second.take().or_else(|| head(conn, 4, &mut received));
            second.is_some()
        })
        .await;

        (sent_early, early(&first.unwrap()), early(&second.unwrap()))
    }

    /// With early data on, the request sent in 0-RTT says so, and the one
    /// sent after the handshake does not. Without a Retry, so that the 0-RTT
    /// packets reach the connection that takes them.
    #[test]
    fn a_request_that_arrived_in_0_rtt_says_so() {
        let (cluster, address) = server(true, false);
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");

        let (sent_early, first, second) = runtime.block_on(async {
            let session = session(address).await;
            resumed(address, &session).await
        });
        cluster.close(Some(1.0));

        assert!(sent_early, "the client must have sent its first request in 0-RTT for this test to mean anything");
        assert_eq!(first.as_deref(), Some("true"), "a request that arrived in 0-RTT must report early data");
        assert_eq!(second.as_deref(), Some("false"), "a request sent after the handshake must not");
    }

    /// The source connection IDs of the long-header packets in what
    /// `socket` receives within `wait`, none of which reaches `conn`: the
    /// server's flight is lost on its way.
    async fn lost_flight(socket: &tokio::net::UdpSocket, wait: std::time::Duration) -> std::collections::HashSet<Vec<u8>> {
        let mut buffer = vec![0u8; 65535];
        let mut ids = std::collections::HashSet::new();
        let deadline = tokio::time::Instant::now() + wait;

        while let Ok(Ok((len, _))) = tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await {
            if buffer[0] & 0x80 != 0
                && let Ok(header) = quiche::Header::from_slice(&mut buffer[..len], 16)
            {
                ids.insert(header.scid.to_vec());
            }
        }
        ids
    }

    /// RFC 9000 §7.2: until it hears from the server, a client sends to the
    /// connection ID it chose — 0-RTT packets, and an Initial it sends again
    /// when the server's flight is lost. Those must keep reaching the
    /// connection that accepted the early data, not start another: the ID
    /// stays routed until the handshake completes.
    #[test]
    fn a_client_that_has_not_heard_back_still_reaches_its_connection() {
        let (cluster, address) = server(true, false);
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");

        let ids = runtime.block_on(async {
            let session = session(address).await;
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
            let mut config = config();
            let mut conn = quiche::connect(Some("localhost"), &quiche::ConnectionId::from_ref(&[0x24; 16]), socket.local_addr().unwrap(), address, &mut config)
                .expect("no client connection");
            conn.set_session(&session).expect("the session was refused");
            conn.stream_send(2, &control(), false).expect("no control stream in 0-RTT");
            conn.stream_send(0, &request(), true).expect("no request in 0-RTT");

            let mut buffer = vec![0u8; 65535];
            while let Ok((len, info)) = conn.send(&mut buffer) {
                socket.send_to(&buffer[..len], info.to).await.expect("a packet did not go out");
            }
            let mut ids = lost_flight(&socket, std::time::Duration::from_millis(200)).await;

            // The client's probe timeout: it sends its Initial and 0-RTT
            // again, to the ID it chose.
            tokio::time::sleep(conn.timeout().unwrap_or_default()).await;
            conn.on_timeout();
            let mut resent = 0;
            while let Ok((len, info)) = conn.send(&mut buffer) {
                socket.send_to(&buffer[..len], info.to).await.expect("a packet did not go out");
                resent += 1;
            }
            assert!(resent > 0, "the client must have sent its flight again for this test to mean anything");

            ids.extend(lost_flight(&socket, std::time::Duration::from_millis(300)).await);
            ids
        });
        cluster.close(Some(1.0));

        assert_eq!(ids.len(), 1, "the server answered from {} connections: a resent Initial started another", ids.len());
    }

    /// A request sent after the handshake is not early, even when it leaves
    /// in the same datagram as the client's Finished — coalesced, while the
    /// server is still in early data until it reads the Finished.
    #[test]
    fn a_request_beside_the_finished_is_not_early() {
        let (cluster, address) = server(true, false);
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");

        let (coalesced, reported) = runtime.block_on(async {
            let session = session(address).await;
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
            let local = socket.local_addr().unwrap();
            let mut config = config();
            let mut conn =
                quiche::connect(Some("localhost"), &quiche::ConnectionId::from_ref(&[0x25; 16]), local, address, &mut config).expect("no client connection");
            conn.set_session(&session).expect("the session was refused");

            // Only the control stream goes in 0-RTT.
            conn.stream_send(2, &control(), false).expect("no control stream in 0-RTT");
            let mut buffer = vec![0u8; 65535];
            while let Ok((len, info)) = conn.send(&mut buffer) {
                socket.send_to(&buffer[..len], info.to).await.expect("a packet did not go out");
            }

            // The server's flight, taken in without answering.
            while !conn.is_established() {
                let (len, from) = tokio::time::timeout(std::time::Duration::from_secs(2), socket.recv_from(&mut buffer))
                    .await
                    .expect("no server flight")
                    .expect("no server flight");
                let _ = conn.recv(&mut buffer[..len], quiche::RecvInfo { from, to: local });
            }

            // The request, then the Finished and the request in one datagram.
            conn.stream_send(0, &request(), true).expect("no request");
            let (len, info) = conn.send(&mut buffer).expect("no Finished");
            let coalesced = soyokaze::versions::quic::InitialHeader::packets(&buffer[..len]).len() > 1;
            socket.send_to(&buffer[..len], info.to).await.expect("the datagram did not go out");

            let mut received = Vec::new();
            let mut answered = None;
            drive(&mut conn, &socket, |conn| {
                answered = answered.take().or_else(|| head(conn, 0, &mut received));
                answered.is_some()
            })
            .await;

            (coalesced, early(&answered.unwrap()))
        });
        cluster.close(Some(1.0));

        assert!(coalesced, "the Finished and the request must share a datagram for this test to mean anything");
        assert_eq!(reported.as_deref(), Some("false"), "a request sent in 1-RTT must not report early data");
    }

    /// RFC 9001 §9.2: 0-RTT may be replayed in whatever order suits whoever
    /// replays it. A ClientHello that takes several Initials, as one with a
    /// post-quantum key share does, can have its last one overtaken by the
    /// 0-RTT beside it, which the server then reads only once it has the
    /// keys; the request is no less early.
    #[test]
    fn a_0_rtt_request_ahead_of_the_end_of_the_client_hello_says_so() {
        let config = || {
            // Protocols no one speaks, to make the ClientHello long.
            let offers: Vec<Vec<u8>> = (0..7).map(|index| vec![b'a' + index; 200]).collect();
            let mut protocols: Vec<&[u8]> = vec![b"h3"];
            protocols.extend(offers.iter().map(Vec::as_slice));
            let mut config = config();
            config.set_application_protos(&protocols).expect("no ALPN");
            config
        };
        let (cluster, address) = server(true, false);
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");

        let (overtaken, reported) = runtime.block_on(async {
            let session = session_with(address, config()).await;
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
            let mut conn =
                quiche::connect(Some("localhost"), &quiche::ConnectionId::from_ref(&[0x26; 16]), socket.local_addr().unwrap(), address, &mut config())
                    .expect("no client connection");
            conn.set_session(&session).expect("the session was refused");
            conn.stream_send(2, &control(), false).expect("no control stream in 0-RTT");
            conn.stream_send(0, &request(), true).expect("no request in 0-RTT");

            let mut buffer = vec![0u8; 65535];
            let (mut datagrams, mut overtaken) = (0, false);
            while let Ok((len, info)) = conn.send(&mut buffer) {
                // Each datagram with its 0-RTT packets first.
                let mut packets = soyokaze::versions::quic::InitialHeader::packets(&buffer[..len]);
                overtaken |= datagrams > 0 && packets.iter().any(|(_, early)| *early) && packets.iter().any(|(_, early)| !*early);
                packets.sort_by_key(|(_, early)| !*early);
                let datagram: Vec<u8> = packets.into_iter().flat_map(|(range, _)| buffer[range].to_vec()).collect();
                socket.send_to(&datagram, info.to).await.expect("a packet did not go out");
                datagrams += 1;
            }

            let mut received = Vec::new();
            let mut answered = None;
            drive(&mut conn, &socket, |conn| {
                answered = answered.take().or_else(|| head(conn, 0, &mut received));
                answered.is_some()
            })
            .await;
            (overtaken, early(&answered.unwrap()))
        });
        cluster.close(Some(1.0));

        assert!(overtaken, "the 0-RTT must share a datagram with the end of the ClientHello for this test to mean anything");
        assert_eq!(reported.as_deref(), Some("true"), "a request that arrived in 0-RTT must report early data");
    }

    /// A Retry answers the client's first flight, 0-RTT packets and all,
    /// without keeping any of it (RFC 9000 §17.2.5). A client that then
    /// sends the request after the handshake — as `quiche` does — has
    /// nothing early about it, and the server must not say otherwise.
    #[test]
    fn a_request_resent_after_a_retry_is_not_early() {
        let (cluster, address) = server(true, true);
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");

        let (_, first, second) = runtime.block_on(async {
            let session = session(address).await;
            resumed(address, &session).await
        });
        cluster.close(Some(1.0));

        assert_eq!(first.as_deref(), Some("false"));
        assert_eq!(second.as_deref(), Some("false"));
    }

    /// With early data off — the default — 0-RTT is refused; the client
    /// sends the request again after the handshake, and nothing is early.
    #[test]
    fn without_early_data_nothing_arrives_early() {
        let (cluster, address) = server(false, false);
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");

        let (_, first, second) = runtime.block_on(async {
            let session = session(address).await;
            resumed(address, &session).await
        });
        cluster.close(Some(1.0));

        assert_eq!(first.as_deref(), Some("false"), "a server that refuses 0-RTT must not report early data");
        assert_eq!(second.as_deref(), Some("false"));
    }
}

mod acknowledgement_hold {
    //! `QUICConfig::ack_hold`: a server holds the acknowledgement of a
    //! request for its response, so the two leave in one datagram.

    use bytes::Bytes;

    use super::early_data::{config, control, drive, head, request};
    use soyokaze::types::Limits;
    use soyokaze::versions::negotiation::ALPNCheckedApplication;
    use soyokaze::versions::quic::{QUICApplication, QUICConfig, QUICConnection, QUICHandshake, QUICOutcome};
    use soyokaze::{Handler, Identity, Port, Request, Response, Server, ServerConfig, Version};

    #[test]
    fn the_hold_is_on_by_default_and_capped_well_inside_max_ack_delay() {
        assert!(Limits::default().quic_ack_hold > 0.0);
        assert_eq!(QUICConfig::default().ack_hold, Limits::default().quic_ack_hold);
        assert_eq!(QUICConfig { ack_hold: 0.0, ..QUICConfig::default() }.ack_hold(), None, "zero sends at once");
        assert_eq!(QUICConfig { ack_hold: 60.0, ..QUICConfig::default() }.ack_hold(), Some(QUICConfig::MAX_ACK_HOLD));
        assert!(QUICConfig::MAX_ACK_HOLD < std::time::Duration::from_millis(25), "RFC 9000 §18.2: the max_ack_delay quiche advertises is 25 ms");
    }

    /// Counts what is asked of it, to see what the ALPN check passes on.
    #[derive(Default)]
    struct Counting {
        early: usize,
        awaiting: usize,
    }

    impl QUICApplication for Counting {
        fn on_conn_established(&mut self, _qconn: &mut QUICConnection, _handshake: &QUICHandshake) -> QUICOutcome<()> {
            Ok(())
        }

        fn should_act(&self) -> bool {
            true
        }

        async fn wait_for_data(&mut self, _qconn: &mut QUICConnection) -> QUICOutcome<()> {
            std::future::pending().await
        }

        fn process_reads(&mut self, _qconn: &mut QUICConnection) -> QUICOutcome<()> {
            Ok(())
        }

        fn process_writes(&mut self, _qconn: &mut QUICConnection) -> QUICOutcome<()> {
            Ok(())
        }

        fn early_data_arrived(&mut self, streams: &[u64]) {
            self.early += streams.len();
        }

        fn awaiting_answer(&mut self) -> bool {
            self.awaiting += 1;
            true
        }
    }

    /// Every server application is wrapped in the ALPN check, so whatever it
    /// does not pass on, the application never hears.
    #[test]
    fn the_alpn_check_passes_every_call_on() {
        let mut application = ALPNCheckedApplication::new(vec![Version::V3_0], Version::V3_0, Counting::default());

        application.early_data_arrived(&[0]);
        assert!(application.awaiting_answer());

        assert_eq!((application.worker.early, application.worker.awaiting), (1, 1));
    }

    #[derive(Clone)]
    struct Quick;

    impl Handler for Quick {
        async fn on_request(&self, _request: Request) -> Response {
            Response::new(200).with_body(Bytes::from_static(b"ok"))
        }
    }

    /// Datagrams the server sends per request over 40 requests in turn,
    /// with `hold` seconds of hold.
    fn datagrams_per_request(hold: f64) -> f64 {
        const REQUESTS: u64 = 40;

        let certificate = super::certificate();
        let server = Server::new(ServerConfig {
            versions: vec![Version::V3_0],
            identity: Some(Identity::new(vec![certificate.der], certificate.key)),
            address: std::net::IpAddr::from([127, 0, 0, 1]),
            quic_retry: false,
            limits: soyokaze::ServerLimits { message: Limits { quic_ack_hold: hold, ..Limits::default() }, ..soyokaze::ServerLimits::default() },
            ..ServerConfig::default()
        });
        let cluster = server.run(Quick, &[Port::QUIC(0)], 1).expect("the QUIC port did not open");
        let address = cluster.address().expect("the cluster has no address");

        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
        let received = runtime.block_on(async {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
            let local = socket.local_addr().unwrap();
            let mut config = config();
            let mut conn =
                quiche::connect(Some("localhost"), &quiche::ConnectionId::from_ref(&[0x31; 16]), local, address, &mut config).expect("no client connection");

            drive(&mut conn, &socket, |conn| conn.is_established()).await;
            conn.stream_send(2, &control(), false).expect("no control stream");
            let mut buffer = vec![0u8; 65535];
            let mut received = 0u64;

            for index in 0..REQUESTS {
                let stream = index * 4;
                conn.stream_send(stream, &request(), true).expect("no request");
                let mut response = Vec::new();

                loop {
                    while let Ok((len, info)) = conn.send(&mut buffer) {
                        socket.send_to(&buffer[..len], info.to).await.expect("a packet did not go out");
                    }
                    if head(&mut conn, stream, &mut response).is_some() {
                        break;
                    }
                    match tokio::time::timeout(std::time::Duration::from_millis(50), socket.recv_from(&mut buffer)).await {
                        Ok(Ok((len, from))) => {
                            received += 1;
                            let _ = conn.recv(&mut buffer[..len], quiche::RecvInfo { from, to: local });
                        }
                        _ => conn.on_timeout(),
                    }
                }

                // Whatever else the server sends about this request arrives
                // before the next one goes out.
                while let Ok(Ok((len, from))) = tokio::time::timeout(std::time::Duration::from_millis(20), socket.recv_from(&mut buffer)).await {
                    received += 1;
                    let _ = conn.recv(&mut buffer[..len], quiche::RecvInfo { from, to: local });
                }
            }

            received
        });

        cluster.close(Some(1.0));
        received as f64 / REQUESTS as f64
    }

    /// Without a hold, the acknowledgement of a request leaves before the
    /// response, in a datagram of its own; with one, they share a datagram.
    #[test]
    fn a_held_acknowledgement_leaves_with_the_response() {
        let unheld = datagrams_per_request(0.0);
        let held = datagrams_per_request(0.005);

        assert!(unheld >= 1.8, "without a hold every request costs an acknowledgement and a response ({unheld:.2} per request)");
        assert!(held <= 1.3, "with a hold the acknowledgement rides with the response ({held:.2} per request)");
    }
}

mod udp_batching {
    //! `UDPBatching`: a run of packets sent in one call must arrive as the
    //! separate datagrams it stands for, and datagrams the kernel joined on
    //! arrival must be split back into them.

    use soyokaze::versions::quic::UDPBatching;

    /// Six datagrams: five of 100 octets and a last of 40, each filled with
    /// its own index so a mix-up shows.
    fn run() -> Vec<u8> {
        let mut data = Vec::new();
        for index in 0..5u8 {
            data.extend(std::iter::repeat_n(index, 100));
        }
        data.extend(std::iter::repeat_n(5u8, 40));
        data
    }

    /// Everything that arrives within half a second, split as the receiver
    /// reports it was joined.
    async fn arrivals(batching: &UDPBatching, socket: &tokio::net::UdpSocket) -> Vec<Vec<u8>> {
        let mut buffer = vec![0u8; 65535];
        let mut datagrams = Vec::new();

        while let Ok(Ok((len, _, segment))) = tokio::time::timeout(std::time::Duration::from_millis(500), batching.receive(socket, &mut buffer)).await {
            datagrams.extend(buffer[..len].chunks(segment).map(<[u8]>::to_vec));
            if datagrams.len() >= 6 {
                break;
            }
        }
        datagrams
    }

    fn check(datagrams: &[Vec<u8>]) {
        assert_eq!(datagrams.len(), 6, "a run of six must arrive as six datagrams");
        for (index, datagram) in datagrams.iter().enumerate() {
            assert_eq!(datagram.len(), if index == 5 { 40 } else { 100 });
            assert!(datagram.iter().all(|octet| usize::from(*octet) == index), "datagram {index} holds another's octets");
        }
    }

    #[test]
    fn a_run_arrives_as_the_datagrams_it_stands_for() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
        runtime.block_on(async {
            for coalesce in [false, true] {
                let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no socket");
                let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no socket");
                let sending = UDPBatching::enable(&sender);
                let receiving = if coalesce { UDPBatching::enable(&receiver) } else { UDPBatching::none() };

                if cfg!(target_os = "linux") {
                    assert!(sending.segmentation(), "a Linux kernel from 4.18 on segments");
                    assert_eq!(receiving.coalescing(), coalesce);
                } else {
                    assert!(!sending.segmentation() && !receiving.coalescing(), "only Linux batches");
                }

                sending.send(&sender, &run(), 100, Some(receiver.local_addr().unwrap())).await.expect("the run did not go out");
                check(&arrivals(&receiving, &receiver).await);
            }

            // A connected socket sends to its peer.
            let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no socket");
            let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no socket");
            sender.connect(receiver.local_addr().unwrap()).await.expect("no route");
            let sending = UDPBatching::enable(&sender);
            sending.send(&sender, &run(), 100, None).await.expect("the run did not go out");
            check(&arrivals(&UDPBatching::none(), &receiver).await);
        });
    }

    /// RFC 9000 §9 has a client discard an answer from an address it did not
    /// send to, so a wildcard socket says where a datagram was sent, and
    /// sends from where it is told, segmented runs included.
    #[test]
    fn a_wildcard_socket_answers_from_where_it_was_reached() {
        let Some(address) = super::other_address() else {
            return;
        };

        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
        runtime.block_on(async {
            let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no socket");
            let server = tokio::net::UdpSocket::bind("0.0.0.0:0").await.expect("no socket");
            let batching = UDPBatching::enable(&server);
            assert!(batching.addressed());
            let reached = std::net::SocketAddr::new(address, server.local_addr().unwrap().port());

            client.send_to(b"hello", reached).await.expect("nothing went out");
            let mut buffer = vec![0u8; 65535];
            let arrival = batching.receive_to(&server, &mut buffer).await.expect("nothing arrived");
            assert_eq!((arrival.len, arrival.from, arrival.to), (5, client.local_addr().unwrap(), Some(address)));

            batching.send_from(&server, &run(), 100, Some(arrival.from), arrival.to).await.expect("the run did not go out");
            for _ in 0..6 {
                let (_, from) = tokio::time::timeout(std::time::Duration::from_secs(1), client.recv_from(&mut buffer))
                    .await
                    .expect("a datagram is missing")
                    .expect("no datagram");
                assert_eq!(from, reached);
            }

            batching.try_send_from(&server, b"one", arrival.from, arrival.to).expect("the datagram did not go out");
            assert_eq!(client.recv_from(&mut buffer).await.expect("no datagram"), (3, reached));
        });

        // A socket bound to one address has nothing to report or to pick.
        runtime.block_on(async {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no socket");
            assert!(!UDPBatching::enable(&socket).addressed());
        });
    }

    /// One peer nothing can be sent to does not cost the rest segmentation:
    /// Linux refuses port 0 with the error it refuses segmentation with.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_address_that_takes_nothing_does_not_turn_segmentation_off() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
        runtime.block_on(async {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no socket");
            let batching = UDPBatching::enable(&socket);
            assert!(batching.segmentation());
            assert!(batching.send(&socket, &run(), 100, Some(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))).await.is_err());
            assert!(batching.segmentation());
        });
    }

    /// RFC 9000 §14: the Don't Fragment bit MUST be set if possible, which it
    /// is on Linux and Apple's systems.
    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    #[test]
    fn an_endpoints_socket_does_not_fragment() {
        use std::os::fd::AsRawFd;

        #[cfg(target_os = "linux")]
        let (v4, v6) = ((libc::IP_MTU_DISCOVER, libc::IP_PMTUDISC_PROBE), (libc::IPV6_MTU_DISCOVER, libc::IPV6_PMTUDISC_PROBE));
        #[cfg(target_vendor = "apple")]
        let (v4, v6) = ((libc::IP_DONTFRAG, 1), (libc::IPV6_DONTFRAG, 1));

        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
        runtime.block_on(async {
            for (address, level, (option, wanted)) in [("127.0.0.1:0", libc::IPPROTO_IP, v4), ("[::1]:0", libc::IPPROTO_IPV6, v6)] {
                let Ok(socket) = tokio::net::UdpSocket::bind(address).await else {
                    continue;
                };
                UDPBatching::enable(&socket);

                let mut value = 0i32;
                let mut length = std::mem::size_of::<i32>() as libc::socklen_t;
                // SAFETY: `value` and `length` live for the call, sized as
                // passed, and the descriptor is the open socket's own.
                let read = unsafe { libc::getsockopt(socket.as_raw_fd(), level, option, (&mut value as *mut i32).cast(), &mut length) };
                assert_eq!((read, value), (0, wanted), "{address}");
            }
        });
    }

    mod runs {
        //! `UDPRun` gathers only what one segmented send may carry. Linux
        //! `udp(7)`, `UDP_SEGMENT`: every datagram of the send is the
        //! segment size but the last, which may be shorter, all go to one
        //! address, and there are at most `UDP_MAX_SEGMENTS` (64) of them —
        //! a kernel refuses more with `EINVAL`.

        use std::net::SocketAddr;

        use soyokaze::versions::quic::{UDPBatching, UDPRun};

        fn address(port: u16) -> SocketAddr {
            SocketAddr::from(([127, 0, 0, 1], port))
        }

        #[test]
        fn equal_packets_to_one_address_join_up_to_the_limit() {
            let mut run = UDPRun::new(3);
            assert!(run.is_empty() && !run.full());

            for _ in 0..3 {
                assert!(run.try_push(100, address(1)));
            }
            assert!(run.full(), "three of three");
            assert!(!run.try_push(100, address(1)), "a fourth packet is past the limit");
            assert_eq!((run.len, run.segment, run.count, run.to), (300, 100, 3, Some(address(1))));

            run.clear();
            assert!(run.is_empty() && run.limit == 3);
        }

        #[test]
        fn a_shorter_packet_ends_the_run_and_a_longer_one_cannot_join() {
            let mut run = UDPRun::new(10);
            assert!(run.try_push(100, address(1)));
            assert!(!run.try_push(101, address(1)), "only the last datagram may differ, and only by being shorter");
            assert!(run.try_push(40, address(1)));
            assert!(run.full(), "nothing may follow a shorter datagram");
            assert!(!run.try_push(40, address(1)));
        }

        #[test]
        fn a_packet_to_another_address_cannot_join() {
            let mut run = UDPRun::new(10);
            assert!(run.try_push(100, address(1)));
            assert!(!run.try_push(100, address(2)));
        }

        #[test]
        fn a_run_holds_at_least_one_packet() {
            let mut run = UDPRun::new(0);
            assert!(run.try_push(100, address(1)));
            assert!(run.full());
        }

        #[test]
        fn the_endpoint_limit_is_one_the_kernel_takes() {
            assert!((1..=64).contains(&UDPBatching::MAX_SEGMENTS));
        }

        /// Gathers `packets` the way an endpoint flushes — a packet that
        /// cannot join sends the run and starts the next, a full run is sent
        /// at once — and checks every run sent against `udp(7)`, and that
        /// every packet went out once, in order.
        #[test]
        fn every_run_gathered_is_one_segmented_send() {
            let mut seed = 0x2545_f491_4f6c_dd1du64;
            let mut next = |bound: u64| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed % bound
            };

            for limit in [1, 2, 10, 64] {
                let packets: Vec<(usize, SocketAddr)> = (0..5000)
                    .map(|_| {
                        // Mostly full packets, as a busy connection sends,
                        // with small ones and a second address mixed in.
                        let len = match next(4) {
                            0 => 1 + next(60) as usize,
                            _ => 1200 + next(2) as usize,
                        };
                        (len, address(1 + next(8).min(1) as u16))
                    })
                    .collect();

                let mut sent: Vec<Vec<(usize, SocketAddr)>> = Vec::new();
                let mut gathered: Vec<(usize, SocketAddr)> = Vec::new();
                let mut run = UDPRun::new(limit);

                for &(len, to) in &packets {
                    if !run.try_push(len, to) {
                        sent.push(std::mem::take(&mut gathered));
                        run.clear();
                        assert!(run.try_push(len, to), "an empty run takes any packet");
                    }
                    gathered.push((len, to));
                    assert_eq!(run.len, gathered.iter().map(|(len, _)| len).sum::<usize>());

                    if run.full() {
                        sent.push(std::mem::take(&mut gathered));
                        run.clear();
                    }
                }
                sent.push(gathered);
                sent.retain(|run| !run.is_empty());

                for run in &sent {
                    assert!(run.len() <= limit, "a run holds at most {limit} datagrams");
                    let (segment, to) = run[0];
                    let (last, body) = run.split_last().unwrap();
                    assert!(run.iter().all(|(_, address)| *address == to), "a run goes to one address");
                    assert!(body.iter().all(|(len, _)| *len == segment), "all but the last are the segment size");
                    assert!(last.0 <= segment, "the last may only be shorter");
                }

                assert_eq!(sent.concat(), packets, "every packet goes out once, in order");
            }
        }
    }
}

/// A connection ID the peer retired is remembered, so a packet still on its
/// way to it is dropped rather than answered with a Stateless Reset that
/// could close the live connection (RFC 9000 §10.3.1 lets a peer check the
/// tokens of retired IDs too, and `quiche` checks its first one).
#[test]
fn a_retired_connection_id_is_remembered_and_removed_ones_are_not() {
    let routes = soyokaze::versions::quic::QUICRoutes::default();
    let (sender, _receiver) = tokio::sync::mpsc::channel(1);

    assert!(routes.insert(b"retired", &sender) && routes.insert(b"removed", &sender));
    routes.retire(b"retired");
    routes.remove(b"removed");

    assert!(routes.get(b"retired").is_none(), "a retired ID is no longer routed");
    assert!(routes.retired(b"retired"));
    assert!(!routes.retired(b"removed"), "a connection that ended is not remembered: resetting it is what resets are for");
    assert!(soyokaze::versions::quic::QUICRoutes::RETIRED_FOR < std::time::Duration::from_secs(60));
}

/// RFC 9000 §7.3: after a Retry the server states the connection ID the
/// client first addressed (up to 20 octets, §17.2: at least 8 for an Initial)
/// and the one it sent the Retry from, beside its own transport parameters.
/// `quiche` encodes them into a buffer of fixed size, so a configuration
/// that sets too much makes a server unable to accept the connection of a
/// client that is asked to retry, whatever its other parameters are.
#[test]
fn a_server_accepts_a_retried_connection_for_every_original_connection_id_length() {
    let certificate = certificate();
    let tls = QUICServerTLS {
        identity: Identity::new(vec![certificate.der], certificate.key),
        ech: None,
        tls: soyokaze::tls::TLSConfig::default(),
        tickets: None,
        client_auth: None,
        identities: None,
    };

    // What `Server` configures, with the largest values it can be given.
    let limits = Limits::default();
    let settings = QUICConfig {
        max_streams_bidi: Some(u64::from(u32::MAX)),
        idle_timeout: 3600.0,
        dgram_queue: limits.max_queued_datagrams as usize,
        max_data: u64::MAX,
        max_stream_data: u64::MAX,
        max_udp_payload: usize::MAX,
        active_connection_id_limit: u64::MAX,
        ..QUICConfig::default()
    };
    let resets = soyokaze::versions::quic::StatelessResets::new().expect("no reset key");

    let peer: std::net::SocketAddr = "192.0.2.1:4433".parse().unwrap();
    let local: std::net::SocketAddr = "192.0.2.2:443".parse().unwrap();

    for len in 8..=20 {
        let mut config = settings.quiche(tls.context().expect("no TLS context")).expect("no quiche configuration");
        let scid = resets.issue().expect("no connection ID");
        config.set_stateless_reset_token(Some(resets.token(&scid).expect("no token")));
        let retry_scid = resets.issue().expect("no connection ID");

        let original = vec![0xa5; len];
        let ids = quiche::RetryConnectionIds {
            original_destination_cid: &quiche::ConnectionId::from_ref(&original),
            retry_source_cid: &quiche::ConnectionId::from_ref(&retry_scid),
        };
        let accepted: Result<quiche::Connection, quiche::Error> =
            quiche::accept_with_retry(&quiche::ConnectionId::from_ref(&scid), ids, local, peer, &mut config);

        assert!(accepted.is_ok(), "a Retry'd connection whose original destination ID is {len} octets was refused: {:?}", accepted.err());
    }
}

/// Encodes a QUIC variable-length integer (RFC 9000 §16).
fn varint(out: &mut Vec<u8>, value: u64) {
    soyokaze::versions::quic::Varint::encode(out, value);
}

/// A client Initial carrying PING and padding, protected with the client's
/// Initial keys for `dcid` (RFC 9001 §5.2), numbered `pn` and `payload`
/// octets of plaintext long.
fn ping_initial(dcid: &[u8], scid: &[u8], pn: u8, payload: usize) -> Vec<u8> {
    use soyokaze::versions::quic::InitialKeys;

    let mut frames = vec![0x01];
    frames.resize(payload, 0);

    let mut header = vec![0xc0];
    header.extend_from_slice(&1u32.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(dcid);
    header.push(scid.len() as u8);
    header.extend_from_slice(scid);
    varint(&mut header, 0);
    header.extend_from_slice(&(0x4000 | (1 + frames.len() + InitialKeys::TAG_LEN) as u16).to_be_bytes());
    header.push(pn);

    InitialKeys::client(dcid).expect("no keys").protect(&header, 1, u64::from(pn), &frames).expect("the Initial was not protected")
}

/// The Largest Acknowledged of the first ACK frame in the server Initial
/// that opens `datagram`, if it carries one (RFC 9000 §19.3).
fn acknowledged(datagram: &[u8], dcid: &[u8]) -> Option<u64> {
    use soyokaze::versions::quic::{InitialHeader, InitialKeys, Varint};

    let header = InitialHeader::parse(datagram)?;
    let (_, payload) = InitialKeys::server(dcid).ok()?.open(datagram, &header).ok()?;

    let mut at = 0;
    while at < payload.len() {
        let (used, kind) = Varint::decode(&payload[at..]);
        at += used;
        match kind {
            0x00 | 0x01 => {}
            0x02 | 0x03 => return Some(Varint::decode(&payload[at..]).1),
            0x06 => {
                let (used, _) = Varint::decode(&payload[at..]);
                at += used;
                let (used, length) = Varint::decode(&payload[at..]);
                at += used + length as usize;
            }
            _ => return None,
        }
    }
    None
}

/// Every datagram `socket` receives until it has been quiet for a while.
async fn drain(socket: &tokio::net::UdpSocket) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    while let Some(datagram) = reply(socket).await {
        all.push(datagram);
    }
    all
}

/// RFC 9000 §14.1: a server MUST discard an Initial packet carried in a UDP
/// datagram with a payload smaller than 1200 octets — one for a connection
/// it already holds included. The same packet padded to 1200 octets is
/// processed, and acknowledged at once (§13.2.1).
#[test]
fn a_short_initial_for_a_connection_in_progress_is_discarded() {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async {
        let (address, mut incoming) = quic_listener(QUICConfig { address_validation: false, handshake_timeout: 30.0, ..QUICConfig::default() });
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
        client.connect(address).await.expect("no route");

        let (_conn, initial) = client_initial(address, client.local_addr().unwrap());
        let header = soyokaze::versions::quic::InitialHeader::parse(&initial).expect("not an Initial");
        client.send(&initial).await.expect("the Initial did not go out");
        incoming.recv().await.expect("the connection was not accepted").start(Idle::default());

        let flight = drain(&client).await;
        assert!(!flight.is_empty(), "the server did not answer the first Initial");

        let short = ping_initial(&header.dcid, &header.scid, 5, 64);
        assert!(short.len() < 1200);
        client.send(&short).await.expect("the probe did not go out");
        let answers = drain(&client).await;
        assert!(
            answers.iter().all(|datagram| acknowledged(datagram, &header.dcid).is_none_or(|largest| largest < 5)),
            "an Initial in a datagram under 1200 octets was processed"
        );

        let padded = ping_initial(&header.dcid, &header.scid, 6, 1200);
        assert!(padded.len() >= 1200);
        client.send(&padded).await.expect("the probe did not go out");
        let answers = drain(&client).await;
        assert!(answers.iter().any(|datagram| acknowledged(datagram, &header.dcid) == Some(6)), "the same Initial at 1200 octets was not acknowledged");
    });
}

/// Which packets of a datagram are Initials is read from version 1 long
/// headers, coalesced ones included (RFC 9000 §12.2, §17.2.2).
#[test]
fn an_initial_is_found_wherever_it_is_coalesced() {
    use soyokaze::versions::quic::InitialHeader;

    let initial = ping_initial(&[1; 8], &[2; 8], 0, 32);
    assert!(InitialHeader::carried(&initial));

    // A Handshake packet (type 2) ahead of the Initial.
    let mut handshake = vec![0xe0];
    handshake.extend_from_slice(&1u32.to_be_bytes());
    handshake.extend_from_slice(&[8, 1, 1, 1, 1, 1, 1, 1, 1, 8, 2, 2, 2, 2, 2, 2, 2, 2]);
    varint(&mut handshake, 20);
    handshake.resize(handshake.len() + 20, 0);
    assert!(!InitialHeader::carried(&handshake));

    let coalesced = [handshake.clone(), initial.clone()].concat();
    assert!(InitialHeader::carried(&coalesced));

    // A short header, and another version, say nothing.
    assert!(!InitialHeader::carried(&[0x40, 1, 2, 3]));
    let mut other = initial.clone();
    other[1..5].copy_from_slice(&0x6b33_43cfu32.to_be_bytes());
    assert!(!InitialHeader::carried(&other));
}

/// RFC 9001 §8.1: QUIC requires the handshake to settle on an application
/// protocol by ALPN; one that settles on none is refused rather than taken
/// for HTTP/1.x, which does not run over QUIC, and so is a selection of a
/// version that does not.
#[test]
fn a_quic_handshake_settles_only_on_a_version_over_quic() {
    use soyokaze::versions::quic::QUICNegotiated;

    let negotiated = |alpn: &[u8], versions: &[Version]| QUICNegotiated { alpn: alpn.to_vec(), version: 1, peer_certificate: None }.negotiated(versions);

    assert_eq!(negotiated(b"h3", &[Version::V3_0]).ok(), Some(Version::V3_0));
    assert!(negotiated(b"", &[Version::V3_0, Version::V1_1]).is_err(), "no ALPN fell back to HTTP/1.1");
    assert!(negotiated(b"", &[Version::V3_0]).is_err());
    assert!(negotiated(b"h2", &[Version::V2_0, Version::V3_0]).is_err(), "HTTP/2 does not run over QUIC");
    assert!(negotiated(b"http/1.1", &[Version::V1_1]).is_err(), "HTTP/1.1 does not run over QUIC");
    assert!(negotiated(b"h3", &[Version::V1_1]).is_err(), "a version not offered was taken");
}

/// RFC 9000 §4.6: an endpoint that has used up the streams its peer allows
/// waits for MAX_STREAMS; a write on a stream past the limit is held back,
/// not a failure of the connection.
#[test]
fn a_stream_past_the_peers_limit_is_blocked_not_failed() {
    use soyokaze::versions::quic::{QUICTransport, StreamWrite};

    let local: std::net::SocketAddr = "127.0.0.1:50000".parse().unwrap();
    let peer: std::net::SocketAddr = "127.0.0.1:50001".parse().unwrap();
    // Before the handshake the peer has allowed no stream at all.
    let (mut conn, _) = client_initial(peer, local);

    assert_eq!(QUICTransport::send(&mut conn, 0, b"request", false).ok(), Some(StreamWrite::Blocked));
    assert_eq!(QUICTransport::send(&mut conn, 2, b"\x00", false).ok(), Some(StreamWrite::Blocked));
}

/// RFC 9000 §18.2: max_udp_payload_size below 1200 is invalid, and
/// active_connection_id_limit below 2 is; a configuration asking for less
/// is held to the least that is valid.
#[test]
fn quic_transport_parameters_are_held_to_valid_values() {
    let config = QUICConfig { max_udp_payload: 100, ..QUICConfig::default() };
    assert_eq!(config.udp_payload(), 1200);
    let config = QUICConfig { max_udp_payload: 1500, ..QUICConfig::default() };
    assert_eq!(config.udp_payload(), 1500);

    let defaults = QUICConfig::default();
    assert_eq!(defaults.udp_payload(), QUICConfig::MAX_UDP_PAYLOAD);
    assert_eq!(defaults.max_data, QUICConfig::MAX_DATA);
    assert_eq!(defaults.max_stream_data, QUICConfig::MAX_STREAM_DATA);
    assert!(defaults.active_connection_id_limit >= 2);
}

/// A listener remembers retired connection IDs for as long, and as many,
/// as it is configured to.
#[test]
fn retired_connection_ids_are_remembered_as_configured() {
    use soyokaze::versions::quic::QUICRoutes;

    let (sender, _receiver) = tokio::sync::mpsc::channel(1);

    let forgetful = QUICRoutes::new(std::time::Duration::ZERO, 16);
    assert!(forgetful.insert(b"a", &sender));
    forgetful.retire(b"a");
    assert!(!forgetful.retired(b"a"), "remembered past a zero retention");

    let small = QUICRoutes::new(std::time::Duration::from_secs(60), 1);
    assert!(small.insert(b"a", &sender) && small.insert(b"b", &sender));
    small.retire(b"a");
    small.retire(b"b");
    assert!(small.retired(b"b"));
    assert!(!small.retired(b"a"), "more were remembered than allowed");
}

/// A datagram is handed to the connection its ID is routed to, and to no
/// other; an ID routed nowhere is reported as such.
#[test]
fn a_datagram_is_delivered_by_its_connection_id() {
    use soyokaze::versions::quic::{QUICDatagram, QUICRoutes};

    let routes = QUICRoutes::default();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(4);
    assert!(routes.insert(b"routed", &sender));

    let address: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
    let datagram = || QUICDatagram { data: b"octets".to_vec(), from: address, to: address };

    assert!(routes.deliver(b"routed", datagram));
    assert_eq!(receiver.try_recv().map(|datagram| datagram.data).ok().as_deref(), Some(&b"octets"[..]));
    assert!(!routes.deliver(b"elsewhere", || panic!("a datagram for no connection was built")));
}

mod path_mtu {
    //! RFC 9000 §14.2: an endpoint finds out what a path carries by probing
    //! it, and until then sends nothing larger than 1200 octets, which every
    //! QUIC path carries. RFC 8899 §4.3: it notices when the path carries
    //! less than it did.

    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use bytes::Bytes;
    use soyokaze::types::{Body, ConnectionID, Message, Method, Port, Version};
    use soyokaze::versions::quic::QUICConfig;
    use soyokaze::{Client, ClientConfig, Handler, Identity, Request, Response, Server, ServerConfig};

    const BODY: usize = 400_000;

    #[derive(Clone)]
    struct Large;

    impl Handler for Large {
        async fn on_request(&self, _request: Request) -> Response {
            Response::new(200).with_body(Bytes::from(vec![7u8; BODY]))
        }
    }

    /// A path between a client and a server that drops UDP payloads longer
    /// than it carries, as a router does when they may not be fragmented.
    #[derive(Clone)]
    struct Path {
        carries: Arc<AtomicUsize>,
        largest: Arc<AtomicUsize>,
        /// Set to have the client appear at another address.
        rebind: Arc<AtomicBool>,
    }

    impl Path {
        /// The path, and the port the client dials to go through it.
        async fn to(server: std::net::SocketAddr, carries: usize) -> (Self, u16) {
            let path = Self { carries: Arc::new(AtomicUsize::new(carries)), largest: Arc::default(), rebind: Arc::default() };
            let front = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no socket");
            let port = front.local_addr().unwrap().port();
            tokio::spawn(path.clone().run(front, server));
            (path, port)
        }

        async fn behind(server: std::net::SocketAddr) -> tokio::net::UdpSocket {
            let back = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no socket");
            back.connect(server).await.expect("no route");
            back
        }

        async fn run(self, front: tokio::net::UdpSocket, server: std::net::SocketAddr) {
            let mut back = Self::behind(server).await;
            let mut client = None;
            let (mut out, mut home) = (vec![0u8; 65535], vec![0u8; 65535]);

            loop {
                tokio::select! {
                    Ok((len, from)) = front.recv_from(&mut out) => {
                        client = Some(from);
                        if self.rebind.swap(false, Ordering::Relaxed) {
                            back = Self::behind(server).await;
                        }
                        if len <= self.carries.load(Ordering::Relaxed) {
                            let _ = back.send(&out[..len]).await;
                        }
                    }
                    Ok(len) = back.recv(&mut home) => {
                        if len <= self.carries.load(Ordering::Relaxed) && let Some(client) = client {
                            self.largest.fetch_max(len, Ordering::Relaxed);
                            let _ = front.send_to(&home[..len], client).await;
                        }
                    }
                }
            }
        }
    }

    /// How many octets of a large body come back over `path` for each change
    /// made to it, one exchange after another on one connection.
    async fn exchanges(carries: usize, changes: &[&dyn Fn(&Path)]) -> usize {
        let certificate = super::certificate();
        let server = Server::new(ServerConfig {
            versions: vec![Version::V3_0],
            identity: Some(Identity::new(vec![certificate.der.clone()], certificate.key)),
            ..ServerConfig::default()
        });
        let handle = server.serve(Large, &[Port::QUIC(0)]).await.expect("the QUIC port did not bind");
        let (path, port) = Path::to(handle.address().unwrap(), carries).await;

        let client = Client::new(ClientConfig { versions: vec![Version::V3_0], roots: Some(vec![certificate.der]), ..ClientConfig::default() });
        let mut connection = client.connect_quic("localhost", port, ConnectionID(Bytes::from_static(b"path")), "localhost").await.expect("no connection");

        for change in changes {
            change(&path);
            let exchange = async {
                let mut response = client.request(&mut connection, Message::request(Method::GET, "/", Version::V3_0)).await.expect("no response");
                response.collect_body(BODY as u64).await.expect("the body was cut off");
                response.body.as_ref().and_then(Body::inline).map_or(0, |body| body.len())
            };
            let read = tokio::time::timeout(Duration::from_secs(20), exchange).await.expect("the path swallowed the response");
            assert_eq!(read, BODY);
        }

        handle.close(Some(0.1)).await;
        path.largest.load(Ordering::Relaxed)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_path_that_carries_full_packets_gets_them() {
        assert_eq!(exchanges(1500, &[&|_| ()]).await, QUICConfig::MAX_UDP_PAYLOAD);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_path_that_carries_less_still_works() {
        for carries in [1300, 1252, 1200] {
            exchanges(carries, &[&|_| ()]).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_path_that_comes_to_carry_less_is_noticed() {
        exchanges(1500, &[&|_| (), &|path| path.carries.store(1232, Ordering::Relaxed)]).await;
    }

    /// A datagram travels in one packet (RFC 9221 §5), so the largest one
    /// offered has to fit what the path is known to carry; one that did not
    /// would hold up every datagram behind it.
    #[test]
    fn a_datagram_fits_a_packet_before_the_path_is_known() {
        use soyokaze::versions::quic::{QUICServerTLS, QUICTransport};

        let certificate = super::certificate();
        let tls = QUICServerTLS {
            identity: Identity::new(vec![certificate.der], certificate.key),
            ech: None,
            tls: soyokaze::tls::TLSConfig::default(),
            tickets: None,
            client_auth: None,
            identities: None,
        };
        let mut config = QUICConfig::default().quiche(tls.context().expect("no TLS context")).expect("no server config");
        let mut dialling = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("no client config");
        dialling.set_application_protos(&[b"h3"]).expect("no ALPN");
        dialling.verify_peer(false);
        dialling.enable_dgram(true, 8, 8);

        let (server, client) = (std::net::SocketAddr::from(([127, 0, 0, 1], 1)), std::net::SocketAddr::from(([127, 0, 0, 1], 2)));
        let mut near = quiche::accept(&quiche::ConnectionId::from_ref(&[1; 12]), None, server, client, &mut config).expect("no server connection");
        let mut far = quiche::connect(None, &quiche::ConnectionId::from_ref(&[2; 16]), client, server, &mut dialling).expect("no client connection");

        let mut buffer = [0u8; QUICConfig::MAX_UDP_PAYLOAD];
        for _ in 0..8 {
            while let Ok((len, _)) = far.send(&mut buffer) {
                let _ = near.recv(&mut buffer[..len], quiche::RecvInfo { from: client, to: server });
            }
            while let Ok((len, _)) = near.send(&mut buffer) {
                // The probes are lost.
                if len <= QUICConfig::MIN_UDP_PAYLOAD {
                    let _ = far.recv(&mut buffer[..len], quiche::RecvInfo { from: server, to: client });
                }
            }
        }
        assert!(near.is_established() && near.pmtu().is_none(), "the path is still being probed");

        let room = near.datagram_room().expect("the client takes datagrams");
        assert!(room > 1100, "a 1200-octet packet has room for more than {room}");
        assert!(near.send_datagram(&vec![7; room]).expect("the connection failed"));
        while let Ok((len, _)) = near.send(&mut buffer) {
            let _ = far.recv(&mut buffer[..len], quiche::RecvInfo { from: server, to: client });
        }
        assert_eq!(far.dgram_recv(&mut buffer), Ok(room));
    }

    /// RFC 9000 §14.2 holds for every path, one the peer moved to included.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_that_moves_to_a_path_that_carries_less_is_reached() {
        let moved = |path: &Path| {
            path.carries.store(1232, Ordering::Relaxed);
            path.rebind.store(true, Ordering::Relaxed);
        };
        exchanges(1500, &[&|_| (), &moved]).await;
    }
}

/// Another address of this host than loopback's first, or `None` where it
/// has none. Connecting a UDP socket sends nothing; it only picks a route.
fn other_address() -> Option<std::net::IpAddr> {
    let second = std::net::IpAddr::from([127, 0, 0, 2]);
    if std::net::UdpSocket::bind((second, 0)).is_ok() {
        return Some(second);
    }

    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    Some(socket.local_addr().ok()?.ip()).filter(|address| !address.is_loopback())
}

/// RFC 9000 §9: a client MUST discard packets from a server address it does
/// not know, so an answer has to leave from the address the client sent to,
/// whichever of the host's that was. `quiche` discards them as asked.
#[test]
fn a_wildcard_listener_answers_from_the_address_it_was_reached_at() {
    let Some(address) = other_address() else {
        return;
    };

    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async {
        for (bound, address_validation) in [("0.0.0.0:0", true), ("0.0.0.0:0", false), ("[::]:0", true)] {
            let certificate = certificate();
            let tls = QUICServerTLS {
                identity: Identity::new(vec![certificate.der], certificate.key),
                ech: None,
                tls: soyokaze::tls::TLSConfig::default(),
                tickets: None,
                client_auth: None,
                identities: None,
            };
            let Ok(udp) = std::net::UdpSocket::bind(bound) else {
                continue;
            };
            let config = QUICConfig { address_validation, ..QUICConfig::default() };
            let (mut incoming, local) = QUICListener::bind(udp, &config, &tls).expect("the listener did not bind");
            let accepting = tokio::spawn(async move {
                let arrived = incoming.recv().await.expect("no connection arrived");
                let reached = arrived.local_addr();
                arrived.start(Idle::default());
                (incoming, reached)
            });

            // Bound to loopback, so that the route back prefers another
            // source address than the one the client sent to.
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
            let server = std::net::SocketAddr::new(address, local.port());
            let (mut conn, initial) = client_initial(server, socket.local_addr().unwrap());
            if socket.send_to(&initial, server).await.is_err() {
                continue;
            }

            let mut buffer = vec![0u8; 65535];
            for _ in 0..100 {
                if conn.is_established() {
                    break;
                }
                if let Ok(Ok((len, from))) = tokio::time::timeout(std::time::Duration::from_millis(50), socket.recv_from(&mut buffer)).await {
                    assert_eq!(from, server, "{bound}: the answer left from another address");
                    let _ = conn.recv(&mut buffer[..len], quiche::RecvInfo { from, to: socket.local_addr().unwrap() });
                }
                while let Ok((len, info)) = conn.send(&mut buffer) {
                    socket.send_to(&buffer[..len], info.to).await.expect("a packet did not go out");
                }
            }
            assert!(conn.is_established(), "{bound}: the handshake did not complete");

            let (_incoming, reached) = accepting.await.expect("the acceptor panicked");
            assert_eq!(reached.ip().to_canonical(), address, "{bound}: the connection knows where it was reached");
        }
    });
}

/// `quiche` queues what it learns of paths until it is told of it, so a peer
/// that keeps moving must not make the queue grow.
#[test]
fn what_happens_to_paths_is_not_left_to_pile_up() {
    #[derive(Default)]
    struct Paths(std::sync::Arc<std::sync::atomic::AtomicUsize>);

    impl QUICApplication for Paths {
        fn on_conn_established(&mut self, _qconn: &mut QUICConnection, _handshake: &QUICHandshake) -> QUICOutcome<()> {
            Ok(())
        }

        fn should_act(&self) -> bool {
            true
        }

        async fn wait_for_data(&mut self, _qconn: &mut QUICConnection) -> QUICOutcome<()> {
            std::future::pending().await
        }

        fn process_reads(&mut self, qconn: &mut QUICConnection) -> QUICOutcome<()> {
            let queued = std::iter::from_fn(|| qconn.path_event_next()).count();
            self.0.fetch_add(queued, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }

        fn process_writes(&mut self, _qconn: &mut QUICConnection) -> QUICOutcome<()> {
            Ok(())
        }
    }

    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async {
        let (address, mut incoming) = quic_listener(QUICConfig::default());
        let paths = Paths::default();
        let left = std::sync::Arc::clone(&paths.0);
        let accepting = tokio::spawn(async move {
            incoming.recv().await.expect("no connection arrived").start(paths);
            incoming
        });

        let mut socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
        let local = socket.local_addr().unwrap();
        let (mut conn, initial) = client_initial(address, local);
        socket.send_to(&initial, address).await.expect("the Initial did not go out");

        let mut buffer = vec![0u8; 65535];
        for step in 0..60 {
            // From another address each time once connected, as a NAT that
            // keeps rebinding shows a client; `quiche` need not know.
            if step > 10 {
                assert!(conn.is_established(), "the handshake did not complete");
                socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
                let _ = conn.send_ack_eliciting();
            }
            while let Ok((len, _)) = conn.send(&mut buffer) {
                socket.send_to(&buffer[..len], address).await.expect("a packet did not go out");
            }
            while let Ok(Ok((len, from))) = tokio::time::timeout(std::time::Duration::from_millis(5), socket.recv_from(&mut buffer)).await {
                let _ = conn.recv(&mut buffer[..len], quiche::RecvInfo { from, to: local });
            }
        }

        let _incoming = accepting.await.expect("the acceptor panicked");
        assert_eq!(left.load(std::sync::atomic::Ordering::Relaxed), 0, "path events were left in the queue");
    });
}

/// RFC 9000 §8.1.4: a server limits what replaying a token gains. A copy of
/// the Initial that opened a connection, arriving once its handshake is
/// over, opens no other.
#[test]
fn a_replayed_initial_opens_no_second_connection() {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async {
        for address_validation in [true, false] {
            let (address, mut incoming) = quic_listener(QUICConfig { address_validation, ..QUICConfig::default() });
            let (arrived, mut arrivals) = tokio::sync::mpsc::unbounded_channel();
            tokio::spawn(async move {
                while let Some(connection) = incoming.recv().await {
                    connection.start(Idle::default());
                    let _ = arrived.send(());
                }
            });

            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
            let local = socket.local_addr().unwrap();
            let (mut conn, mut opening) = client_initial(address, local);
            socket.send_to(&opening, address).await.expect("the Initial did not go out");

            let mut buffer = vec![0u8; 65535];
            for _ in 0..20 {
                if let Ok(Ok((len, from))) = tokio::time::timeout(std::time::Duration::from_millis(20), socket.recv_from(&mut buffer)).await {
                    let _ = conn.recv(&mut buffer[..len], quiche::RecvInfo { from, to: local });
                }
                while let Ok((len, _)) = conn.send(&mut buffer) {
                    let retried = soyokaze::versions::quic::InitialHeader::parse(&buffer[..len]).is_some_and(|header| !header.token.is_empty());
                    if retried && soyokaze::versions::quic::InitialHeader::parse(&opening).is_some_and(|header| header.token.is_empty()) {
                        opening = buffer[..len].to_vec();
                    }
                    socket.send_to(&buffer[..len], address).await.expect("a packet did not go out");
                }
            }
            assert!(conn.is_established(), "the handshake did not complete");
            assert!(arrivals.try_recv().is_ok());

            socket.send_to(&opening, address).await.expect("the replay did not go out");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            assert!(arrivals.try_recv().is_err(), "address validation {address_validation}: a replay opened a connection");
        }
    });
}

/// Nothing can be sent to port 0, so a datagram that claims to come from it
/// starts nothing; an answer to it would fail in a way a kernel also reports
/// a segmented send it cannot do.
#[test]
fn a_datagram_from_port_0_starts_nothing() {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async {
        let certificate = certificate();
        let tls = QUICServerTLS {
            identity: Identity::new(vec![certificate.der], certificate.key),
            ech: None,
            tls: soyokaze::tls::TLSConfig::default(),
            tickets: None,
            client_auth: None,
            identities: None,
        };
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("no UDP socket");
        let server = udp.local_addr().unwrap();
        let config = QUICConfig { address_validation: false, ..QUICConfig::default() };
        let (mut listener, mut incoming) = QUICListener::new(udp, &config, &tls).expect("no listener");

        let client = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
        listener.route(&client_initial(server, client).1, client);
        assert!(incoming.try_recv().is_err());

        let client = std::net::SocketAddr::from(([127, 0, 0, 1], 9));
        listener.route(&client_initial(server, client).1, client);
        assert!(incoming.try_recv().is_ok(), "the same datagram from any other port opens a connection");
    });
}

/// RFC 9000 §5.2.2: a server that refuses a connection says so with an
/// Initial carrying CONNECTION_REFUSED (0x02). Refusing has to cost less than
/// serving, so it runs nothing and keeps nothing however many are refused.
#[test]
fn a_server_that_is_full_refuses_without_a_handshake() {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async {
        let certificate = certificate();
        let limits = soyokaze::ServerLimits { max_connections: 1, ..soyokaze::ServerLimits::default() };
        let server = Server::new(ServerConfig {
            versions: vec![Version::V3_0],
            identity: Some(Identity::new(vec![certificate.der.clone()], certificate.key)),
            limits,
            ..ServerConfig::default()
        });
        let handle = server.serve(Echo, &[Port::QUIC(0)]).await.expect("the QUIC port did not bind");
        let address = handle.address().unwrap();

        let client = quic_client(certificate.der);
        let _only = client
            .connect_quic("localhost", address.port(), ConnectionID(Bytes::from_static(b"only")), "localhost")
            .await
            .expect("the first connection was refused");
        let before = tokio::runtime::Handle::current().metrics().num_alive_tasks();

        for _ in 0..50 {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
            let local = socket.local_addr().unwrap();
            let (mut conn, initial) = client_initial(address, local);
            socket.send_to(&initial, address).await.expect("the Initial did not go out");

            let mut buffer = vec![0u8; 65535];
            while conn.peer_error().is_none() {
                let (len, from) = tokio::time::timeout(std::time::Duration::from_secs(2), socket.recv_from(&mut buffer))
                    .await
                    .expect("the refusal never came")
                    .expect("no refusal");
                let _ = conn.recv(&mut buffer[..len], quiche::RecvInfo { from, to: local });
                while let Ok((len, _)) = conn.send(&mut buffer) {
                    socket.send_to(&buffer[..len], address).await.expect("a packet did not go out");
                }
            }

            let error = conn.peer_error().unwrap();
            assert_eq!((error.is_app, error.error_code), (false, 0x02));
            assert!(!conn.is_established(), "a refused connection went through a handshake");
        }

        let after = tokio::runtime::Handle::current().metrics().num_alive_tasks();
        assert!(after <= before, "50 refusals left {} tasks behind", after - before);
        handle.close(Some(0.1)).await;
    });
}

/// HTTP/3 exchanges over real QUIC connections, where what matters is what
/// QUIC does with a stream: when it lets go of one, and what still arrives.
mod exchanges {
    use super::*;

    use std::time::Duration;

    use soyokaze::Error;
    use soyokaze::types::{Role, StreamID};
    use soyokaze::versions::connection::{AnyConnection, Stream};
    use soyokaze::versions::h3::{Code, H3Connection, H3Session, H3Stream};
    use soyokaze::versions::quic::QUICIncomingStream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("no runtime")
    }

    /// `future`, which has to finish: what it waits for is the test.
    async fn soon<T>(what: &str, future: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(10), future).await.unwrap_or_else(|_| panic!("{what} never came"))
    }

    async fn serving(incoming: &mut QUICIncomingStream, limits: Limits) -> H3Connection {
        let arrived = soon("a connection", incoming.recv()).await.expect("no connection arrived");
        let (connection, worker) = H3Connection::pair(H3Session::new(Role::Origin, ConnectionID(Bytes::from_static(b"server")), limits));
        arrived.start(worker);
        connection
    }

    /// Both ends of one connection, and the listener that has to outlive it.
    async fn connected(limits: Limits) -> (H3Connection, H3Connection, QUICIncomingStream) {
        let certificate = certificate();
        let roots = certificate.der.clone();
        let tls = QUICServerTLS {
            identity: Identity::new(vec![certificate.der], certificate.key),
            ech: None,
            tls: soyokaze::tls::TLSConfig::default(),
            tickets: None,
            client_auth: None,
            identities: None,
        };
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("no UDP socket");
        let (mut incoming, address) = QUICListener::bind(udp, &QUICConfig::default(), &tls).expect("the listener did not bind");

        let client = Client::new(ClientConfig { versions: vec![Version::V3_0], roots: Some(vec![roots]), ..ClientConfig::default() });
        let dialled = client.connect_quic("localhost", address.port(), ConnectionID(Bytes::from_static(b"client")), "localhost");
        let (server, client) = tokio::join!(serving(&mut incoming, limits), dialled);
        let AnyConnection::H3(client) = client.expect("the dial failed") else {
            panic!("the dial did not settle on HTTP/3");
        };
        (server, client, incoming)
    }

    fn get(target: &str) -> Message {
        let mut request = Message::request(Method::GET, target.to_owned(), Version::V3_0);
        request.headers.set("host", "localhost");
        request.security.secure = true;
        request
    }

    fn answer(request: &Message, status: u16, body: Option<Vec<u8>>) -> Message {
        let mut response = Message::response(status, Version::V3_0);
        response.stream_id = request.stream_id;
        response.body = body.map(|body| Body::Data(body.into()));
        response
    }

    /// Answers the next request with `204`, passing over failed streams.
    async fn answer_next(server: &H3Connection) {
        loop {
            match server.receive_message().await {
                Ok(request) => return server.send_message(answer(&request, 204, None)).await.expect("the answer was refused"),
                Err(Error::Stream { .. }) => {}
                Err(error) => panic!("the connection failed: {error}"),
            }
        }
    }

    /// One more exchange on a connection, which shows it still works.
    async fn still_works(server: &H3Connection, client: &H3Connection) {
        let (response, ()) = soon("an answer on the same connection", async { tokio::join!(client.request(get("/after")), answer_next(server)) }).await;
        assert_eq!(response.expect("the connection no longer works").status_code, Some(204));
    }

    async fn tunnelled(server: &H3Connection, client: &H3Connection) -> (H3Stream, H3Stream) {
        let accepting = async {
            let request = server.receive_message().await.expect("no CONNECT");
            server.send_message(answer(&request, 200, None)).await.unwrap();
            server.tunnel(request.stream_id.unwrap()).expect("no tunnel at the server")
        };
        let opening = async {
            let response = client.request(Message::request(Method::CONNECT, "example.test:443", Version::V3_0)).await.expect("the CONNECT failed");
            client.tunnel(response.stream_id.unwrap()).expect("no tunnel at the client")
        };
        soon("a tunnel", async { tokio::join!(accepting, opening) }).await
    }

    /// RFC 9000 §4.6: a peer is allowed another stream as one closes, and a
    /// bidirectional stream closes only once both sides have. So a server
    /// ends its own side of a stream the client gave up, or a client that
    /// cancels now and then runs out of streams.
    #[test]
    fn a_cancelled_request_gives_its_stream_back() {
        for (sent, stopped) in [(true, false), (true, true), (false, true)] {
            runtime().block_on(async move {
                let certificate = certificate();
                let tls = QUICServerTLS {
                    identity: Identity::new(vec![certificate.der], certificate.key),
                    ech: None,
                    tls: soyokaze::tls::TLSConfig::default(),
                    tickets: None,
                    client_auth: None,
                    identities: None,
                };
                let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                let config = QUICConfig { address_validation: false, max_streams_bidi: Some(8), ..QUICConfig::default() };
                let (mut incoming, address) = QUICListener::bind(udp, &config, &tls).unwrap();

                let (mut peer, socket) = Peer::connect(address, 100_000);
                let (server, ()) = tokio::join!(serving(&mut incoming, Limits::default()), async {
                    while !peer.is_established() {
                        Peer::pump(&mut peer, &socket).await
                    }
                });
                let receiving = tokio::spawn(async move { while !matches!(server.receive_message().await, Err(Error::Closed)) {} });

                for number in 0..40u64 {
                    let stream_id = number * 4;
                    // The credit may have to be sent again when a busy
                    // machine drops datagrams: it has to come, not at once.
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                    while let Err(error) = peer.stream_send(stream_id, &Peer::request(), false) {
                        assert!(
                            matches!(error, quiche::Error::StreamLimit) && std::time::Instant::now() < deadline,
                            "stream {number} could not be opened: {error}"
                        );
                        Peer::pump(&mut peer, &socket).await;
                    }
                    if sent {
                        Peer::pump(&mut peer, &socket).await;
                    }
                    peer.stream_shutdown(stream_id, quiche::Shutdown::Write, Code::REQUEST_CANCELLED).unwrap();
                    if stopped {
                        peer.stream_shutdown(stream_id, quiche::Shutdown::Read, Code::REQUEST_CANCELLED).unwrap();
                    }
                    for _ in 0..5 {
                        Peer::pump(&mut peer, &socket).await;
                    }
                }
                receiving.abort();
            });
        }
    }

    /// A client that speaks QUIC through `quiche` directly, to do what this
    /// crate's own client never would.
    struct Peer;

    impl Peer {
        fn connect(address: std::net::SocketAddr, stream_credit: u64) -> (quiche::Connection, tokio::net::UdpSocket) {
            Self::connect_with(address, stream_credit, 10_000_000)
        }

        /// [`Peer::connect`], giving the connection as a whole `credit`.
        fn connect_with(address: std::net::SocketAddr, stream_credit: u64, credit: u64) -> (quiche::Connection, tokio::net::UdpSocket) {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            let socket = tokio::net::UdpSocket::from_std(socket).unwrap();

            let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
            config.set_application_protos(&[b"h3"]).unwrap();
            config.verify_peer(false);
            config.set_max_idle_timeout(30_000);
            config.set_initial_max_data(credit);
            config.set_initial_max_stream_data_bidi_local(stream_credit);
            config.set_initial_max_stream_data_uni(100_000);
            config.set_initial_max_streams_uni(3);
            let peer =
                quiche::connect(Some("localhost"), &quiche::ConnectionId::from_ref(&[0x33; 16]), socket.local_addr().unwrap(), address, &mut config).unwrap();
            (peer, socket)
        }

        /// The octets of a request that has not ended.
        fn request() -> Vec<u8> {
            use soyokaze::codecs::{fields::HeaderField, qpack::Encoder};

            let fields =
                [(":method", "POST"), (":scheme", "https"), (":authority", "localhost"), (":path", "/")].map(|(name, value)| HeaderField::new(name, value));
            soyokaze::versions::h3::Frame::Headers(Encoder::new().encode(0, &fields).into()).encode()
        }

        /// Sends what there is to send, and takes in what arrives within a
        /// few milliseconds.
        async fn pump(peer: &mut quiche::Connection, socket: &tokio::net::UdpSocket) {
            let local = socket.local_addr().unwrap();
            let mut buffer = vec![0u8; 65_535];

            loop {
                while let Ok((len, info)) = peer.send(&mut buffer) {
                    socket.send_to(&buffer[..len], info.to).await.unwrap();
                }
                let Ok(Ok((len, from))) = tokio::time::timeout(Duration::from_millis(5), socket.recv_from(&mut buffer)).await else {
                    return;
                };
                let _ = peer.recv(&mut buffer[..len], quiche::RecvInfo { from, to: local });
            }
        }
    }

    /// RFC 9114 §4.1.1: a client that stops waiting for a response cancels
    /// its request, so the streams a server allows are not used up by
    /// requests nobody waits for.
    #[test]
    fn requests_that_time_out_do_not_use_up_a_connection() {
        runtime().block_on(async {
            let (server, client, _incoming) = connected(Limits::default()).await;

            let serving = tokio::spawn(async move {
                let mut cancelled = 0;
                loop {
                    match server.receive_message().await {
                        Ok(request) if request.target.as_deref() == Some("/last") => {
                            server.send_message(answer(&request, 204, None)).await.unwrap();
                            return cancelled;
                        }
                        Ok(_) => {}
                        Err(Error::Stream { code, .. }) if code == Code::REQUEST_CANCELLED => cancelled += 1,
                        Err(error) => panic!("the connection failed: {error}"),
                    }
                }
            });

            for _ in 0..120 {
                let _ = tokio::time::timeout(Duration::from_millis(3), client.request(get("/never"))).await;
            }
            let last = soon("the last answer", client.request(get("/last"))).await;
            assert_eq!(last.expect("the connection is of no more use").status_code, Some(204));
            assert!(serving.await.unwrap() > 0, "the server was never told");
        });
    }

    /// A tunnel its peer aborted (RFC 9114 §4.4) takes nothing more. What is
    /// written to it fails, and does not hold up the other streams.
    #[test]
    fn an_aborted_tunnel_costs_only_its_stream() {
        runtime().block_on(async {
            let (server, client, _incoming) = connected(Limits { max_connection_buffer_size: 1 << 20, ..Limits::default() }).await;
            let (mut writer, reader) = tunnelled(&server, &client).await;
            drop(reader);

            let piece = vec![0u8; 65_536];
            let refused = soon("the end of the tunnel", async {
                loop {
                    if let Err(error) = writer.write_all(&piece).await {
                        return error;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await;
            assert_eq!(refused.kind(), std::io::ErrorKind::BrokenPipe);

            let read = soon("the reset", writer.read(&mut [0u8; 16])).await;
            assert_eq!(read.expect_err("a reset was read as the end of the tunnel").kind(), std::io::ErrorKind::ConnectionReset);
            still_works(&server, &client).await;
        });
    }

    /// RFC 9000 §3.1: nothing is sent on a stream after its reset. Writes
    /// queued before one are dropped with it, and the connection goes on.
    #[test]
    fn a_tunnel_reset_with_writes_queued_costs_only_its_stream() {
        runtime().block_on(async {
            let (server, client, _incoming) = connected(Limits::default()).await;
            let (mut tunnel, _reader) = tunnelled(&server, &client).await;

            for _ in 0..16 {
                tunnel.write_all(&[0u8; 1000]).await.unwrap();
            }
            tunnel.reset(Code::CONNECT_ERROR).await;
            still_works(&server, &client).await;
        });
    }

    /// QUIC flow control slows a peer its reader has fallen behind (RFC 9000
    /// §4.1), and the reader has to get the rest once it catches up, though
    /// the peer, which has sent everything, says nothing more.
    #[test]
    fn a_tunnels_reader_that_fell_behind_catches_up() {
        for backlog in [1, 32] {
            runtime().block_on(async move {
                let (server, client, _incoming) = connected(Limits { tunnel_backlog: backlog, ..Limits::default() }).await;
                let (mut reader, mut writer) = tunnelled(&server, &client).await;

                let total = 600_000;
                for _ in 0..total / 1000 {
                    writer.write_all(&[7u8; 1000]).await.unwrap();
                    tokio::time::sleep(Duration::from_micros(50)).await;
                }
                tokio::time::sleep(Duration::from_millis(300)).await;

                let mut octets = vec![0u8; total];
                soon("the rest of the octets", reader.read_exact(&mut octets)).await.unwrap();
            });
        }
    }

    /// Either side of a tunnel may end first (RFC 9114 §4.4), and what the
    /// other then sends, its last octets with its FIN included, still
    /// arrives, even once the connection has been asked to close.
    #[test]
    fn a_half_closed_tunnel_carries_on_to_its_end() {
        runtime().block_on(async {
            let (mut server, client, _incoming) = connected(Limits::default()).await;
            let (mut sending, mut asking) = tunnelled(&server, &client).await;

            asking.shutdown().await.unwrap();
            let mut nothing = Vec::new();
            soon("the client's end", sending.read_to_end(&mut nothing)).await.unwrap();

            sending.write_all(b"head ").await.unwrap();
            soon("the close", server.close()).await;
            sending.write_all(b"tail").await.unwrap();
            sending.shutdown().await.unwrap();

            let mut told = Vec::new();
            soon("the server's end", asking.read_to_end(&mut told)).await.expect("the tunnel was cut off");
            assert_eq!(told, b"head tail");
        });
    }

    /// RFC 9000 §10.2: a connection that closes sends nothing more, so what
    /// it still owed is lost. [`Connection::close`] returns once there is
    /// nothing left to lose, whatever happens to the runtime after it.
    #[test]
    fn a_response_sent_before_a_close_arrives_whole() {
        for size in [100, 3_000_000] {
            let client_runtime = runtime();
            let server_runtime = runtime();
            let (server, client, incoming) = server_runtime.block_on(async {
                let certificate = certificate();
                let roots = certificate.der.clone();
                let tls = QUICServerTLS {
                    identity: Identity::new(vec![certificate.der], certificate.key),
                    ech: None,
                    tls: soyokaze::tls::TLSConfig::default(),
                    tickets: None,
                    client_auth: None,
                    identities: None,
                };
                let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                let (mut incoming, address) = QUICListener::bind(udp, &QUICConfig::default(), &tls).unwrap();

                let asking = client_runtime.spawn(async move {
                    let client = Client::new(ClientConfig { versions: vec![Version::V3_0], roots: Some(vec![roots]), ..ClientConfig::default() });
                    let mut connection = client
                        .connect_quic("localhost", address.port(), ConnectionID(Bytes::from_static(b"client")), "localhost")
                        .await
                        .expect("the dial failed");
                    let mut response = connection.request(get("/"), 0).await?;
                    response.collect_body(1 << 24).await?;
                    Ok::<_, Error>(response.body.as_ref().and_then(Body::len))
                });
                (serving(&mut incoming, Limits::default()).await, asking, incoming)
            });

            server_runtime.block_on(async move {
                let mut server = server;
                let request = soon("the request", server.receive_message()).await.unwrap();
                server.send_message(answer(&request, 200, Some(vec![b'x'; size]))).await.unwrap();
                soon("the close", server.close()).await;
            });
            drop(incoming);
            server_runtime.shutdown_background();

            let received = client_runtime.block_on(client).unwrap();
            assert_eq!(received.expect("the response was cut off"), Some(size));
        }
    }

    /// The same for a server told to close while a request is being answered.
    #[test]
    fn a_closing_server_finishes_the_answer_it_is_giving() {
        struct Slow(std::sync::mpsc::SyncSender<()>);

        impl Handler for Slow {
            async fn on_request(&self, _request: Request) -> Response {
                let _ = self.0.try_send(());
                tokio::time::sleep(Duration::from_millis(200)).await;
                soyokaze::PlainTextResponse::new("x".repeat(200_000))
            }
        }

        let certificate = certificate();
        let server = Server::new(ServerConfig {
            versions: vec![Version::V3_0],
            identity: Some(Identity::new(vec![certificate.der.clone()], certificate.key)),
            ..ServerConfig::default()
        });
        let (asked, being_asked) = std::sync::mpsc::sync_channel(1);
        let cluster = server.run(Slow(asked), &[Port::QUIC(0)], 1).expect("the QUIC port did not open");
        let port = cluster.address().unwrap().port();

        let runtime = runtime();
        let client = runtime.spawn(async move {
            let client = Client::new(ClientConfig { versions: vec![Version::V3_0], roots: Some(vec![certificate.der]), ..ClientConfig::default() });
            let mut connection = client.connect_quic("localhost", port, ConnectionID(Bytes::from_static(b"client")), "localhost").await?;
            let mut response = connection.request(get("/"), 0).await?;
            response.collect_body(1 << 24).await?;
            Ok::<_, Error>(response.body.as_ref().and_then(Body::len))
        });

        being_asked.recv_timeout(Duration::from_secs(10)).expect("the server was never asked");
        let closing = std::time::Instant::now();
        cluster.close(Some(10.0));
        assert!(closing.elapsed() < Duration::from_secs(5), "the close waited out its timeout");
        assert_eq!(runtime.block_on(client).unwrap().expect("the answer was cut off"), Some(200_000));
    }

    /// A peer that grants no credit (RFC 9000 §4.1) has the responses it
    /// asked for held only so long, and cannot hold up a reset meanwhile.
    #[test]
    fn a_peer_that_takes_nothing_neither_holds_a_response_for_good_nor_blocks_a_reset() {
        runtime().block_on(async {
            let certificate = certificate();
            let tls = QUICServerTLS {
                identity: Identity::new(vec![certificate.der], certificate.key),
                ech: None,
                tls: soyokaze::tls::TLSConfig::default(),
                tickets: None,
                client_auth: None,
                identities: None,
            };
            let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let (mut incoming, address) = QUICListener::bind(udp, &QUICConfig { address_validation: false, ..QUICConfig::default() }, &tls).unwrap();

            let (mut peer, socket) = Peer::connect(address, 10);
            let limits = Limits { max_connection_buffer_size: 100_000, send_timeout: 1.0, ..Limits::default() };
            let (server, ()) = tokio::join!(serving(&mut incoming, limits), async {
                while !peer.is_established() {
                    Peer::pump(&mut peer, &socket).await
                }
            });

            for stream_id in [0, 4, 8] {
                peer.stream_send(stream_id, &Peer::request(), true).unwrap();
            }
            Peer::pump(&mut peer, &socket).await;
            for _ in 0..3 {
                let request = soon("a request", server.receive_message()).await.unwrap();
                server.send_message(answer(&request, 200, Some(vec![b'x'; 200_000]))).await.unwrap();
            }
            server.reset(StreamID(4), Code::INTERNAL_ERROR).await;

            let mut resets = std::collections::BTreeMap::new();
            let mut buffer = [0u8; 100];
            soon("the resets", async {
                while resets.len() < 3 {
                    Peer::pump(&mut peer, &socket).await;
                    for stream_id in [0, 4, 8] {
                        if let Err(quiche::Error::StreamReset(code)) = peer.stream_recv(stream_id, &mut buffer) {
                            resets.insert(stream_id, (code, resets.len()));
                        }
                    }
                }
            })
            .await;
            assert_eq!(resets[&4], (Code::INTERNAL_ERROR, 0), "the reset waited for the responses before it");
            assert_eq!(resets[&0].0, Code::REQUEST_CANCELLED);
        });
    }

    /// A server and a peer that has opened a `CONNECT` on stream 4 beside a
    /// request on stream 0 whose answer of `body` octets it has no credit for.
    async fn crowded(
        limits: Limits,
        body: usize,
        stream_credit: u64,
        credit: u64,
    ) -> (H3Connection, quiche::Connection, tokio::net::UdpSocket, QUICIncomingStream) {
        use soyokaze::codecs::{fields::HeaderField, qpack::Encoder};

        let certificate = certificate();
        let tls = QUICServerTLS {
            identity: Identity::new(vec![certificate.der], certificate.key),
            ech: None,
            tls: soyokaze::tls::TLSConfig::default(),
            tickets: None,
            client_auth: None,
            identities: None,
        };
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let (mut incoming, address) = QUICListener::bind(udp, &QUICConfig { address_validation: false, ..QUICConfig::default() }, &tls).unwrap();
        let (mut peer, socket) = Peer::connect_with(address, stream_credit, credit);
        let (server, ()) = tokio::join!(serving(&mut incoming, limits), async {
            while !peer.is_established() {
                Peer::pump(&mut peer, &socket).await;
            }
        });

        peer.stream_send(0, &Peer::request(), true).unwrap();
        let request = pumping(&mut peer, &socket, server.receive_message()).await.unwrap();
        server.send_message(answer(&request, 200, Some(vec![1; body]))).await.unwrap();
        for _ in 0..3 {
            Peer::pump(&mut peer, &socket).await;
        }

        let fields = [(":method", "CONNECT"), (":authority", "localhost:1")].map(|(name, value)| HeaderField::new(name, value));
        let connect = soyokaze::versions::h3::Frame::Headers(Encoder::new().encode(4, &fields).into()).encode();
        peer.stream_send(4, &connect, false).unwrap();
        let request = pumping(&mut peer, &socket, server.receive_message()).await.unwrap();
        server.send_message(answer(&request, 200, None)).await.unwrap();
        (server, peer, socket, incoming)
    }

    /// `future`'s outcome, with the peer kept going meanwhile.
    async fn pumping<T>(peer: &mut quiche::Connection, socket: &tokio::net::UdpSocket, future: impl Future<Output = T>) -> T {
        let pumped = async {
            loop {
                Peer::pump(peer, socket).await;
            }
        };
        tokio::select! {
            outcome = soon("the server", future) => outcome,
            () = pumped => unreachable!("the peer is kept going for good"),
        }
    }

    /// RFC 9000 §3.2: a reset ends the receiving side, whatever has become
    /// of the sending one, and its reader is told.
    #[test]
    fn a_reset_reaches_the_reader_of_a_tunnel_this_end_has_finished() {
        runtime().block_on(async {
            let (server, client, _incoming) = connected(Limits::default()).await;
            let (mut ours, mut theirs) = tunnelled(&server, &client).await;
            ours.shutdown().await.unwrap();
            assert_eq!(soon("the end", theirs.read(&mut [0u8; 16])).await.unwrap(), 0);

            theirs.reset(Code::CONNECT_ERROR).await;
            let read = soon("the reset", ours.read(&mut [0u8; 16])).await;
            assert_eq!(read.expect_err("a reset was read as the end of the tunnel").kind(), std::io::ErrorKind::ConnectionReset);
        });
    }

    /// RFC 9114 §4.1: the field section comes before any DATA; what comes
    /// out of order is a connection error of type `H3_FRAME_UNEXPECTED`.
    #[test]
    fn a_tunnels_octets_wait_for_the_field_section_that_opens_it() {
        runtime().block_on(async {
            let limits = Limits { max_connection_buffer_size: 100_000, ..Limits::default() };
            let (server, mut peer, socket, _incoming) = crowded(limits, 300_000, 10_000, 10_000_000).await;
            let mut tunnel = server.tunnel(StreamID(4)).unwrap();
            tunnel.write_all(b"hello").await.unwrap();
            for _ in 0..3 {
                Peer::pump(&mut peer, &socket).await;
            }

            // Frees the room the field section was held for.
            server.reset(StreamID(0), Code::REQUEST_CANCELLED).await;
            let (mut received, mut buffer) = (Vec::new(), [0u8; 1000]);
            for _ in 0..200 {
                Peer::pump(&mut peer, &socket).await;
                while let Ok((read, _)) = peer.stream_recv(4, &mut buffer) {
                    received.extend_from_slice(&buffer[..read]);
                }
                if received.ends_with(b"hello") {
                    break;
                }
            }
            // §7.2.1 and §7.2.2: HEADERS is type 0x01, DATA 0x00.
            assert_eq!(received.first(), Some(&0x01), "{received:?}");
            assert!(received.ends_with(b"\x00\x05hello"), "{received:?}");
        });
    }

    /// The send deadline is for one message, not for what a tunnel it
    /// opened goes on to carry.
    #[test]
    fn a_busy_tunnel_outlives_the_deadline_of_the_answer_that_opened_it() {
        runtime().block_on(async {
            let limits = Limits { send_timeout: 0.5, ..Limits::default() };
            let (server, mut peer, socket, _incoming) = crowded(limits, 100_000, 1_000_000, 30_000).await;
            let mut tunnel = server.tunnel(StreamID(4)).unwrap();
            let writing = tokio::spawn(async move { while tunnel.write_all(&[5u8; 60_000]).await.is_ok() {} });

            let (mut carried, mut buffer) = (0, vec![0u8; 100_000]);
            let began = std::time::Instant::now();
            while began.elapsed() < Duration::from_millis(1500) {
                Peer::pump(&mut peer, &socket).await;
                for stream_id in [0, 4] {
                    while let Ok((read, _)) = peer.stream_recv(stream_id, &mut buffer) {
                        carried += if stream_id == 4 { read } else { 0 };
                    }
                }
                assert!(!writing.is_finished(), "the tunnel was cut off after {:?} and {carried} octets", began.elapsed());
            }
            assert!(carried > 0, "nothing came through");
            writing.abort();
        });
    }

    /// RFC 9000 §4.1 has a sender that is blocked say so, not repeat it: a
    /// connection waiting for credit exchanges next to nothing.
    #[test]
    fn a_connection_out_of_credit_stays_quiet() {
        runtime().block_on(async {
            let (_server, mut peer, socket, _incoming) = crowded(Limits::default(), 100_000, 1_000_000, 30_000).await;
            for _ in 0..20 {
                Peer::pump(&mut peer, &socket).await;
            }
            let before = peer.stats().recv;
            let began = std::time::Instant::now();
            while began.elapsed() < Duration::from_millis(300) {
                Peer::pump(&mut peer, &socket).await;
            }
            let packets = peer.stats().recv - before;
            assert!(packets < 50, "{packets} packets arrived from a connection with nothing it may send");
        });
    }
}

mod endings {
    //! How an HTTP/3 connection ends over real QUIC, as a bare `quiche`
    //! client sees it.

    use std::time::{Duration, Instant};

    use soyokaze::types::{Limits, Role};
    use soyokaze::versions::h3::{Code, H3Connection, H3Session};
    use soyokaze::versions::quic::{QUICTransport, StreamWrite};

    use super::early_data::{config, control, drive, head, request};
    use super::*;

    /// A client connected to a server whose end of the connection is the
    /// handle returned.
    async fn pair(limits: Limits) -> (quiche::Connection, tokio::net::UdpSocket, H3Connection) {
        let (address, mut incoming) = quic_listener(QUICConfig { address_validation: false, ..QUICConfig::default() });
        let (handle, worker) = H3Connection::pair(H3Session::new(Role::Origin, ConnectionID(Bytes::from_static(b"test")), limits));
        tokio::spawn(async move {
            incoming.recv().await.expect("no connection arrived").start(worker);
            // The listener stops once nothing is routed and this has gone.
            std::future::pending::<()>().await;
            drop(incoming);
        });

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no client socket");
        let mut conn = quiche::connect(Some("localhost"), &quiche::ConnectionId::from_ref(&[0x31; 16]), socket.local_addr().unwrap(), address, &mut config())
            .expect("no client connection");
        drive(&mut conn, &socket, |conn| conn.is_established()).await;
        conn.stream_send(2, &control(), false).expect("no control stream");
        (conn, socket, handle)
    }

    /// RFC 9114 §4.1.1: a server that will not answer a request cancels it,
    /// and one it never took is rejected, safe to retry. With nobody left to
    /// answer, the connection then closes rather than stay for as long as the
    /// client does.
    #[tokio::test]
    async fn a_connection_nobody_holds_cancels_its_requests_and_closes() {
        let (mut conn, socket, handle) = pair(Limits::default()).await;
        conn.stream_send(0, &request(), true).expect("no request");
        conn.stream_send(4, &request(), true).expect("no request");

        let taking = tokio::spawn(async move {
            handle.receive_message().await.expect("no request arrived");
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let mut reset = std::collections::BTreeMap::new();
        drive(&mut conn, &socket, |conn| {
            for stream in [0, 4] {
                if let Err(quiche::Error::StreamReset(code)) = conn.stream_recv(stream, &mut [0; 64]) {
                    reset.insert(stream, code);
                }
            }
            conn.peer_error().is_some()
        })
        .await;
        taking.await.expect("the server panicked");

        assert_eq!(reset.into_iter().collect::<Vec<_>>(), [(0, Code::REQUEST_CANCELLED), (4, Code::REQUEST_REJECTED)]);
        assert_eq!(conn.peer_error().map(|error| (error.is_app, error.error_code)), Some((true, Code::NO_ERROR)));
    }

    /// RFC 9114 §5.2: a GOAWAY may be followed by one with a smaller
    /// identifier, and the requests at or above it are refused. So a close
    /// after the GOAWAY of the request ceiling, which named every request
    /// that had arrived, still refuses what nobody took.
    #[tokio::test]
    async fn a_close_after_the_request_ceiling_refuses_what_nobody_took() {
        let (mut conn, socket, mut handle) = pair(Limits { max_requests_per_connection: 2, ..Limits::default() }).await;
        conn.stream_send(0, &request(), true).expect("no request");
        conn.stream_send(4, &request(), true).expect("no request");

        let serving = tokio::spawn(async move {
            let request = handle.receive_message().await.expect("no request arrived");
            tokio::time::sleep(Duration::from_millis(50)).await;
            let mut response = Message::response(200, Version::V3_0);
            response.stream_id = request.stream_id;
            handle.send_message(response).await.expect("the response was refused");
            tokio::time::timeout(Duration::from_secs(4), handle.close()).await.expect("the connection did not close");
            handle
        });

        let (mut reset, mut received, mut answered) = (None, Vec::new(), false);
        drive(&mut conn, &socket, |conn| {
            answered |= head(conn, 0, &mut received).is_some();
            if let Err(quiche::Error::StreamReset(code)) = conn.stream_recv(4, &mut [0; 64]) {
                reset = Some(code);
            }
            conn.peer_error().is_some()
        })
        .await;
        serving.await.expect("the server panicked");
        assert!(answered, "the request that was taken went unanswered");
        assert_eq!(reset, Some(Code::REQUEST_REJECTED));
    }

    /// A request cancelled in the packet that brought it is not served, and
    /// leaves nothing behind that holds up the next.
    #[tokio::test]
    async fn a_request_that_arrives_cancelled_leaves_the_connection_to_others() {
        let (mut conn, socket, handle) = pair(Limits::default()).await;
        conn.stream_send(0, &request(), true).expect("no request");
        conn.stream_shutdown(0, quiche::Shutdown::Read, Code::REQUEST_CANCELLED).expect("no STOP_SENDING");
        conn.stream_send(4, &request(), true).expect("no request");

        let serving = tokio::spawn(async move {
            let request = handle.receive_message().await.expect("no request arrived");
            let mut response = Message::response(200, Version::V3_0);
            response.stream_id = request.stream_id;
            handle.send_message(response).await.expect("the response was refused");
            (handle, request.stream_id)
        });
        let mut received = Vec::new();
        drive(&mut conn, &socket, |conn| head(conn, 4, &mut received).is_some()).await;

        let (_handle, served) = serving.await.expect("the server panicked");
        assert_eq!(served.map(|stream| stream.0), Some(4), "the cancelled request was served");
    }

    /// RFC 9000 §10.2.2: once the peer has closed a connection nothing more
    /// can be sent on it, so whoever uses it is told at once, not after the
    /// three probe timeouts the draining period lasts.
    #[tokio::test]
    async fn a_connection_its_peer_closed_ends_at_once() {
        let (mut conn, socket, handle) = pair(Limits::default()).await;
        conn.stream_send(0, &request(), true).expect("no request");

        // A path slow to answer, so that a probe timeout is long: packets
        // are taken in, but what answers them is held back for a while.
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(300)).await;
            conn.send_ack_eliciting().expect("no PING");
            let _ = tokio::time::timeout(Duration::from_millis(100), drive(&mut conn, &socket, |_| false)).await;
        }

        conn.stream_send(4, &request(), true).expect("no request");
        conn.close(true, Code::NO_ERROR, b"").expect("no close");
        let mut buffer = vec![0u8; 65535];
        while let Ok((len, info)) = conn.send(&mut buffer) {
            socket.send_to(&buffer[..len], info.to).await.expect("a packet did not go out");
        }

        let closed = Instant::now();
        while handle.receive_message().await.is_ok() {}
        assert!(closed.elapsed() < Duration::from_millis(500), "the handle learnt of the close after {:?}", closed.elapsed());
        assert!(!handle.reusable());
    }

    /// RFC 9000 §3.5 has QUIC answer a STOP_SENDING by itself, after which
    /// the stream may be gone before anything is written to it: a write then
    /// says so, rather than wait for credit that never comes.
    #[tokio::test]
    async fn a_write_to_a_stream_that_is_gone_is_not_held_back() {
        let certificate = certificate();
        let tls = QUICServerTLS {
            identity: Identity::new(vec![certificate.der], certificate.key),
            ech: None,
            tls: soyokaze::tls::TLSConfig::default(),
            tickets: None,
            client_auth: None,
            identities: None,
        };
        let mut accepting = QUICConfig::default().quiche(tls.context().expect("no TLS context")).expect("no server config");
        let (server, client) = (std::net::SocketAddr::from(([127, 0, 0, 1], 1)), std::net::SocketAddr::from(([127, 0, 0, 1], 2)));
        let mut near = quiche::accept(&quiche::ConnectionId::from_ref(&[1; 12]), None, server, client, &mut accepting).expect("no server connection");
        let mut far = quiche::connect(None, &quiche::ConnectionId::from_ref(&[2; 16]), client, server, &mut config()).expect("no client connection");

        let mut buffer = vec![0u8; 65535];
        let mut exchange = |near: &mut quiche::Connection, far: &mut quiche::Connection| {
            for _ in 0..8 {
                while let Ok((len, _)) = far.send(&mut buffer) {
                    let _ = near.recv(&mut buffer[..len], quiche::RecvInfo { from: client, to: server });
                }
                while let Ok((len, _)) = near.send(&mut buffer) {
                    let _ = far.recv(&mut buffer[..len], quiche::RecvInfo { from: server, to: client });
                }
            }
        };
        exchange(&mut near, &mut far);
        far.stream_send(0, b"request", true).expect("no request");
        far.stream_shutdown(0, quiche::Shutdown::Read, Code::REQUEST_CANCELLED).expect("no STOP_SENDING");
        exchange(&mut near, &mut far);

        assert_eq!(near.stopped(0), Some(Code::REQUEST_CANCELLED));
        assert_eq!(near.stream_recv(0, &mut [0; 64]), Ok((7, true)));
        exchange(&mut near, &mut far);
        assert!(matches!(QUICTransport::send(&mut near, 0, b"response", true), Ok(StreamWrite::Stopped(_))));
    }
}
