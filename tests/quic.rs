use bytes::Bytes;

use soyokaze::types::{Body, ConnectionID, Message, Method, Port, Version};
use soyokaze::versions::connection::Connection;
use soyokaze::types::Limits;
use soyokaze::websocket::{CloseCode, Opcode};
use soyokaze::{Client, ClientConfig, Compression, Handler, Identity, Request, Response, Server, ServerConfig};
use soyokaze::versions::quic::{AddressTokens, QUICApplication, QUICClientTLS, QUICConfig, QUICConnection, QUICDialer, QUICHandshake, QUICListener, QUICOutcome, QUICServerTLS};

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

    Certificate {
        der: issued.cert.der().to_vec(),
        key: issued.signing_key.serialize_der(),
    }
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
        let client = Client::new(ClientConfig {
            versions: vec![Version::V3_0],
            roots: Some(vec![certificate.der]),
            ..ClientConfig::default()
        });

        let id = ConnectionID(Bytes::from_static(b"test"));
        let mut connection = client
            .connect_quic("localhost", port, id, "localhost")
            .await
            .expect("the client could not reach the server over QUIC");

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
        let client = Client::new(ClientConfig {
            versions: vec![Version::V3_0],
            roots: Some(vec![certificate.der]),
            ..ClientConfig::default()
        });

        let id = ConnectionID(Bytes::from_static(b"test"));
        let connection = client
            .connect_quic("localhost", port, id, "localhost")
            .await
            .expect("the client could not reach the server over QUIC");

        let mut socket = connection
            .open_websocket("localhost", "/chat", soyokaze::Limits::default())
            .await
            .expect("the tunnel did not open");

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
        let client = Client::new(ClientConfig {
            versions: vec![Version::V3_0],
            roots: Some(vec![certificate.der]),
            ..ClientConfig::default()
        });

        let id = ConnectionID(Bytes::from_static(b"test"));
        let mut connection = client
            .connect_quic("localhost", port, id.clone(), "localhost")
            .await
            .expect("the client could not reach the server over QUIC");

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
        let mut fresh = client
            .connect_quic("localhost", port, id, "localhost")
            .await
            .expect("a fresh connection was refused after the first wound down");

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
        let client = Client::new(ClientConfig {
            versions: vec![Version::V3_0],
            roots: Some(vec![certificate.der]),
            ..ClientConfig::default()
        });

        let id = ConnectionID(Bytes::from_static(b"test"));
        let mut connection = client
            .connect_quic("localhost", port, id, "localhost")
            .await
            .expect("the client could not reach the server over QUIC");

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
        let started = std::time::Instant::now();
        let connection = client.connect_quic("127.0.0.1", port, id, "127.0.0.1").await;
        assert!(matches!(connection, Err(soyokaze::Error::TLS(_))), "a certificate that does not name the address dialled must be refused");
        // The refusal is reported once it is sent, not after the closing
        // period of three probe timeouts that follows it.
        assert!(started.elapsed() < std::time::Duration::from_secs(1), "the refusal took {:?}", started.elapsed());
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
struct Idle;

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
/// accepted from the same address and dropped from any other (RFC 9000
/// §8.1.2).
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
            assert_eq!(reply(&stranger).await, None, "a token from another address must be dropped");
            assert!(incoming.try_recv().is_err(), "a token from another address must not start a connection");
        }

        client.send(&second).await.expect("the second Initial did not go out");
        let arrived = tokio::time::timeout(std::time::Duration::from_secs(2), incoming.recv()).await.expect("no connection arrived");
        arrived.expect("the listener closed").start(Idle);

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
        let tls = QUICClientTLS { store, tls: soyokaze::tls::TLSConfig::default(), ip: None };
        let config = QUICConfig { handshake_timeout: 0.3, ..QUICConfig::default() };

        let started = std::time::Instant::now();
        let dialled = tokio::time::timeout(std::time::Duration::from_secs(5), QUICDialer::connect(Some("localhost"), udp, &config, &tls, Idle)).await.expect("the dial outlived its deadline");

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
