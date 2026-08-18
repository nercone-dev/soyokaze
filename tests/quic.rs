use bytes::Bytes;

use soyokaze::models::{Body, ConnectionID, Message, Method, Port, Version};
use soyokaze::protocol::base::{AnyConnection, Connection};
use soyokaze::models::Limits;
use soyokaze::websocket::{CloseCode, Opcode};
use soyokaze::{Client, ClientConfig, Compression, Handler, Identity, Server, ServerConfig};

#[derive(Clone)]
struct Echo;

impl Handler for Echo {
    async fn on_connection(&self, connection: AnyConnection) {
        let mut connection = connection;

        while let Ok(request) = connection.receive().await {
            let mut response = Message::response(200, connection.version());
            response.stream_id = request.stream_id;
            response.body = Some(Body::Data(Bytes::from_static(b"Hello, World!")));

            if connection.send(response).await.is_err() {
                break;
            }
        }

        connection.close().await;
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
    async fn on_connection(&self, connection: AnyConnection) {
        let mut connection = connection;

        let Ok(request) = connection.receive().await else {
            return;
        };

        let Ok(mut socket) = connection.accept_websocket(&request, soyokaze::Limits::default()).await else {
            return;
        };

        while let Ok((opcode, payload)) = socket.receive_message().await {
            if opcode == Opcode::Close || socket.send_message(opcode, payload.to_vec()).await.is_err() {
                break;
            }
        }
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
    async fn on_connection(&self, connection: AnyConnection) {
        let mut connection = connection;

        while let Ok(request) = connection.receive().await {
            let seen = request.client.map_or_else(|| "none".to_owned(), |client| client.to_string());

            let mut response = Message::response(200, connection.version());
            response.stream_id = request.stream_id;
            response.body = Some(Body::Data(Bytes::from(format!("{seen}|{}", "x".repeat(8192)))));
            response.compression = Some(Compression::Auto);

            if connection.send(response).await.is_err() {
                break;
            }
        }

        connection.close().await;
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
        assert!(!response.compressed(), "a decoded body must carry no Content-Encoding");
        assert_eq!(response.headers.as_ref().and_then(|headers| headers.get("vary")), Some("Accept-Encoding"));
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
        assert!(connection.is_err(), "a certificate that does not name the address dialled must be refused");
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
        config.ech.insert("localhost".to_owned(), keys.config_list());
        let client = Client::new(config);

        let id = ConnectionID(Bytes::from_static(b"test"));
        let connection = client.connect_quic("localhost", 9, id, "localhost").await;
        assert!(matches!(connection, Err(soyokaze::Error::TLS(_))), "a host configured for ECH must not be dialled over QUIC");
    });
}

/// The QUIC handshake is held to the handshake deadline, as a stream's is,
/// and 0-RTT is never accepted, since an HTTP/3 request cannot yet report
/// that it arrived early (RFC 9114 §10.9, RFC 8470).
#[test]
fn quic_settings_carry_the_handshake_deadline_and_refuse_early_data() {
    let config = soyokaze::protocol::quic::QUICConfig {
        versions: vec![Version::V3_0],
        idle_timeout: 30.0,
        handshake_timeout: 2.5,
        max_streams_bidi: Some(0),
        enable_dgram: false,
    };

    let settings = config.settings();
    assert_eq!(settings.handshake_timeout, Some(std::time::Duration::from_millis(2500)));
    assert!(!settings.enable_early_data, "0-RTT must stay off");
    assert_eq!(settings.initial_max_streams_bidi, 0);

    let unbounded = soyokaze::protocol::quic::QUICConfig { handshake_timeout: 0.0, ..config };
    assert_eq!(unbounded.settings().handshake_timeout, None, "zero means no deadline");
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

        let opened = connection.open().await.expect("a stream must open");
        assert!(opened.is_some(), "HTTP/3 opens a stream ahead of sending");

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
