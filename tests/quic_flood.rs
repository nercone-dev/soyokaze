//! A QUIC listener under a flood.
//!
//! In a binary of its own: the flood fills the loopback interface, and a test
//! running beside it that sends one datagram would lose it.

use soyokaze::Identity;
use soyokaze::versions::quic::{QUICConfig, QUICListener, QUICServerTLS};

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

/// A listener shares its thread with the connections it feeds, so datagrams
/// that arrive as fast as it can take them must not keep the rest waiting.
#[test]
fn a_listener_lets_others_run_under_a_flood() {
    const FLOOD: std::time::Duration = std::time::Duration::from_millis(600);

    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async {
        let (address, _incoming) = quic_listener(QUICConfig::default());

        // Initials with no token, each of which is answered with a Retry
        // (RFC 9000 §8.1.2): more work to take in than to send.
        let senders: Vec<_> = (0..3)
            .map(|_| {
                std::thread::spawn(move || {
                    let client = std::net::UdpSocket::bind("127.0.0.1:0").expect("no client socket");
                    client.connect(address).expect("no route");
                    let (_, initial) = client_initial(address, client.local_addr().unwrap());
                    let started = std::time::Instant::now();
                    while started.elapsed() < FLOOD {
                        let _ = client.send(&initial);
                    }
                })
            })
            .collect();

        let mut longest = std::time::Duration::ZERO;
        while senders.iter().any(|sender| !sender.is_finished()) {
            let waiting = std::time::Instant::now();
            tokio::task::yield_now().await;
            longest = longest.max(waiting.elapsed());
        }

        assert!(longest < FLOOD / 3, "nothing else ran for {longest:?} of a flood of {FLOOD:?}");
    });
}
