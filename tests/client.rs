use tokio::io::{AsyncReadExt, AsyncWriteExt};

use soyokaze::types::{Message, Method, Port, Version};
use soyokaze::{Client, ClientConfig};

/// A plaintext origin on a kernel-chosen port that reads one request head and
/// then writes `answer`, `repeat` times over, before going quiet.
async fn origin(answer: &'static [u8], repeat: usize) -> u16 {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.expect("no listener");
    let port = listener.local_addr().expect("no address").port();

    tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };

        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                return;
            }
            head.push(byte[0]);
        }

        for _ in 0..repeat {
            if stream.write_all(answer).await.is_err() {
                return;
            }
        }

        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    });

    port
}

fn plaintext(config: ClientConfig) -> Client {
    Client::new(ClientConfig { versions: vec![Version::V1_1], secure: false, ..config })
}

/// RFC 9110 §15.2 lets a server send 1xx responses before the final one, and
/// a client reads past them. A server that never stops sending them must not
/// hold the request open forever: past the configured ceiling the request
/// fails.
#[tokio::test(flavor = "multi_thread")]
async fn an_endless_stream_of_informational_responses_is_cut_off() {
    let port = origin(b"HTTP/1.1 100 Continue\r\n\r\n", 10_000).await;
    let client = plaintext(ClientConfig { max_informational_responses: 4, ..ClientConfig::default() });

    let mut connection = client.connect("127.0.0.1", Port::TCP(port)).await.expect("the origin could not be reached");
    let request = Message::request(Method::GET, "/", Version::V1_1);

    let result = tokio::time::timeout(std::time::Duration::from_secs(10), client.request(&mut connection, request))
        .await
        .expect("the request was held open by informational responses");

    assert!(matches!(result, Err(soyokaze::Error::Limit(_))), "too many informational responses must fail the request: {result:?}");
}

/// Informational responses within the ceiling are read past, and the final
/// response is what comes back.
#[tokio::test(flavor = "multi_thread")]
async fn informational_responses_within_the_ceiling_are_read_past() {
    let port = origin(b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n", 1).await;
    let client = plaintext(ClientConfig { max_informational_responses: 2, ..ClientConfig::default() });

    let mut connection = client.connect("127.0.0.1", Port::TCP(port)).await.expect("the origin could not be reached");
    let request = Message::request(Method::GET, "/", Version::V1_1);

    let response = tokio::time::timeout(std::time::Duration::from_secs(10), client.request(&mut connection, request))
        .await
        .expect("the final response never came")
        .expect("the request failed");

    assert_eq!(response.status_code, Some(204));
}

/// The default ceiling is a small, finite number.
#[test]
fn the_default_informational_ceiling_is_finite() {
    let config = ClientConfig::default();
    assert!(config.max_informational_responses > 0, "a 100 Continue must be readable past by default");
    assert!(config.max_informational_responses <= 16, "the default must not let a server stall a request for long");
}

/// The request deadline bounds the whole exchange, however patient each
/// individual read is allowed to be.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_is_held_to_its_deadline() {
    let port = origin(b"", 0).await;
    let client = plaintext(ClientConfig { request_timeout: 0.3, ..ClientConfig::default() });

    let mut connection = client.connect("127.0.0.1", Port::TCP(port)).await.expect("the origin could not be reached");
    let request = Message::request(Method::GET, "/", Version::V1_1);

    let result = tokio::time::timeout(std::time::Duration::from_secs(10), client.request(&mut connection, request))
        .await
        .expect("the request outlived its deadline");

    assert!(matches!(result, Err(soyokaze::Error::Timeout(_))), "a request past its deadline must time out: {result:?}");
}

fn v4(port: u16) -> std::net::SocketAddr {
    std::net::SocketAddr::from(([127, 0, 0, 1], port))
}

fn v6(port: u16) -> std::net::SocketAddr {
    std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port))
}

/// RFC 8305 §4: the address list alternates families, starting with the
/// family of the first address, each family in its own order.
#[test]
fn addresses_are_interleaved_by_family_from_the_first() {
    let given = [v6(1), v6(2), v6(3), v4(4), v4(5)];
    assert_eq!(Client::interleave(&given), vec![v6(1), v4(4), v6(2), v4(5), v6(3)]);

    let given = [v4(1), v6(2), v6(3), v4(4)];
    assert_eq!(Client::interleave(&given), vec![v4(1), v6(2), v4(4), v6(3)]);

    assert!(Client::interleave(&[]).is_empty());
}

/// RFC 8305 §8 recommends 250 ms for the Connection Attempt Delay.
#[test]
fn the_default_connection_attempt_delay_is_250_ms() {
    assert_eq!(ClientConfig::CONNECTION_ATTEMPT_DELAY, 0.25);
    assert_eq!(ClientConfig::default().connection_attempt_delay, ClientConfig::CONNECTION_ATTEMPT_DELAY);
}

/// RFC 8305 §5: an attempt that has not finished within the delay does not
/// hold up the next one, and the first to succeed wins.
#[tokio::test]
async fn a_silent_address_costs_only_the_attempt_delay() {
    let addresses = [v4(1), v4(2)];
    let started = std::time::Instant::now();

    let winner = Client::race(
        &addresses,
        0.05,
        |address: std::net::SocketAddr| async move {
            if address.port() == 1 {
                std::future::pending::<()>().await;
            }
            Ok(address.port())
        },
        || soyokaze::Error::Closed,
    )
    .await;

    assert_eq!(winner.expect("the second address must win"), 2);
    assert!(started.elapsed() < std::time::Duration::from_secs(2), "the silent address must not hold the dial");
}

/// RFC 8305 §5: a failed attempt starts the next one at once, without
/// waiting out the delay.
#[tokio::test]
async fn a_failed_attempt_starts_the_next_at_once() {
    let addresses = [v4(1), v4(2)];
    let started = std::time::Instant::now();

    let winner = Client::race(
        &addresses,
        30.0,
        |address: std::net::SocketAddr| async move {
            match address.port() {
                1 => Err(soyokaze::Error::IO(std::io::Error::from(std::io::ErrorKind::ConnectionRefused))),
                port => Ok(port),
            }
        },
        || soyokaze::Error::Closed,
    )
    .await;

    assert_eq!(winner.expect("the second address must win"), 2);
    assert!(started.elapsed() < std::time::Duration::from_secs(5), "a failure must not wait out the delay");
}

/// When every attempt fails the last failure is what the caller sees, and an
/// empty list gives what the caller asked for.
#[tokio::test]
async fn a_race_every_attempt_loses_reports_the_last_failure() {
    let addresses = [v4(1), v4(2)];
    let failure = Client::race(&addresses, 0.01, |address: std::net::SocketAddr| async move { Err::<(), _>(soyokaze::Error::Protocol(format!("{}", address.port()))) }, || soyokaze::Error::Closed).await;
    assert!(matches!(failure, Err(soyokaze::Error::Protocol(ref port)) if port == "2"), "{failure:?}");

    let empty = Client::race(&[], 0.01, |_: std::net::SocketAddr| async { Ok(()) }, || soyokaze::Error::Version("none".into())).await;
    assert!(matches!(empty, Err(soyokaze::Error::Version(_))));
}

/// A blackholed first address does not hold a TCP dial: the second one is
/// tried after the attempt delay. A listener whose backlog is full and never
/// accepts stands in for a blackhole on loopback poorly, so the first address
/// is one where nothing answers a SYN at all on most systems: a TEST-NET
/// address (RFC 5737). Where that is refused at once instead, the race still
/// moves on, just sooner.
#[tokio::test]
async fn a_tcp_dial_moves_past_an_address_that_does_not_answer() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.expect("no listener");
    let port = listener.local_addr().expect("no address").port();
    tokio::spawn(async move {
        let _accepted = listener.accept().await;
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    });

    let client = Client::new(ClientConfig { connection_attempt_delay: 0.1, ..ClientConfig::default() });
    let blackhole = std::net::SocketAddr::from(([192, 0, 2, 1], port));
    let started = std::time::Instant::now();

    let stream = tokio::time::timeout(std::time::Duration::from_secs(5), client.dial_tcp_to("localhost", &[blackhole, v4(port)])).await.expect("the dial stalled");
    assert_eq!(stream.expect("the live address must be reached").peer_addr().expect("no peer").port(), port);
    assert!(started.elapsed() < std::time::Duration::from_secs(3));
}

#[test]
fn a_default_request_has_a_deadline() {
    let config = ClientConfig::default();

    assert!(config.request_timeout > 0.0, "a default client must not wait on one request forever");
    assert!(config.request_timeout.is_finite());
    assert_eq!(config.request_timeout, ClientConfig::REQUEST_TIMEOUT);
}
